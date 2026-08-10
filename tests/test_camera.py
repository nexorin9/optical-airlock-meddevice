"""Camera / FakeCamera tests: 重放 30 张 PNG + capture generation counter 单调性 + stop 后旧回调不再触发。

源码参考：github_ref/decimen-optical-transfer/receive/main.ts （lines 1–80）

本测试覆盖三个硬约束：

1. FakeCamera 能稳定重放 30 张本地 PNG（每张字节流非空、index 单调、
   exhausted 时 read_frame 返回 None）
2. capture generation counter 单调递增（同进程内 bump 多次，序号严格
   升序；is_current 仅 True 于当前 generation）
3. stop() / bump_generation() 之后旧 generation 的回调不再触发
   （用「callback_invocations 计数」守门，避免在死循环里漏掉 stale 帧）

Camera 真摄像头（cv2.VideoCapture）测试仅做 API 形状校验（available /
read_frame / stop / get_settings），不依赖硬件（CI / 无摄像头环境）。
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

import pytest
from PIL import Image

from airlock.receiver.camera import Camera, FakeCamera, Frame


# ---------------------------------------------------------------------------
# 辅助：生成 N 张最小 PNG
# ---------------------------------------------------------------------------


def _make_pngs(tmp_path: Path, count: int, *, prefix: str = "frame") -> Path:
    """在 tmp_path 下生成 ``count`` 张 8×8 纯色 PNG；返回目录。"""
    out_dir = tmp_path / "frames"
    out_dir.mkdir()
    for i in range(count):
        img = Image.new("RGB", (8, 8), ((i * 7) & 0xFF, (i * 13) & 0xFF, (i * 19) & 0xFF))
        # 用 buffer 写盘便于纯字节测试
        buf = io.BytesIO()
        img.save(buf, format="PNG")
        (out_dir / f"{prefix}-{i:04d}.png").write_bytes(buf.getvalue())
    return out_dir


# ---------------------------------------------------------------------------
# FakeCamera 重放 30 张 PNG
# ---------------------------------------------------------------------------


def test_fake_camera_replays_thirty_pngs(tmp_path: Path) -> None:
    frames_dir = _make_pngs(tmp_path, 30)
    cam = FakeCamera(frames_dir)
    cam.bump_generation()

    captured_pngs: list[bytes] = []
    captured_indices: list[int] = []
    captured_gens: list[int] = []

    for _ in range(30):
        result = cam.read_frame()
        assert result is not None, "30 张未消费完不应返回 None"
        png_bytes, gen, idx = result.bytes, result.generation, result.index
        assert len(png_bytes) > 0, "PNG 字节流不能为空"
        # 字节流能被 PIL 解码回 8x8 RGB
        img = Image.open(io.BytesIO(png_bytes))
        assert img.size == (8, 8)
        captured_pngs.append(png_bytes)
        captured_indices.append(idx)
        captured_gens.append(gen)

    # 索引单调递增 0..29
    assert captured_indices == list(range(30))
    # 同 generation 内 gens 应全部相等（bump 没动）
    assert len(set(captured_gens)) == 1
    # 全部消费完毕 → None
    assert cam.read_frame() is None
    # 第二轮 None（继续返回 None）
    assert cam.read_frame() is None
    # consumed == total
    assert cam.consumed == cam.total_frames == 30


# ---------------------------------------------------------------------------
# capture generation counter 单调性
# ---------------------------------------------------------------------------


def test_capture_generation_counter_is_strictly_monotonic(tmp_path: Path) -> None:
    frames_dir = _make_pngs(tmp_path, 10)
    cam = FakeCamera(frames_dir)

    g0 = cam.bump_generation()
    g1 = cam.bump_generation()
    g2 = cam.bump_generation()
    g3 = cam.bump_generation()

    # 严格递增
    assert g0 < g1 < g2 < g3
    # current_generation 跟最后一次 bump 一致
    assert cam.current_generation == g3
    # 三次 bump 各自能 is_current（旧的不再 current）
    assert cam.is_current(g0) is False
    assert cam.is_current(g1) is False
    assert cam.is_current(g2) is False
    assert cam.is_current(g3) is True


def test_capture_generation_counter_default_is_zero(tmp_path: Path) -> None:
    """构造期 current_generation == 0；未 bump 时任何 gen=0 也算 current。"""
    frames_dir = _make_pngs(tmp_path, 5)
    cam = FakeCamera(frames_dir)
    assert cam.current_generation == 0
    assert cam.is_current(0) is True
    assert cam.is_current(1) is False


def test_bump_resets_index_to_zero(tmp_path: Path) -> None:
    """bump_generation() 同时把 _idx 重置为 0，让伪摄像头能重放。"""
    frames_dir = _make_pngs(tmp_path, 5)
    cam = FakeCamera(frames_dir)
    cam.bump_generation()
    # 消费 5 张
    for _ in range(5):
        assert cam.read_frame() is not None
    assert cam.read_frame() is None  # exhausted
    assert cam.consumed == 5

    # bump → 新 generation + 索引归零
    cam.bump_generation()
    assert cam.consumed == 0
    for expected_idx in range(5):
        frame = cam.read_frame()
        assert frame is not None
        assert frame.index == expected_idx
    assert cam.read_frame() is None


# ---------------------------------------------------------------------------
# stop 后旧回调不再触发
# ---------------------------------------------------------------------------


def test_old_callback_not_triggered_after_stop(tmp_path: Path) -> None:
    """stop() 之后，stale 帧的 callback 不应被触发（callback_invocations 不增）。"""
    frames_dir = _make_pngs(tmp_path, 5)
    cam = FakeCamera(frames_dir)
    cam.bump_generation()

    callback_invocations: list[tuple[bytes, int]] = []

    def callback(frame: Frame) -> None:
        # 模拟真实回调：捕获期校验 is_current 才入库
        if cam.is_current(frame.generation):
            callback_invocations.append((frame.bytes, frame.generation))

    # 读 3 帧回调
    for _ in range(3):
        frame = cam.read_frame()
        assert frame is not None
        callback(frame)
    assert len(callback_invocations) == 3

    # 现在 stop()
    cam.stop()

    # stop 之后 read_frame 必返回 None
    assert cam.read_frame() is None

    # 即使把已捕获的 stale 帧塞回 callback，也不再触发（is_current False）
    stale_frame = callback_invocations[0]
    callback(Frame(bytes=stale_frame[0], generation=stale_frame[1], index=0))
    assert len(callback_invocations) == 3  # 没增长


def test_old_callback_not_triggered_after_bump(tmp_path: Path) -> None:
    """bump_generation() 之后，旧 gen 帧即使再次喂 callback 也不入库。"""
    frames_dir = _make_pngs(tmp_path, 5)
    cam = FakeCamera(frames_dir)

    g1 = cam.bump_generation()
    frame1 = cam.read_frame()
    assert frame1 is not None
    assert frame1.generation == g1

    callback_invocations: list[int] = []

    def callback(frame: Frame) -> None:
        if cam.is_current(frame.generation):
            callback_invocations.append(frame.generation)

    callback(frame1)
    assert callback_invocations == [g1]

    # bump → 新 gen
    g2 = cam.bump_generation()
    assert g2 > g1

    # 把 stale frame1 再喂 callback → 不入库
    callback(frame1)
    assert callback_invocations == [g1]

    # 新 gen 的帧正常入库
    frame2 = cam.read_frame()
    assert frame2 is not None
    callback(frame2)
    assert callback_invocations == [g1, g2]


# ---------------------------------------------------------------------------
# 构造期校验
# ---------------------------------------------------------------------------


def test_fake_camera_constructor_rejects_missing_dir(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="PNG 目录不存在"):
        FakeCamera(tmp_path / "nonexistent")


def test_fake_camera_constructor_rejects_empty_dir(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty"
    empty_dir.mkdir()
    with pytest.raises(ValueError, match="无 .png 文件"):
        FakeCamera(empty_dir)


# ---------------------------------------------------------------------------
# Frame dataclass 形状
# ---------------------------------------------------------------------------


def test_frame_is_immutable() -> None:
    f = Frame(bytes=b"\x89PNG", generation=3, index=7)
    with pytest.raises(Exception):  # frozen dataclass 拒写
        f.generation = 4  # type: ignore[misc]


def test_frame_default_index_is_negative_one() -> None:
    f = Frame(bytes=b"x", generation=1)
    assert f.index == -1


# ---------------------------------------------------------------------------
# Camera 真摄像头（API 形状校验，不依赖硬件）
# ---------------------------------------------------------------------------


def test_camera_api_shape_with_unavailable_hardware() -> None:
    """无硬件时 available=False，read_frame 返回 None，stop 幂等。"""
    cam = Camera(camera_id=99)  # CI 环境通常没 id=99 的硬件
    try:
        if not cam.available:
            # 无硬件路径：read_frame 返回 None，不抛错
            assert cam.read_frame() is None
            assert cam.get_settings()["available"] is False
        # 任何情况下 stop 不抛错
        cam.stop()
        # 二次 stop 也应幂等
        cam.stop()
    finally:
        cam.stop()


def test_camera_get_settings_keys() -> None:
    """get_settings 必须含 source / available / camera_id / width / height / fps。"""
    cam = Camera(camera_id=99)
    try:
        settings = cam.get_settings()
        for key in ("source", "available", "camera_id", "width", "height", "fps"):
            assert key in settings
        assert settings["source"] == "opencv"
    finally:
        cam.stop()