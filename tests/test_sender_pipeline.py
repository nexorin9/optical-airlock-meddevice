"""sender.pipeline 单元 + 集成测试。

源码参考：github_ref/decimen-optical-transfer/send/main.ts （lines 56–165）

测试覆盖：
- FrameProducer：无限帧流、seq 单调递增、同 (session_id, seq) 确定性、
  参数校验
- prepare_payload：文件缺失 / schema 不合格 → SenderError 带正确 exit_code
- run_sender 离线路径：JSONL 落盘、PNG 序列落盘、max_frames 截断、
  显式 session_id 透传
- run_sender GUI 路径：无 tkinter 时抛 SenderError(5)；有 tkinter 时用
  假窗口驱动 run_gui_loop，验证 LOOKAHEAD 预生产 + generation 失效自杀
- 帧率超 30 fps 时拒绝启动（每帧 ≥2 刷新周期）
"""

from __future__ import annotations

import json

import pytest

from airlock.protocol import HEADER_LEN, fnv1a, parse_frame
from airlock.sender.pipeline import (
    EXIT_FILE_ERROR,
    EXIT_GUI_UNAVAILABLE,
    EXIT_SCHEMA_ERROR,
    FrameProducer,
    SenderError,
    prepare_payload,
    render_frames_to_dir,
    run_gui_loop,
    run_sender,
    write_frames_jsonl,
)
from airlock.sender.renderer import QRRenderer, gui_available
from airlock.sender.scheduler import LOOKAHEAD, SenderScheduler


def _monitor_payload(samples: int = 24) -> bytes:
    return json.dumps(
        {
            "device_id": "<EXAMPLE_DEVICE>",
            "device_class": "monitor",
            "export_ts": "2026-08-10T00:00:00Z",
            "operator_id": "<EXAMPLE_OP>",
            "record_count": samples,
            "samples": [
                {
                    "ts": f"2026-08-10T{i // 60:02d}:{i % 60:02d}:00Z",
                    "heart_rate": 60 + i % 20,
                    "spo2": 95 + i % 4,
                    "systolic_mmhg": 110 + i % 15,
                    "diastolic_mmhg": 70 + i % 10,
                }
                for i in range(samples)
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")


@pytest.fixture()
def monitor_file(tmp_path):
    path = tmp_path / "monitor.json"
    path.write_bytes(_monitor_payload(24))
    return path


# ---------------------------------------------------------------------------
# FrameProducer
# ---------------------------------------------------------------------------


def test_frame_producer_is_endless_and_seq_monotonic():
    """喷泉码没有"发完"：producer 永远能给下一帧（TS `nextSeq++`）。"""
    p = FrameProducer(_monitor_payload(8), block_len=256, session_id=0x0101)
    seqs = []
    for _ in range(p.k * 5 + 7):
        frame = p.next_frame()
        head, _blk = parse_frame(frame)
        seqs.append(head.seq)
    assert seqs == list(range(len(seqs)))
    assert p.next_seq == len(seqs)


def test_frame_producer_is_deterministic_per_seq():
    payload = _monitor_payload(12)
    a = FrameProducer(payload, block_len=200, session_id=0x2222)
    b = FrameProducer(payload, block_len=200, session_id=0x2222)
    assert [a.frame_at(i) for i in range(6)] == [b.frame_at(i) for i in range(6)]


def test_frame_producer_frames_carry_consistent_header():
    payload = _monitor_payload(16)
    p = FrameProducer(payload, block_len=180, session_id=0x3333)
    expected_fnv = fnv1a(payload)
    for seq in range(5):
        head, block = parse_frame(p.frame_at(seq))
        assert head.sessionId == 0x3333
        assert head.k == p.k
        assert head.blockLen == 180
        assert head.totalLen == len(payload)
        assert head.payloadFnv == expected_fnv
        assert len(block) == 180


@pytest.mark.parametrize(
    "kwargs",
    [
        {"block_len": 0, "session_id": 1},
        {"block_len": 100, "session_id": 0},
        {"block_len": 100, "session_id": 0x10000},
    ],
)
def test_frame_producer_rejects_bad_params(kwargs):
    with pytest.raises(ValueError):
        FrameProducer(_monitor_payload(4), **kwargs)


def test_frame_producer_rejects_empty_payload():
    with pytest.raises(ValueError, match="payload"):
        FrameProducer(b"", block_len=100, session_id=1)


# ---------------------------------------------------------------------------
# prepare_payload
# ---------------------------------------------------------------------------


def test_prepare_payload_happy_path(monitor_file):
    """T29 schema-aware framing：``raw`` 是已嵌入 8 字节 framing 头的字节流。

    验证：framing 头首字节 = device_class code，剥头后等于原 JSON。
    """
    raw, parsed = prepare_payload(str(monitor_file))
    assert parsed["metadata"].device_class == "monitor"
    assert parsed["metadata"].record_count == 24
    # framing 头 8 字节嵌入在最前面
    assert len(raw) == len(monitor_file.read_bytes()) + 8
    # 剥头后 bit-for-bit 等于原文件
    assert raw[8:] == monitor_file.read_bytes()
    # framing 头 device_class code = 0x01 (monitor)
    assert raw[0] == 0x01
    # record_count = 24 小端 u16 在 byte 2-3
    assert int.from_bytes(raw[2:4], "little") == 24


def test_prepare_payload_missing_file(tmp_path):
    with pytest.raises(SenderError) as exc:
        prepare_payload(str(tmp_path / "nope.json"))
    assert exc.value.exit_code == EXIT_FILE_ERROR


def test_prepare_payload_bad_schema(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"not json at all")
    with pytest.raises(SenderError) as exc:
        prepare_payload(str(bad))
    assert exc.value.exit_code == EXIT_SCHEMA_ERROR


def test_prepare_payload_refuses_unknown_device_class(tmp_path):
    """光闸不为"不认识的设备类别"点屏。"""
    bad = tmp_path / "x.json"
    bad.write_bytes(
        json.dumps(
            {
                "device_id": "<EXAMPLE_DEVICE>",
                "device_class": "toaster",
                "export_ts": "2026-08-10T00:00:00Z",
                "operator_id": "<EXAMPLE_OP>",
                "record_count": 0,
            }
        ).encode()
    )
    with pytest.raises(SenderError) as exc:
        prepare_payload(str(bad))
    assert exc.value.exit_code == EXIT_SCHEMA_ERROR


# ---------------------------------------------------------------------------
# 离线路径
# ---------------------------------------------------------------------------


def test_run_sender_offline_writes_jsonl(monitor_file, tmp_path):
    out = tmp_path / "frames.jsonl"
    res = run_sender(
        str(monitor_file),
        tx_fps=24,
        block_bytes=1465,
        session_id=0xBEEF,
        gui=False,
        output=str(out),
    )
    assert res.gui is False
    assert res.session_id == 0xBEEF
    assert res.device_class == "monitor"
    assert res.record_count == 24
    lines = out.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == res.frame_count == res.k * 3
    rows = [json.loads(line) for line in lines]
    assert [r["seq"] for r in rows] == list(range(len(rows)))
    assert all(r["session_id"] == 0xBEEF for r in rows)
    # frame_hex 必须是 20 字节头 + blockLen
    assert all(len(bytes.fromhex(r["frame_hex"])) == HEADER_LEN + 1465 for r in rows)


def test_run_sender_offline_max_frames_truncates(monitor_file, tmp_path):
    out = tmp_path / "frames.jsonl"
    res = run_sender(
        str(monitor_file),
        tx_fps=24,
        block_bytes=512,
        session_id=7,
        gui=False,
        output=str(out),
        max_frames=3,
    )
    assert res.frame_count == 3
    assert len(out.read_text(encoding="utf-8").strip().splitlines()) == 3


def test_run_sender_offline_renders_png_dir(monitor_file, tmp_path):
    png_dir = tmp_path / "png"
    res = run_sender(
        str(monitor_file),
        tx_fps=12,
        block_bytes=512,
        session_id=9,
        gui=False,
        png_dir=str(png_dir),
        max_frames=3,
        display_px=300,
    )
    files = sorted(png_dir.glob("frame-*.png"))
    assert len(files) == 3
    assert all(f.stat().st_size > 0 for f in files)
    assert res.qr_version is not None and 1 <= res.qr_version <= 40
    assert res.specs_line and "12 FPS" in res.specs_line


def test_run_sender_rejects_unsafe_fps(monitor_file):
    with pytest.raises(ValueError, match="超过安全上限"):
        run_sender(str(monitor_file), tx_fps=60, block_bytes=512, gui=False)


def test_run_sender_random_session_id_in_range(monitor_file, tmp_path):
    res = run_sender(
        str(monitor_file),
        tx_fps=24,
        block_bytes=1465,
        gui=False,
        output=str(tmp_path / "f.jsonl"),
    )
    assert 1 <= res.session_id <= 0xFFFF


def test_summary_mentions_device_and_target(monitor_file, tmp_path):
    out = tmp_path / "f.jsonl"
    res = run_sender(
        str(monitor_file),
        tx_fps=24,
        block_bytes=1465,
        session_id=0x1234,
        gui=False,
        output=str(out),
    )
    s = res.summary()
    assert "monitor" in s and str(out) in s and "K=" in s


# ---------------------------------------------------------------------------
# 辅助函数
# ---------------------------------------------------------------------------


def test_write_frames_jsonl_creates_parent_dir(monitor_file, tmp_path):
    from airlock.sender.cli import encode_file_to_frames

    frames = encode_file_to_frames(
        monitor_file.read_bytes(), block_bytes=512, session_id=5, max_frames=2
    )
    target = tmp_path / "deep" / "nested" / "f.jsonl"
    assert write_frames_jsonl(frames, target) == 2
    assert target.exists()


def test_render_frames_to_dir_defaults_prefix(tmp_path):
    p = FrameProducer(_monitor_payload(6), block_len=200, session_id=4)
    paths = render_frames_to_dir(
        [p.frame_at(i) for i in range(2)],
        tmp_path / "shots",
        renderer=QRRenderer(display_px=200),
    )
    assert [x.name for x in paths] == ["frame-0000.png", "frame-0001.png"]


# ---------------------------------------------------------------------------
# GUI 路径
# ---------------------------------------------------------------------------


def test_run_sender_gui_without_tkinter_raises_exit_5(monitor_file):
    if gui_available():
        pytest.skip("本环境有 tkinter，headless 降级路径不适用")
    with pytest.raises(SenderError) as exc:
        run_sender(str(monitor_file), tx_fps=24, block_bytes=512, gui=True)
    assert exc.value.exit_code == EXIT_GUI_UNAVAILABLE


class FakeWindow:
    """无 Tk 的假窗口：把 ``after`` 变成同步队列，驱动 pump/tick 主循环。

    只实现 :class:`FullscreenQrWindow` 被 run_gui_loop 用到的接口，
    让"预生产 LOOKAHEAD 帧 + 定时消费"这段调度逻辑在 CI 上可测。
    """

    def __init__(self, max_steps: int = 400):
        self.shown: list[bytes] = []
        self._queue: list = []
        self._closed = False
        self.max_steps = max_steps
        self.steps = 0

    @property
    def closed(self) -> bool:
        return self._closed

    def show_frame(self, frame_bytes: bytes) -> None:
        self.shown.append(frame_bytes)

    def after(self, _delay_ms, callback) -> None:
        if not self._closed:
            self._queue.append(callback)

    def mainloop(self) -> None:
        while self._queue and not self._closed and self.steps < self.max_steps:
            self.steps += 1
            self._queue.pop(0)()

    def close(self) -> None:
        self._closed = True
        self._queue.clear()


def test_gui_loop_renders_frames_in_order_and_stops_at_max():
    producer = FrameProducer(_monitor_payload(10), block_len=256, session_id=0x55)
    window = FakeWindow()
    sched = SenderScheduler(lookahead=LOOKAHEAD)
    specs: list[str] = []
    rendered = run_gui_loop(
        producer,
        tx_fps=24,
        renderer=QRRenderer(display_px=200),
        window=window,
        max_frames=5,
        scheduler=sched,
        on_specs=specs.append,
    )
    assert rendered == 5
    assert len(window.shown) == 5
    seqs = [parse_frame(f)[0].seq for f in window.shown]
    assert seqs == [0, 1, 2, 3, 4]
    assert window.closed
    assert specs and "24 FPS" in specs[0]


def test_gui_loop_prefetches_at_most_lookahead_frames():
    """队列上界 = LOOKAHEAD（TS `while (queue.length < LOOKAHEAD)`）。"""
    producer = FrameProducer(_monitor_payload(10), block_len=256, session_id=0x56)
    window = FakeWindow()
    sched = SenderScheduler(lookahead=LOOKAHEAD)
    run_gui_loop(
        producer,
        tx_fps=24,
        renderer=QRRenderer(display_px=200),
        window=window,
        max_frames=4,
        scheduler=sched,
    )
    # 预生产量始终 ≤ LOOKAHEAD；生产总量不会跑在渲染量前面太多
    assert sched.queue_size <= LOOKAHEAD
    assert producer.next_seq <= len(window.shown) + LOOKAHEAD


def test_gui_loop_dies_when_generation_superseded():
    """新一轮发送 bump generation → 旧循环下一拍自杀，不抢画布。

    对应 TS `if (gen !== generation) return`（lines 134 / 149）。
    """
    producer = FrameProducer(_monitor_payload(10), block_len=256, session_id=0x57)
    sched = SenderScheduler(lookahead=LOOKAHEAD)

    class BumpingWindow(FakeWindow):
        def show_frame(self, frame_bytes: bytes) -> None:
            super().show_frame(frame_bytes)
            if len(self.shown) == 2:
                sched.bump_generation()  # 模拟"人工重启发送"

    window = BumpingWindow()
    rendered = run_gui_loop(
        producer,
        tx_fps=24,
        renderer=QRRenderer(display_px=200),
        window=window,
        max_frames=50,
        scheduler=sched,
    )
    assert rendered == 2, "被顶替后旧循环必须立即停手"
    assert window.closed
