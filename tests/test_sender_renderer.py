"""sender.renderer 单元 + 光学 round-trip 测试。

源码参考：github_ref/decimen-optical-transfer/send/main.ts （lines 19–164）

测试覆盖：
- 常量与参考实现字面一致（MARGIN=4 / mask=4 / ECC L / LOOKAHEAD 语义）
- 每帧 ≥2 刷新周期的帧率自检（assert_refresh_safe / frame_interval_ms）
- 版本锁定语义：首帧定版，后续帧沿用；超容量抛 QrCapacityError
- 位图几何：边长 = (modules + 2*margin) * scale；白底黑码；最近邻放大
- **光学 round-trip（核心验收）**：真实帧 → QR 位图 → QR 解码 →
  parse_frame 得到与打包前 *逐字节相同* 的头与块。这条通过，才说明
  "屏幕上那张码"确实携带了协议帧，而不只是画了个好看的方阵。
- PNG 序列输出（供接收端合成摄像头与截图脚本消费）

QR 解码器说明：本环境 pyzbar 的 zbar 原生库不可用，改用 zxing-cpp
（``zxingcpp.read_barcode``，二进制字节模式可无损回读）。解码器缺失时
round-trip 用例 skip，但结构性用例仍然执行。
"""

from __future__ import annotations

import pytest

from airlock.protocol import HEADER_LEN, fnv1a, pack_frame, parse_frame, FrameHeader
from airlock.sender.renderer import (
    DEFAULT_ECC,
    DEFAULT_MARGIN,
    DEFAULT_MASK_PATTERN,
    DISPLAY_REFRESH_HZ,
    MAX_SAFE_TX_FPS,
    MIN_REFRESH_CYCLES_PER_FRAME,
    QRRenderer,
    QrCapacityError,
    assert_refresh_safe,
    frame_interval_ms,
    gui_available,
)

try:  # 二进制 QR 解码器（pyzbar 的 zbar 原生库在本环境缺失）
    import numpy as np
    import zxingcpp

    _DECODER = "zxingcpp"
except Exception:  # pragma: no cover - 取决于运行环境
    _DECODER = None

requires_decoder = pytest.mark.skipif(
    _DECODER is None, reason="需要 zxing-cpp 才能做 QR 光学 round-trip"
)


def _decode_qr_bytes(image) -> bytes:
    """从 Pillow 图像里解出 QR 的原始字节（byte 模式，不做文本转码）。"""
    arr = np.array(image.convert("L"))
    res = zxingcpp.read_barcode(arr, formats=zxingcpp.BarcodeFormat.QRCode)
    assert res is not None, "QR 未能被解码"
    return bytes(res.bytes)


def _make_frame(seq: int = 0, block_len: int = 220) -> tuple[bytes, FrameHeader, bytes]:
    """构造一帧真实协议帧（20 字节头 + block）。"""
    block = bytes((seq * 31 + i * 7 + 3) % 256 for i in range(block_len))
    payload = bytes((i * 13 + 5) % 256 for i in range(block_len * 4))
    header = FrameHeader(
        sessionId=0xBEEF,
        seq=seq,
        k=4,
        blockLen=block_len,
        totalLen=len(payload),
        payloadFnv=fnv1a(payload),
    )
    return pack_frame(header, block), header, block


# ---------------------------------------------------------------------------
# 常量：与参考实现字面对齐
# ---------------------------------------------------------------------------


def test_constants_match_reference_sender():
    """MARGIN / maskPattern / ECC 与 send/main.ts 一致。"""
    assert DEFAULT_MARGIN == 4  # TS `const MARGIN = 4`
    assert DEFAULT_MASK_PATTERN == 4  # TS `maskPattern: 4`
    assert DEFAULT_ECC == "L"  # TS `cfg-ecc` 默认 L


def test_max_safe_tx_fps_derives_from_two_refresh_cycles():
    """"每帧 ≥2 个刷新周期"在 60 Hz 屏上等于 30 fps 上限。"""
    assert MIN_REFRESH_CYCLES_PER_FRAME == 2
    assert DISPLAY_REFRESH_HZ == 60
    assert MAX_SAFE_TX_FPS == 30


# ---------------------------------------------------------------------------
# 帧率自检
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fps", [1, 12, 24, 30])
def test_assert_refresh_safe_accepts_reasonable_fps(fps):
    assert_refresh_safe(fps)


@pytest.mark.parametrize("fps", [31, 60, 120])
def test_assert_refresh_safe_rejects_fps_above_limit(fps):
    with pytest.raises(ValueError, match="超过安全上限"):
        assert_refresh_safe(fps)


@pytest.mark.parametrize("fps", [0, -1])
def test_assert_refresh_safe_rejects_non_positive(fps):
    with pytest.raises(ValueError):
        assert_refresh_safe(fps)


def test_frame_interval_matches_typescript_formula():
    """TS `const interval = 1000 / txFps`。"""
    assert frame_interval_ms(24) == pytest.approx(1000 / 24)
    assert frame_interval_ms(30) == pytest.approx(1000 / 30)


# ---------------------------------------------------------------------------
# 构造参数校验
# ---------------------------------------------------------------------------


def test_renderer_rejects_bad_ecc():
    with pytest.raises(ValueError, match="ecc"):
        QRRenderer(ecc="X")


def test_renderer_rejects_bad_mask_and_margin():
    with pytest.raises(ValueError, match="mask_pattern"):
        QRRenderer(mask_pattern=9)
    with pytest.raises(ValueError, match="margin"):
        QRRenderer(margin=0)


def test_renderer_rejects_empty_frame():
    with pytest.raises(ValueError, match="不能为空"):
        QRRenderer().make_matrix(b"")


# ---------------------------------------------------------------------------
# 版本锁定
# ---------------------------------------------------------------------------


def test_version_locked_after_first_frame():
    """TS: `let version: number | undefined; // locked after the first frame`。"""
    r = QRRenderer()
    assert r.version is None and r.spec is None
    frame_a, _, _ = _make_frame(seq=0, block_len=220)
    r.make_matrix(frame_a)
    locked = r.version
    assert locked is not None and locked >= 1
    # 后续同长度帧沿用同一版本，模块数不变 → 接收端不必重新对焦
    for seq in range(1, 5):
        frame, _, _ = _make_frame(seq=seq, block_len=220)
        matrix = r.make_matrix(frame)
        assert r.version == locked
        assert len(matrix) == r.modules


def test_spec_reports_geometry_and_specs_line():
    r = QRRenderer(display_px=600)
    frame, _, _ = _make_frame(block_len=220)
    r.make_matrix(frame)
    spec = r.spec
    assert spec is not None
    assert spec.total_modules == spec.modules + 2 * spec.margin
    assert spec.canvas_px == spec.total_modules * spec.scale
    assert spec.canvas_px <= 600
    line = spec.specs_line(tx_fps=24, payload_len=200 * 1024, k=137)
    assert "24 FPS" in line and f"V{spec.version}" in line and "K=137" in line


def test_oversize_frame_after_lock_raises_capacity_error():
    """锁版后突然塞更大的帧 → 明确报错，而不是偷偷换版本。"""
    r = QRRenderer()
    small, _, _ = _make_frame(block_len=64)
    r.make_matrix(small)
    huge, _, _ = _make_frame(block_len=2600)
    with pytest.raises(QrCapacityError) as exc:
        r.make_matrix(huge)
    assert exc.value.version == r.version
    assert exc.value.frame_len == 2600 + HEADER_LEN


def test_first_frame_over_v40_capacity_raises():
    """首帧就超 V40 / ECC L 上限（~2953 字节）→ QrCapacityError。"""
    r = QRRenderer()
    with pytest.raises(QrCapacityError):
        r.make_matrix(b"\x00" * 4000)


# ---------------------------------------------------------------------------
# 位图几何
# ---------------------------------------------------------------------------


def test_render_image_geometry_and_quiet_zone():
    r = QRRenderer(display_px=600)
    frame, _, _ = _make_frame(block_len=220)
    img = r.render_image(frame, scale=2)
    spec = r.spec
    side = spec.total_modules * 2
    assert img.size == (side, side)
    assert img.mode == "L"
    # 静区四角必须是白的（否则解码器定位不到）
    px = img.load()
    for x, y in [(0, 0), (side - 1, 0), (0, side - 1), (side - 1, side - 1)]:
        assert px[x, y] == 255
    # 左上定位图形的第一个模块是黑的
    m = spec.margin * 2
    assert px[m, m] == 0


def test_render_image_uses_nearest_neighbour_only_two_tones():
    """最近邻放大 → 位图只有纯黑与纯白，不能出现插值灰边。"""
    r = QRRenderer()
    frame, _, _ = _make_frame(block_len=120)
    img = r.render_image(frame, scale=3)
    assert {colour for _count, colour in img.getcolors()} <= {0, 255}


def test_render_image_rejects_bad_scale():
    r = QRRenderer()
    frame, _, _ = _make_frame(block_len=64)
    with pytest.raises(ValueError, match="scale"):
        r.render_image(frame, scale=0)


# ---------------------------------------------------------------------------
# 光学 round-trip（核心验收）
# ---------------------------------------------------------------------------


@requires_decoder
def test_optical_roundtrip_single_frame_is_byte_exact():
    """帧 → QR 位图 → 解码 → parse_frame，头与块逐字节一致。"""
    r = QRRenderer()
    frame, header, block = _make_frame(seq=7, block_len=220)
    img = r.render_image(frame, scale=6)
    decoded = _decode_qr_bytes(img)
    assert decoded == frame, "QR 回读字节与打包帧不一致"

    parsed = parse_frame(decoded)
    assert parsed is not None
    got_header, got_block = parsed
    assert got_header.sessionId == header.sessionId
    assert got_header.seq == 7
    assert got_header.k == header.k
    assert got_header.blockLen == header.blockLen
    assert got_header.totalLen == header.totalLen
    assert got_header.payloadFnv == header.payloadFnv
    assert got_block == block


@requires_decoder
def test_optical_roundtrip_full_payload_recovers_via_fountain():
    """整条流的验收：真实设备样例 → QR 图序列 → 解码 → LT peel → 原文。

    这是"屏幕能不能真的把一份设备导出搬过去"的最小可信证据：
    没有网络、没有后向信道，只有一串位图。
    """
    import json

    from airlock.fountain.decoder import LTDecoder
    from airlock.sender.pipeline import FrameProducer

    payload = json.dumps(
        {
            "device_id": "<EXAMPLE_DEVICE>",
            "device_class": "monitor",
            "export_ts": "2026-08-10T00:00:00Z",
            "operator_id": "<EXAMPLE_OP>",
            "record_count": 40,
            "samples": [
                {
                    "ts": f"2026-08-10T00:{i:02d}:00Z",
                    "heart_rate": 60 + i % 20,
                    "spo2": 95 + i % 4,
                    "systolic_mmhg": 110 + i % 15,
                    "diastolic_mmhg": 70 + i % 10,
                }
                for i in range(40)
            ],
        },
        ensure_ascii=False,
    ).encode("utf-8")

    block_len = 300
    producer = FrameProducer(payload, block_len=block_len, session_id=0x1234)
    r = QRRenderer()
    decoder = LTDecoder(
        k=producer.k,
        block_len=block_len,
        session_id=0x1234,
        total_len=len(payload),
    )

    seen: set[int] = set()
    for seq in range(producer.k * 3):
        frame = producer.frame_at(seq)
        img = r.render_image(frame, scale=5)
        raw = _decode_qr_bytes(img)
        assert raw == frame
        parsed = parse_frame(raw)
        assert parsed is not None
        head, blk = parsed
        if head.seq in seen:
            continue
        seen.add(head.seq)
        decoder.add_frame(head.seq, blk)
        if decoder.is_complete:
            out = decoder.assemble()
            assert out == payload, "光学回流后的字节与原设备导出不一致"
            assert fnv1a(out) == head.payloadFnv
            break
    else:  # pragma: no cover - 喷泉码应在 K×3 帧内解出
        pytest.fail("K×3 帧内未能解出 payload")


# ---------------------------------------------------------------------------
# PNG 序列
# ---------------------------------------------------------------------------


def test_save_png_sequence_writes_indexed_files(tmp_path):
    r = QRRenderer()
    frames = [_make_frame(seq=i, block_len=120)[0] for i in range(4)]
    paths = r.save_png_sequence(frames, tmp_path / "seq", prefix="f", scale=2)
    assert len(paths) == 4
    assert [p.name for p in paths] == [
        "f-0000.png",
        "f-0001.png",
        "f-0002.png",
        "f-0003.png",
    ]
    assert all(p.exists() and p.stat().st_size > 0 for p in paths)


@requires_decoder
def test_saved_png_still_decodes(tmp_path):
    """落盘 PNG 也必须能被解码（接收端合成摄像头直接吃这些文件）。"""
    from PIL import Image

    r = QRRenderer()
    frame, _, _ = _make_frame(seq=3, block_len=200)
    path = r.save_png(frame, tmp_path / "one.png", scale=6)
    assert _decode_qr_bytes(Image.open(path)) == frame


# ---------------------------------------------------------------------------
# GUI 降级
# ---------------------------------------------------------------------------


def test_render_photoimage_without_gui_raises():
    if gui_available():
        pytest.skip("本环境有 tkinter，GUI 降级路径不适用")
    from airlock.sender.renderer import GuiUnavailableError

    r = QRRenderer()
    frame, _, _ = _make_frame(block_len=100)
    with pytest.raises(GuiUnavailableError):
        r.render_photoimage(frame)


def test_fullscreen_window_without_gui_raises():
    if gui_available():
        pytest.skip("本环境有 tkinter，GUI 降级路径不适用")
    from airlock.sender.renderer import FullscreenQrWindow, GuiUnavailableError

    with pytest.raises(GuiUnavailableError):
        FullscreenQrWindow(QRRenderer())
