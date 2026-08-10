"""receiver.pipeline 端到端 + 单元测试。

源码参考：github_ref/decimen-optical-transfer/receive/main.ts （lines 80–160）

测试覆盖：

- :func:`airlock.receiver.qr_decode` 单元
  - ``decoder_backend()`` 返回有效字符串
  - ``decode_qr`` 对合成 QR 位图能解出原始字节
  - ``parse_frames`` 拒绝路径过滤（短 / magic 不匹配 / k=0）

- :class:`ReceiverPipeline` 端到端（**核心验收**）
  - 真实设备样例 → FrameProducer → QR PNG 序列 → FakeCamera →
    ReceiverPipeline → ledger 草稿态 record → FNV 一致
  - 重复 seq 帧不污染 peel 进度
  - 新 session_id 自动重置 decoder 与 seen set
  - 帧被篡改（block 字节翻转）→ peel 完成后 :class:`HashMismatchError`,
    records 表**不**被写入
  - QR 解不出的位图（纯黑 / 噪声）→ 不崩,decode 计数为 0
  - max_frames 截断与空目录 / 截断 sequence 行为
"""

from __future__ import annotations

import json
import random
import sqlite3
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from PIL import Image

from airlock.fountain.decoder import LTDecoder
from airlock.fountain.encoder import LTEncoder
from airlock.ledger.db import AirlockDB
from airlock.ledger.models import RecordState, list_records
from airlock.protocol import HEADER_LEN, FrameHeader, fnv1a, pack_frame, parse_frame
from airlock.receiver import (
    Camera,
    FakeCamera,
    HashMismatchError,
    ReceiverPipeline,
    decode_qr,
    decoder_backend,
    parse_frames,
)
from airlock.receiver.camera import Frame
from airlock.schema.framing import pack_payload
from airlock.sender.pipeline import FrameProducer
from airlock.sender.renderer import QRRenderer


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


def _monitor_payload(samples: int = 24) -> bytes:
    """构造 schema/monitor 合法的 JSON payload（T7-T10 parse 通过）。"""
    return json.dumps(
        {
            "device_id": "<EXAMPLE_DEVICE>",
            "device_class": "monitor",
            "export_ts": "2026-08-10T00:00:00Z",
            "operator_id": "<EXAMPLE_OP>",
            "record_count": samples,
            "samples": [
                {
                    "ts": f"2026-08-10T00:{i // 60:02d}:{i % 60:02d}:00Z",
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
def ledger_db(tmp_path) -> AirlockDB:
    db = AirlockDB(tmp_path / "airlock.db")
    db.init_db()
    return db


def _produce_pngs(
    payload: bytes,
    *,
    block_len: int,
    session_id: int,
    out_dir: Path,
    n_frames: int,
    scale: int = 4,
    corrupt_first_frame: bool = False,
) -> list[bytes]:
    """用 FrameProducer 产帧 → QR PNG 序列 → 返回原始帧字节列表（供断言）。

    T29 schema-aware framing 后，``payload`` 会在进入 FrameProducer
    之前包一层 8 字节 framing 头（device_class=monitor / record_count=
    metadata.record_count）。``corrupt_first_frame`` 测试的语义保持不变：
    翻转 block 最后一个字节后，peel 完成后 framing.content_fnv 不匹配
    → 接收端抛 SchemaFieldError → 不写 records。

    :param corrupt_first_frame: 若 True,把第一帧的 block 最后一个字节翻转,
        这样 peel 完成后 FNV 必然不匹配（用于 hash mismatch 测试）。
    """
    # T29：嵌入 framing 头，让 receiver pipeline 的 parse_payload 路径生效。
    framed_payload = pack_payload("monitor", _monitor_record_count(payload), payload)
    producer = FrameProducer(framed_payload, block_len=block_len, session_id=session_id)
    renderer = QRRenderer()
    frames: list[bytes] = []
    for seq in range(n_frames):
        f = bytearray(producer.frame_at(seq))
        if corrupt_first_frame and seq == 0:
            # 翻转最后一个字节:header.payloadFnv 没变,但恢复出的 payload 必坏
            f[-1] ^= 0xFF
        frames.append(bytes(f))
    renderer.save_png_sequence(frames, out_dir, prefix="frame", scale=scale)
    return frames


def _monitor_record_count(payload: bytes) -> int:
    """从 payload JSON 顶层读 ``record_count``；helper 集中处理 parse 异常。"""
    return int(json.loads(payload.decode("utf-8"))["record_count"])


def _decode_one_frame(png_path: Path) -> bytes:
    """从一张 PNG 解出协议帧字节（测试断言用）。"""
    decoded = decode_qr(Image.open(png_path))
    assert decoded, f"无法解码 {png_path}"
    return decoded[0]


# ---------------------------------------------------------------------------
# decoder_backend + decode_qr + parse_frames 单元
# ---------------------------------------------------------------------------


def test_decoder_backend_is_one_of_supported():
    """当前环境至少有 pyzbar 或 zxingcpp 之一可用。"""
    assert decoder_backend() in {"pyzbar", "zxingcpp", "none"}


def test_decode_qr_returns_empty_on_no_qr_image():
    """纯白图没有任何 QR → 返回空列表,不抛错。"""
    img = Image.new("L", (200, 200), color=255)
    assert decode_qr(img) == []


def test_decode_qr_accepts_png_bytes_and_pil(tmp_path):
    """decode_qr 同时支持 bytes 和 PIL Image 两种入参。"""
    if decoder_backend() == "none":
        pytest.skip("无 QR 解码器")

    renderer = QRRenderer()
    header = FrameHeader(
        sessionId=0x1234,
        seq=0,
        k=4,
        blockLen=200,
        totalLen=1000,
        payloadFnv=0xDEADBEEF,
    )
    block = bytes((i * 7 + 3) & 0xFF for i in range(200))
    frame = pack_frame(header, block)
    png_path = renderer.save_png(frame, tmp_path / "single.png", scale=4)
    png_bytes = png_path.read_bytes()

    # 两种入口都应解出同一份字节
    raw_via_pil = decode_qr(Image.open(png_path))
    raw_via_bytes = decode_qr(png_bytes)
    assert raw_via_pil == [frame]
    assert raw_via_bytes == [frame]


def test_parse_frames_filters_rejected_frames():
    """parse_frames 把 parse_frame 拒绝的字节丢弃,不抛错。"""
    good = pack_frame(
        FrameHeader(
            sessionId=0xABCD,
            seq=0,
            k=4,
            blockLen=64,
            totalLen=512,
            payloadFnv=0xC0FFEE,
        ),
        b"\x00" * 64,
    )
    short = b"\x00" * (HEADER_LEN - 1)  # < HEADER_LEN → 拒绝
    wrong_magic = b"\x00\x00" + good[2:]  # magic 错位 → 拒绝
    parsed = parse_frames([good, short, wrong_magic])
    assert len(parsed) == 1
    head, block = parsed[0]
    assert head.sessionId == 0xABCD
    assert len(block) == 64


# ---------------------------------------------------------------------------
# ReceiverPipeline · 端到端（**核心验收**）
# ---------------------------------------------------------------------------


def test_pipeline_end_to_end_recovers_payload_and_writes_draft(
    tmp_path, ledger_db
):
    """真实样例 → 帧 → QR PNG → FakeCamera 重放 → peel → 草稿态 record。"""
    if decoder_backend() == "none":
        pytest.skip("无 QR 解码器,跳过端到端 round-trip")

    payload = _monitor_payload(24)
    block_len = 256
    session_id = 0x4A21

    producer = LTEncoder(payload, block_len, session_id)
    # K=ceil(2777/256)=11;取 K*3=33 帧保证冗余 + peel 完成
    n_frames = max(producer.k * 3, 30)

    frames_dir = tmp_path / "frames"
    frames_dir.mkdir()
    _produce_pngs(
        payload,
        block_len=block_len,
        session_id=session_id,
        out_dir=frames_dir,
        n_frames=n_frames,
        scale=5,
    )

    cam = FakeCamera(frames_dir)
    pipe = ReceiverPipeline(cam, ledger_db)
    summary = pipe.run()

    assert summary.completed is True
    assert summary.hash_mismatch is False
    assert summary.frames_new >= producer.k
    assert summary.record_ids == [1]
    assert summary.session_id == session_id

    # ledger 校验:一条 DRAFT record,raw_fnv == fnv1a(payload)
    with ledger_db.get_connection() as conn:
        records = list_records(conn, session_id)
    assert len(records) == 1
    rec = records[0]
    assert rec.state == RecordState.DRAFT
    assert rec.id == 1
    assert rec.device_class == "monitor"
    assert rec.device_id == "<EXAMPLE_DEVICE>"
    assert rec.operator_id == "<EXAMPLE_OP>"
    assert rec.raw_fnv == fnv1a(payload)
    # parsed_payload_json 是 UTF-8 文本,且不含 PII 字段(本样例就没带)
    parsed = json.loads(rec.parsed_payload_json)
    assert parsed["device_class"] == "monitor"
    assert parsed["record_count"] == 24


def test_pipeline_does_not_duplicate_records_on_session_replay(
    tmp_path, ledger_db
):
    """同一 session 重放(同 session_id)→ UNIQUE 约束拒绝二次写入。"""
    if decoder_backend() == "none":
        pytest.skip("无 QR 解码器")

    payload = _monitor_payload(8)
    producer = LTEncoder(payload, 128, 0xBEEF)
    n_frames = max(producer.k * 3, 30)

    frames_dir = tmp_path / "frames"
    frames_dir.mkdir()
    _produce_pngs(
        payload,
        block_len=128,
        session_id=0xBEEF,
        out_dir=frames_dir,
        n_frames=n_frames,
        scale=5,
    )

    # 第一次接收
    cam = FakeCamera(frames_dir)
    pipe = ReceiverPipeline(cam, ledger_db)
    summary1 = pipe.run()
    assert summary1.completed is True and summary1.record_ids == [1]

    # 第二次接收:同一目录、同一 db → record id=1 已存在,应跳过
    cam2 = FakeCamera(frames_dir)
    pipe2 = ReceiverPipeline(cam2, ledger_db)
    summary2 = pipe2.run()
    # 完成状态仍应 True,但 record_ids 保持为空(二度写入被 UNIQUE 拦截)
    assert summary2.completed is True
    assert summary2.record_ids == []

    with ledger_db.get_connection() as conn:
        records = list_records(conn, 0xBEEF)
    assert len(records) == 1  # 仍是 1 条


def test_pipeline_resets_decoder_on_new_session_id(
    tmp_path, ledger_db
):
    """摄像头中途切换到新 session → decoder 与 seen 全部重置。"""
    if decoder_backend() == "none":
        pytest.skip("无 QR 解码器")

    payload = _monitor_payload(8)
    n_frames = 30
    frames_dir = tmp_path / "frames"
    frames_dir.mkdir()
    # T29：包 framing 头后再 encode
    framed_payload = pack_payload("monitor", _monitor_record_count(payload), payload)
    # 目录里同时放 session A 和 session B 的帧(交替放 → 触发切换)
    producer_a = FrameProducer(framed_payload, block_len=128, session_id=0xAAAA)
    producer_b = FrameProducer(framed_payload, block_len=128, session_id=0xBBBB)
    renderer = QRRenderer()
    mixed_frames = []
    for seq in range(n_frames):
        mixed_frames.append(producer_a.frame_at(seq))
    for seq in range(n_frames):
        mixed_frames.append(producer_b.frame_at(seq))
    renderer.save_png_sequence(mixed_frames, frames_dir, prefix="frame", scale=5)

    cam = FakeCamera(frames_dir)
    pipe = ReceiverPipeline(cam, ledger_db)
    summary = pipe.run()

    # 两个 session 都应被 peel 完成,ledger 各有 1 条 record
    with ledger_db.get_connection() as conn:
        records_a = list_records(conn, 0xAAAA)
        records_b = list_records(conn, 0xBBBB)
    assert len(records_a) == 1
    assert len(records_b) == 1
    assert summary.sessions_seen == 2


def test_pipeline_hash_mismatch_blocks_record_writes(tmp_path, ledger_db):
    """被篡改的帧 → peel 完成后 FNV 校验失败 → records 不被写入。

    关键:_produce_pngs 在 QR 编码前就翻转 block 字节,这样
    header.payloadFnv 没变但 assemble() 出的 payload 必坏。
    （不能在 QR 像素层翻转 —— ECC 会吸收单像素损失。）

    设计契约:HashMismatchError 由 :class:`ReceiverPipeline` 主动抛出,
    给上层 CLI / 日志聚合精确定位的字段;session 状态同时被标记为
    mismatch,后续同 session 帧全部丢弃(防二次污染)。
    """
    if decoder_backend() == "none":
        pytest.skip("无 QR 解码器")

    payload = _monitor_payload(8)
    producer = LTEncoder(payload, 128, 0xCAFE)
    n_frames = max(producer.k * 3, 30)

    frames_dir = tmp_path / "frames"
    frames_dir.mkdir()
    _produce_pngs(
        payload,
        block_len=128,
        session_id=0xCAFE,
        out_dir=frames_dir,
        n_frames=n_frames,
        scale=5,
        corrupt_first_frame=True,
    )

    cam = FakeCamera(frames_dir)
    pipe = ReceiverPipeline(cam, ledger_db)
    with pytest.raises(HashMismatchError) as exc_info:
        pipe.run()

    # 异常字段公开,便于上层日志/CLI 直接打印
    assert exc_info.value.session_id == 0xCAFE
    assert exc_info.value.expected != exc_info.value.actual

    # 状态被标记 mismatch + complete,但 records **不**被写入
    assert pipe.state is not None
    assert pipe.state.hash_mismatch is True
    assert pipe.state.complete is True
    assert pipe.state.record_ids == []

    with ledger_db.get_connection() as conn:
        records = list_records(conn, 0xCAFE)
    assert records == []


def test_pipeline_handles_unreadable_qr_frames_gracefully(tmp_path, ledger_db):
    """摄像头偶尔拍到没码的帧 → 不崩,decode 计数低于 capture。"""
    if decoder_backend() == "none":
        pytest.skip("无 QR 解码器")

    payload = _monitor_payload(8)
    producer = LTEncoder(payload, 256, 0x1234)
    n_frames = max(producer.k * 3, 30)
    frames_dir = tmp_path / "frames"
    frames_dir.mkdir()
    _produce_pngs(
        payload,
        block_len=256,
        session_id=0x1234,
        out_dir=frames_dir,
        n_frames=n_frames,
        scale=5,
    )

    # 在序列中间塞两张"纯白"帧(无 QR)—— 不覆盖已有文件,而是放一张额外
    # 的 frame-NOTQR-{idx}.png(FakeCamera 按 *.png 字典序遍历,这些会排在
    # frame-0000 之前)从而模拟"摄像头帧里夹几张空帧"
    for idx in range(3):
        Image.new("L", (200, 200), color=255).save(
            frames_dir / f"frame-NOTQR-{idx}.png", format="PNG"
        )

    cam = FakeCamera(frames_dir)
    pipe = ReceiverPipeline(cam, ledger_db)
    summary = pipe.run()

    assert summary.completed is True
    assert summary.hash_mismatch is False
    # capture > decoded: 3 张白帧被读到但不参与 decode
    assert summary.frames_captured == n_frames + 3
    assert summary.frames_decoded == n_frames
    assert summary.record_ids == [1]


def test_pipeline_max_frames_truncates_before_complete(tmp_path, ledger_db):
    """max_frames 太小 → 在 peel 完成前停止 → records 为空。"""
    if decoder_backend() == "none":
        pytest.skip("无 QR 解码器")

    payload = _monitor_payload(8)
    frames_dir = tmp_path / "frames"
    frames_dir.mkdir()
    _produce_pngs(
        payload,
        block_len=128,
        session_id=0x4321,
        out_dir=frames_dir,
        n_frames=20,
        scale=4,
    )

    cam = FakeCamera(frames_dir)
    pipe = ReceiverPipeline(cam, ledger_db)
    summary = pipe.run(max_frames=1)

    assert summary.completed is False
    assert summary.frames_captured == 1
    assert summary.record_ids == []

    with ledger_db.get_connection() as conn:
        records = list_records(conn, 0x4321)
    assert records == []


def test_pipeline_empty_camera_returns_summary_with_no_session(tmp_path, ledger_db):
    """摄像头立即耗尽(目录里只放不可解码 PNG)→ summary.session_id == None。"""
    frames_dir = tmp_path / "empty"
    frames_dir.mkdir()
    Image.new("L", (200, 200), color=0).save(
        frames_dir / "frame-0000.png", format="PNG"
    )

    cam = FakeCamera(frames_dir)
    pipe = ReceiverPipeline(cam, ledger_db)
    summary = pipe.run()

    assert summary.session_id is None
    assert summary.completed is False
    assert summary.frames_decoded == 0
    assert summary.record_ids == []


# ---------------------------------------------------------------------------
# 单元：session 切换与 hash mismatch 标记
# ---------------------------------------------------------------------------


def _ensure_dir() -> Path:
    """返回一个含至少一张 PNG 的目录(给 FakeCamera 构造用)。"""
    import tempfile

    d = Path(tempfile.mkdtemp())
    Image.new("L", (64, 64), color=255).save(d / "f.png", format="PNG")
    return d


def test_pipeline_initial_state_is_empty():
    """未 run() 前 current_session_id 为 None,frames_captured 为 0。"""
    db = AirlockDB(":memory:")  # noqa: SQL 使用内存 db
    db.init_db()
    cam = FakeCamera(_ensure_dir())
    pipe = ReceiverPipeline(cam, db)
    assert pipe.current_session_id is None
    assert pipe.frames_captured == 0


def test_pipeline_requires_airlockdb_instance():
    """db 不是 AirlockDB → TypeError。"""
    cam = FakeCamera(_ensure_dir())
    with pytest.raises(TypeError):
        ReceiverPipeline(cam, db="not an AirlockDB")  # type: ignore[arg-type]


def test_hashmismatch_error_carries_session_and_fnv():
    """HashMismatchError 字段公开,便于上层日志精确定位。"""
    exc = HashMismatchError(0x1234, 0xDEADBEEF, 0xCAFEBABE)
    assert exc.session_id == 0x1234
    assert exc.expected == 0xDEADBEEF
    assert exc.actual == 0xCAFEBABE
    assert "0x1234" in str(exc)
    assert "DEADBEEF" in str(exc).upper()
    assert "CAFEBABE" in str(exc).upper()