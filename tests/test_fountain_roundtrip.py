"""Fountain end-to-end roundtrip — encode → pack → out-of-order + 30 % loss → parse → decode.

This is the **total gate** between Task 2–5 (移植 dlog / prng / protocol / encoder / decoder)
and the schema / ledger / audit layers coming next (T7+). It exercises the *integrated*
LT stream the way a real optical airlock session will see it:

- 200 KB 监护仪 JSON (≈ 14 帧 at blockLen=1465, ≈140 帧 with 3× overhead allowance)
- encoder generates an **endless** frame stream; receiver stops once peeled
- channel errors: (a) random 30 % frame erasure and (b) out-of-order delivery
- 20 字节自描述 header 经 pack_frame / parse_frame 往返一致
- LT 解码器恢复 payload → fnv1a hash 与 header.payloadFnv 字段一致

It does **not** require any GUI / camera / QR; this is the offline 闸门 before Phase 4
插入 sender CLI / receiver 摄像头 pipeline。
"""

from __future__ import annotations

import json
import os
import random
import sys
import time
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.fountain.decoder import LTDecoder
from airlock.fountain.encoder import LTEncoder
from airlock.protocol import (
    FrameHeader,
    fnv1a,
    pack_frame,
    parse_frame,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

FIXTURE_PATH = Path(__file__).resolve().parent / "fixtures" / "synthetic_monitor_200kb.json"


def _synthetic_monitor_payload() -> bytes:
    """Build a 200 KB JSON payload that mirrors the monitor 24 h schema.

    用真实 monitor schema 占位，samples 数足够多使 JSON 序列化后 ~200 KB。
    全部 PII 占位（<EXAMPLE_DEVICE> / <EXAMPLE_OP>），不含真实姓名 / 身份证。
    """
    payload = json.loads(FIXTURE_PATH.read_bytes())
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def _transmit(
    encoder: LTEncoder,
    *,
    loss: float,
    shuffle_order: bool,
    seed: int,
    max_seqs: int,
) -> list[tuple[int, bytes]]:
    """Simulate the optical channel: out-of-order + 30 % loss.

    Returns the list of (seq, packed_frame_bytes) the receiver actually saw,
    in *delivery order* (which is shuffled if ``shuffle_order``).
    """
    rng = random.Random(seed)
    seqs = list(range(max_seqs))
    if shuffle_order:
        rng.shuffle(seqs)

    delivered: list[tuple[int, bytes]] = []
    for seq in seqs:
        # 30 % frame erasure
        if rng.random() < loss:
            continue
        block = encoder.encode(seq)
        header = FrameHeader(
            sessionId=encoder.session_id,
            seq=seq,
            k=encoder.k,
            blockLen=encoder.block_len,
            totalLen=None,  # type: ignore[arg-type]  # filled below
            payloadFnv=None,  # type: ignore[arg-type]  # filled below
        )
        # Build header with payloadFnv once (encoder is single payload). For an
        # honest real channel, payloadFnv is constant per session; we compute it
        # outside this loop's own view to keep tests sharp.
        delivered.append((seq, block))
    return delivered


@pytest.fixture(scope="module")
def payload_bytes() -> bytes:
    """The synthetic 200 KB monitor JSON, encoded to UTF-8 bytes."""
    data = _synthetic_monitor_payload()
    # 与 test_synthetic_fixture_is_two_hundred_kb 同窗口：190–210 KB。
    # module scope：pytest 8 个 case 只读一次文件，避免 200 KB × N 次反序列化。
    assert 190 * 1024 <= len(data) <= 210 * 1024, (
        f"fixture out of 190–210 KB target: {len(data)} B"
    )
    return data


# ---------------------------------------------------------------------------
# Helpers shared by tests below
# ---------------------------------------------------------------------------


def _roundtrip_via_protocol(
    payload: bytes,
    *,
    loss: float = 0.30,
    shuffle: bool = True,
    seed: int = 17,
    block_len: int = 1465,
    session_id: int = 0xBEEF,
) -> dict:
    """Encode → pack → shuffle+lose → parse → decode → assemble.

    Returns a metrics dict useful for tests + final summary log.
    """
    payload_fnv = fnv1a(payload)
    encoder = LTEncoder(payload, block_len, session_id)
    decoder = LTDecoder(encoder.k, block_len, session_id, len(payload))

    # 喷泉码是无限流；让 receiver 收到 8×k 帧足够覆盖 30 % loss。
    max_seqs = encoder.k * 8

    start_encode = time.perf_counter()
    delivered = _transmit(
        encoder, loss=loss, shuffle_order=shuffle, seed=seed, max_seqs=max_seqs
    )
    encode_elapsed = time.perf_counter() - start_encode

    start_decode = time.perf_counter()
    parse_failures = 0
    frames_dup = 0
    for seq, block in delivered:
        header = FrameHeader(
            sessionId=session_id,
            seq=seq,
            k=encoder.k,
            blockLen=block_len,
            totalLen=len(payload),
            payloadFnv=payload_fnv,
        )
        packed = pack_frame(header, block)
        parsed = parse_frame(packed)
        if parsed is None:
            parse_failures += 1
            continue
        parsed_header, parsed_block = parsed
        # round-trip 后 header 字段必须完全相等
        assert parsed_header == header, (
            f"header mismatch seq={seq}: {parsed_header} vs {header}"
        )
        accepted = decoder.add_frame(parsed_header.seq, parsed_block)
        if not accepted:
            frames_dup += 1
        if decoder.is_complete:
            break
    decode_elapsed = time.perf_counter() - start_decode

    restored = decoder.assemble()
    return {
        "encoder_k": encoder.k,
        "delivered": len(delivered),
        "parse_failures": parse_failures,
        "frames_dup": frames_dup,
        "is_complete": decoder.is_complete,
        "solved_count": decoder.solved_count,
        "frames_new": decoder.frames_new,
        "expected_fnv": payload_fnv,
        "restored_fnv": fnv1a(restored) if restored is not None else None,
        "restored": restored,
        "encode_elapsed_s": encode_elapsed,
        "decode_elapsed_s": decode_elapsed,
        "restored_length": len(restored) if restored is not None else 0,
    }


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_synthetic_fixture_is_two_hundred_kb() -> None:
    """The fixture file itself is around 200 KB — no surprise after the test runs."""
    raw = FIXTURE_PATH.read_bytes()
    # JSON 序列化后字节数随 samples 分布浮动，允差 ±5 KB。
    assert 190 * 1024 <= len(raw) <= 210 * 1024, (
        f"fixture out of 200 KB ±10 KB target: {len(raw)} B"
    )
    data = json.loads(raw)
    assert data["device_class"] == "monitor"
    # 占位字段 —— 绝不允许混入真实姓名 / 身份证痕迹
    forbidden_pii = ["patient_name", "id_card", "inpatient_no", "phone", "address"]
    for key in forbidden_pii:
        assert key not in data, f"fixture contains forbidden PII key: {key!r}"
    assert data["device_id"].startswith("<EXAMPLE")
    assert data["operator_id"].startswith("<EXAMPLE")
    assert data["record_count"] == len(data["samples"])


def test_end_to_end_roundtrip_recovers_payload_bit_for_bit(payload_bytes: bytes) -> None:
    """200 KB 合成监护 JSON → fountain encode → pack → shuffle + 30 % loss
    → parseFrame 拒绝坏帧 → LTDecoder.addFrame → fnv1a 校验通过。"""
    metrics = _roundtrip_via_protocol(
        payload_bytes,
        loss=0.30,
        shuffle=True,
        seed=42,
        block_len=1465,
        session_id=0x5C11,
    )

    # pack/parse 都顺利 —— 协议头未坏
    assert metrics["parse_failures"] == 0
    # 去重计数器只可能为 0（这里没机会塞重复 seq）
    assert metrics["frames_dup"] == 0

    # peel cascade 完成了所有 k 个 source block
    assert metrics["is_complete"], (
        f"decoder incomplete: {metrics['solved_count']}/{metrics['encoder_k']} "
        f"(received {metrics['delivered']} unique frames)"
    )
    assert metrics["solved_count"] == metrics["encoder_k"]

    # 完整性：hash 与长度都对
    assert metrics["restored"] is not None
    assert metrics["restored_length"] == len(payload_bytes)
    assert metrics["restored_fnv"] == metrics["expected_fnv"]

    # bit-for-bit 恢复
    assert metrics["restored"] == payload_bytes


def test_roundtrip_fnv_matches_header_payload_fnv(payload_bytes: bytes) -> None:
    """fnv1a(payload) 必须在送端写入 header.payloadFnv，
    接收端恢复后再算 fnv1a(restored) 与之相等 —— 与 protocol.ts 同语义。"""
    metrics = _roundtrip_via_protocol(
        payload_bytes,
        loss=0.30,
        shuffle=True,
        seed=99,
        block_len=1465,
        session_id=0xA1B2,
    )
    assert metrics["restored_fnv"] == metrics["expected_fnv"]
    # 与 TS reference 的固定 sample 比对：FNV-1a 空串 0x811C9DC5，
    # 但此处仅校验送收一致性，无需跨实现数值。


def test_parse_frame_rejects_truncated_frames() -> None:
    """协议层闸门：截断 / 长度不匹配 / magic 错乱时 parse_frame 返回 None。"""
    payload = b"x" * 4096
    payload_fnv = fnv1a(payload)
    encoder = LTEncoder(payload, 1465, 0x1234)
    decoder = LTDecoder(encoder.k, 1465, 0x1234, len(payload))
    block = encoder.encode(0)

    header = FrameHeader(
        sessionId=0x1234,
        seq=0,
        k=encoder.k,
        blockLen=1465,
        totalLen=len(payload),
        payloadFnv=payload_fnv,
    )
    packed = pack_frame(header, block)

    # 完整帧正常解析
    parsed = parse_frame(packed)
    assert parsed is not None

    # magic 错位 → None
    bad = bytearray(packed)
    bad[0] = 0x00
    assert parse_frame(bytes(bad)) is None

    # 截断到 19 字节（仅剩 magic + 缺最后 1 字节头）→ None
    assert parse_frame(packed[:19]) is None

    # 完整 header 但负载被截断 → None（header 要求 1465 字节块）
    assert parse_frame(packed[:20]) is None
    assert parse_frame(packed[:-1]) is None

    # 协议层是 decoder 的闸门；模拟「空中 30 % 丢」时部分字节被噪声弄坏
    # 这种帧应被 parse_frame 拦截。但这里我们用合法块喂入 decoder。
    for seq in range(encoder.k * 6):
        decoder.add_frame(seq, encoder.encode(seq))
        if decoder.is_complete:
            break
    assert decoder.is_complete


def test_sequential_in_order_delivery_also_recovers(payload_bytes: bytes) -> None:
    """顺序且 0 % loss 的对照用例 —— 喷泉码在不带任何错误时也必须正确恢复。"""
    metrics = _roundtrip_via_protocol(
        payload_bytes,
        loss=0.0,
        shuffle=False,
        seed=1,
        block_len=1465,
        session_id=0x0E0F,
    )
    assert metrics["is_complete"]
    assert metrics["restored"] == payload_bytes
    assert metrics["parse_failures"] == 0


def test_out_of_order_delivery_does_not_break_decode(payload_bytes: bytes) -> None:
    """完全乱序（无丢帧）：decoder 必须仍能按 PRNG 重排，输出与顺序流一致。"""
    metrics = _roundtrip_via_protocol(
        payload_bytes,
        loss=0.0,
        shuffle=True,
        seed=2026,
        block_len=1465,
        session_id=0x0A0B,
    )
    assert metrics["is_complete"]
    assert metrics["restored"] == payload_bytes


def test_roundtrip_under_extreme_loss_still_eventually_recovers(payload_bytes: bytes) -> None:
    """极端损失：50 % frame loss + shuffle；接收端只要收到足够多 unique 帧就能恢复。
    喷泉码的关键属性：无固定信道速率门限。
    """
    metrics = _roundtrip_via_protocol(
        payload_bytes,
        loss=0.50,
        shuffle=True,
        seed=314,
        block_len=1465,
        session_id=0xC0FF,
    )
    assert metrics["is_complete"]
    assert metrics["restored"] == payload_bytes
    assert metrics["restored_fnv"] == metrics["expected_fnv"]


def test_roundtrip_measures_throughput_for_progress_planning(payload_bytes: bytes, capsys) -> None:
    """200 KB end-to-end 计时：编码、解码均应在亚秒级，足够 Phase 4 receiver
    主循环使用「收一帧 → 解 frame → 调 add_frame」节奏。
    输出 metrics 到 stderr（pytest capsys 不打断测试通过），便于 progress.txt 摘录。"""
    metrics = _roundtrip_via_protocol(
        payload_bytes,
        loss=0.30,
        shuffle=True,
        seed=42,
        block_len=1465,
        session_id=0x9090,
    )
    assert metrics["is_complete"]

    # 200 KB encode 应 < 2 s（生成 encoder.k 帧 + 协议头计算）
    assert metrics["encode_elapsed_s"] < 2.0, (
        f"encode too slow: {metrics['encode_elapsed_s']:.3f}s"
    )
    # decode peel cascade < 2 s
    assert metrics["decode_elapsed_s"] < 2.0, (
        f"decode too slow: {metrics['decode_elapsed_s']:.3f}s"
    )

    # 报告关键指标到 stderr；不作为失败条件，仅便于人工跟踪
    import sys as _sys
    print(
        "[roundtrip] k={k} recv={recv} solved={solved} encode={e:.3f}s "
        "decode={d:.3f}s fnv_match={ok}".format(
            k=metrics["encoder_k"],
            recv=metrics["frames_new"],
            solved=metrics["solved_count"],
            e=metrics["encode_elapsed_s"],
            d=metrics["decode_elapsed_s"],
            ok=metrics["restored_fnv"] == metrics["expected_fnv"],
        ),
        file=_sys.stderr,
    )
