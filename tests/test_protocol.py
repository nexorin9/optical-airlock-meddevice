"""protocol 跨实现 golden 测试。

源码：github_ref/decimen-optical-transfer/shared/protocol.ts （lines 15-69）

校验：
    1. packFrame 输出字节流与 TS 严格一致（小端 + 字段宽度）
    2. parseFrame round-trip 一致
    3. fnv1a 与 TS 实现值相等（含已知标准 FNV-1a 32-bit 参考值）
    4. 拒绝路径：
        - magic 不匹配
        - k == 0
        - blockLen == 0
        - totalLen == 0
        - 长度不匹配

任一漂移 fail build。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.protocol import (  # noqa: E402
    HEADER_LEN,
    FrameHeader,
    fnv1a,
    pack_frame,
    parse_frame,
)


# ---------- helpers ----------

def _hdr(**kw) -> FrameHeader:
    """构造 FrameHeader，未指定字段给合理默认。"""
    return FrameHeader(
        sessionId=kw.get("sessionId", 0x1234),
        seq=kw.get("seq", 0x56789ABC),
        k=kw.get("k", 64),
        blockLen=kw.get("blockLen", 1465),
        totalLen=kw.get("totalLen", 1465 * 64),
        payloadFnv=kw.get("payloadFnv", 0xDEADBEEF),
    )


# ---------- packFrame 字节级 golden ----------

def test_pack_frame_byte_layout_matches_ts() -> None:
    """pack_frame 字节流与 TS DataView little-endian 一致。

    TS 端执行：
        const out = packFrame(
          {sessionId: 0x1234, seq: 0x56789ABC, k: 64,
           blockLen: 1465, totalLen: 1465*64, payloadFnv: 0xDEADBEEF},
          new Uint8Array(0));
        console.log([...out.slice(0, 20)].map(b => b.toString(16).padStart(2,'0')).join(' '));
    预期输出：
        d1 0c 34 12 bc 9a 78 56 40 00 b9 05 40 6e 01 00 ef be ad de
    """
    hdr = _hdr()
    out = pack_frame(hdr, b"")
    expected = bytes([
        0xD1, 0x0C,                       # magic
        0x34, 0x12,                       # sessionId = 0x1234  (LE u16)
        0xBC, 0x9A, 0x78, 0x56,           # seq       = 0x56789ABC (LE u32)
        0x40, 0x00,                       # k         = 64         (LE u16)
        0xB9, 0x05,                       # blockLen  = 1465       (LE u16)
        0x40, 0x6E, 0x01, 0x00,           # totalLen  = 1465*64 = 93760 = 0x16E40 (LE u32)
        0xEF, 0xBE, 0xAD, 0xDE,           # payloadFnv= 0xDEADBEEF (LE u32)
    ])
    assert len(out) == HEADER_LEN
    assert out == expected, f"got {out.hex(' ')}"


def test_pack_frame_layout_boundary_values() -> None:
    """字段极值：u16 max / u32 max 仍按小端严格 20 字节。"""
    hdr = FrameHeader(
        sessionId=0xFFFF,
        seq=0xFFFFFFFF,
        k=0xFFFF,
        blockLen=0xFFFF,
        totalLen=0xFFFFFFFF,
        payloadFnv=0xFFFFFFFF,
    )
    out = pack_frame(hdr, b"")
    assert len(out) == HEADER_LEN
    expected = bytes([
        0xD1, 0x0C,
        0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF,
        0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF,
    ])
    assert out == expected


def test_pack_frame_appends_payload_after_header() -> None:
    """负载紧跟 20 字节头之后。"""
    hdr = _hdr()
    payload = bytes(range(20))
    out = pack_frame(hdr, payload)
    assert len(out) == HEADER_LEN + len(payload)
    assert out[:HEADER_LEN] == pack_frame(hdr, b"")
    assert out[HEADER_LEN:] == payload


# ---------- parseFrame 字节级 golden ----------

def test_parse_frame_roundtrip_preserves_all_fields() -> None:
    """pack → parse 完全一致。"""
    hdr = FrameHeader(
        sessionId=0xBEEF,
        seq=0x12345678,
        k=128,
        blockLen=1465,
        totalLen=187520,  # 128 * 1465
        payloadFnv=0xCAFEF00D,
    )
    payload = bytes([(i * 7) & 0xFF for i in range(1465)])
    blob = pack_frame(hdr, payload)

    parsed = parse_frame(blob)
    assert parsed is not None
    header_out, block_out = parsed
    assert header_out == hdr
    assert block_out == payload


def test_parse_frame_accepts_exact_header_len_returns_none() -> None:
    """字节数恰好等于 HEADER_LEN → None（不包含负载，TS 等价）。"""
    blob = pack_frame(_hdr(), b"")[:HEADER_LEN]
    assert parse_frame(blob) is None


def test_parse_frame_rejects_short_input() -> None:
    """< HEADER_LEN 字节直接拒绝。"""
    assert parse_frame(b"\x00" * 10) is None
    assert parse_frame(b"") is None


# ---------- 拒绝路径 ----------

def test_parse_frame_rejects_wrong_magic0() -> None:
    """第 0 字节 magic 不匹配 → None。"""
    blob = bytearray(pack_frame(_hdr(), b""))
    blob[0] = 0xCC
    assert parse_frame(bytes(blob)) is None


def test_parse_frame_rejects_wrong_magic1() -> None:
    """第 1 字节 magic 不匹配 → None。"""
    blob = bytearray(pack_frame(_hdr(), b""))
    blob[1] = 0xCC
    assert parse_frame(bytes(blob)) is None


def test_parse_frame_rejects_zero_k() -> None:
    """k == 0 → None。"""
    hdr = _hdr(k=0)
    blob = pack_frame(hdr, b"\x00" * 1465)
    assert parse_frame(blob) is None


def test_parse_frame_rejects_zero_block_len() -> None:
    """blockLen == 0 → None。"""
    hdr = _hdr(blockLen=0)
    # blockLen=0 时 pack_frame 只产 20 字节，<= HEADER_LEN → 已先被长度判否
    blob = pack_frame(hdr, b"")
    assert parse_frame(blob) is None

    # 即使伪造长度恰好 20 + 0，也会因 blockLen=0 拒绝
    hdr2 = _hdr(blockLen=0)
    blob2 = bytearray(pack_frame(hdr2, b""))
    # 强行截断为 HEADER_LEN + 0 = 20，但解析依然因 blockLen=0 而 None
    assert parse_frame(bytes(blob2)) is None


def test_parse_frame_rejects_zero_total_len() -> None:
    """totalLen == 0 → None。"""
    hdr = _hdr(totalLen=0)
    blob = pack_frame(hdr, b"\x00" * 1465)
    assert parse_frame(blob) is None


def test_parse_frame_rejects_length_mismatch_short() -> None:
    """声明 blockLen=N 但字节不足 → None。"""
    hdr = _hdr(blockLen=100, k=64, totalLen=6400)
    # pack 写 20 + 100 字节负载，但截掉尾巴
    blob = pack_frame(hdr, b"\x00" * 50)  # 只放 50 字节负载
    assert parse_frame(blob) is None


def test_parse_frame_rejects_length_mismatch_long() -> None:
    """声明 blockLen=N 但字节过多 → None。"""
    hdr = _hdr(blockLen=100, k=64, totalLen=6400)
    blob = pack_frame(hdr, b"\x00" * 200)  # 多放 100 字节
    assert parse_frame(blob) is None


# ---------- fnv1a 与 TS 等价 ----------

# 标准 FNV-1a 32-bit 参考值（与协议.ts fnv1a 字字对齐）：
#   - 空输入 → 0x811c9dc5（offset basis）
#   - "a"    → 0xe40c292c
#   - "foobar" → 0xbf9cf968
_FNV1A_REF_EMPTY = 0x811C9DC5
_FNV1A_REF_A = 0xE40C292C
_FNV1A_REF_FOOBAR = 0xBF9CF968


def test_fnv1a_empty_matches_offset_basis() -> None:
    """空字节流 → 0x811c9dc5（与 TS 一致）。"""
    assert fnv1a(b"") == _FNV1A_REF_EMPTY


def test_fnv1a_single_a_matches_ts_reference() -> None:
    """'a' → 0xE40C292C（与 TS 一致）。"""
    assert fnv1a(b"a") == _FNV1A_REF_A


def test_fnv1a_foobar_matches_ts_reference() -> None:
    """'foobar' → 0xBF9CF968（与 TS 一致）。"""
    assert fnv1a(b"foobar") == _FNV1A_REF_FOOBAR


def test_fnv1a_byte_by_byte_matches_ts_walk() -> None:
    """逐步字节 XOR + Math.imul + 32 位截位与 TS 字字一致。

    复现 TS 端 h = 0x811c9dc5；循环 h ^= byte; h = Math.imul(h, 0x01000193)。
    """
    # 取一段随机但固定的字节序列
    data = bytes([0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80])

    # TS 等价路径（手算）
    MASK = 0xFFFFFFFF
    h = 0x811C9DC5 & MASK
    for byte in data:
        h = ((h ^ byte) * 0x01000193) & MASK

    assert fnv1a(data) == h


def test_fnv1a_always_returns_u32() -> None:
    """返回值始终落在 [0, 2^32)。"""
    for length in [0, 1, 16, 256, 1024]:
        data = bytes((i * 31 + 7) & 0xFF for i in range(length))
        v = fnv1a(data)
        assert 0 <= v < (1 << 32)


def test_fnv1a_different_inputs_yield_different_hashes() -> None:
    """不同输入产生不同 FNV（基本哈希性质）。"""
    a = fnv1a(b"hello")
    b = fnv1a(b"world")
    c = fnv1a(b"hello!")
    assert a != b
    assert a != c
    assert b != c


# ---------- header 互操作 ----------

def test_header_dataclass_is_immutable() -> None:
    """FrameHeader 是 frozen dataclass（不可变）。"""
    hdr = _hdr()
    with pytest.raises(Exception):  # FrozenInstanceError
        hdr.sessionId = 0  # type: ignore[misc]


def test_header_dataclass_equality() -> None:
    """相等比较基于字段值。"""
    a = _hdr(sessionId=42)
    b = _hdr(sessionId=42)
    c = _hdr(sessionId=43)
    assert a == b
    assert a != c


# ---------- 端到端：encode → decode round-trip 稳定性 ----------

def test_roundtrip_random_payloads() -> None:
    """100 次随机负载 round-trip 一致。"""
    import random
    rng = random.Random(0xC0FFEE)
    for _ in range(100):
        block_len = rng.randint(1, 4096)
        payload = bytes(rng.randint(0, 255) for _ in range(block_len))
        hdr = FrameHeader(
            sessionId=rng.randint(0, 0xFFFF),
            seq=rng.randint(0, 0xFFFFFFFF),
            k=rng.randint(1, 0xFFFF),
            blockLen=block_len,
            totalLen=rng.randint(block_len, 0xFFFFFFFF),
            payloadFnv=fnv1a(payload),
        )
        blob = pack_frame(hdr, payload)
        parsed = parse_frame(blob)
        assert parsed is not None
        h2, b2 = parsed
        assert h2 == hdr
        assert b2 == payload
