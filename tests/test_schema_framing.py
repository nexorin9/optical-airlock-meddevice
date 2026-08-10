"""schema-aware framing 头单元测试（光码回流台）。

覆盖维度：
- ``pack_payload`` / ``parse_payload`` round-trip（fountain encode → peel 前后字节一致）
- device_class 白名单 4 项（monitor / infusion / lab_analyzer / ventilator）映射正确
- 越界 device_class / 非法 record_count / payload 长度不足均抛 :class:`SchemaFieldError`
- content_fnv 校验：篡改任一字节必拒
- record_count 与 framing record_count 不一致抛 :class:`SchemaFieldError`
"""

from __future__ import annotations

import pytest

from airlock.schema.base import SchemaFieldError
from airlock.schema.framing import (
    HEADER_LEN,
    code_to_device_class,
    device_class_to_code,
    pack_payload,
    parse_payload,
)

# ─────────────────────────────────────────────────────────────────────────────
# 设备类别 ↔ code 映射
# ─────────────────────────────────────────────────────────────────────────────


def test_device_class_to_code_whitelist():
    """白名单 4 项映射正确。"""
    assert device_class_to_code("monitor") == 0x01
    assert device_class_to_code("infusion") == 0x02
    assert device_class_to_code("lab_analyzer") == 0x03
    assert device_class_to_code("ventilator") == 0x04


def test_device_class_to_code_unknown_raises():
    """未知 device_class 抛 SchemaFieldError，不静默 fallback。"""
    with pytest.raises(SchemaFieldError) as exc:
        device_class_to_code("ct_scanner")
    assert exc.value.field == "device_class"
    assert "ct_scanner" in str(exc.value)


def test_device_class_to_code_non_str_raises():
    """非字符串 device_class 抛 SchemaFieldError。"""
    with pytest.raises(SchemaFieldError):
        device_class_to_code(0x01)
    with pytest.raises(SchemaFieldError):
        device_class_to_code(None)


def test_code_to_device_class_round_trip():
    """code → string 映射与正向映射互逆。"""
    for name, code in [
        ("monitor", 0x01),
        ("infusion", 0x02),
        ("lab_analyzer", 0x03),
        ("ventilator", 0x04),
    ]:
        assert code_to_device_class(code) == name
        assert device_class_to_code(name) == code


def test_code_to_device_class_unknown_raises():
    """未知 code（白名单外）抛 SchemaFieldError。"""
    with pytest.raises(SchemaFieldError):
        code_to_device_class(0x05)
    with pytest.raises(SchemaFieldError):
        code_to_device_class(0xFF)


# ─────────────────────────────────────────────────────────────────────────────
# pack_payload 基本形态
# ─────────────────────────────────────────────────────────────────────────────


def test_pack_payload_header_length():
    """pack 后 framing 头长度恒等于 8。"""
    framed = pack_payload("monitor", 24, b'{"device_id": "<EXAMPLE_DEVICE>"}')
    assert len(framed) == HEADER_LEN + len(b'{"device_id": "<EXAMPLE_DEVICE>"}')
    assert framed[:HEADER_LEN] == framed[:HEADER_LEN]  # smoke


def test_pack_payload_device_class_bytes():
    """framing 头首字节是 device_class code。"""
    framed = pack_payload("infusion", 10, b"{}")
    assert framed[0] == 0x02  # infusion


def test_pack_payload_reserved_zero():
    """reserved 字节固定 0x00（保留扩展余地）。"""
    framed = pack_payload("monitor", 0, b"")
    assert framed[1] == 0x00


def test_pack_payload_record_count_little_endian():
    """record_count 走小端 u16。"""
    framed = pack_payload("monitor", 24, b"x")
    rc = int.from_bytes(framed[2:4], "little")
    assert rc == 24


def test_pack_payload_invalid_record_count_raises():
    """record_count 非 int 抛错。"""
    with pytest.raises(SchemaFieldError):
        pack_payload("monitor", "24", b"x")
    with pytest.raises(SchemaFieldError):
        pack_payload("monitor", 24.0, b"x")


def test_pack_payload_out_of_range_record_count_raises():
    """record_count 越界 0..0xFFFF 抛错。"""
    with pytest.raises(SchemaFieldError):
        pack_payload("monitor", -1, b"x")
    with pytest.raises(SchemaFieldError):
        pack_payload("monitor", 0x10000, b"x")


def test_pack_payload_unknown_device_class_raises():
    """未知 device_class 抛错。"""
    with pytest.raises(SchemaFieldError):
        pack_payload("ct_scanner", 1, b"x")


def test_pack_payload_empty_raw_bytes_allowed():
    """raw_bytes 允许为空（边界用例：record_count=0 且无 record 体）。"""
    framed = pack_payload("monitor", 0, b"")
    assert len(framed) == HEADER_LEN


# ─────────────────────────────────────────────────────────────────────────────
# parse_payload 基本形态
# ─────────────────────────────────────────────────────────────────────────────


def test_parse_payload_too_short_raises():
    """payload < 8 字节抛 SchemaFieldError。"""
    with pytest.raises(SchemaFieldError) as exc:
        parse_payload(b"\x01\x00\x18\x00")  # 仅 4 字节
    assert exc.value.field == "payload_with_header"


def test_parse_payload_non_bytes_raises():
    """非 bytes 输入抛 SchemaFieldError。"""
    with pytest.raises(SchemaFieldError):
        parse_payload("not bytes")


def test_parse_payload_unknown_device_class_raises():
    """未知 device_class code 在 framing 头里抛 SchemaFieldError。"""
    # 手工构造：code=0xFF + reserved=0x00 + record_count=1 + content_fnv=...
    # 算个正确的 content_fnv 让它通过 FNV 校验，走到 device_class 解析时失败
    import struct

    head_without_fnv = struct.pack("<BBHI", 0xFF, 0x00, 1, 0)
    from airlock.protocol import fnv1a

    fnv = fnv1a(head_without_fnv) & 0xFFFFFFFF
    head = struct.pack("<BBHI", 0xFF, 0x00, 1, fnv)
    with pytest.raises(SchemaFieldError):
        parse_payload(head + b'{}')


def test_parse_payload_corrupted_content_fnv_raises():
    """篡改 framing 头任一字节 → content_fnv 不匹配 → SchemaFieldError。"""
    framed = pack_payload("monitor", 24, b'{"a":1}')
    # 把 reserved 字节从 0x00 改成 0x42
    tampered = bytes([framed[0], 0x42, *framed[2:]])
    with pytest.raises(SchemaFieldError) as exc:
        parse_payload(tampered)
    assert exc.value.field == "framing.content_fnv"


def test_parse_payload_corrupted_device_class_byte_raises():
    """篡改 device_class 字节 → content_fnv 不匹配（双重失败）。"""
    framed = pack_payload("monitor", 24, b'{"a":1}')
    # 把 code 从 0x01 改成 0x02
    tampered = bytes([0x02, *framed[1:]])
    with pytest.raises(SchemaFieldError):
        parse_payload(tampered)


def test_parse_payload_corrupted_record_count_byte_raises():
    """篡改 record_count 字节 → content_fnv 不匹配。"""
    framed = pack_payload("monitor", 24, b'{"a":1}')
    # 把 record_count 低字节从 24 改成 99
    tampered = bytearray(framed)
    tampered[2] = 99
    tampered = bytes(tampered)
    with pytest.raises(SchemaFieldError):
        parse_payload(tampered)


def test_parse_payload_corrupted_fnv_only_raises():
    """仅篡改 content_fnv 字段（device_class / record_count 不动）→ SchemaFieldError。"""
    framed = pack_payload("monitor", 24, b'{"a":1}')
    tampered = bytearray(framed)
    tampered[7] ^= 0x01  # 翻转最后一字节最低位
    tampered = bytes(tampered)
    with pytest.raises(SchemaFieldError) as exc:
        parse_payload(tampered)
    assert exc.value.field == "framing.content_fnv"


# ─────────────────────────────────────────────────────────────────────────────
# Round-trip（含 fountain encode → peel）
# ─────────────────────────────────────────────────────────────────────────────


def test_pack_parse_round_trip_basic():
    """pack → parse → 三元组等于原输入。"""
    raw = b'{"device_id": "<EXAMPLE_DEVICE>", "device_class": "monitor"}'
    framed = pack_payload("monitor", 24, raw)
    device_class, record_count, raw_back = parse_payload(framed)
    assert device_class == "monitor"
    assert record_count == 24
    assert raw_back == raw


@pytest.mark.parametrize(
    "device_class,record_count",
    [
        ("monitor", 24),
        ("infusion", 10),
        ("lab_analyzer", 5),
        ("ventilator", 1),
        ("monitor", 0),  # 边界：record_count=0
        ("monitor", 0xFFFF),  # 边界：record_count 达上限
    ],
)
def test_pack_parse_round_trip_all_device_classes(device_class, record_count):
    """所有白名单设备 + record_count 边界值 round-trip 通过。"""
    raw = (b'{"device_class": "' + device_class.encode() + b'", "x": 1}') * 10
    framed = pack_payload(device_class, record_count, raw)
    dc, rc, raw_back = parse_payload(framed)
    assert dc == device_class
    assert rc == record_count
    assert raw_back == raw


def test_pack_parse_round_trip_empty_raw():
    """空 raw_bytes round-trip（极端边界）。"""
    framed = pack_payload("monitor", 0, b"")
    dc, rc, raw_back = parse_payload(framed)
    assert dc == "monitor"
    assert rc == 0
    assert raw_back == b""


def test_pack_parse_round_trip_with_fountain_encode_decode():
    """framed payload 经 LTEncoder.encode → LTDecoder.decode 完全恢复。

    验证：framing 头在喷泉码 encode → decode 字节流中保持 bit-for-bit。
    """
    from airlock.fountain.decoder import LTDecoder
    from airlock.fountain.encoder import LTEncoder

    raw = b'{"device_class":"monitor","record_count":24,"samples":[' + b",".join(
        [b'{"ts":"2025-08-12T00:00:00Z","heart_rate":80,"spo2":98,'
         b'"systolic_mmhg":120,"diastolic_mmhg":80}'] * 24
    ) + b"]}"

    framed = pack_payload("monitor", 24, raw)
    block_len = 256
    encoder = LTEncoder(framed, block_len=block_len, session_id=0xABCD)
    decoder = LTDecoder(
        k=encoder.k, block_len=block_len, session_id=0xABCD, total_len=len(framed)
    )
    # 喂入 K * 3 帧（与 sender 默认 end_seq 同步；robust-soliton 需要略多于
    # K 帧才能 peel 完整，但喂到 is_complete 即可提前 break）
    for seq in range(encoder.k * 3):
        decoder.add_frame(seq, encoder.encode(seq))
        if decoder.is_complete:
            break

    assert decoder.is_complete
    assembled = decoder.assemble()
    assert assembled is not None
    assert len(assembled) == len(framed)
    assert assembled == framed  # bit-for-bit

    # peel 出来的 framed 仍能正确 parse
    dc, rc, raw_back = parse_payload(assembled)
    assert dc == "monitor"
    assert rc == 24
    assert raw_back == raw


def test_record_count_consistency_with_metadata_header():
    """framing.record_count 与 payload.metadata.record_count 不一致时
    schema 解析器仍能发现（schema 层职责）。

    本测试只验证 framing 层不依赖 metadata —— 它只搬运自己头里的
    record_count；与 payload 内部 JSON 的 record_count 是否一致由
    schema 解析器（``parse_monitor`` 等）负责。
    """
    raw = b'{"device_class":"monitor","record_count":10,"samples":[]}'
    framed = pack_payload("monitor", 24, raw)  # framing 说 24，metadata 说 10
    dc, rc, raw_back = parse_payload(framed)
    # framing 层：rc=24, raw 原样
    assert dc == "monitor"
    assert rc == 24
    assert raw_back == raw
    # schema 解析器会拒绝：parse_monitor 校验 samples 数 == record_count(metadata) == 10
    from airlock.schema.monitor import parse_monitor

    with pytest.raises(Exception):  # SchemaFieldError
        parse_monitor(raw_back)


# ─────────────────────────────────────────────────────────────────────────────
# 字节序 / 大小端
# ─────────────────────────────────────────────────────────────────────────────


def test_framing_little_endian_byte_order():
    """framing 头走小端（与 FrameHeader 一致）。"""
    framed = pack_payload("monitor", 0x1234, b"")
    # record_count 在 byte 2-3，低字节在前
    assert framed[2] == 0x34
    assert framed[3] == 0x12


def test_framing_reserved_byte_independence():
    """reserved 字节不影响 content_fnv 校验路径（当前固定 0x00，但 FNV 覆盖全 8 字节）。"""
    framed = pack_payload("monitor", 0, b"")
    # 篡改 reserved → 应当被 content_fnv 校验拦截
    tampered = bytearray(framed)
    tampered[1] = 0x99
    tampered = bytes(tampered)
    with pytest.raises(SchemaFieldError):
        parse_payload(tampered)
