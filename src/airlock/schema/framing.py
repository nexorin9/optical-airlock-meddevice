"""设备 schema 感知的小端 framing 头（光码回流台）。

源码参考：本模块为融合后医院产品**独有** —— 不在
``github_ref/decimen-optical-transfer/`` 里。参考实现搬的是"任意文件"，
本产品搬的是"已确认设备类别、字段齐全、条数自洽的设备导出"。为了让
**接收端在 peel 完成后能自动按设备类别分派到对应解析器**而不必在每条
record 上重复读顶层 ``device_class`` 字段，本模块在 ``LTEncoder.encode``
之前把 8 字节小头写入 payload 字节流首部。

字段布局（小端，**总长 8 字节**）：

    0  u8   device_class   0x01=monitor / 0x02=infusion / 0x03=lab_analyzer / 0x04=ventilator
    1  u8   reserved       固定 0x00，预留扩展
    2  u16  record_count   metadata.record_count（0..0xFFFF）
    4  u32  content_fnv    framing 之后的 4 字节（device_class + reserved + record_count）的 FNV-1a
                            —— 接收端先验这一段再走解析器（防 framing 头被位翻转污染）

设计取舍：

1. **不**把 metadata 全部塞进 framing：JSON 首部字段已经在 payload 内，
   framing 只携带**分派所需的最小元数据**（device_class + record_count）；
   完整首部仍由各设备解析器（``schema/monitor.py`` 等）读 payload 顶层。
2. device_class 用单字节编码（白名单 4 项，未来扩到 255 仍有余量）；
   越界即抛 :class:`airlock.schema.base.SchemaFieldError`，**不**静默
   fallback 到 ``monitor``。
3. content_fnv 仅覆盖 framing 头自身（8 字节），不覆盖 payload；payload
   的完整性仍由 ``FrameHeader.payloadFnv`` 守护（peel 完成后比对）。
4. 与 :mod:`airlock.protocol` 的 20 字节帧头**正交**：本头在 LT 编码
   payload 之内，20 字节帧头在 LT 编码 block 之外；两者互不冲突。

异常路径：

- ``pack_payload`` 收到未知 ``device_class`` → :class:`SchemaFieldError`
- ``pack_payload`` 收到 ``record_count`` 越界 / 非整数 → :class:`SchemaFieldError`
- ``parse_payload`` 收到 < 8 字节 → :class:`SchemaFieldError`
- ``parse_payload`` 收到 ``device_class`` 未知 → :class:`SchemaFieldError`
- ``parse_payload`` content_fnv 不匹配 → :class:`SchemaFieldError`（防 framing 头被污染）
"""

from __future__ import annotations

import struct
from typing import Tuple

from airlock.protocol import fnv1a
from airlock.schema.base import SchemaFieldError

# framing 头长度（8 字节，与 task description 一致）
HEADER_LEN = 8

# device_class → 单字节映射（闭集；与 ``DEVICE_CLASS_WHITELIST`` 同步）
# 顺序：必须与设备解析器注册表一致；新增设备类型须显式扩展并升级 schema 版本号。
_DEVICE_CLASS_TO_CODE = {
    "monitor": 0x01,
    "infusion": 0x02,
    "lab_analyzer": 0x03,
    "ventilator": 0x04,
}
_CODE_TO_DEVICE_CLASS = {code: name for name, code in _DEVICE_CLASS_TO_CODE.items()}

# 字段宽度：B(1) + B(1) + H(2) + I(4) = 8
_STRUCT_FMT = "<BBHI"

# framing 头本身的 FNV-1a：仅覆盖 8 字节；payload 完整性由 FrameHeader.payloadFnv 守护。
_MASK32 = 0xFFFFFFFF


def device_class_to_code(device_class: str) -> int:
    """``device_class`` 字符串 → 单字节 code；未知抛 :class:`SchemaFieldError`."""
    if not isinstance(device_class, str):
        raise SchemaFieldError("device_class", "类型必须为 str", type(device_class).__name__)
    if device_class not in _DEVICE_CLASS_TO_CODE:
        raise SchemaFieldError(
            "device_class",
            f"必须在 {sorted(_DEVICE_CLASS_TO_CODE)} 之内",
            device_class,
        )
    return _DEVICE_CLASS_TO_CODE[device_class]


def code_to_device_class(code: int) -> str:
    """单字节 code → ``device_class`` 字符串；未知抛 :class:`SchemaFieldError`."""
    if not isinstance(code, int) or isinstance(code, bool):
        raise SchemaFieldError("device_class", "类型必须为 int", type(code).__name__)
    if code not in _CODE_TO_DEVICE_CLASS:
        raise SchemaFieldError(
            "device_class",
            f"code 必须在 {sorted(_CODE_TO_DEVICE_CLASS)} 之内",
            code,
        )
    return _CODE_TO_DEVICE_CLASS[code]


def pack_payload(device_class: str, record_count: int, raw_bytes: bytes) -> bytes:
    """在 ``raw_bytes`` 前置 8 字节 framing 头，返回 ``framed_bytes``。

    :param device_class: 必须在 ``_DEVICE_CLASS_TO_CODE`` 内（与
        :data:`airlock.schema.base.DEVICE_CLASS_WHITELIST` 同步）。
    :param record_count: metadata.record_count；必须 0..0xFFFF。
    :param raw_bytes: 设备导出的原始 JSON 字节流（UTF-8，已通过
        ``validate_metadata_header`` 校验）。
    :returns: ``framing_header(8) + raw_bytes``。
    :raises SchemaFieldError: ``device_class`` 越界 / ``record_count``
        非整数 / 越界。
    """
    if not isinstance(raw_bytes, (bytes, bytearray)):
        raise SchemaFieldError(
            "raw_bytes", "类型必须为 bytes", type(raw_bytes).__name__
        )

    code = device_class_to_code(device_class)

    if isinstance(record_count, bool) or not isinstance(record_count, int):
        raise SchemaFieldError(
            "record_count", "类型必须为 int", type(record_count).__name__
        )
    if not 0 <= record_count <= 0xFFFF:
        raise SchemaFieldError(
            "record_count",
            f"值必须在 0..0xFFFF 之内",
            record_count,
        )

    # 先 pack 不带 content_fnv 的 4 字节前缀，再算 FNV-1a 写到 5..8 字节
    head_without_fnv = struct.pack(_STRUCT_FMT, code, 0x00, record_count, 0x00000000)
    head_fnv = fnv1a(head_without_fnv) & _MASK32
    full_header = struct.pack(_STRUCT_FMT, code, 0x00, record_count, head_fnv)

    if len(full_header) != HEADER_LEN:
        # 编码层自检：不应发生；保留 raise 防止 struct 行为变化
        raise SchemaFieldError("framing", f"头长度异常 {len(full_header)}", None)
    return full_header + bytes(raw_bytes)


def parse_payload(payload_with_header: bytes) -> Tuple[str, int, bytes]:
    """从 ``framed_bytes`` 拆出 ``(device_class, record_count, raw_bytes)``。

    :param payload_with_header: peel 恢复出的完整 payload 字节流（≥ 8 字节）。
    :returns: ``(device_class_str, record_count, raw_bytes_no_header)``。
    :raises SchemaFieldError: payload 长度 < 8、``device_class`` 未知、
        ``content_fnv`` 与 framing 头不匹配。
    """
    if not isinstance(payload_with_header, (bytes, bytearray)):
        raise SchemaFieldError(
            "payload_with_header",
            "类型必须为 bytes",
            type(payload_with_header).__name__,
        )
    if len(payload_with_header) < HEADER_LEN:
        raise SchemaFieldError(
            "payload_with_header",
            f"长度必须 ≥ {HEADER_LEN}",
            len(payload_with_header),
        )

    code, reserved, record_count, content_fnv = struct.unpack_from(
        _STRUCT_FMT, bytes(payload_with_header), offset=0
    )
    # reserved 当前固定 0x00；不强制（保留扩展余地）
    _ = reserved

    # 校验 content_fnv：必须等于 framing 头自身的 FNV-1a
    head_bytes = bytes(payload_with_header[:HEADER_LEN])
    # 临时把 content_fnv 置 0 算 hash，与发送端 pack_payload 路径对齐
    head_without_fnv = struct.pack(_STRUCT_FMT, code, reserved, record_count, 0)
    expected_fnv = fnv1a(head_without_fnv) & _MASK32
    if content_fnv != expected_fnv:
        raise SchemaFieldError(
            "framing.content_fnv",
            f"与 framing 头 FNV-1a 不匹配 (expected=0x{expected_fnv:08x}, "
            f"actual=0x{content_fnv:08x})",
            content_fnv,
        )

    device_class = code_to_device_class(code)

    # record_count 越界防护（结构层已经限制，但显式校验更稳）
    if not 0 <= record_count <= 0xFFFF:
        raise SchemaFieldError(
            "record_count",
            f"值必须在 0..0xFFFF 之内",
            record_count,
        )

    raw_bytes = bytes(payload_with_header[HEADER_LEN:])
    return device_class, record_count, raw_bytes


__all__ = [
    "HEADER_LEN",
    "code_to_device_class",
    "device_class_to_code",
    "pack_payload",
    "parse_payload",
]
