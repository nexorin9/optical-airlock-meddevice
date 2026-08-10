"""QR 帧协议 —— 20 字节小端自描述头 + 负载。

源码：github_ref/decimen-optical-transfer/shared/protocol.ts （lines 15-69）

为什么需要自描述头：
    接收端无需握手即能从空中锁住会话；任一帧带新 sessionId 即
    自动开始新一轮传输，丢失帧不破坏后续。

字段布局（小端）：
    0  u8   magic 0xD1
    1  u8   magic 0x0C
    2  u16  sessionId     每次 sender 启动随机
    4  u32  seq           驱动喷泉码 PRNG
    8  u16  k             源块数
   10  u16  blockLen      每帧负载字节数
   12  u32  totalLen      文件总字节数
   16  u32  payloadFnv    整文件 FNV-1a —— 完成时校验

跨实现 golden：
    tests/test_protocol.py 用 Python packFrame 字节流与 TS 等价
    路径逐字节比较；fnv1a 与 TS 实现值相等；magic / k / blockLen /
    totalLen / 长度不匹配均拒绝（返回 None 或抛 ValueError）。
"""

from __future__ import annotations

import struct
from dataclasses import dataclass

# 与 protocol.ts HEADER_LEN 完全一致
HEADER_LEN = 20

# 与 protocol.ts MAGIC0 / MAGIC1 完全一致（按帧文档大写 0xD1 / 0x0C）
MAGIC0 = 0xD1
MAGIC1 = 0x0C

# 32 位掩码（fnv1a 返回 u32；pack/parse 走小端）
_MASK32 = 0xFFFFFFFF
_FNV_OFFSET = 0x811C9DC5
_FNV_PRIME = 0x01000193

# 字段宽度：B(1)+B(1)+H(2)+I(4)+H(2)+H(2)+I(4)+I(4) = 20
# 字段顺序：MAGIC0 / MAGIC1 / sessionId / seq / k / blockLen / totalLen / payloadFnv
_STRUCT_FMT = "<BBHIHHII"


@dataclass(frozen=True)
class FrameHeader:
    """20 字节小端自描述头的语义层结构。

    与 protocol.ts FrameHeader interface 字段顺序与宽度一致：
        sessionId / seq / k / blockLen / totalLen / payloadFnv
    """

    sessionId: int
    seq: int
    k: int
    blockLen: int
    totalLen: int
    payloadFnv: int


def fnv1a(data: bytes) -> int:
    """FNV-1a 32 位 —— 与 protocol.ts fnv1a 严格同算法。

    算法：
        h = 0x811C9DC5
        for byte in data:
            h ^= byte
            h = Math.imul(h, 0x01000193)   (32 位有符号乘法)
        return h >>> 0                      (转无符号 32 位)

    Python 实现：用 _MASK32 截到低 32 位，等价于 JS Math.imul + >>> 0。
    """
    h = _FNV_OFFSET & _MASK32
    for byte in data:
        h = ((h ^ byte) * _FNV_PRIME) & _MASK32
    return h


def _pack_header(header: FrameHeader) -> bytes:
    """20 字节小端头 —— 与 TS DataView.setUint16/setUint32 little-endian 完全对齐。"""
    return struct.pack(
        _STRUCT_FMT,
        MAGIC0,
        MAGIC1,
        header.sessionId & 0xFFFF,
        header.seq & _MASK32,
        header.k & 0xFFFF,
        header.blockLen & 0xFFFF,
        header.totalLen & _MASK32,
        header.payloadFnv & _MASK32,
    )


def pack_frame(header: FrameHeader, block: bytes) -> bytes:
    """组帧：20 字节头 + 负载。

    与 protocol.ts packFrame 等价：先写头再 .set(block, HEADER_LEN)。
    """
    return _pack_header(header) + block


def parse_frame(data: bytes) -> "tuple[FrameHeader, bytes] | None":
    """解帧：返回 (FrameHeader, block) 或 None（拒绝）。

    与 protocol.ts parseFrame 等价：
        - bytes.length <= HEADER_LEN → None
        - magic 不匹配 → None
        - k == 0 或 blockLen == 0 或 totalLen == 0 → None
        - bytes.length != HEADER_LEN + blockLen → None
    """
    if len(data) <= HEADER_LEN:
        return None
    if data[0] != MAGIC0 or data[1] != MAGIC1:
        return None

    magic0, magic1, session_id, seq, k, block_len, total_len, payload_fnv = (
        struct.unpack_from(_STRUCT_FMT, data, offset=0)
    )
    # magic 校验已在 unpack 前完成；unpack 后这两个字段不再使用
    _ = (magic0, magic1)

    if k == 0 or block_len == 0 or total_len == 0:
        return None
    if len(data) != HEADER_LEN + block_len:
        return None

    header = FrameHeader(
        sessionId=session_id,
        seq=seq,
        k=k,
        blockLen=block_len,
        totalLen=total_len,
        payloadFnv=payload_fnv,
    )
    return header, data[HEADER_LEN:HEADER_LEN + block_len]
