"""光码回流台容量 / 字节数闸门。

闭合 spec「容量与存储演进」维度 —— 单次光闸会话无论发送端还是
接收端都不能让内存/带宽被**未验证**的大包撑爆。本模块提供双向闸门：

- :func:`check_sender_size` —— 发送端在 schema 校验之后、framing 之前
  拒绝 ``> MAX_PAYLOAD_BYTES`` 的文件。
- :func:`check_frame_header` —— 接收端在 :func:`airlock.protocol.parse_frame`
  之后再次校验 ``blockLen`` / ``totalLen``；protocol 层只挡了
  ``k==0`` / ``block_len==0`` / ``total_len==0`` 这三个**结构性零值**，
  本层补上**上限**拦截（防恶意 / 失真帧撑爆 QR 渲染或 LTDecoder）。

总帧数估算 (:data:`MAX_FRAMES`) 由 :class:`SenderScheduler` 与 sender
CLI 共同遵守（offline K×3 上限），不在本模块强制校验；保留给未来
``--max-frames`` 选项进一步收紧。

设计取舍：

1. **不**接受任何"超限自动截断"的隐性策略：超过 2 MB 一律拒收 + 提示
   操作员拆分文件（24h 监护仪 ≥ 30 s 间隔的 JSON 落在 KB 量级）。
2. **不**与 schema 层职责混用：本层只管字节数，结构合法性由
   :mod:`airlock.schema` 与 :mod:`airlock.protocol` 守。
3. 越界一律 :func:`logging.warning` 一行，**不**通过 click.echo / print
   干扰调用方；上层 sender CLI 把 :class:`CapacityExceededError`
   翻成 ``EXIT_FILE_ERROR`` 退出码。
"""

from __future__ import annotations

import logging
from typing import Final

from airlock.errors import CapacityExceededError
from airlock.protocol import FrameHeader

logger = logging.getLogger(__name__)


# 单次光闸会话允许的最大 payload 字节数；2 MB ≈ 19.5 个 100 KB QR 帧
# （按 V27 QR + L 纠错 + 1465 block 估算），足够 24h 监护仪 / 输液 / 检验
# 任意一类导出，且不会让发送端长时间独占屏幕。
MAX_PAYLOAD_BYTES: Final[int] = 2 * 1024 * 1024  # 2 MiB

# 单帧 blockLen 上限：与 MAX_PAYLOAD_BYTES 对齐；喷泉码 LT 编码层不感知此值。
MAX_BLOCK_LEN: Final[int] = 2 * 1024 * 1024  # 2 MiB

# 总帧数估算上限：离线 K×3 上限按 2 MB / 1 KB 块估算 ≈ 6144 帧
# 上限取 1 << 14 = 16384 留足 buffer；sender CLI / scheduler 共同遵守。
MAX_FRAMES: Final[int] = 1 << 14  # 16384


def check_sender_size(file_bytes: bytes) -> None:
    """发送端文件大小闸门 —— 在 schema 校验之后、framing 之前调用。

    :param file_bytes: 已通过 :func:`airlock.schema.base.validate_metadata_header`
        校验的字节流。
    :raises CapacityExceededError: ``len(file_bytes) > MAX_PAYLOAD_BYTES``。
    """
    if not isinstance(file_bytes, (bytes, bytearray)):
        # 类型错由 schema 层抛 SchemaFieldError；此处仅作防御性兜底
        raise CapacityExceededError(
            what="file_bytes", size=0, limit=MAX_PAYLOAD_BYTES
        )
    size = len(file_bytes)
    if size > MAX_PAYLOAD_BYTES:
        logger.warning(
            "发送端拒收：payload 字节数 %d > 限制 %d",
            size,
            MAX_PAYLOAD_BYTES,
        )
        raise CapacityExceededError(
            what="file_bytes", size=size, limit=MAX_PAYLOAD_BYTES
        )


def check_frame_header(header: FrameHeader) -> None:
    """接收端 frame header 闸门 —— 在 :func:`airlock.protocol.parse_frame`
    之后、``frames_decoded`` 计数之前调用。

    本层与 protocol 层**正交**：
    - protocol 只挡 ``k==0`` / ``block_len==0`` / ``total_len==0`` 等结构性零值；
    - 本层挡**上限**（blockLen / totalLen > 限制）。

    :param header: 已通过 ``parse_frame`` 的 :class:`FrameHeader`。
    :raises CapacityExceededError: ``blockLen > MAX_BLOCK_LEN`` 或
        ``totalLen > MAX_PAYLOAD_BYTES``。
    """
    if not isinstance(header, FrameHeader):
        raise CapacityExceededError(
            what="header", size=0, limit=MAX_PAYLOAD_BYTES
        )
    if header.blockLen > MAX_BLOCK_LEN:
        logger.warning(
            "接收端拒收：blockLen=%d > 限制 %d (session=%#06x, seq=%d)",
            header.blockLen,
            MAX_BLOCK_LEN,
            header.sessionId,
            header.seq,
        )
        raise CapacityExceededError(
            what="blockLen", size=header.blockLen, limit=MAX_BLOCK_LEN
        )
    if header.totalLen > MAX_PAYLOAD_BYTES:
        logger.warning(
            "接收端拒收：totalLen=%d > 限制 %d (session=%#06x, seq=%d)",
            header.totalLen,
            MAX_PAYLOAD_BYTES,
            header.sessionId,
            header.seq,
        )
        raise CapacityExceededError(
            what="totalLen", size=header.totalLen, limit=MAX_PAYLOAD_BYTES
        )


__all__ = [
    "MAX_BLOCK_LEN",
    "MAX_FRAMES",
    "MAX_PAYLOAD_BYTES",
    "check_frame_header",
    "check_sender_size",
]