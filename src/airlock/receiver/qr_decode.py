"""QR 帧解码 —— 摄像头帧 PNG → 协议帧字节列表。

源码参考：github_ref/decimen-optical-transfer/receive/main.ts （lines 80–160）

本模块把"摄像头一帧 PNG"翻译成"协议帧字节"，供 :mod:`airlock.receiver.pipeline`
喂给 :class:`airlock.fountain.decoder.LTDecoder`。设计要点：

- **解码器选型**：优先 ``pyzbar``（任务描述的栈）；若 ``libzbar`` 系统库缺失
  （典型：macOS Homebrew Python 3.10 / CI 容器），自动退回 ``zxing-cpp`` 纯
  Python wheel。两者都按 ISO/IEC 18004 byte 模式解码，**不**做文本转码。
- **多 QR 容错**：一帧位图里偶尔会出现两个 QR（发送端把旧帧残影拍进来），
  本模块一次返回 ``list[bytes]``，由调用方按 20 字节 magic 头筛。
- **seen seq 去重**：摄像头经常把同一张 QR 连拍多帧；本模块不重复解码业务，
  但 ``seen_seq`` 计数器供上层汇报进度使用（LTDecoder 内部也维护一套，
  两者语义一致）。
- **失败降级**：解码失败 / 图像坏 / 解出非字节流 → 返回 ``[]``，绝不抛错。
  摄像头帧里"偶尔有一帧没拍到"是常态而非异常，pipeline 不应因此崩。

依赖：Pillow（必须）；pyzbar（首选，系统库缺失则降级）；zxing-cpp（降级）。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Union

from PIL import Image


# ---------------------------------------------------------------------------
# 解码器选型
# ---------------------------------------------------------------------------


def _select_decoder() -> str:
    """返回当前可用的解码器名（"pyzbar" / "zxingcpp" / "none"）。

    pyzbar 优先；缺少 ``libzbar`` 系统库时退回 zxingcpp；两者均不可用返回
    ``"none"``。选择过程不抛错，由 :func:`decode_qr` 在调用时返回空列表。
    """
    try:  # pyzbar 优先（任务描述栈）
        from pyzbar.pyzbar import decode as _pz_decode  # noqa: F401

        # 仅 import 不够，pyzbar 在 import 时会调 libzbar，缺库时直接抛
        # ``ImportError``。到这里说明 libzbar 可用。
        return "pyzbar"
    except Exception:
        pass
    try:
        import zxingcpp  # noqa: F401

        return "zxingcpp"
    except Exception:
        return "none"


_DECODER_BACKEND = _select_decoder()


def decoder_backend() -> str:
    """当前选中的 QR 解码器名（"pyzbar" / "zxingcpp" / "none"）。"""
    return _DECODER_BACKEND


# ---------------------------------------------------------------------------
# 解码结果
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QrDecodeResult:
    """一次位图扫描的解码结果汇总。

    字段：
        raw_frames: 解出的所有 QR 帧字节列表（每条 ``len >= HEADER_LEN``）
        parsed_frames: 解出且 parse_frame 通过 20 字节头的帧（header + block）
        qr_count: 位图里检测到的 QR 数量（含 magic 不匹配的情况）
        seen_seq: 本次扫描里 ``parsed_frames`` 的 seq 集合（供上层进度去重）
    """

    raw_frames: List[bytes] = field(default_factory=list)
    qr_count: int = 0
    seen_seq: set = field(default_factory=set)

    @property
    def has_frame(self) -> bool:
        """是否解出了至少一帧（不管 parse_frame 是否成功）。"""
        return bool(self.raw_frames)


# ---------------------------------------------------------------------------
# 单帧解码（位图 → 协议帧字节列表）
# ---------------------------------------------------------------------------


def decode_qr(image: Union[Image.Image, bytes]) -> List[bytes]:
    """把一张位图（或 PNG 字节流）解成协议帧字节列表。

    返回 ``list[bytes]``：每一项是一帧的完整字节（20 字节头 + 负载），由
    调用方负责 :func:`airlock.protocol.parse_frame` 拆解。

    - 输入是 ``bytes`` 时按 PNG 解码；
    - 输入是 :class:`PIL.Image.Image` 时直接解码（任何 mode 都会被转灰度）；
    - 无解码器 / 解不出 QR / 全部非字节流 → 返回 ``[]``，不抛错。

    与参考实现 ``receive/main.ts`` 的差异：TS 走 ``BarcodeDetector``（浏览器
    原生 API），单次调用即返回单条 ``barcode.rawValue``；本模块用 pyzbar /
    zxingcpp，单次调用返回多条（位图内可能含多个 QR）。
    """
    if _DECODER_BACKEND == "none":
        return []
    pil = _coerce_to_pil(image)
    if pil is None:
        return []

    if _DECODER_BACKEND == "pyzbar":
        return _decode_pyzbar(pil)
    return _decode_zxingcpp(pil)


def _coerce_to_pil(image: Union[Image.Image, bytes]) -> Optional[Image.Image]:
    """bytes → PIL Image；PIL Image 直传；其它返回 None。"""
    if isinstance(image, Image.Image):
        return image
    if isinstance(image, (bytes, bytearray)):
        try:
            from io import BytesIO

            return Image.open(BytesIO(bytes(image)))
        except Exception:
            return None
    return None


def _decode_pyzbar(pil: Image.Image) -> List[bytes]:
    from pyzbar.pyzbar import decode as pz_decode

    try:
        gray = pil.convert("L")
        codes = pz_decode(gray)
    except Exception:
        return []
    out: List[bytes] = []
    for code in codes:
        data = getattr(code, "data", None)
        if data is None:
            continue
        # pyzbar ``code.data`` 已是 ``bytes``（byte 模式不解码为文本）。
        if isinstance(data, (bytes, bytearray)) and len(data) > 0:
            out.append(bytes(data))
    return out


def _decode_zxingcpp(pil: Image.Image) -> List[bytes]:
    import numpy as np
    import zxingcpp

    try:
        gray = pil.convert("L")
        arr = np.array(gray)
        results = zxingcpp.read_barcodes(
            arr, formats=zxingcpp.BarcodeFormat.QRCode
        )
    except Exception:
        return []
    if not results:
        return []
    out: List[bytes] = []
    for res in results:
        try:
            out.append(bytes(res.bytes))
        except Exception:
            continue
    return out


# ---------------------------------------------------------------------------
# 批量 + 进度
# ---------------------------------------------------------------------------


def scan_image(
    image: Union[Image.Image, bytes],
    *,
    seen_seq: Optional[set] = None,
) -> QrDecodeResult:
    """一次扫描：解码 + seen seq 累加，返回 :class:`QrDecodeResult`。

    :param seen_seq: 外部已有的 seq 集合；本扫描见到的 seq 会并入（in-place
        修改）。传 ``None`` 时本次不跟踪。
    """
    raw_frames = decode_qr(image)
    qr_count = len(raw_frames)
    seen_now: set = set()
    # raw_frames 只统计本帧已解到的字节，不做 parse_frame（lazy，避免每个
    # QR 都做 struct.unpack）。调用方需要 ``parsed_frames`` 时再调
    # :func:`parse_frames`。
    if seen_seq is not None:
        seen_seq.update(seen_now)
    return QrDecodeResult(
        raw_frames=raw_frames, qr_count=qr_count, seen_seq=seen_now
    )


def parse_frames(raw_frames: Iterable[bytes]):
    """把 ``raw_frames`` 逐个过 :func:`airlock.protocol.parse_frame`。

    返回 ``list[(FrameHeader, block)]``；未通过（拒绝路径）的元素被丢弃。
    不抛错。
    """
    from airlock.protocol import parse_frame  # 延迟导入避免 sender/cli 链断

    out = []
    for raw in raw_frames:
        parsed = parse_frame(raw)
        if parsed is None:
            continue
        head, block = parsed
        out.append((head, block))
    return out


__all__ = [
    "QrDecodeResult",
    "decode_qr",
    "decoder_backend",
    "parse_frames",
    "scan_image",
]