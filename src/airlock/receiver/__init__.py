"""光码接收端子包 —— 摄像头采集 + QR 解码 + peel + 草稿台账写入。

源码参考：github_ref/decimen-optical-transfer/receive/main.ts

本子包对外提供：

- :class:`airlock.receiver.camera.Camera` —— 包装 cv2.VideoCapture 的实
  摄像头采集器，带 capture generation counter 防僵尸回调
- :class:`airlock.receiver.camera.FakeCamera` —— 从本地 PNG 序列合成伪
  摄像头，用于无硬件环境（CI / 自动化 / 单测）的端到端回放
- :mod:`airlock.receiver.qr_decode` —— pyzbar / zxing-cpp 二选一解码
- :class:`airlock.receiver.pipeline.ReceiverPipeline` —— 主流程：
  camera → QR decode → LTDecoder peel → FNV 校验 → 草稿态 record 写入
- :class:`airlock.receiver.cli.click_main` —— ``airlock-recv`` CLI click
  入口组（``recv`` / ``version`` 子命令）

T18 交付 Camera + FakeCamera + CLI 骨架；T19 在此之上接入
QR 解码 + LTDecoder peel + ledger.insert_record + FNV 校验。
"""

from airlock.receiver.camera import Camera, FakeCamera, Frame
from airlock.receiver.pipeline import (
    HashMismatchError,
    ReceiverPipeline,
    ReceiverSummary,
    SessionState,
)
from airlock.receiver.qr_decode import (
    QrDecodeResult,
    decode_qr,
    decoder_backend,
    parse_frames,
    scan_image,
)

__all__ = [
    "Camera",
    "FakeCamera",
    "Frame",
    "HashMismatchError",
    "QrDecodeResult",
    "ReceiverPipeline",
    "ReceiverSummary",
    "SessionState",
    "decode_qr",
    "decoder_backend",
    "parse_frames",
    "scan_image",
]