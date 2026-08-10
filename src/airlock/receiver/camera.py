"""摄像头采集器 —— 实摄像头 (cv2.VideoCapture) + 伪摄像头 (本地 PNG 重放)。

源码参考：github_ref/decimen-optical-transfer/receive/main.ts （lines 1–80）

为什么需要 capture generation counter
-------------------------------------

接收端任何"重启摄像头"事件（settings 变更 / 配置 reload / 操作员按
"重传键"）都让"曾经启过的接收回调"立即失效，避免新旧两个回调互相覆盖
造成接收端 peel 状态错乱。TS 实现用模块级 ``captureGeneration`` 整数，
每次 ``startCapture`` 自增 1；回调内每帧用 ``captureGeneration`` 校验。

iOS 摄像头约束
--------------

TS 实测发现 Safari iOS 上 ``MediaTrackConstraints.frameRate: { exact:
60 }`` 在部分机型会被拒（NotSupportedError），需回退到 ``{ ideal: 60 }``
再不行回退到 ``{ max: 60 }``。本任务用 cv2 不暴露该 fallback 链，但
``get_settings()`` 仍把实际生效的 fps 回读出来供 CLI 展示 / 写入
``logs/receiver-<ts>.log``。

Python 调度器（本文件）做了三层抽象：

- :class:`Frame` —— 不可变 record，记录 ``bytes`` (PNG 编码) 与捕获时的
  ``generation``；调用方持 :class:`Frame` 通过 :meth:`Camera.is_current`
  校验捕获是否仍属当前 generation
- :class:`Camera` —— ``cv2.VideoCapture`` 包装；线程安全 (Lock 保护
  generation / stopped)；capture 期间不持锁以免阻塞其他回调
- :class:`FakeCamera` —— 同接口；输入 ``frames_dir``，按 ``*.png`` 字典
  序重放；``bump_generation()`` 重置索引让伪摄像头也能模拟"重启接收"
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from threading import Lock
from typing import Optional, Union


@dataclass(frozen=True)
class Frame:
    """一帧摄像头捕获的不可变记录。

    字段：
        bytes: PNG 编码字节流（Camera 模式） / PNG 文件原始字节
            （FakeCamera 模式）；接收端解码后由 T19 pipeline 走
            pyzbar → parseFrame
        generation: 捕获时的 generation；调用方在处理前用
            :meth:`Camera.is_current` 校验
        index: 第几张（FakeCamera 模式 0-indexed；Camera 模式
            为 cv2.VideoCapture.get(CAP_PROP_POS_FRAMES)；停滞 / 不可
            用时为 -1）
    """

    bytes: bytes
    generation: int
    index: int = -1


# ---------------------------------------------------------------------------
# 通用 generation counter 调度器（FakeCamera 与 Camera 共用）
# ---------------------------------------------------------------------------


class _GenerationMixin:
    """generation counter / is_current / bump_generation 抽象。

    由 :class:`Camera` 与 :class:`FakeCamera` 共用；两者只覆写
    :meth:`_read_locked` 即可。``_stopped`` / ``_generation`` / ``_lock``
    必须由子类在 ``__init__`` 初始化。
    """

    _generation: int
    _stopped: bool
    _lock: Lock

    def bump_generation(self) -> int:
        """启动新一轮接收循环；返回 ≥1 的 generation 编号。

        任何旧 generation 上的 :meth:`is_current` 立即返回 ``False``；
        已发出的 :class:`Frame` 即使 :meth:`read_frame` 已返回，也因
        generation 不匹配而被消费侧丢弃。
        """
        with self._lock:
            self._generation += 1
            return self._generation

    @property
    def current_generation(self) -> int:
        with self._lock:
            return self._generation

    def is_current(self, gen: int) -> bool:
        """``gen`` 是否仍是当前活动 generation；stopped 后永远 False。"""
        with self._lock:
            return gen == self._generation and not self._stopped

    def stop(self) -> None:
        """终止接收；之后任何 :meth:`read_frame` 返回 ``None``。"""
        with self._lock:
            self._stopped = True

    @property
    def stopped(self) -> bool:
        with self._lock:
            return self._stopped


# ---------------------------------------------------------------------------
# 伪摄像头：从 PNG 序列合成
# ---------------------------------------------------------------------------


class FakeCamera(_GenerationMixin):
    """从本地 PNG 序列合成伪摄像头（无 cv2 硬件依赖）。

    用法：

        cam = FakeCamera(Path("/path/to/frames"))
        gen = cam.bump_generation()
        while True:
            frame = cam.read_frame()
            if frame is None:
                break
            if not cam.is_current(frame.generation):
                continue
            ...  # 处理 frame.bytes

    行为：

    - 按字典序遍历 ``frames_dir/*.png``
    - 每次 :meth:`bump_generation` 重置索引到 0；新 generation 可重新
      消费同一序列（模拟"重传"）
    - 全部帧消费完毕后 :meth:`read_frame` 返回 ``None``
    - :meth:`stop` 后 :meth:`read_frame` 返回 ``None``
    """

    def __init__(self, frames_dir: Union[str, Path]) -> None:
        self._dir = Path(frames_dir)
        if not self._dir.is_dir():
            raise FileNotFoundError(f"PNG 目录不存在：{self._dir}")
        self._paths = sorted(self._dir.glob("*.png"))
        if not self._paths:
            raise ValueError(
                f"PNG 目录无 .png 文件：{self._dir}"
            )
        self._generation = 0
        self._stopped = False
        self._lock = Lock()
        self._idx = 0

    @property
    def total_frames(self) -> int:
        return len(self._paths)

    @property
    def consumed(self) -> int:
        with self._lock:
            return self._idx

    def read_frame(self) -> Optional[Frame]:
        """取下一帧；耗尽 / stopped 返回 ``None``。"""
        with self._lock:
            if self._stopped:
                return None
            if self._idx >= len(self._paths):
                return None
            path = self._paths[self._idx]
            idx = self._idx
            gen = self._generation
            self._idx += 1
        # 读盘 IO 在锁外
        try:
            data = path.read_bytes()
        except OSError:
            return None
        return Frame(bytes=data, generation=gen, index=idx)

    def bump_generation(self) -> int:
        """启动新一轮接收；generation 自增 + 索引归零（伪摄像头能重放）。"""
        with self._lock:
            self._generation += 1
            self._idx = 0
            return self._generation

    def get_settings(self) -> dict:
        """伪摄像头元数据（无 fps / 分辨率；便于 CLI / 日志输出）。"""
        return {
            "source": "fake",
            "frames_dir": str(self._dir),
            "total_frames": len(self._paths),
            "width": None,
            "height": None,
            "fps": None,
        }


# ---------------------------------------------------------------------------
# 实摄像头：cv2.VideoCapture 包装
# ---------------------------------------------------------------------------


class Camera(_GenerationMixin):
    """``cv2.VideoCapture`` 包装，附 capture generation counter。

    用法：

        cam = Camera(camera_id=0)
        if not cam.available:
            raise RuntimeError("无可用摄像头")
        gen = cam.bump_generation()
        while cam.is_current(gen):
            frame = cam.read_frame()
            if frame is None:
                break
            ...  # 处理 frame.bytes

    行为：

    - ``__init__`` 立即打开 cv2.VideoCapture；无硬件时 ``available``
      为 False，:meth:`read_frame` 始终返回 ``None``（不抛错）
    - :meth:`read_frame` 捕获后做 ``cv2.imencode('.png', bgr)`` 转 PNG
      字节流，便于 T19 pipeline 直接喂 pyzbar
    - :meth:`get_settings` 用 ``cv2.CAP_PROP_*`` 回读 width / height /
      fps；TS iOS ``frameRate exact: 60`` 回退 ``ideal: 60`` / ``max: 60``
      的语义此处用 cv2 不直接暴露，但回读实际 fps 仍能告警"操作员设了
      60fps 但设备只给 24fps"
    - :meth:`stop` 释放 cv2.VideoCapture
    """

    def __init__(self, camera_id: int = 0) -> None:
        try:
            import cv2  # type: ignore
        except ImportError as exc:  # pragma: no cover - opencv 必装
            raise RuntimeError(
                "缺少 opencv-python 依赖；请安装 requirements.txt"
            ) from exc
        self._cv2 = cv2
        self._cap = cv2.VideoCapture(camera_id)
        self._available = bool(self._cap.isOpened())
        self._generation = 0
        self._stopped = False
        self._lock = Lock()
        self._camera_id = camera_id

    @property
    def available(self) -> bool:
        """摄像头是否真实可用（cv2.VideoCapture.isOpened）。"""
        return self._available

    def read_frame(self) -> Optional[Frame]:
        """读一帧；返回 ``Frame(bytes=png, generation, index)`` 或 None。

        - cv2 不可用 / stopped / capture 失败 → 返回 ``None``
        - 成功 → Frame.bytes 是 PNG 编码字节流
        """
        with self._lock:
            if self._stopped:
                return None
            gen = self._generation
        if not self._available:
            return None
        ok, bgr = self._cap.read()
        if not ok:
            return None
        index = int(self._cap.get(self._cv2.CAP_PROP_POS_FRAMES))
        ok, png_buf = self._cv2.imencode(".png", bgr)
        if not ok:
            return None
        return Frame(bytes=png_buf.tobytes(), generation=gen, index=index)

    def stop(self) -> None:
        with self._lock:
            self._stopped = True
        try:
            self._cap.release()
        except Exception:  # pragma: no cover - cv2 release 偶发
            pass

    def get_settings(self) -> dict:
        """回读实际摄像头参数（cv2.CAP_PROP_*）。"""
        if not self._available:
            return {
                "source": "opencv",
                "available": False,
                "camera_id": self._camera_id,
                "width": None,
                "height": None,
                "fps": None,
            }
        cv2 = self._cv2
        return {
            "source": "opencv",
            "available": True,
            "camera_id": self._camera_id,
            "width": int(self._cap.get(cv2.CAP_PROP_FRAME_WIDTH)),
            "height": int(self._cap.get(cv2.CAP_PROP_FRAME_HEIGHT)),
            "fps": self._cap.get(cv2.CAP_PROP_FPS),
        }