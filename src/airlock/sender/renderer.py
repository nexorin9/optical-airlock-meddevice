"""发送端 QR 渲染器 —— 帧字节 → QR 位图 → 全屏画面。

源码参考：``github_ref/decimen-optical-transfer/send/main.ts`` （lines 19–164）

从参考实现搬过来的三条"现场经验"（原注释 lines 3–13），本文件逐条落到
Python 桌面端：

1. **帧负载决定 QR 版本**：1465 字节 ≈ V27，是任意显示器都能被拍清的
   中间值；2953 字节（V40）是上限，只在手机贴屏近距离可用。因此本渲染器
   **不做自适应缩版**：第一帧确定的 version 之后被 *锁定*
   （TS ``let version: number | undefined; // locked after the first frame``），
   后续帧若超容量直接抛 :class:`QrCapacityError`，而不是悄悄换一个更大的
   版本——版本一变，接收端画面里的模块尺寸就变了，正在对焦的摄像头会
   整段丢帧。
2. **掩码固定**：任何"已声明"的掩码对解码器都合法，钉死一个掩码可以跳过
   规范里的 8 路掩码评估，生成速度约 4 倍（TS ``maskPattern: 4``）。
3. **每帧至少显示 2 个刷新周期**：否则相机会拍到画面切换的中间态。
   60 Hz 屏上 24 fps 是舒适值；本文件把
   :data:`MAX_SAFE_TX_FPS` = 30 作为告警阈值，
   :func:`assert_refresh_safe` 供 pipeline 在启动时自检。
4. **纠错等级默认 L**：喷泉码层已经处理"擦除"，一帧要么整帧解出、要么整帧
   丢弃，把 ECC 预算让给负载更划算（TS 注释 lines 12–13）。

QR 编码器选型说明：本项目用 **segno**（而非参考实现依赖的纯 JS
``qrcode-generator``）生成矩阵。原因：segno 的 byte 模式在帧字节含整段
0x00 时仍能稳定编码（典型场景是 1.2 KB payload + 245 字节 0x00 填充
触发整 RS block 全零）；``qrcode`` 库会在 ``util.glog(0)`` 上抛
``ValueError("glog(0)")``，且 1.0.x 起不再维护。两者都生成符合
ISO/IEC 18004 的位图，segno 还支持 ``boost_error=False`` 精确钉死 ECC
等级、``mask=4`` 钉死掩码——与 TS 行为字节级一致。

与参考实现的差异（浏览器 → 桌面）：

- 浏览器 ``QRCode.create() + ImageData + canvas.drawImage`` 换成
  segno 生成矩阵 + Pillow 放大（``Image.NEAREST``，等价于 TS 的
  ``ctx.imageSmoothingEnabled = false``）。
- 浏览器 ``requestAnimationFrame`` 换成 tkinter ``after()``；GUI 不可用的
  环境（CI / 无 ``_tkinter`` 的 Python）抛 :class:`GuiUnavailableError`，
  由 :mod:`airlock.sender.pipeline` 转为 ``--no-gui`` 路径。
- 新增 :meth:`QRRenderer.save_png`：把帧渲染成 PNG 序列，既给
  ``docs/screenshots/`` 用，也给接收端合成摄像头（FakeCamera）当输入源。
"""

from __future__ import annotations

import io
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional, Sequence

import segno
from PIL import Image

# ---------------------------------------------------------------------------
# 常量（与 send/main.ts 字面对齐）
# ---------------------------------------------------------------------------

#: 静区模块数（TS ``const MARGIN = 4``）。低于 4 会让解码器难以定位。
DEFAULT_MARGIN = 4

#: 钉死的掩码编号（TS ``maskPattern: 4``）——跳过 8 路掩码评估。
DEFAULT_MASK_PATTERN = 4

#: 默认纠错等级（TS ``cfg-ecc`` 默认 "L"）。
DEFAULT_ECC = "L"

#: 默认画面边长（像素）；GUI 模式下会再按屏幕尺寸取 min。
DEFAULT_DISPLAY_PX = 900

#: 假定显示器刷新率（TS 注释 "24 fps on a 60 Hz screen is comfortable"）。
DISPLAY_REFRESH_HZ = 60

#: 每帧至少占用的刷新周期数（TS 注释 "≥2 refresh cycles"）。
MIN_REFRESH_CYCLES_PER_FRAME = 2

#: 超过该发送帧率时，相机会拍到画面切换的中间态。
MAX_SAFE_TX_FPS = DISPLAY_REFRESH_HZ // MIN_REFRESH_CYCLES_PER_FRAME  # 30

_ECC_MAP = {
    "L": "L",
    "M": "M",
    "Q": "Q",
    "H": "H",
}


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------


class GuiUnavailableError(RuntimeError):
    """当前 Python 无 ``_tkinter``（headless / CI / 无 Tk 的解释器）。

    调用方应转走 ``--no-gui`` 离线帧路径，而不是让发送流程崩掉。
    """


class QrCapacityError(ValueError):
    """帧字节数超过"已锁定版本 + 当前 ECC"的 QR 容量。

    与参考实现 ``specs.textContent = '✗ ...'``（TS lines 137–141）等价：
    典型触发场景是 ``--block-bytes`` 调得过大，或首帧后中途改了 ECC。

    字段：
        frame_len: 本帧字节数
        version: 已锁定的 QR 版本（None 表示首帧即超 V40 容量）
        ecc: 纠错等级
    """

    def __init__(self, frame_len: int, version: Optional[int], ecc: str):
        self.frame_len = frame_len
        self.version = version
        self.ecc = ecc
        ver = f"V{version}" if version is not None else "V40（上限）"
        super().__init__(
            f"帧 {frame_len} 字节超出 {ver} / ECC {ecc} 的 QR 容量；"
            f"请调小 --block-bytes 或降低纠错等级"
        )


# ---------------------------------------------------------------------------
# 环境探测
# ---------------------------------------------------------------------------


def gui_available() -> bool:
    """当前解释器能否创建 Tk 窗口（只做 import 探测，不建窗口）。"""
    try:
        import tkinter  # noqa: F401
        from PIL import ImageTk  # noqa: F401
    except Exception:
        return False
    return True


def assert_refresh_safe(tx_fps: int) -> None:
    """帧率是否满足"每帧 ≥2 个刷新周期"；不满足抛 :class:`ValueError`。

    参考实现把这条经验写在注释里（TS lines 10–11），本项目提升为可执行
    自检：发送端一旦超过 30 fps，接收端拍到的就大概率是两帧的叠影。
    """
    if tx_fps <= 0:
        raise ValueError(f"tx_fps 必须 > 0；got {tx_fps}")
    if tx_fps > MAX_SAFE_TX_FPS:
        raise ValueError(
            f"tx_fps={tx_fps} 超过安全上限 {MAX_SAFE_TX_FPS}"
            f"（{DISPLAY_REFRESH_HZ} Hz 屏每帧需 ≥"
            f"{MIN_REFRESH_CYCLES_PER_FRAME} 个刷新周期）；"
            "相机会拍到画面切换的中间态"
        )


def frame_interval_ms(tx_fps: int) -> float:
    """每帧应停留的毫秒数（TS ``const interval = 1000 / txFps``）。"""
    assert_refresh_safe(tx_fps)
    return 1000.0 / tx_fps


# ---------------------------------------------------------------------------
# QR 规格
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QrSpec:
    """首帧锁定后的 QR 画面规格（等价 TS ``specs.textContent`` 的内容）。

    字段：
        version: QR 版本（1..40）
        modules: 码本身的模块边长（不含静区）
        margin: 静区模块数
        ecc: 纠错等级字母
        mask_pattern: 钉死的掩码编号
        scale: 每个模块放大的像素数
        canvas_px: 最终画面边长像素 = (modules + 2*margin) * scale
        frame_bytes: 单帧字节数
    """

    version: int
    modules: int
    margin: int
    ecc: str
    mask_pattern: int
    scale: int
    canvas_px: int
    frame_bytes: int

    @property
    def total_modules(self) -> int:
        """含静区的模块边长。"""
        return self.modules + 2 * self.margin

    def specs_line(self, tx_fps: int, payload_len: int, k: int) -> str:
        """与 TS ``specs.textContent``（lines 113–115）同构的一行摘要。"""
        return (
            f"{tx_fps} FPS · {self.frame_bytes} bytes/frame · V{self.version} "
            f"· ECC {self.ecc} · mask {self.mask_pattern} · "
            f"{round(payload_len / 1024)} KB payload · K={k} · "
            f"{self.canvas_px}px"
        )


# ---------------------------------------------------------------------------
# 渲染器
# ---------------------------------------------------------------------------


class QRRenderer:
    """帧字节 → QR 模块矩阵 → Pillow 位图（可选 → tkinter PhotoImage）。

    版本锁定语义：首次 :meth:`make_matrix` 用 ``fit=True`` 让 qrcode 库挑
    最小可行版本并记住它；之后所有帧强制用同一版本（``fit=False``），
    超容量抛 :class:`QrCapacityError`。这保证整条 QR 流里模块尺寸恒定，
    接收端不必在会话中途重新对焦。

    用法::

        r = QRRenderer(ecc="L", display_px=900)
        img = r.render_image(frame_bytes)     # PIL.Image，任何环境可用
        r.save_png(frame_bytes, "docs/screenshots/frame-000.png")
        photo = r.render_photoimage(frame_bytes)   # 需要 tkinter
    """

    def __init__(
        self,
        *,
        ecc: str = DEFAULT_ECC,
        margin: int = DEFAULT_MARGIN,
        mask_pattern: int = DEFAULT_MASK_PATTERN,
        display_px: int = DEFAULT_DISPLAY_PX,
    ) -> None:
        ecc = ecc.upper()
        if ecc not in _ECC_MAP:
            raise ValueError(f"ecc 必须是 L/M/Q/H 之一；got {ecc!r}")
        if margin < 1:
            raise ValueError(f"margin 必须 ≥ 1（静区）；got {margin}")
        if not (0 <= mask_pattern <= 7):
            raise ValueError(f"mask_pattern 必须在 0..7；got {mask_pattern}")
        if display_px < 64:
            raise ValueError(f"display_px 必须 ≥ 64；got {display_px}")
        self.ecc = ecc
        self.margin = margin
        self.mask_pattern = mask_pattern
        self.display_px = display_px
        self._version: Optional[int] = None
        self._modules: Optional[int] = None
        self._spec: Optional[QrSpec] = None

    # ---------- 只读属性 ----------

    @property
    def version(self) -> Optional[int]:
        """已锁定的 QR 版本；首帧渲染前为 None。"""
        return self._version

    @property
    def modules(self) -> Optional[int]:
        """码的模块边长（不含静区）；首帧渲染前为 None。"""
        return self._modules

    @property
    def spec(self) -> Optional[QrSpec]:
        """首帧锁定后的画面规格；首帧渲染前为 None。"""
        return self._spec

    # ---------- 矩阵 ----------

    def make_matrix(self, frame_bytes: bytes) -> List[List[bool]]:
        """把一帧字节编成 QR 模块矩阵（True=黑），**不含**静区。

        segno 走 ISO/IEC 18004 的 byte 模式；后续接收端用 zxing-cpp 解码
        时拿到的 ``barcode.bytes`` 正是 :func:`pack_frame` 的输出。
        ``boost_error=False`` 确保我们钉死的 ECC 等级不被库私自抬升。

        :raises QrCapacityError: 帧超出已锁定版本 / V40 上限的容量
        """
        if not frame_bytes:
            raise ValueError("frame_bytes 不能为空")
        try:
            qr = segno.make(
                frame_bytes,
                error=_ECC_MAP[self.ecc],
                mask=self.mask_pattern,
                version=self._version,
                boost_error=False,
            )
        except segno.DataOverflowError as exc:
            raise QrCapacityError(len(frame_bytes), self._version, self.ecc) from exc
        except ValueError as exc:
            # segno 越界 version 抛 ValueError，语义等同 DataOverflowError
            if self._version is None and "version" in str(exc).lower():
                raise QrCapacityError(len(frame_bytes), self._version, self.ecc) from exc
            raise
        matrix = [[bool(cell) for cell in row] for row in qr.matrix]
        if self._version is None:
            self._version = int(qr.version)
            self._modules = len(matrix)
            self._spec = self._build_spec(len(frame_bytes))
        elif len(matrix) != self._modules:
            # 理论上不该发生（版本锁定后模块数恒定）；出现即协议层出错。
            raise QrCapacityError(len(frame_bytes), self._version, self.ecc)
        return matrix

    def _build_spec(self, frame_len: int) -> QrSpec:
        assert self._version is not None and self._modules is not None
        total = self._modules + 2 * self.margin
        scale = max(1, self.display_px // total)
        return QrSpec(
            version=self._version,
            modules=self._modules,
            margin=self.margin,
            ecc=self.ecc,
            mask_pattern=self.mask_pattern,
            scale=scale,
            canvas_px=total * scale,
            frame_bytes=frame_len,
        )

    # ---------- 位图 ----------

    def render_image(self, frame_bytes: bytes, *, scale: Optional[int] = None):
        """渲染一帧为 Pillow 灰度图（白底黑码，含静区）。

        放大用最近邻（等价 TS ``ctx.imageSmoothingEnabled = false``）：
        QR 模块边界一旦被插值糊掉，解码率会明显下降。

        :param scale: 覆盖自动算出的放大倍数（测试里用小倍数省时间）
        :returns: ``PIL.Image.Image``（mode ``"L"``）
        """
        from PIL import Image

        matrix = self.make_matrix(frame_bytes)
        assert self._spec is not None
        eff_scale = scale if scale is not None else self._spec.scale
        if eff_scale < 1:
            raise ValueError(f"scale 必须 ≥ 1；got {eff_scale}")
        total = self._spec.total_modules
        img = Image.new("L", (total, total), color=255)
        px = img.load()
        for y, row in enumerate(matrix):
            oy = y + self.margin
            for x, cell in enumerate(row):
                if cell:
                    px[x + self.margin, oy] = 0
        if eff_scale != 1:
            img = img.resize(
                (total * eff_scale, total * eff_scale), resample=Image.NEAREST
            )
        return img

    def save_png(
        self,
        frame_bytes: bytes,
        path,
        *,
        scale: Optional[int] = None,
    ) -> Path:
        """渲染一帧并存为 PNG（供合成摄像头 / 截图使用）。"""
        out = Path(path)
        out.parent.mkdir(parents=True, exist_ok=True)
        self.render_image(frame_bytes, scale=scale).save(out, format="PNG")
        return out

    def save_png_sequence(
        self,
        frames: Sequence[bytes],
        out_dir,
        *,
        prefix: str = "frame",
        scale: Optional[int] = None,
    ) -> List[Path]:
        """把一串帧渲染成 ``<prefix>-000.png`` 序列，返回路径列表。

        接收端 ``--camera-fake-frames``（T18）与
        ``scripts/capture_screenshots.py``（T27）都消费这个目录。
        """
        directory = Path(out_dir)
        directory.mkdir(parents=True, exist_ok=True)
        paths: List[Path] = []
        for i, frame in enumerate(frames):
            paths.append(
                self.save_png(frame, directory / f"{prefix}-{i:04d}.png", scale=scale)
            )
        return paths

    # ---------- tkinter ----------

    def render_photoimage(self, frame_bytes: bytes, *, master=None):
        """渲染一帧为 tkinter ``PhotoImage``（需要 ``_tkinter`` + Pillow ImageTk）。

        :raises GuiUnavailableError: 当前解释器没有 Tk
        """
        if not gui_available():
            raise GuiUnavailableError(
                "当前 Python 缺少 _tkinter / PIL.ImageTk，无法渲染 GUI；"
                "请改用 --no-gui 离线帧模式"
            )
        from PIL import ImageTk

        return ImageTk.PhotoImage(self.render_image(frame_bytes), master=master)


# ---------------------------------------------------------------------------
# 全屏窗口
# ---------------------------------------------------------------------------


class FullscreenQrWindow:
    """tkinter 全屏 QR 画布 —— 参考实现 ``canvas`` + ``sizeCanvas()`` 的桌面版。

    只负责"把一张位图铺满屏幕"，帧的产生与节奏由
    :mod:`airlock.sender.pipeline` 的调度循环决定（对应 TS 的
    ``pump()`` + ``tick()`` 分工）。

    :raises GuiUnavailableError: 构造时没有 Tk
    """

    def __init__(self, renderer: QRRenderer, *, title: str = "光码回流台 · 发送端"):
        if not gui_available():
            raise GuiUnavailableError(
                "当前 Python 缺少 _tkinter / PIL.ImageTk，无法打开全屏窗口"
            )
        import tkinter as tk

        self.renderer = renderer
        self._tk = tk
        self.root = tk.Tk()
        self.root.title(title)
        try:
            self.root.attributes("-fullscreen", True)
        except Exception:  # pragma: no cover - 某些 WM 不支持
            self.root.geometry(f"{renderer.display_px}x{renderer.display_px}")
        self.root.configure(bg="white")
        self.canvas = tk.Canvas(
            self.root, bg="white", highlightthickness=0, bd=0
        )
        self.canvas.pack(fill="both", expand=True)
        self._image_id = None
        self._photo = None  # 必须持引用，否则 tkinter 会把图回收成空白
        self.root.bind("<Escape>", lambda _e: self.close())
        self.root.bind("q", lambda _e: self.close())
        self._closed = False

    @property
    def closed(self) -> bool:
        return self._closed

    def show_frame(self, frame_bytes: bytes) -> None:
        """把一帧渲染并居中铺到画布上。"""
        if self._closed:
            return
        photo = self.renderer.render_photoimage(frame_bytes, master=self.root)
        self._photo = photo
        w = self.canvas.winfo_width() or self.renderer.display_px
        h = self.canvas.winfo_height() or self.renderer.display_px
        if self._image_id is None:
            self._image_id = self.canvas.create_image(
                w // 2, h // 2, image=photo, anchor="center"
            )
        else:
            self.canvas.coords(self._image_id, w // 2, h // 2)
            self.canvas.itemconfigure(self._image_id, image=photo)

    def after(self, delay_ms: int, callback) -> None:
        if not self._closed:
            self.root.after(delay_ms, callback)

    def mainloop(self) -> None:
        if not self._closed:
            self.root.mainloop()

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.root.destroy()
        except Exception:  # pragma: no cover - 窗口已被 WM 关掉
            pass


__all__ = [
    "DEFAULT_ECC",
    "DEFAULT_MARGIN",
    "DEFAULT_MASK_PATTERN",
    "DEFAULT_DISPLAY_PX",
    "DISPLAY_REFRESH_HZ",
    "MIN_REFRESH_CYCLES_PER_FRAME",
    "MAX_SAFE_TX_FPS",
    "FullscreenQrWindow",
    "GuiUnavailableError",
    "QRRenderer",
    "QrCapacityError",
    "QrSpec",
    "assert_refresh_safe",
    "frame_interval_ms",
    "gui_available",
]
