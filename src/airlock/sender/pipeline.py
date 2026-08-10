"""发送端主流程 —— schema 校验 → 喷泉编码 → 打包 → QR 渲染 / 帧导出。

源码参考：``github_ref/decimen-optical-transfer/send/main.ts`` （lines 56–165）

参考实现的 ``startStream()`` 是一段浏览器流程：
``loadPayload → new LTEncoder → makeFrame()（encode + packFrame + QR）
→ pump()（预生产 LOOKAHEAD 帧）→ tick()（requestAnimationFrame 按
interval 出帧）``。本文件把它拆成三层，并在**最前面插入医院产品独有的
schema 校验层**——这是融合后产品与参考 demo 的分界：参考实现搬的是"任意
文件"，本产品搬的是"已确认设备类别、字段齐全、条数自洽的设备导出"，
校验不过就根本不该点亮屏幕。

::

    设备导出文件
        │  validate_metadata_header + parse_<device_class>   ← 医院产品新增
        ▼
    payload bytes ── LTEncoder.encode(seq) ── pack_frame ──▶ 帧字节
        │                                                      │
        │  SenderScheduler（generation counter + LOOKAHEAD）    │
        ▼                                                      ▼
    --no-gui: JSONL / PNG 序列                    GUI: 全屏 QR 动画

三个入口：

- :func:`run_sender`：统一主流程；``gui=False`` 走离线帧导出，
  ``gui=True`` 走 tkinter 全屏渲染，GUI 不可用时抛
  :class:`SenderError`（exit_code=5）由 CLI 转成友好提示。
- :func:`write_frames_jsonl`：帧列表 → JSONL（接收端重放 / demo.sh 用）。
- :func:`render_frames_to_dir`：帧列表 → PNG 序列（合成摄像头 / 截图用）。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Sequence

from airlock.fountain.encoder import LTEncoder
from airlock.protocol import FrameHeader, fnv1a, pack_frame
from airlock.schema.framing import pack_payload
from airlock.schema.pii import strip_pii as _strip_pii_func
from airlock.capacity import check_sender_size
from airlock.errors import CapacityExceededError
from airlock.sender.renderer import (
    DEFAULT_DISPLAY_PX,
    DEFAULT_ECC,
    FullscreenQrWindow,
    GuiUnavailableError,
    QRRenderer,
    QrCapacityError,
    assert_refresh_safe,
    frame_interval_ms,
    gui_available,
)
from airlock.sender.scheduler import LOOKAHEAD, SenderScheduler, StaleGeneration

# 退出码约定（与 airlock.sender.cli.send_file 的返回值一致）
EXIT_OK = 0
EXIT_FILE_ERROR = 2
EXIT_SCHEMA_ERROR = 3
EXIT_NO_FRAMES = 4
EXIT_GUI_UNAVAILABLE = 5


class SenderError(RuntimeError):
    """发送流程中可预期的失败；``exit_code`` 直接作为 CLI 退出码。

    字段：
        exit_code: 2=文件不可读 3=schema 不合格 4=无帧产出 5=GUI 不可用
    """

    def __init__(self, message: str, exit_code: int):
        self.exit_code = exit_code
        super().__init__(message)


# ---------------------------------------------------------------------------
# 帧生产者（endless stream）
# ---------------------------------------------------------------------------


@dataclass
class FrameProducer:
    """按 seq 递增无限产出打包好的帧字节。

    参考实现的 ``makeFrame()``（TS lines 101–131）同样是无限的：喷泉码没有
    "发完"的概念，发送端一直转，接收端收够 K×1.18 帧左右就自己停。本类把
    ``nextSeq++`` 那一行显式化为 :attr:`next_seq`，便于测试断言帧序连续。

    字段：
        payload: 已通过 schema 校验的原始字节
        block_len: 每帧负载字节数
        session_id: 会话 ID（1..0xFFFF）
    """

    payload: bytes
    block_len: int
    session_id: int
    next_seq: int = 0
    _encoder: LTEncoder = field(init=False, repr=False)
    _payload_fnv: int = field(init=False, repr=False)

    def __post_init__(self) -> None:
        if self.block_len <= 0:
            raise ValueError("block_len 必须 > 0")
        if not (1 <= self.session_id <= 0xFFFF):
            raise ValueError(f"session_id 必须在 1..0xFFFF；got {self.session_id}")
        if not self.payload:
            raise ValueError("payload 不能为空")
        self._encoder = LTEncoder(
            self.payload, block_len=self.block_len, session_id=self.session_id
        )
        self._payload_fnv = fnv1a(self.payload)

    @property
    def k(self) -> int:
        """源块数（接收端进度条的分母基准）。"""
        return self._encoder.k

    @property
    def payload_fnv(self) -> int:
        return self._payload_fnv

    def frame_at(self, seq: int) -> bytes:
        """产出第 ``seq`` 帧（确定性：同 session_id + seq 永远同字节）。"""
        block = self._encoder.encode(seq)
        header = FrameHeader(
            sessionId=self.session_id,
            seq=seq,
            k=self._encoder.k,
            blockLen=self.block_len,
            totalLen=len(self.payload),
            payloadFnv=self._payload_fnv,
        )
        return pack_frame(header, block)

    def next_frame(self) -> bytes:
        """产出下一帧并把 seq 前进 1（等价 TS ``nextSeq++``）。"""
        frame = self.frame_at(self.next_seq)
        self.next_seq += 1
        return frame


# ---------------------------------------------------------------------------
# 结果
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SenderResult:
    """一次发送会话的结果摘要（CLI 打印 / 测试断言 / demo.sh 解析）。"""

    session_id: int
    k: int
    block_len: int
    total_len: int
    payload_fnv: int
    device_class: str
    record_count: int
    frame_count: int
    rendered_frames: int
    gui: bool
    output_path: Optional[str] = None
    png_dir: Optional[str] = None
    qr_version: Optional[int] = None
    specs_line: Optional[str] = None
    #: 离线模式下产出的 FrameRecord 元组（GUI 模式为空，帧是无限流）
    frames: tuple = ()

    def summary(self) -> str:
        where = self.output_path or ("GUI 全屏" if self.gui else "stdout")
        return (
            f"session={self.session_id:#06x} device_class={self.device_class} "
            f"record_count={self.record_count} K={self.k} "
            f"frames={self.frame_count} → {where}"
        )


# ---------------------------------------------------------------------------
# 输入准备
# ---------------------------------------------------------------------------


def prepare_payload(file_path: str, *, strip_pii: bool = False) -> tuple[bytes, dict]:
    """读文件 + schema 校验，返回 ``(payload_bytes, parsed_dict)``。

    ``payload_bytes`` 是**已嵌入 framing 头**的字节流（T29）：
    接收端在 peel 完成后用 :func:`airlock.schema.framing.parse_payload`
    自动按 ``device_class`` 分派到对应解析器；fountain encode 层
    不感知 framing 头，把它当作不透明字节流。

    校验不过就抛 :class:`SenderError`(3)：**光闸不为不合格数据点屏**。
    这是融合后产品相对参考 demo 新增的第一道闸门。

    :param strip_pii: 若为 True，**在 schema 校验之后、framing 之前**
        对原始 JSON 做 PII 剥离（基于 :data:`airlock.schema.pii.PII_FIELDS`
        白名单），并用剥离后的字节流生成 framing 头 + fountain encode。
        这保证 QR 流空中不会携带姓名 / 身份证等敏感字段。
        默认 False，保留原始字节流；audit exporter 兜底二次过滤。

    :raises SenderError: 2=文件不存在/不可读；3=schema 不合格；
        strip_pii=True 且重解析 / 重校验失败时也抛 EXIT_SCHEMA_ERROR。
    """
    from airlock.sender.cli import _parse_by_device_class  # 延迟导入避免环形

    path = Path(file_path)
    if not path.exists():
        raise SenderError(f"文件不存在：{path}", EXIT_FILE_ERROR)
    try:
        file_bytes = path.read_bytes()
    except OSError as exc:
        raise SenderError(f"读取失败：{exc}", EXIT_FILE_ERROR) from exc
    try:
        parsed = _parse_by_device_class(file_bytes)
    except Exception as exc:  # SchemaFieldError / JSONDecodeError 等
        raise SenderError(f"schema 校验失败：{exc}", EXIT_SCHEMA_ERROR) from exc

    # T31: 容量闸门 —— schema 校验通过后再判字节数上限。
    # 必须发生在 framing 之前；strip_pii 只能缩小 payload，永不放大。
    try:
        check_sender_size(file_bytes)
    except CapacityExceededError as exc:
        raise SenderError(
            f"文件超过 {exc.limit} 字节上限（实际 {exc.size}）；"
            "请拆分文件或减小采样窗口",
            EXIT_FILE_ERROR,
        ) from exc

    # T30：PII 源头剥离。
    # 必须发生在 framing 之前，否则 framing 头会包住未剥离的 PII 字段，
    # fountain encode 仍会接触敏感数据。
    if strip_pii:
        try:
            source_obj = json.loads(file_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise SenderError(
                f"strip_pii 重解析失败：{exc}",
                EXIT_SCHEMA_ERROR,
            ) from exc
        stripped_obj = _strip_pii_func(source_obj)
        # ensure_ascii=False 保留中文字符可读；接收端 UTF-8 解码无误。
        file_bytes = json.dumps(stripped_obj, ensure_ascii=False).encode("utf-8")
        # 剥离后必须再过一次 schema 校验：理论上 PII 字段不在 schema 闭集内
        # 所以不影响；但若发送端误把 device_id 命名为 phone 之类，仍然要
        # 在源头拒收，不能等接收端发现。
        try:
            parsed = _parse_by_device_class(file_bytes)
        except Exception as exc:
            raise SenderError(
                f"strip_pii 后 schema 校验失败：{exc}",
                EXIT_SCHEMA_ERROR,
            ) from exc

    # T29：嵌入 8 字节 framing 头（device_class + reserved + record_count + content_fnv）
    # 让接收端 peel 完成后按 device_class 自动分派解析器。
    metadata = parsed["metadata"]
    framed_bytes = pack_payload(
        device_class=metadata.device_class,
        record_count=metadata.record_count,
        raw_bytes=file_bytes,
    )
    return framed_bytes, parsed


# ---------------------------------------------------------------------------
# 离线输出
# ---------------------------------------------------------------------------


def write_frames_jsonl(frames: Sequence, path) -> int:
    """把 ``FrameRecord`` 列表写成 JSONL 文件，返回行数。"""
    out = Path(path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with out.open("w", encoding="utf-8") as fp:
        for fr in frames:
            fp.write(fr.to_jsonl())
            fp.write("\n")
    return len(frames)


def render_frames_to_dir(
    frames: Sequence[bytes],
    out_dir,
    *,
    renderer: Optional[QRRenderer] = None,
    prefix: str = "frame",
    scale: Optional[int] = None,
) -> List[Path]:
    """把帧字节渲染成 PNG 序列（接收端合成摄像头 / 截图脚本的输入）。"""
    r = renderer or QRRenderer()
    return r.save_png_sequence(frames, out_dir, prefix=prefix, scale=scale)


# ---------------------------------------------------------------------------
# GUI 主循环
# ---------------------------------------------------------------------------


def run_gui_loop(
    producer: FrameProducer,
    *,
    tx_fps: int,
    renderer: Optional[QRRenderer] = None,
    window: Optional[FullscreenQrWindow] = None,
    max_frames: Optional[int] = None,
    scheduler: Optional[SenderScheduler] = None,
    on_specs: Optional[Callable[[str], None]] = None,
) -> int:
    """tkinter 全屏渲染主循环，返回实际渲染帧数。

    与参考实现 ``pump()`` / ``tick()``（TS lines 133–164）的对应关系：

    - ``pump()`` → :func:`_pump`：把队列填到 ``LOOKAHEAD=3`` 帧，
      用 ``after(0, ...)`` 让出主线程（TS 用 ``setTimeout(pump, 0)``）。
    - ``tick()`` → :func:`_tick`：每 ``1000/txFps`` 毫秒消费一帧；
      队列空就等下一拍，绝不"补发"堆积的帧（TS 的
      ``if (now - nextAt > 3 * interval) nextAt = now + interval``
      在 tkinter 的 ``after`` 语义下等价为固定间隔重排）。
    - ``generation``（TS line 31）→ :class:`SenderScheduler` 的
      generation counter：每次进入本函数 bump 一次，旧循环下一拍自检
      到 :class:`StaleGeneration` 后自杀，不会两个循环抢同一块画布。

    :raises SenderError: GUI 不可用（exit_code=5）
    """
    assert_refresh_safe(tx_fps)
    r = renderer or QRRenderer()
    if window is None:
        if not gui_available():
            raise SenderError(
                "GUI 渲染不可用（当前 Python 缺少 _tkinter / PIL.ImageTk）；"
                "请改用 --no-gui 离线帧模式",
                EXIT_GUI_UNAVAILABLE,
            )
        try:
            window = FullscreenQrWindow(r)
        except GuiUnavailableError as exc:
            raise SenderError(str(exc), EXIT_GUI_UNAVAILABLE) from exc

    sched = scheduler or SenderScheduler(lookahead=LOOKAHEAD)
    gen = sched.bump_generation()
    interval_ms = max(1, int(round(frame_interval_ms(tx_fps))))
    rendered = 0

    # 先用第 0 帧锁定 QR 版本：容量不够就在点屏之前失败，而不是让操作员
    # 对着一块黑屏等；同时拿到 specs 行（等价 TS 首帧后写 specs.textContent）。
    try:
        r.make_matrix(producer.frame_at(producer.next_seq))
    except QrCapacityError as exc:
        window.close()
        raise SenderError(str(exc), EXIT_NO_FRAMES) from exc
    if on_specs is not None and r.spec is not None:
        on_specs(r.spec.specs_line(tx_fps, len(producer.payload), producer.k))

    def _pump() -> None:
        if not sched.is_current(gen) or window.closed:
            return
        try:
            while not sched.queue_full():
                sched.push_to_queue(producer.next_frame())
        except QrCapacityError:
            window.close()
            return
        window.after(0, _pump)

    def _tick() -> None:
        nonlocal rendered
        if window.closed:
            return
        try:
            frame = sched.next_frame(gen)
        except StaleGeneration:
            window.close()  # 被新一轮发送顶替 → 旧循环自杀
            return
        if frame is not None:
            try:
                window.show_frame(frame)
            except QrCapacityError as exc:
                window.close()
                raise SenderError(str(exc), EXIT_NO_FRAMES) from exc
            rendered += 1
        if max_frames is not None and rendered >= max_frames:
            window.close()
            return
        window.after(interval_ms, _tick)

    window.after(0, _pump)
    window.after(interval_ms, _tick)
    window.mainloop()
    return rendered


# ---------------------------------------------------------------------------
# 主入口
# ---------------------------------------------------------------------------


def run_sender(
    file_path: str,
    *,
    tx_fps: int,
    block_bytes: int,
    strip_pii: bool = False,
    session_id: Optional[int] = None,
    gui: bool = False,
    output: Optional[str] = None,
    png_dir: Optional[str] = None,
    max_frames: Optional[int] = None,
    ecc: str = DEFAULT_ECC,
    display_px: int = DEFAULT_DISPLAY_PX,
    echo: Optional[Callable[[str], None]] = None,
) -> SenderResult:
    """发送端统一主流程。

    离线（``gui=False``）：schema 校验 → 帧列表 → 写 JSONL（``output``
    为 None 时由调用方自行输出）+ 可选 PNG 序列。
    在线（``gui=True``）：schema 校验 → 无限帧生产 → 全屏 QR 动画。

    :raises SenderError: 见 :class:`SenderError`
    """
    from airlock.sender.cli import encode_file_to_frames, _new_session_id

    assert_refresh_safe(tx_fps)
    file_bytes, parsed = prepare_payload(file_path, strip_pii=strip_pii)
    metadata = parsed["metadata"]
    sid = session_id if session_id is not None else _new_session_id()
    say = echo or (lambda _msg: None)

    if gui:
        renderer = QRRenderer(ecc=ecc, display_px=display_px)
        producer = FrameProducer(file_bytes, block_len=block_bytes, session_id=sid)
        rendered = run_gui_loop(
            producer,
            tx_fps=tx_fps,
            renderer=renderer,
            max_frames=max_frames,
            on_specs=say,
        )
        return SenderResult(
            session_id=sid,
            k=producer.k,
            block_len=block_bytes,
            total_len=len(file_bytes),
            payload_fnv=producer.payload_fnv,
            device_class=metadata.device_class,
            record_count=metadata.record_count,
            frame_count=producer.next_seq,
            rendered_frames=rendered,
            gui=True,
            qr_version=renderer.version,
            specs_line=(
                renderer.spec.specs_line(tx_fps, len(file_bytes), producer.k)
                if renderer.spec
                else None
            ),
        )

    frames = encode_file_to_frames(
        file_bytes,
        block_bytes=block_bytes,
        session_id=sid,
        max_frames=max_frames,
    )
    if not frames:
        raise SenderError("fountain encode 未产出任何帧（payload 为空？）", EXIT_NO_FRAMES)

    if output is not None:
        write_frames_jsonl(frames, output)
        say(f"已生成 {len(frames)} 帧 → {output}（tx_fps={tx_fps}）")

    qr_version = None
    specs_line = None
    if png_dir is not None:
        renderer = QRRenderer(ecc=ecc, display_px=display_px)
        paths = render_frames_to_dir(
            [bytes.fromhex(fr.frame_hex) for fr in frames],
            png_dir,
            renderer=renderer,
        )
        qr_version = renderer.version
        if renderer.spec is not None:
            specs_line = renderer.spec.specs_line(
                tx_fps, len(file_bytes), frames[0].k
            )
        say(f"已渲染 {len(paths)} 张 QR PNG → {png_dir}")

    return SenderResult(
        session_id=sid,
        k=frames[0].k,
        block_len=block_bytes,
        total_len=len(file_bytes),
        payload_fnv=frames[0].payload_fnv,
        device_class=metadata.device_class,
        record_count=metadata.record_count,
        frame_count=len(frames),
        rendered_frames=0,
        gui=False,
        output_path=output,
        png_dir=png_dir,
        qr_version=qr_version,
        specs_line=specs_line,
        frames=tuple(frames),
    )


__all__ = [
    "EXIT_FILE_ERROR",
    "EXIT_GUI_UNAVAILABLE",
    "EXIT_NO_FRAMES",
    "EXIT_OK",
    "EXIT_SCHEMA_ERROR",
    "FrameProducer",
    "SenderError",
    "SenderResult",
    "prepare_payload",
    "render_frames_to_dir",
    "run_gui_loop",
    "run_sender",
    "write_frames_jsonl",
]
