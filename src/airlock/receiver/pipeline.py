"""光码接收端主流程 —— camera → QR 解码 → LTDecoder peel → 草稿台账写入。

源码参考：github_ref/decimen-optical-transfer/receive/main.ts （lines 80–160）

融合后产品相对参考实现的差异：

1. **新增 schema 闸门**：参考实现是「任意文件 → 喷泉码」，本产品是
   「**已确认设备类别**的导出 → 喷泉码 → 摄像头 → peel → schema 校验 →
   草稿态 records」。FNV 校验通过后,本模块用
   :func:`airlock.schema.base.validate_metadata_header` 拆出 metadata
   (device_id / device_class / export_ts / operator_id / record_count),
   然后写一条 ``state='draft'`` 的 record 入 ledger。
2. **新 sessionId 自动重置 decoder**：摄像头中途切换到新发送端时,
   :attr:`ReceiverPipeline.current_session_id` 与已 peel 的 decoder
   立刻作废,不再向旧 session 累加 frames。
3. **hash 不匹配拒收**而不静默接受：参考 demo 只看帧能否 peel 出来,
   不验内容哈希;本产品在 peel 完成后用
   :func:`airlock.protocol.fnv1a` 重算 ``assembled`` 的 FNV-1a,与
   header.payloadFnv 对齐,任一字节被 QR 失真 / 解码误差污染都会抛
   :class:`HashMismatchError` 并**不**写 records。
4. **进度按"已收帧"而非"已解块"**：LTDecoder 的 peel 是 back-loaded,
   进度条用 :attr:`LTDecoder.frames_new` 而非 :attr:`solved_count`,
   避免操作员盯着屏幕看到"卡在 30% 不动"。
5. **append-only records**:本模块只 INSERT,绝不 UPDATE / DELETE;
   状态机迁移由 :mod:`airlock.ledger.state_machine` 在 confirm workflow
   里完成,与 spec「confirm 前不可改 record」维度一致。

依赖：
- :mod:`airlock.receiver.qr_decode` —— pyzbar / zxingcpp 二选一
- :mod:`airlock.fountain.decoder` —— LTDecoder + assemble
- :mod:`airlock.schema.base` —— validate_metadata_header
- :mod:`airlock.ledger.db` + models —— AirlockDB + insert_record
"""

from __future__ import annotations

import datetime as _dt
import json
import logging
import sqlite3
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, List, Optional, Union

from airlock.capacity import check_frame_header
from airlock.errors import CapacityExceededError
from airlock.fountain.decoder import LTDecoder
from airlock.ledger.db import AirlockDB
from airlock.ledger.models import (
    Record,
    RecordState,
    insert_record,
)
from airlock.protocol import FrameHeader, fnv1a, parse_frame
from airlock.receiver.camera import Camera, FakeCamera, Frame
from airlock.receiver.qr_decode import decode_qr
from airlock.schema.base import SchemaFieldError
from airlock.schema.framing import parse_payload

# 退出码约定（与 airlock.sender.cli 一致）
EXIT_OK = 0
EXIT_NO_FRAMES = 4

# 模块日志：capacity 越界走 logging.warning 一行；上层不依赖 stdout。
_logger = logging.getLogger("airlock.receiver.pipeline")


class HashMismatchError(ValueError):
    """peel 恢复出的 payload 与 header.payloadFnv 不一致。

    触发场景：QR 位图被摄像头失真 / 焦距未对准 / 编码器 mask 异常,导致
    个别字节翻转但仍能"过 parse_frame"。**绝不**写 records —— 防止
    污染的脏数据被操作员 confirm 成"已生效"。
    """

    def __init__(self, session_id: int, expected: int, actual: int):
        self.session_id = session_id
        self.expected = expected
        self.actual = actual
        super().__init__(
            f"session {session_id:#06x}: payload FNV 不匹配 "
            f"(expected {expected:#010x}, actual {actual:#010x})"
        )


@dataclass
class SessionState:
    """一个 session 的 peel 运行时状态。

    字段：
        session_id: 当前 peel 的 session 编号
        decoder: LTDecoder 实例（首次 frame_at 完成时构造）
        expected_fnv: header.payloadFnv（peel 完成后比对）
        total_len: header.totalLen（用于 trim 末块）
        block_len: header.blockLen
        device_class: framing 头拆出的设备类别（T29；peel 完成后填充）
        framed_record_count: framing 头拆出的 record_count（T29；peel 完成后填充）
        received: 累计见到的 unique frame 数（LTDecoder.frames_new 镜像）
        dups: 重复 seq 数（LTDecoder.frames_dup 镜像）
        complete: peel 是否已完成
        record_ids: 已成功写入 ledger 的 record id 列表
        hash_mismatch: 是否已发生过 FNV 校验失败（一次即作废整个 session）
    """

    session_id: int
    decoder: LTDecoder
    expected_fnv: int
    total_len: int
    block_len: int
    k: int
    received: int = 0
    dups: int = 0
    complete: bool = False
    record_ids: List[int] = field(default_factory=list)
    hash_mismatch: bool = False
    payload_bytes: Optional[bytes] = None
    device_class: Optional[str] = None
    framed_record_count: Optional[int] = None


@dataclass(frozen=True)
class ReceiverSummary:
    """一次接收流程的最终汇总（CLI / 测试断言 / demo.sh 解析）。"""

    session_id: Optional[int]
    frames_captured: int
    frames_decoded: int
    frames_new: int
    frames_dup: int
    sessions_seen: int
    completed: bool
    hash_mismatch: bool
    record_ids: List[int] = field(default_factory=list)

    def summary(self) -> str:
        sid = (
            f"{self.session_id:#06x}"
            if self.session_id is not None
            else "无"
        )
        return (
            f"session={sid} captured={self.frames_captured} "
            f"decoded={self.frames_decoded} new={self.frames_new} "
            f"dup={self.frames_dup} sessions_seen={self.sessions_seen} "
            f"complete={self.completed} hash_ok={'yes' if not self.hash_mismatch else 'NO'} "
            f"records={len(self.record_ids)}"
        )


class ReceiverPipeline:
    """接收端主流程：camera → qr_decode → LTDecoder → fnv1a → ledger。

    使用示例::

        cam = FakeCamera(Path("/tmp/frames"))
        db = AirlockDB("./data/airlock.db"); db.init_db()
        pipe = ReceiverPipeline(cam, db)
        result = pipe.run(max_frames=200)

    关键不变量：
    - 摄像头读到 stale 帧（generation 已 bump 走）→ 丢弃,不计入 peel
    - 同 session 内出现新 session_id → 立即重置 decoder 与 seen seq
    - peel 完成但 FNV 不匹配 → 抛 :class:`HashMismatchError`,本 session
      **不**写 records,后续同 session 帧全部丢弃（防二次污染）
    - 摄像头耗尽 / ``max_frames`` 达上限 / 操作员按 Ctrl-C → 优雅退出

    当前任务(T19) 写入"一条 record / session" 的草稿态(id=1);T29
    schema-aware framing 实装后,本模块会被改写为按 record id 分派写多
    条 records。
    """

    def __init__(self, cam: Union[Camera, FakeCamera], db: AirlockDB):
        if not isinstance(db, AirlockDB):
            raise TypeError("db 必须是 AirlockDB 实例")
        self.cam = cam
        self.db = db
        # 调用方负责 init_db；本模块仅消费
        self._state: Optional[SessionState] = None
        # 累计统计
        self.frames_captured = 0
        self.frames_decoded = 0
        self.sessions_seen: List[int] = []

    # ------------------------------------------------------------------
    # 只读视图
    # ------------------------------------------------------------------

    @property
    def current_session_id(self) -> Optional[int]:
        return self._state.session_id if self._state else None

    @property
    def state(self) -> Optional[SessionState]:
        return self._state

    # ------------------------------------------------------------------
    # 主循环
    # ------------------------------------------------------------------

    def run(
        self,
        *,
        max_frames: Optional[int] = None,
        echo: Optional[Callable[[str], None]] = None,
        on_progress: Optional[Callable[["ReceiverSummary"], None]] = None,
    ) -> ReceiverSummary:
        """主循环:读摄像头帧 → 解码 → peel → 校验 → 写草稿。

        :param max_frames: 最多采集多少帧（None 走摄像头耗尽）
        :param echo: 单行打印回调（默认丢到 stderr 风格 ``print``）
        :param on_progress: 每完成一个 session 后调用,用于把进度推到
            外部组件（如 tkinter 进度条 / 日志聚合）
        """
        say = echo or (lambda _msg: None)

        gen = self.cam.bump_generation()
        settings = self.cam.get_settings()
        say(f"✓ 接收端 generation={gen} settings={settings}")

        while True:
            if max_frames is not None and self.frames_captured >= max_frames:
                break
            frame = self.cam.read_frame()
            if frame is None:
                break
            if not self.cam.is_current(frame.generation):
                # stale 帧（被新一轮顶替）→ 丢
                continue
            self.frames_captured += 1
            self._ingest_frame(frame, echo=say)

        self.cam.stop()
        summary = self._summary()
        say(f"✓ 采集结束：{summary.summary()}")
        if on_progress is not None:
            on_progress(summary)
        return summary

    # ------------------------------------------------------------------
    # 单帧处理
    # ------------------------------------------------------------------

    def _ingest_frame(
        self, frame: Frame, *, echo: Callable[[str], None]
    ) -> None:
        """把一帧 PNG 字节送进 decode + peel 流水线。"""
        raw_frames = decode_qr(frame.bytes)
        if not raw_frames:
            # 摄像头偶尔会拍到帧间空白 / 没拍到码 → 不计入 peel 进度
            return
        for raw in raw_frames:
            parsed = parse_frame(raw)
            if parsed is None:
                continue
            header, block = parsed
            # T31: 容量闸门 —— blockLen / totalLen 上限拦截
            # protocol 层只挡零值（k / block_len / total_len == 0）；
            # 本层补上限拦截，防止恶意 / 失真帧撑爆 QR 渲染或 LTDecoder。
            try:
                check_frame_header(header)
            except CapacityExceededError as exc:
                _logger.warning(
                    "拒收帧：%s=%d > limit=%d (session=%#06x, seq=%d)",
                    exc.what,
                    exc.size,
                    exc.limit,
                    header.sessionId,
                    header.seq,
                )
                echo(
                    f"✗ session {header.sessionId:#06x} seq={header.seq}: "
                    f"{exc.what}={exc.size} > limit={exc.limit}（拒收）"
                )
                continue
            self.frames_decoded += 1
            self._absorb_frame(header, block, echo=echo)

    def _absorb_frame(
        self,
        header: FrameHeader,
        block: bytes,
        *,
        echo: Callable[[str], None],
    ) -> None:
        """把一帧加到对应 session 的 decoder,必要时切换 session。"""
        if (
            self._state is None
            or self._state.session_id != header.sessionId
        ):
            self._reset_session(header, echo=echo)

        # FNV 已失配的 session 不再吸帧（防二次污染）
        if self._state is None or self._state.hash_mismatch:
            return

        decoder = self._state.decoder
        accepted = decoder.add_frame(header.seq, block)
        if not accepted:
            self._state.dups += 1
            return
        self._state.received += 1

        if decoder.is_complete and not self._state.complete:
            self._finalize_session(echo=echo)

    # ------------------------------------------------------------------
    # session 生命周期
    # ------------------------------------------------------------------

    def _reset_session(
        self, header: FrameHeader, *, echo: Callable[[str], None]
    ) -> None:
        """开 / 切换到一个新 session。"""
        say_session = f"session={header.sessionId:#06x}"
        if self._state is not None:
            echo(
                f"… {say_session}: 切换 session（前一 "
                f"{self._state.received} 帧作废）"
            )
        self._state = SessionState(
            session_id=header.sessionId,
            decoder=LTDecoder(
                k=header.k,
                block_len=header.blockLen,
                session_id=header.sessionId,
                total_len=header.totalLen,
            ),
            expected_fnv=header.payloadFnv,
            total_len=header.totalLen,
            block_len=header.blockLen,
            k=header.k,
        )
        if header.sessionId not in self.sessions_seen:
            self.sessions_seen.append(header.sessionId)

    def _finalize_session(
        self, *, echo: Callable[[str], None]
    ) -> None:
        """peel 完成 → FNV 校验 → 拆 framing 头 → 解析 metadata → 写草稿态 record。"""
        assert self._state is not None
        decoder = self._state.decoder
        assembled = decoder.assemble()
        if assembled is None:
            return
        # 末块按 totalLen 截断
        if len(assembled) != self._state.total_len:
            assembled = assembled[: self._state.total_len]
        actual_fnv = fnv1a(assembled)
        if actual_fnv != self._state.expected_fnv:
            self._state.hash_mismatch = True
            self._state.complete = True
            raise HashMismatchError(
                self._state.session_id,
                self._state.expected_fnv,
                actual_fnv,
            )

        # FNV 通过 → 拆 framing 头（T29）→ 按 device_class 分派解析器 → 写草稿 record
        self._state.payload_bytes = assembled
        self._write_draft_record(assembled, echo=echo)
        self._state.complete = True

    def _write_draft_record(
        self, payload_bytes: bytes, *, echo: Callable[[str], None]
    ) -> None:
        """把一份 payload 写一条 ``state='draft'`` 的 record 入 ledger。

        T29 schema-aware framing 后流程：
        1. :func:`parse_payload` 拆 framing 头（device_class / record_count
           / content_fnv 校验），失败 → 不写 record、标记 hash_mismatch；
        2. 按 ``device_class`` 分派到对应解析器（monitor / infusion /
           lab_analyzer）做**行级字段 + 单调性 / 时间窗 / 取值范围**校验；
        3. 解析器抛 :class:`airlock.schema.base.SchemaFieldError` →
           不写 record、提示人工复核（不静默 swallow）。
        """
        assert self._state is not None

        # ── 1. 拆 framing 头 ──────────────────────────────────────────
        try:
            device_class, record_count, raw_payload = parse_payload(payload_bytes)
        except SchemaFieldError as exc:
            self._state.hash_mismatch = True
            echo(
                f"✗ session {self._state.session_id:#06x}: "
                f"framing 头解析失败：{exc}"
            )
            return
        # 记录 framing 拆出的字段（供 confirm / audit 链路查询）
        self._state.device_class = device_class
        self._state.framed_record_count = record_count
        # raw_fnv 字段语义：原始 payload（剥 framing 头前）的 FNV-1a；
        # 与 FrameHeader.payloadFnv（framed bytes 的 FNV）区分，便于 audit
        # 链路直接核对"原始 JSON 是否被改动"。
        raw_fnv = fnv1a(raw_payload)

        # ── 2. 按 device_class 分派解析器 ──────────────────────────────
        from airlock.schema.infusion import parse_infusion
        from airlock.schema.lab_analyzer import parse_lab_analyzer
        from airlock.schema.monitor import parse_monitor

        parsers = {
            "monitor": parse_monitor,
            "infusion": parse_infusion,
            "lab_analyzer": parse_lab_analyzer,
        }
        parser = parsers.get(device_class)
        if parser is None:
            # ventilator 等暂未实装的 device_class → 不写 record
            self._state.hash_mismatch = True
            echo(
                f"✗ session {self._state.session_id:#06x}: "
                f"device_class={device_class!r} 解析器尚未实现"
            )
            return
        try:
            parsed = parser(raw_payload)
        except SchemaFieldError as exc:
            # 解析失败 → 不写 record、标记 session 失败但不抛错
            self._state.hash_mismatch = True
            echo(
                f"✗ session {self._state.session_id:#06x}: "
                f"{device_class} 解析失败：{exc}"
            )
            return

        metadata = parsed["metadata"]

        # ── 3. 写一条草稿 record ──────────────────────────────────────
        record = Record(
            id=1,
            session_id=self._state.session_id,
            device_id=metadata.device_id,
            device_class=metadata.device_class,
            export_ts=metadata.export_ts,
            operator_id=metadata.operator_id,
            parsed_payload_json=raw_payload.decode("utf-8"),
            raw_fnv=raw_fnv,
            created_ts=_utcnow_iso(),
            state=RecordState.DRAFT,
        )
        with self.db.get_connection() as conn:
            try:
                insert_record(conn, record)
                conn.commit()
            except sqlite3.IntegrityError:
                # 同一 (session_id, id=1) 已写过 → UNIQUE 约束触发;
                # 通常意味着摄像头重放了整个 session —— 本次跳过,不污染
                conn.rollback()
                echo(
                    f"… session {self._state.session_id:#06x}: "
                    "record id=1 已存在,跳过重复写入"
                )
                return
        self._state.record_ids.append(record.id)
        echo(
            f"✓ session {self._state.session_id:#06x}: "
            f"device_class={device_class} record_count={record_count} "
            f"payload 已写入 ledger（state=draft, raw_fnv="
            f"{self._state.expected_fnv:#010x}）"
        )

    # ------------------------------------------------------------------
    # 汇总
    # ------------------------------------------------------------------

    def _summary(self) -> ReceiverSummary:
        st = self._state
        return ReceiverSummary(
            session_id=st.session_id if st else None,
            frames_captured=self.frames_captured,
            frames_decoded=self.frames_decoded,
            frames_new=(st.received if st else 0),
            frames_dup=(st.dups if st else 0),
            sessions_seen=len(self.sessions_seen),
            completed=bool(st and st.complete),
            hash_mismatch=bool(st and st.hash_mismatch),
            record_ids=list(st.record_ids) if st else [],
        )


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _utcnow_iso() -> str:
    """UTC ISO8601 时间戳（精确到秒；``Z`` 后缀）。"""
    return (
        _dt.datetime.now(tz=_dt.timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z")
    )


__all__ = [
    "EXIT_OK",
    "EXIT_NO_FRAMES",
    "HashMismatchError",
    "ReceiverPipeline",
    "ReceiverSummary",
    "SessionState",
]