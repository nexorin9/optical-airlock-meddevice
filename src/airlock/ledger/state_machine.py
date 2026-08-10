"""ledger 状态机：禁止跳过 confirm 的状态迁移。

本模块在 ``records`` 表之上施加一条**显式**状态机；所有状态迁移都经过
``apply_transition``，拒绝任何隐式 / 直接 UPDATE state 的路径。

设计要点
--------

合法迁移（来源 → 目标）：

- ``DRAFT → CONFIRMED``        需 ``audit.action='confirm'``
- ``DRAFT → ROLLED_BACK``      需 ``audit.action='reject'``
- ``CONFIRMED → ROLLED_BACK``  需 ``audit.action='rollback'``
- ``ROLLED_BACK → DRAFT``      允许；纯状态迁移，**不**写 audit
                              （audit 三个动作 enum 覆盖不到此迁移）

任何其它迁移都抛 :class:`IllegalTransition`。这是 spec「禁止跳过
confirm」维度的硬实现：草稿态 record **永远**不会被静默晋升到已生效
状态，必须由人工确认 ``airlock confirm`` 触发的 confirm_record()
才能进入 CONFIRMED。

并发安全
--------

并发 ``confirm_record(record_id=R)`` 时，两个事务都会读到 ``state='draft'``，
但只有其中一个能在 ``UPDATE ... WHERE state='draft'`` 时拿到
``rowcount=1``；另一个拿到 ``rowcount=0``，抛 :class:`ConcurrentTransition`。

注意：

- audit 表使用 ``AUTOINCREMENT id``，自身没有 UNIQUE 约束；并发插入
  audit 行不会被 UNIQUE 拒绝，但会被 state 行的 rowcount=0 阻止。
- ``insert_audit`` / ``insert_record`` 不 commit；本模块在事务内完成
  UPDATE + INSERT audit + commit，确保「迁移 + 审计行」是原子的。

约定
----

- :class:`IllegalTransition` 是 ``ValueError`` 子类（与非法参数一致语义）。
- :class:`ConcurrentTransition` 是 ``RuntimeError`` 子类（与并发冲突一致）。
- :class:`UnknownRecord` 是 ``KeyError`` 子类（与缺失实体一致）。
"""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from typing import ContextManager, Iterator

from airlock.ledger.db import AirlockDB
from airlock.ledger.models import (
    AuditAction,
    AuditRow,
    RecordState,
    insert_audit,
)


# ---------------------------------------------------------------------------
# 异常
# ---------------------------------------------------------------------------


class IllegalTransition(ValueError):
    """非法状态迁移。

    参数 ``source`` / ``target`` 是当前观察到的状态；若迁移未发起，
    则 ``source`` 可能为 ``None``。
    """

    def __init__(self, source: RecordState | None, target: RecordState) -> None:
        self.source = source
        self.target = target
        if source is None:
            super().__init__(f"非法迁移: ? → {target.value}")
        else:
            super().__init__(f"非法迁移: {source.value} → {target.value}")


class UnknownRecord(KeyError):
    """记录不存在。"""

    def __init__(self, session_id: int, record_id: int) -> None:
        self.session_id = session_id
        self.record_id = record_id
        super().__init__(f"record 不存在: session={session_id} id={record_id}")


class ConcurrentTransition(RuntimeError):
    """并发迁移失败：state 行已被另一事务迁移。"""

    def __init__(self, session_id: int, record_id: int, target: RecordState) -> None:
        self.session_id = session_id
        self.record_id = record_id
        self.target = target
        super().__init__(
            f"并发冲突：session={session_id} id={record_id} 的 state 已非预期值，"
            f"无法迁移到 {target.value}"
        )


# ---------------------------------------------------------------------------
# 合法迁移表
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class TransitionSpec:
    """一条合法迁移的描述。"""

    source: RecordState
    target: RecordState
    audit_action: AuditAction | None  # None 表示不需要 audit 行


# 四个合法迁移：前三条带 audit 行，第四条 ROLLED_BACK → DRAFT 纯迁移。
_LEGAL_TRANSITIONS: tuple[TransitionSpec, ...] = (
    TransitionSpec(RecordState.DRAFT, RecordState.CONFIRMED, AuditAction.CONFIRM),
    TransitionSpec(RecordState.DRAFT, RecordState.ROLLED_BACK, AuditAction.REJECT),
    TransitionSpec(RecordState.CONFIRMED, RecordState.ROLLED_BACK, AuditAction.ROLLBACK),
    TransitionSpec(RecordState.ROLLED_BACK, RecordState.DRAFT, None),
)


def _lookup_transition(
    source: RecordState,
    target: RecordState,
    expected_action: AuditAction | None = None,
) -> TransitionSpec | None:
    """根据 source / target 查合法迁移；可选用 ``expected_action`` 进一步过滤。

    当多个迁移共享同一 (source, target) 时（如未来增加新动作），调用方
    可通过 ``expected_action`` 指明具体语义。注意当前 DRAFT→ROLLED_BACK
    和 CONFIRMED→ROLLED_BACK 目标相同但动作不同，前者 audit_action=REJECT，
    后者 audit_action=ROLLBACK；调用方须明确传入 expected_action 区分。
    """
    for spec in _LEGAL_TRANSITIONS:
        if spec.source != source or spec.target != target:
            continue
        if expected_action is not None and spec.audit_action != expected_action:
            continue
        return spec
    return None


# ---------------------------------------------------------------------------
# 核心：apply_transition
# ---------------------------------------------------------------------------


def apply_transition(
    db: AirlockDB,
    session_id: int,
    record_id: int,
    target: RecordState,
    *,
    operator_id: str,
    receiver_sig: str,
    action_ts: str,
    expected_action: AuditAction | None = None,
) -> TransitionSpec:
    """把 record 从当前状态原子地迁移到 ``target``。

    参数
    ----

    - ``db``: 已 :meth:`AirlockDB.init_db` 的实例。
    - ``session_id`` / ``record_id``: record 的复合主键。
    - ``target``: 目标状态。
    - ``operator_id``: 操作员标识（写入 audit 行）。
    - ``receiver_sig``: 接收端签名（写入 audit 行；由 audit/chain.py
      派生确定性 HMAC-SHA256；本模块只透传不校验）。
    - ``action_ts``: ISO8601 字符串（写入 audit 行）。
    - ``expected_action``: 若提供，迁移表的 audit_action 必须与之匹配；
      否则抛 :class:`IllegalTransition`。该参数用于**消歧** DRAFT→ROLLED_BACK
      （audit_action=REJECT）和 CONFIRMED→ROLLED_BACK （audit_action=ROLLBACK）
      这两个 target 相同但语义不同的迁移。直接调用本函数可省略此参数；
      便利函数 ``reject_record`` / ``rollback_record`` 会显式传入。

    返回
    ----

    实际执行的 :class:`TransitionSpec`，含 ``audit_action``；调用方据此
    知道是否需要回查 audit 行。

    异常
    ----

    - :class:`UnknownRecord`: (session_id, id) 不存在。
    - :class:`IllegalTransition`: 当前 state → target 不在合法表中，或
      ``expected_action`` 与合法迁移的 ``audit_action`` 不匹配。
    - :class:`ConcurrentTransition`: 另一事务已迁移该 record；rowcount=0
      的 UPDATE 即此信号。

    事务边界
    --------

    本函数在自己的事务里完成 SELECT + UPDATE + INSERT audit + commit；
    任一步骤失败即整体回滚，audit 行不会被孤立写入。
    """
    payload_fnv: int | None = None
    with db.get_connection() as conn:
        # 1. 先读出当前 state 与 raw_fnv（payload_fnv 用于 audit 行绑定）。
        cursor = conn.execute(
            "SELECT state, raw_fnv FROM records WHERE session_id = ? AND id = ?",
            (session_id, record_id),
        )
        row = cursor.fetchone()
        if row is None:
            raise UnknownRecord(session_id, record_id)

        current_state = RecordState(row["state"])
        payload_fnv = int(row["raw_fnv"])

        # 2. 查合法迁移表（带 expected_action 消歧）。
        spec = _lookup_transition(current_state, target, expected_action=expected_action)
        if spec is None:
            raise IllegalTransition(current_state, target)

        # 3. 原子 UPDATE：WHERE state=current_state 保证只有先到者赢。
        cursor = conn.execute(
            "UPDATE records SET state = ? "
            "WHERE session_id = ? AND id = ? AND state = ?",
            (target.value, session_id, record_id, current_state.value),
        )
        if cursor.rowcount != 1:
            # rowcount==0：另一事务已经把 state 改了；不写 audit。
            raise ConcurrentTransition(session_id, record_id, target)

        # 4. 若迁移需要 audit 行，则同步 INSERT。
        if spec.audit_action is not None:
            insert_audit(
                conn,
                AuditRow(
                    id=0,  # AUTOINCREMENT 由 SQLite 分配
                    session_id=session_id,
                    payload_fnv=payload_fnv,
                    receiver_sig=receiver_sig,
                    operator_id=operator_id,
                    action_ts=action_ts,
                    action=spec.audit_action,
                ),
            )

        # 5. commit：UPDATE + INSERT 同事务。
        conn.commit()

    return spec


# ---------------------------------------------------------------------------
# 便利函数：对应四个 CLI 子命令
# ---------------------------------------------------------------------------


def confirm_record(
    db: AirlockDB,
    session_id: int,
    record_id: int,
    *,
    operator_id: str,
    receiver_sig: str,
    action_ts: str,
) -> TransitionSpec:
    """DRAFT → CONFIRMED + audit confirm。

    仅在源状态为 ``DRAFT`` 时合法；其它状态（含 ``ROLLED_BACK`` /
    ``CONFIRMED``）抛 :class:`IllegalTransition`。
    """
    return apply_transition(
        db,
        session_id,
        record_id,
        RecordState.CONFIRMED,
        operator_id=operator_id,
        receiver_sig=receiver_sig,
        action_ts=action_ts,
        expected_action=AuditAction.CONFIRM,
    )


def reject_record(
    db: AirlockDB,
    session_id: int,
    record_id: int,
    *,
    operator_id: str,
    receiver_sig: str,
    action_ts: str,
) -> TransitionSpec:
    """DRAFT → ROLLED_BACK + audit reject。

    仅在源状态为 ``DRAFT`` 时合法；若 record 已 ``CONFIRMED``，请改用
    :func:`rollback_record`（语义为已生效后再回退，audit action=rollback）。
    """
    return apply_transition(
        db,
        session_id,
        record_id,
        RecordState.ROLLED_BACK,
        operator_id=operator_id,
        receiver_sig=receiver_sig,
        action_ts=action_ts,
        expected_action=AuditAction.REJECT,
    )


def rollback_record(
    db: AirlockDB,
    session_id: int,
    record_id: int,
    *,
    operator_id: str,
    receiver_sig: str,
    action_ts: str,
) -> TransitionSpec:
    """CONFIRMED → ROLLED_BACK + audit rollback。

    仅在源状态为 ``CONFIRMED`` 时合法；若 record 仍为 ``DRAFT``，请改用
    :func:`reject_record`（audit action=reject）。这两个便利函数共享同一
    target ``ROLLED_BACK``，但通过 ``expected_action`` 区分语义。
    """
    return apply_transition(
        db,
        session_id,
        record_id,
        RecordState.ROLLED_BACK,
        operator_id=operator_id,
        receiver_sig=receiver_sig,
        action_ts=action_ts,
        expected_action=AuditAction.ROLLBACK,
    )


def reopen_record(
    db: AirlockDB,
    session_id: int,
    record_id: int,
) -> TransitionSpec:
    """ROLLED_BACK → DRAFT（不写 audit 行）。

    仅在源状态为 ``ROLLED_BACK`` 时合法；其它状态抛 :class:`IllegalTransition`。
    """
    return apply_transition(
        db,
        session_id,
        record_id,
        RecordState.DRAFT,
        operator_id="<SYSTEM>",
        receiver_sig="<N/A>",
        action_ts="<N/A>",
        expected_action=None,
    )


# ---------------------------------------------------------------------------
# 事务上下文（供未来 multi-record workflow 使用）
# ---------------------------------------------------------------------------


@contextmanager
def transaction(db: AirlockDB) -> ContextManager[sqlite3.Connection]:
    """显式事务：供 confirm workflow 在一条命令里 confirm 多条 record 用。

    使用示例::

        with transaction(db) as conn:
            for rid in record_ids:
                apply_transition_in_conn(conn, ...)

    当前 task 暂未在 confirm workflow 中启用此入口；保留供后续扩展。
    """
    with db.get_connection() as conn:
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise


__all__ = [
    "ConcurrentTransition",
    "IllegalTransition",
    "TransitionSpec",
    "UnknownRecord",
    "apply_transition",
    "confirm_record",
    "reject_record",
    "reopen_record",
    "rollback_record",
    "transaction",
]