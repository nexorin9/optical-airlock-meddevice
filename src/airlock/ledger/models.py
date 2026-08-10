"""ledger 表的 dataclass 与写入 / 读取函数。

- :class:`Record` / :class:`AuditRow` 是不可变 dataclass，作为
  ``records`` / ``audit`` 表的行表示。
- :func:`insert_record` / :func:`insert_audit` 是低层写入接口，**不**自动
  提交事务；调用方负责在 ``with db.get_connection() as conn:`` 内显式
  ``conn.commit()``，便于把"插入 record + 状态机迁移 + 写 audit"绑成同一
  事务。
- :func:`list_records` / :func:`list_audit` 把 SQLite 行转为上述 dataclass
  返回；上层 confirm workflow 直接用 dataclass，不用直接接触 ``sqlite3.Row``。

约束：
- ``UNIQUE(session_id, id)`` 触发时，``sqlite3.IntegrityError`` **不吞**，
  由调用方在 state_machine 中判定「并发 confirm」语义；
- ``audit.action`` 由 CHECK 约束限制在 :data:`AuditAction` 三个值之内，
  本模块不接受其它字符串。
"""

from __future__ import annotations

import json as _json_stdlib
import sqlite3
from dataclasses import dataclass
from enum import Enum
from typing import Iterable


class RecordState(str, Enum):
    """records.state 取值。

    - ``DRAFT``：刚写入 ledger、未经操作员复核；
    - ``CONFIRMED``：经 audit.action='confirm' 进入；
    - ``ROLLED_BACK``：经 audit.action='rollback' 回退（CONFIRMED 之后）。
    """

    DRAFT = "draft"
    CONFIRMED = "confirmed"
    ROLLED_BACK = "rolled_back"


class AuditAction(str, Enum):
    """audit.action 取值（与 SQLite CHECK 约束对齐）。"""

    CONFIRM = "confirm"
    REJECT = "reject"
    ROLLBACK = "rollback"


@dataclass(frozen=True)
class Record:
    """records 表行表示。

    ``id`` 是设备导出中的 record 序号（per-session 序号），不是全局
    autoincrement；因此 ``(session_id, id)`` 联合主键才能保证同 session
    内不重复入账。
    """

    id: int
    session_id: int
    device_id: str
    device_class: str
    export_ts: str
    operator_id: str
    parsed_payload_json: str
    raw_fnv: int
    created_ts: str
    state: RecordState = RecordState.DRAFT


@dataclass(frozen=True)
class AuditRow:
    """audit 表行表示。append-only。"""

    id: int
    session_id: int
    payload_fnv: int
    receiver_sig: str
    operator_id: str
    action_ts: str
    action: AuditAction


def insert_record(conn: sqlite3.Connection, record: Record) -> None:
    """把一条 :class:`Record` 写入 ``records`` 表。

    不 commit；调用方在事务边界内显式 commit。
    """
    conn.execute(
        """
        INSERT INTO records (
            id, session_id, device_id, device_class, export_ts,
            operator_id, parsed_payload_json, raw_fnv, created_ts, state
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            record.id,
            record.session_id,
            record.device_id,
            record.device_class,
            record.export_ts,
            record.operator_id,
            record.parsed_payload_json,
            record.raw_fnv,
            record.created_ts,
            record.state.value,
        ),
    )


def insert_audit(conn: sqlite3.Connection, row: AuditRow) -> None:
    """把一条 :class:`AuditRow` 写入 ``audit`` 表。

    不 commit；调用方在事务边界内显式 commit。
    """
    conn.execute(
        """
        INSERT INTO audit (
            session_id, payload_fnv, receiver_sig, operator_id, action_ts, action
        ) VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            row.session_id,
            row.payload_fnv,
            row.receiver_sig,
            row.operator_id,
            row.action_ts,
            row.action.value,
        ),
    )


def list_records(
    conn: sqlite3.Connection, session_id: int
) -> list[Record]:
    """读取某 session 的全部 records（按 id 升序）。

    confirm workflow 会按此顺序逐条询问操作员；返回顺序的稳定性是
    spec「幂等并发重试」维度的硬要求。
    """
    cursor = conn.execute(
        """
        SELECT id, session_id, device_id, device_class, export_ts,
               operator_id, parsed_payload_json, raw_fnv, created_ts, state
          FROM records
         WHERE session_id = ?
         ORDER BY id ASC
        """,
        (session_id,),
    )
    rows = cursor.fetchall()
    return [_record_from_row(r) for r in rows]


def list_audit(
    conn: sqlite3.Connection, session_id: int
) -> list[AuditRow]:
    """读取某 session 的全部 audit 行（按 id 升序，时间顺序等价）。"""
    cursor = conn.execute(
        """
        SELECT id, session_id, payload_fnv, receiver_sig,
               operator_id, action_ts, action
          FROM audit
         WHERE session_id = ?
         ORDER BY id ASC
        """,
        (session_id,),
    )
    rows = cursor.fetchall()
    return [_audit_from_row(r) for r in rows]


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _record_from_row(row: sqlite3.Row) -> Record:
    """sqlite3.Row → Record；parsed_payload_json 保留为 JSON 文本。"""
    return Record(
        id=row["id"],
        session_id=row["session_id"],
        device_id=row["device_id"],
        device_class=row["device_class"],
        export_ts=row["export_ts"],
        operator_id=row["operator_id"],
        parsed_payload_json=row["parsed_payload_json"],
        raw_fnv=row["raw_fnv"],
        created_ts=row["created_ts"],
        state=RecordState(row["state"]),
    )


def _audit_from_row(row: sqlite3.Row) -> AuditRow:
    """sqlite3.Row → AuditRow。"""
    return AuditRow(
        id=row["id"],
        session_id=row["session_id"],
        payload_fnv=row["payload_fnv"],
        receiver_sig=row["receiver_sig"],
        operator_id=row["operator_id"],
        action_ts=row["action_ts"],
        action=AuditAction(row["action"]),
    )


def records_to_iterable(records: Iterable[Record]) -> list[Record]:
    """显式物化，便于类型检查与调试。"""
    return list(records)


__all__ = [
    "AuditAction",
    "AuditRow",
    "Record",
    "RecordState",
    "insert_audit",
    "insert_record",
    "list_audit",
    "list_records",
]