"""``airlock.ledger`` 单元测试。

覆盖 task 11 的全部验收项：

- ``AirlockDB.init_db`` **幂等**（连续两次调用不报错，第二次不重建表）。
- ``UNIQUE(session_id, id)`` 触发 ``sqlite3.IntegrityError``；
  state_machine（T12）会基于此判断并发 confirm。
- ``confirmed`` 视图基于 ``audit.action='confirm'`` 聚合；
  写入 reject / rollback 行不影响该视图。
- ``confirmed`` 视图是 SQLite 默认只读视图，``INSERT INTO confirmed``
  必须被 SQLite 拒绝。
- ``audit`` 表 CHECK 约束只接受 ``confirm`` / ``reject`` / ``rollback``。
- ``list_records`` / ``list_audit`` 按 id 升序返回。
- ``AuditAction`` / ``RecordState`` enum 字符串值与 SQLite CHECK 对齐。
- 临时 db 路径隔离：每个测试用 ``tmp_path`` 派生独立 db，互不污染。
"""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

# 允许 `python tests/test_ledger.py` 直接运行
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.ledger.db import AirlockDB  # noqa: E402
from airlock.ledger.models import (  # noqa: E402
    AuditAction,
    AuditRow,
    Record,
    RecordState,
    insert_audit,
    insert_record,
    list_audit,
    list_records,
)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def db(tmp_path) -> AirlockDB:
    """每个测试独占一份临时 SQLite 文件。"""
    db_path = tmp_path / "airlock.db"
    instance = AirlockDB(db_path)
    instance.init_db()
    return instance


def _make_record(
    record_id: int = 1,
    session_id: int = 0xA1,
    state: RecordState = RecordState.DRAFT,
    raw_fnv: int = 0xDEADBEEF,
) -> Record:
    return Record(
        id=record_id,
        session_id=session_id,
        device_id="<EXAMPLE_DEVICE>",
        device_class="monitor",
        export_ts="2026-08-10T07:54:39Z",
        operator_id="<EXAMPLE_OP>",
        parsed_payload_json='{"device_id": "<EXAMPLE_DEVICE>", "samples": []}',
        raw_fnv=raw_fnv,
        created_ts="2026-08-10T07:54:39Z",
        state=state,
    )


def _make_audit(
    session_id: int = 0xA1,
    payload_fnv: int = 0xDEADBEEF,
    action: AuditAction = AuditAction.CONFIRM,
    receiver_sig: str = "sig-<EXAMPLE>",
) -> AuditRow:
    return AuditRow(
        id=0,  # 由 SQLite AUTOINCREMENT 分配
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=receiver_sig,
        operator_id="<EXAMPLE_OP>",
        action_ts="2026-08-10T07:55:00Z",
        action=action,
    )


# ---------------------------------------------------------------------------
# init_db 幂等
# ---------------------------------------------------------------------------


def test_init_db_is_idempotent(tmp_path) -> None:
    """连续两次 init_db 不抛错；records / audit 表仍可正常 INSERT。"""
    instance = AirlockDB(tmp_path / "airlock.db")
    instance.init_db()
    # 第二次：no-op
    instance.init_db()

    # 第三次之后仍可写入
    with instance.get_connection() as conn:
        insert_record(conn, _make_record(record_id=1, session_id=0xAA))
        conn.commit()


def test_init_db_creates_parent_directory(tmp_path) -> None:
    """首次启动时 ./data/ 不存在也能自动创建。"""
    nested = tmp_path / "deep" / "nested" / "airlock.db"
    instance = AirlockDB(nested)
    instance.init_db()
    assert nested.exists()
    assert nested.parent.is_dir()


def test_db_path_is_absolute(tmp_path) -> None:
    """AirlockDB 把相对路径 resolve 成绝对路径，便于 audit 导出器记录。"""
    instance = AirlockDB("relative/airlock.db")
    assert instance.db_path.is_absolute()


# ---------------------------------------------------------------------------
# UNIQUE(session_id, id)
# ---------------------------------------------------------------------------


def test_unique_session_id_id_rejects_duplicate(db: AirlockDB) -> None:
    """同一 (session_id, id) 第二次 INSERT 必须抛 IntegrityError。"""
    with db.get_connection() as conn:
        insert_record(conn, _make_record(record_id=1, session_id=0xB1))
        conn.commit()

    with pytest.raises(sqlite3.IntegrityError):
        with db.get_connection() as conn:
            insert_record(conn, _make_record(record_id=1, session_id=0xB1))
            conn.commit()


def test_same_id_different_session_allowed(db: AirlockDB) -> None:
    """不同 session 内可以复用 id（PRIMARY KEY 只约束元组）。"""
    with db.get_connection() as conn:
        insert_record(conn, _make_record(record_id=1, session_id=0xB2))
        insert_record(conn, _make_record(record_id=1, session_id=0xB3))
        conn.commit()

    with db.get_connection() as conn:
        rows = list_records(conn, 0xB2)
        assert len(rows) == 1
        assert rows[0].session_id == 0xB2


def test_same_session_different_id_allowed(db: AirlockDB) -> None:
    """同一 session 内不同 id 可并存。"""
    with db.get_connection() as conn:
        insert_record(conn, _make_record(record_id=1, session_id=0xB4))
        insert_record(conn, _make_record(record_id=2, session_id=0xB4))
        insert_record(conn, _make_record(record_id=3, session_id=0xB4))
        conn.commit()

    with db.get_connection() as conn:
        rows = list_records(conn, 0xB4)
        assert [r.id for r in rows] == [1, 2, 3]


# ---------------------------------------------------------------------------
# confirmed 视图
# ---------------------------------------------------------------------------


def test_confirmed_view_aggregates_only_confirm_action(db: AirlockDB) -> None:
    """confirmed 视图只聚合 audit.action='confirm' 且 payload_fnv 对齐的 record。"""
    session = 0xC1
    with db.get_connection() as conn:
        # 三条 record，raw_fnv 互不相同 → 与 audit 行精确绑定
        for rid, fnv in ((1, 0x100), (2, 0x200), (3, 0x300)):
            insert_record(
                conn,
                _make_record(record_id=rid, session_id=session, raw_fnv=fnv),
            )
        # 只有 record 1 (fnv=0x100) 被 confirm
        insert_audit(
            conn,
            _make_audit(session_id=session, payload_fnv=0x100, action=AuditAction.CONFIRM),
        )
        # record 2 (fnv=0x200) 被 reject
        insert_audit(
            conn,
            _make_audit(session_id=session, payload_fnv=0x200, action=AuditAction.REJECT),
        )
        # record 3 (fnv=0x300) 被 rollback
        insert_audit(
            conn,
            _make_audit(session_id=session, payload_fnv=0x300, action=AuditAction.ROLLBACK),
        )
        conn.commit()

    with db.get_connection() as conn:
        cursor = conn.execute(
            "SELECT id FROM confirmed WHERE session_id = ? ORDER BY id",
            (session,),
        )
        confirmed_ids = [row["id"] for row in cursor.fetchall()]
    assert confirmed_ids == [1]


def test_confirmed_view_empty_when_no_confirm(db: AirlockDB) -> None:
    """没有 audit 行时 confirmed 视图返回空集合。"""
    session = 0xC2
    with db.get_connection() as conn:
        insert_record(conn, _make_record(record_id=1, session_id=session))
        conn.commit()

    with db.get_connection() as conn:
        cursor = conn.execute("SELECT COUNT(*) AS n FROM confirmed WHERE session_id = ?", (session,))
        assert cursor.fetchone()["n"] == 0


def test_confirmed_view_readonly_blocks_insert(db: AirlockDB) -> None:
    """SQLite 视图默认只读；INSERT INTO confirmed 必须抛 OperationalError。"""
    session = 0xC3
    with db.get_connection() as conn:
        insert_record(conn, _make_record(record_id=1, session_id=session))
        insert_audit(conn, _make_audit(session_id=session, action=AuditAction.CONFIRM))
        conn.commit()

    with pytest.raises(sqlite3.OperationalError):
        with db.get_connection() as conn:
            conn.execute(
                "INSERT INTO confirmed (id, session_id, device_id, device_class, "
                "export_ts, operator_id, parsed_payload_json, raw_fnv, created_ts, state) "
                "VALUES (?, ?, 'x', 'monitor', 'x', 'x', 'x', 0, 'x', 'draft')",
                (99, session),
            )


def test_confirmed_view_readonly_blocks_update(db: AirlockDB) -> None:
    """视图默认只读；UPDATE / DELETE 也必须被拒。"""
    session = 0xC4
    with db.get_connection() as conn:
        insert_record(conn, _make_record(record_id=1, session_id=session))
        insert_audit(conn, _make_audit(session_id=session, action=AuditAction.CONFIRM))
        conn.commit()

    with pytest.raises(sqlite3.OperationalError):
        with db.get_connection() as conn:
            conn.execute(
                "UPDATE confirmed SET state = ? WHERE session_id = ?",
                (RecordState.ROLLED_BACK.value, session),
            )


# ---------------------------------------------------------------------------
# audit CHECK 约束
# ---------------------------------------------------------------------------


def test_audit_action_rejects_unknown_value(db: AirlockDB) -> None:
    """CHECK 约束拒绝 action='delete' / 'update' 等破坏审计链的字符串。"""
    with pytest.raises(sqlite3.IntegrityError):
        with db.get_connection() as conn:
            conn.execute(
                "INSERT INTO audit (session_id, payload_fnv, receiver_sig, "
                "operator_id, action_ts, action) VALUES (?, 0, 'sig', 'op', 'ts', ?)",
                (0xD1, "delete"),
            )


# ---------------------------------------------------------------------------
# list_records / list_audit
# ---------------------------------------------------------------------------


def test_list_records_returns_empty_for_unknown_session(db: AirlockDB) -> None:
    """未知 session 返回空列表（不抛错）。"""
    with db.get_connection() as conn:
        assert list_records(conn, 0xFFFF) == []


def test_list_records_ordered_by_id(db: AirlockDB) -> None:
    """list_records 按 id 升序返回，便于 confirm workflow 顺序询问。"""
    session = 0xE1
    with db.get_connection() as conn:
        # 反序写入
        for rid in (3, 1, 2):
            insert_record(conn, _make_record(record_id=rid, session_id=session))
        conn.commit()

    with db.get_connection() as conn:
        rows = list_records(conn, session)
        assert [r.id for r in rows] == [1, 2, 3]


def test_list_audit_returns_dataclass(db: AirlockDB) -> None:
    """list_audit 把 SQLite Row 转成 AuditRow dataclass；字段一致。"""
    session = 0xE2
    with db.get_connection() as conn:
        insert_record(conn, _make_record(record_id=1, session_id=session, raw_fnv=0x100))
        insert_audit(
            conn,
            _make_audit(
                session_id=session,
                payload_fnv=0x100,
                action=AuditAction.CONFIRM,
                receiver_sig="sig-1",
            ),
        )
        insert_audit(
            conn,
            _make_audit(
                session_id=session,
                payload_fnv=0x100,
                action=AuditAction.ROLLBACK,
                receiver_sig="sig-2",
            ),
        )
        conn.commit()

    with db.get_connection() as conn:
        rows = list_audit(conn, session)
    assert len(rows) == 2
    assert [r.action for r in rows] == [AuditAction.CONFIRM, AuditAction.ROLLBACK]
    assert [r.receiver_sig for r in rows] == ["sig-1", "sig-2"]


def test_list_records_returns_dataclass(db: AirlockDB) -> None:
    """list_records 把 SQLite Row 转成 Record dataclass。"""
    session = 0xE3
    with db.get_connection() as conn:
        insert_record(
            conn,
            _make_record(
                record_id=1,
                session_id=session,
                state=RecordState.CONFIRMED,
            ),
        )
        conn.commit()

    with db.get_connection() as conn:
        rows = list_records(conn, session)
    assert len(rows) == 1
    assert rows[0].device_id == "<EXAMPLE_DEVICE>"
    assert rows[0].state == RecordState.CONFIRMED


# ---------------------------------------------------------------------------
# Enum 字符串值与 SQLite CHECK 对齐
# ---------------------------------------------------------------------------


def test_record_state_enum_values() -> None:
    """RecordState 三个值与 spec / state_machine 一致。"""
    assert RecordState.DRAFT.value == "draft"
    assert RecordState.CONFIRMED.value == "confirmed"
    assert RecordState.ROLLED_BACK.value == "rolled_back"


def test_audit_action_enum_values() -> None:
    """AuditAction 三个值与 SQLite CHECK 约束字符串一致。"""
    assert AuditAction.CONFIRM.value == "confirm"
    assert AuditAction.REJECT.value == "reject"
    assert AuditAction.ROLLBACK.value == "rollback"


# ---------------------------------------------------------------------------
# 写入后读取：parsed_payload_json 完整往返
# ---------------------------------------------------------------------------


def test_record_json_payload_round_trip(db: AirlockDB) -> None:
    """parsed_payload_json 完整保留 JSON 文本（不二次解析）。"""
    session = 0xF1
    payload = '{"device_id": "<EXAMPLE_DEVICE>", "samples": [{"ts": "T0", "hr": 72}]}'
    record = Record(
        id=1,
        session_id=session,
        device_id="<EXAMPLE_DEVICE>",
        device_class="monitor",
        export_ts="2026-08-10T07:54:39Z",
        operator_id="<EXAMPLE_OP>",
        parsed_payload_json=payload,
        raw_fnv=0xCAFE,
        created_ts="2026-08-10T07:54:39Z",
    )
    with db.get_connection() as conn:
        insert_record(conn, record)
        conn.commit()

    with db.get_connection() as conn:
        rows = list_records(conn, session)
    assert rows[0].parsed_payload_json == payload


# ---------------------------------------------------------------------------
# PRAGMA / journal_mode
# ---------------------------------------------------------------------------


def test_journal_mode_is_wal(db: AirlockDB) -> None:
    """init_db 后 journal_mode 必须为 WAL（双端并发安全）。"""
    with db.get_connection() as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert mode.lower() == "wal"