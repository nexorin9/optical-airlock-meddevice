"""``airlock.ledger.state_machine`` 单元测试。

覆盖 task 12 的全部验收项：

- 四个合法迁移路径走通（DRAFT→CONFIRMED、DRAFT→ROLLED_BACK、
  CONFIRMED→ROLLED_BACK、ROLLED_BACK→DRAFT）。
- 三个带 audit 行的迁移会同步插入对应 action 的 audit 行。
- ROLLED_BACK→DRAFT 不写 audit 行（audit 行数无变化）。
- 所有非法迁移抛 :class:`IllegalTransition`。
- 不存在的 record 抛 :class:`UnknownRecord`。
- 并发 confirm 同一 record：恰好一次成功，其他抛
  :class:`ConcurrentTransition`。
- rollback 一条 record 不影响同一 session 内的其它 record。
- audit 表的 receiver_sig / operator_id / action_ts 字段按调用参数落表。

环境约束：

- SQLite 默认 ``check_same_thread=True``；并发测试使用 ``threading``
  模块，每个线程独立 ``sqlite3.connect`` 并开启 WAL 共享缓存。
- ``isolation_level=None`` 不需要：sqlite3 默认会为每条 DML 自动开
  隐式事务，``conn.commit()`` 显式收尾。
"""

from __future__ import annotations

import sqlite3
import sys
import threading
from pathlib import Path

import pytest

# 允许 `python tests/test_state_machine.py` 直接运行
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.ledger.db import AirlockDB  # noqa: E402
from airlock.ledger.models import (  # noqa: E402
    AuditAction,
    Record,
    RecordState,
    insert_record,
    list_audit,
    list_records,
)
from airlock.ledger.state_machine import (  # noqa: E402
    ConcurrentTransition,
    IllegalTransition,
    TransitionSpec,
    UnknownRecord,
    apply_transition,
    confirm_record,
    reject_record,
    reopen_record,
    rollback_record,
)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def db(tmp_path) -> AirlockDB:
    """每个测试独占一份临时 SQLite 文件。"""
    instance = AirlockDB(tmp_path / "airlock.db")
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


def _insert(db: AirlockDB, *records: Record) -> None:
    """便利 helper：一次性插入多条 record。"""
    with db.get_connection() as conn:
        for r in records:
            insert_record(conn, r)
        conn.commit()


# ---------------------------------------------------------------------------
# 合法路径
# ---------------------------------------------------------------------------


def test_confirm_record_writes_confirm_audit(db: AirlockDB) -> None:
    """DRAFT → CONFIRMED：state 迁移 + audit.confirm 行同步落表。"""
    session = 0xA1
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x100))

    spec = confirm_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="sig-confirm-1",
        action_ts="2026-08-10T08:00:00Z",
    )

    assert spec.source == RecordState.DRAFT
    assert spec.target == RecordState.CONFIRMED
    assert spec.audit_action == AuditAction.CONFIRM

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.CONFIRMED
    assert len(audit_rows) == 1
    assert audit_rows[0].action == AuditAction.CONFIRM
    assert audit_rows[0].payload_fnv == 0x100
    assert audit_rows[0].receiver_sig == "sig-confirm-1"
    assert audit_rows[0].operator_id == "<EXAMPLE_OP>"
    assert audit_rows[0].action_ts == "2026-08-10T08:00:00Z"


def test_reject_record_writes_reject_audit(db: AirlockDB) -> None:
    """DRAFT → ROLLED_BACK：state 迁移 + audit.reject 行同步落表。"""
    session = 0xA2
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x200))

    spec = reject_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="sig-reject-1",
        action_ts="2026-08-10T08:01:00Z",
    )
    assert spec.target == RecordState.ROLLED_BACK
    assert spec.audit_action == AuditAction.REJECT

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.ROLLED_BACK
    assert audit_rows[0].action == AuditAction.REJECT


def test_rollback_record_writes_rollback_audit(db: AirlockDB) -> None:
    """CONFIRMED → ROLLED_BACK：必须先 confirm 才能 rollback。"""
    session = 0xA3
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x300))

    confirm_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="sig-c",
        action_ts="2026-08-10T08:02:00Z",
    )

    spec = rollback_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="sig-rb",
        action_ts="2026-08-10T08:03:00Z",
    )
    assert spec.source == RecordState.CONFIRMED
    assert spec.target == RecordState.ROLLED_BACK
    assert spec.audit_action == AuditAction.ROLLBACK

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.ROLLED_BACK
    # 应该恰好两条 audit 行：confirm + rollback。
    assert [r.action for r in audit_rows] == [AuditAction.CONFIRM, AuditAction.ROLLBACK]


def test_reopen_record_no_audit(db: AirlockDB) -> None:
    """ROLLED_BACK → DRAFT 允许，但**不**写 audit 行。"""
    session = 0xA4
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x400))

    reject_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="sig-rej",
        action_ts="2026-08-10T08:04:00Z",
    )
    spec = reopen_record(db, session, 1)
    assert spec.source == RecordState.ROLLED_BACK
    assert spec.target == RecordState.DRAFT
    assert spec.audit_action is None

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.DRAFT
    # audit 只有 reject 一行，没有 reopen 记录。
    assert len(audit_rows) == 1
    assert audit_rows[0].action == AuditAction.REJECT


# ---------------------------------------------------------------------------
# 非法路径
# ---------------------------------------------------------------------------


def test_confirm_already_confirmed_raises(db: AirlockDB) -> None:
    """CONFIRMED → CONFIRMED 非法。"""
    session = 0xB1
    _insert(db, _make_record(record_id=1, session_id=session))
    confirm_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="s",
        action_ts="2026-08-10T08:05:00Z",
    )

    with pytest.raises(IllegalTransition) as exc_info:
        confirm_record(
            db,
            session,
            1,
            operator_id="<EXAMPLE_OP>",
            receiver_sig="s",
            action_ts="2026-08-10T08:06:00Z",
        )
    assert exc_info.value.source == RecordState.CONFIRMED
    assert exc_info.value.target == RecordState.CONFIRMED


def test_rollback_without_confirm_raises(db: AirlockDB) -> None:
    """DRAFT → ROLLED_BACK（用 rollback_record 是非法的；应使用 reject_record）。"""
    session = 0xB2
    _insert(db, _make_record(record_id=1, session_id=session))

    with pytest.raises(IllegalTransition) as exc_info:
        rollback_record(
            db,
            session,
            1,
            operator_id="<EXAMPLE_OP>",
            receiver_sig="s",
            action_ts="2026-08-10T08:07:00Z",
        )
    assert exc_info.value.source == RecordState.DRAFT
    assert exc_info.value.target == RecordState.ROLLED_BACK


def test_reject_already_rolled_back_raises(db: AirlockDB) -> None:
    """ROLLED_BACK → ROLLED_BACK 非法。"""
    session = 0xB3
    _insert(db, _make_record(record_id=1, session_id=session))
    reject_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="s",
        action_ts="2026-08-10T08:08:00Z",
    )

    with pytest.raises(IllegalTransition):
        reject_record(
            db,
            session,
            1,
            operator_id="<EXAMPLE_OP>",
            receiver_sig="s",
            action_ts="2026-08-10T08:09:00Z",
        )


def test_reopen_draft_raises(db: AirlockDB) -> None:
    """DRAFT → DRAFT 非法（即使 reopen_record 也只接受 ROLLED_BACK 来源）。"""
    session = 0xB4
    _insert(db, _make_record(record_id=1, session_id=session))

    with pytest.raises(IllegalTransition) as exc_info:
        reopen_record(db, session, 1)
    assert exc_info.value.source == RecordState.DRAFT
    assert exc_info.value.target == RecordState.DRAFT


def test_apply_transition_unknown_record_raises(db: AirlockDB) -> None:
    """不存在的 record_id 抛 UnknownRecord。"""
    with pytest.raises(UnknownRecord) as exc_info:
        confirm_record(
            db,
            0xB5,
            99,
            operator_id="<EXAMPLE_OP>",
            receiver_sig="s",
            action_ts="2026-08-10T08:10:00Z",
        )
    assert exc_info.value.session_id == 0xB5
    assert exc_info.value.record_id == 99


def test_illegal_transition_does_not_write_audit(db: AirlockDB) -> None:
    """非法迁移必须回滚：state 不变 + audit 行不写。"""
    session = 0xB6
    _insert(db, _make_record(record_id=1, session_id=session))
    confirm_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="s",
        action_ts="2026-08-10T08:11:00Z",
    )

    # 此时 state=CONFIRMED；尝试 reopen → 非法。
    with pytest.raises(IllegalTransition):
        reopen_record(db, session, 1)

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    # state 不变（仍为 CONFIRMED）；audit 行数仍为 1（只有 confirm）。
    assert records[0].state == RecordState.CONFIRMED
    assert len(audit_rows) == 1
    assert audit_rows[0].action == AuditAction.CONFIRM


# ---------------------------------------------------------------------------
# 并发 confirm：恰好一次成功
# ---------------------------------------------------------------------------


def test_concurrent_confirm_exactly_once(tmp_path) -> None:
    """N 个线程并发 confirm 同一 record：恰好 1 次成功，其余 ConcurrentTransition。

    通过共享 db 文件 + WAL 模拟 receiver / confirm workflow 的并发。
    """
    db_path = tmp_path / "concurrent.db"
    db = AirlockDB(db_path)
    db.init_db()

    session = 0xC1
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0xC1F1))

    n_threads = 8
    barrier = threading.Barrier(n_threads)
    successes: list[TransitionSpec] = []
    failures: list[Exception] = []
    lock = threading.Lock()

    def worker() -> None:
        # 每线程独立连接（SQLite 默认 check_same_thread=True）。
        local_db = AirlockDB(db_path)
        try:
            barrier.wait(timeout=5.0)
            spec = confirm_record(
                local_db,
                session,
                1,
                operator_id=f"<OP-{threading.get_ident()}>",
                receiver_sig=f"sig-{threading.get_ident()}",
                action_ts="2026-08-10T08:12:00Z",
            )
            with lock:
                successes.append(spec)
        except (ConcurrentTransition, IllegalTransition, UnknownRecord) as e:
            with lock:
                failures.append(e)

    threads = [threading.Thread(target=worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)
        assert not t.is_alive(), "线程挂死"

    assert len(successes) == 1, f"expected 1 success, got {len(successes)}; failures={failures}"
    # 失败必须是 ConcurrentTransition 或 IllegalTransition（race 间观察到的中间态）。
    assert len(failures) == n_threads - 1
    for f in failures:
        assert isinstance(f, (ConcurrentTransition, IllegalTransition))


def test_concurrent_confirm_audit_row_count(tmp_path) -> None:
    """并发 confirm 后，audit 表中 confirm 行恰好 1 条（spec 幂等并发要求）。"""
    db_path = tmp_path / "concurrent_audit.db"
    db = AirlockDB(db_path)
    db.init_db()

    session = 0xC2
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0xC2F1))

    n_threads = 5
    barrier = threading.Barrier(n_threads)

    def worker() -> None:
        local_db = AirlockDB(db_path)
        barrier.wait(timeout=5.0)
        try:
            confirm_record(
                local_db,
                session,
                1,
                operator_id="<EXAMPLE_OP>",
                receiver_sig="s",
                action_ts="2026-08-10T08:13:00Z",
            )
        except (ConcurrentTransition, IllegalTransition):
            pass

    threads = [threading.Thread(target=worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=10.0)

    with db.get_connection() as conn:
        audit_rows = list_audit(conn, session)
    confirm_rows = [r for r in audit_rows if r.action == AuditAction.CONFIRM]
    assert len(confirm_rows) == 1


# ---------------------------------------------------------------------------
# rollback 不影响其他 record
# ---------------------------------------------------------------------------


def test_rollback_one_record_keeps_others_intact(db: AirlockDB) -> None:
    """rollback 一条 record 后，其它 record 的 state 不变。"""
    session = 0xD1
    _insert(
        db,
        _make_record(record_id=1, session_id=session, raw_fnv=0x101),
        _make_record(record_id=2, session_id=session, raw_fnv=0x102),
        _make_record(record_id=3, session_id=session, raw_fnv=0x103),
    )

    # 三条全部 confirm
    for rid in (1, 2, 3):
        confirm_record(
            db,
            session,
            rid,
            operator_id="<EXAMPLE_OP>",
            receiver_sig=f"s-{rid}",
            action_ts="2026-08-10T08:14:00Z",
        )

    # 仅 rollback 第 2 条
    rollback_record(
        db,
        session,
        2,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="s-rb-2",
        action_ts="2026-08-10T08:15:00Z",
    )

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    states = {r.id: r.state for r in records}
    assert states[1] == RecordState.CONFIRMED
    assert states[2] == RecordState.ROLLED_BACK
    assert states[3] == RecordState.CONFIRMED
    # audit：3 confirm + 1 rollback = 4 行
    assert len(audit_rows) == 4
    actions = [r.action for r in audit_rows]
    assert actions.count(AuditAction.CONFIRM) == 3
    assert actions.count(AuditAction.ROLLBACK) == 1


def test_rollback_one_session_does_not_affect_other_session(db: AirlockDB) -> None:
    """跨 session 的 rollback 互不干扰。"""
    _insert(
        db,
        _make_record(record_id=1, session_id=0xE1, raw_fnv=0xE101),
        _make_record(record_id=1, session_id=0xE2, raw_fnv=0xE201),
    )
    confirm_record(
        db, 0xE1, 1, operator_id="<EXAMPLE_OP>", receiver_sig="s", action_ts="2026-08-10T08:16:00Z"
    )
    confirm_record(
        db, 0xE2, 1, operator_id="<EXAMPLE_OP>", receiver_sig="s", action_ts="2026-08-10T08:16:00Z"
    )

    rollback_record(
        db,
        0xE1,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="s-rb",
        action_ts="2026-08-10T08:17:00Z",
    )

    with db.get_connection() as conn:
        e1_state = list_records(conn, 0xE1)[0].state
        e2_state = list_records(conn, 0xE2)[0].state
    assert e1_state == RecordState.ROLLED_BACK
    assert e2_state == RecordState.CONFIRMED


# ---------------------------------------------------------------------------
# apply_transition 接口（直接调用而非走便利函数）
# ---------------------------------------------------------------------------


def test_apply_transition_returns_spec(db: AirlockDB) -> None:
    """apply_transition 返回的 TransitionSpec 含 source / target / audit_action。"""
    session = 0xF1
    _insert(db, _make_record(record_id=1, session_id=session))

    spec = apply_transition(
        db,
        session,
        1,
        RecordState.CONFIRMED,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="s",
        action_ts="2026-08-10T08:18:00Z",
    )
    assert isinstance(spec, TransitionSpec)
    assert spec.source == RecordState.DRAFT
    assert spec.target == RecordState.CONFIRMED
    assert spec.audit_action == AuditAction.CONFIRM


def test_apply_transition_with_illegal_target_raises(db: AirlockDB) -> None:
    """apply_transition 接受任意 target；非法时抛 IllegalTransition。"""
    session = 0xF2
    _insert(db, _make_record(record_id=1, session_id=session))

    # DRAFT → ROLLED_BACK 用 apply_transition（而非 reject_record）也能走通：
    # 迁移表里这是合法迁移（audit_action=REJECT）。
    spec = apply_transition(
        db,
        session,
        1,
        RecordState.ROLLED_BACK,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="s",
        action_ts="2026-08-10T08:19:00Z",
    )
    assert spec.audit_action == AuditAction.REJECT

    # 但 DRAFT → CONFIRMED 在 state=ROLLED_BACK 下非法。
    with pytest.raises(IllegalTransition):
        apply_transition(
            db,
            session,
            1,
            RecordState.CONFIRMED,
            operator_id="<EXAMPLE_OP>",
            receiver_sig="s",
            action_ts="2026-08-10T08:20:00Z",
        )


# ---------------------------------------------------------------------------
# 审计行原子性：失败事务不留 audit 行
# ---------------------------------------------------------------------------


def test_failed_transition_does_not_orphan_audit_row(db: AirlockDB) -> None:
    """非法迁移回滚：audit 行不被孤立写入。"""
    session = 0xF3
    _insert(db, _make_record(record_id=1, session_id=session))

    with pytest.raises(IllegalTransition):
        # 直接对 DRAFT 调 rollback_record（DRAFT→ROLLED_BACK via rollback 非法）
        rollback_record(
            db,
            session,
            1,
            operator_id="<EXAMPLE_OP>",
            receiver_sig="s",
            action_ts="2026-08-10T08:21:00Z",
        )

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.DRAFT
    assert audit_rows == []


def test_audit_row_metadata(db: AirlockDB) -> None:
    """audit 行的 payload_fnv 等于 record.raw_fnv（视图绑定键一致）。"""
    session = 0xF4
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0xFEED_FACE))

    confirm_record(
        db,
        session,
        1,
        operator_id="<EXAMPLE_OP>",
        receiver_sig="sig-A",
        action_ts="2026-08-10T08:22:00Z",
    )

    with db.get_connection() as conn:
        rows = list_audit(conn, session)
    assert len(rows) == 1
    assert rows[0].payload_fnv == 0xFEED_FACE
    assert rows[0].session_id == session
    assert rows[0].receiver_sig == "sig-A"


# ---------------------------------------------------------------------------
# 异常类型断言
# ---------------------------------------------------------------------------


def test_illegal_transition_is_value_error() -> None:
    """IllegalTransition 是 ValueError 子类，便于 except ValueError 兜底。"""
    assert issubclass(IllegalTransition, ValueError)


def test_concurrent_transition_is_runtime_error() -> None:
    """ConcurrentTransition 是 RuntimeError 子类。"""
    assert issubclass(ConcurrentTransition, RuntimeError)


def test_unknown_record_is_key_error() -> None:
    """UnknownRecord 是 KeyError 子类。"""
    assert issubclass(UnknownRecord, KeyError)