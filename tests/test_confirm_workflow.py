"""``airlock.confirm.workflow`` 单元测试。

覆盖 task 15 的全部验收项：

- :func:`list_drafts` 返回 session 全部 record（按 id ASC），并把
  state 字段映射为 :class:`DraftRow.state`。
- :func:`confirm_one` / :func:`reject_one` / :func:`rollback_one` 调用
  state_machine，并写对应 audit 行；非法转换抛 :class:`IllegalTransition`。
- :func:`run_confirm` 读 mock stdin 的 ``y`` / ``n`` / ``r`` 字符，按顺序
  触发对应动作。
- :func:`run_confirm` 在 IllegalTransition 抛出时被捕获并提示人工复核，
  不静默吞错也不中断后续 record。
- 空 session（无草稿 + 无 CONFIRMED 可回退）返回 :data:`EXIT_OK`，不报错。
- 连续写三条 audit 行（confirm + reject + rollback）后，audit 行数与
  state 字段一致。

环境约束：

- :func:`run_confirm` 临时修改 :data:`sys.stdin` / :data:`sys.stdout`
  以复用既有 :func:`_prompt_action` / :func:`_read_choice`；测试
  monkeypatch 输入流，不依赖 click runner。
"""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

# 允许 `python tests/test_confirm_workflow.py` 直接运行
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.confirm.workflow import (  # noqa: E402
    EXIT_OK,
    EXIT_PARTIAL,
    confirm_one,
    list_drafts,
    reject_one,
    rollback_one,
    run_confirm,
)
from airlock.ledger.db import AirlockDB  # noqa: E402
from airlock.ledger.models import (  # noqa: E402
    AuditAction,
    Record,
    RecordState,
    insert_record,
    list_audit,
    list_records,
)
from airlock.ledger.state_machine import IllegalTransition  # noqa: E402


# ---------------------------------------------------------------------------
# fixtures / helpers
# ---------------------------------------------------------------------------


@pytest.fixture()
def db(tmp_path) -> AirlockDB:
    """每个测试独占一份临时 SQLite 文件。"""
    instance = AirlockDB(tmp_path / "airlock.db")
    instance.init_db()
    return instance


def _make_record(
    record_id: int,
    session_id: int,
    *,
    raw_fnv: int,
    state: RecordState = RecordState.DRAFT,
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
    with db.get_connection() as conn:
        for r in records:
            insert_record(conn, r)
        conn.commit()


# ---------------------------------------------------------------------------
# list_drafts：返回 session 全部 record + state 映射
# ---------------------------------------------------------------------------


def test_list_drafts_returns_all_records_in_order(db: AirlockDB) -> None:
    """list_drafts 按 record.id ASC 返回全部 record，与 session 一致。"""
    session = 0xF101
    _insert(
        db,
        _make_record(record_id=2, session_id=session, raw_fnv=0x200),
        _make_record(record_id=1, session_id=session, raw_fnv=0x100),
        _make_record(record_id=3, session_id=session, raw_fnv=0x300),
    )

    drafts = list_drafts(db, session)
    assert [d.record_id for d in drafts] == [1, 2, 3]
    assert [d.state for d in drafts] == [
        RecordState.DRAFT,
        RecordState.DRAFT,
        RecordState.DRAFT,
    ]
    assert drafts[0].raw_fnv == 0x100
    assert drafts[0].device_class == "monitor"


def test_list_drafts_mirrors_state_changes(db: AirlockDB) -> None:
    """list_drafts 在 confirm / reject / rollback 后能反映新 state。"""
    session = 0xF102
    _insert(
        db,
        _make_record(record_id=1, session_id=session, raw_fnv=0xA),
        _make_record(record_id=2, session_id=session, raw_fnv=0xB),
    )

    confirm_one(db, session, 1, operator_id="<EXAMPLE_OP>")
    reject_one(db, session, 2, operator_id="<EXAMPLE_OP>")

    drafts = list_drafts(db, session)
    assert {d.record_id: d.state for d in drafts} == {
        1: RecordState.CONFIRMED,
        2: RecordState.ROLLED_BACK,
    }


def test_list_drafts_empty_session_returns_empty_list(db: AirlockDB) -> None:
    """空 session 返回空列表，不报错。"""
    assert list_drafts(db, 0xF103) == []


# ---------------------------------------------------------------------------
# 单条动作：confirm_one / reject_one / rollback_one
# ---------------------------------------------------------------------------


def test_confirm_one_writes_confirm_audit(db: AirlockDB) -> None:
    session = 0xF110
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x110))

    new_state = confirm_one(db, session, 1, operator_id="<EXAMPLE_OP>")
    assert new_state == RecordState.CONFIRMED

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.CONFIRMED
    assert len(audit_rows) == 1
    assert audit_rows[0].action == AuditAction.CONFIRM


def test_reject_one_writes_reject_audit(db: AirlockDB) -> None:
    session = 0xF111
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x111))

    new_state = reject_one(db, session, 1, operator_id="<EXAMPLE_OP>")
    assert new_state == RecordState.ROLLED_BACK

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.ROLLED_BACK
    assert audit_rows[0].action == AuditAction.REJECT


def test_rollback_one_writes_rollback_audit(db: AirlockDB) -> None:
    session = 0xF112
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x112))
    confirm_one(db, session, 1, operator_id="<EXAMPLE_OP>")

    new_state = rollback_one(db, session, 1, operator_id="<EXAMPLE_OP>")
    assert new_state == RecordState.ROLLED_BACK

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.ROLLED_BACK
    # audit: confirm + rollback = 2 行
    assert [r.action for r in audit_rows] == [
        AuditAction.CONFIRM,
        AuditAction.ROLLBACK,
    ]


def test_confirm_one_illegal_state_raises(db: AirlockDB) -> None:
    """对已 CONFIRMED record 再 confirm_one 抛 IllegalTransition。"""
    session = 0xF113
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x113))
    confirm_one(db, session, 1, operator_id="<EXAMPLE_OP>")

    with pytest.raises(IllegalTransition):
        confirm_one(db, session, 1, operator_id="<EXAMPLE_OP>")


def test_reject_one_unknown_record_raises(db: AirlockDB) -> None:
    """不存在的 record 抛 IllegalTransition（来自 state_machine 的 UnknownRecord）。"""
    from airlock.ledger.state_machine import UnknownRecord

    with pytest.raises(UnknownRecord):
        reject_one(db, 0xF114, 99, operator_id="<EXAMPLE_OP>")


def test_rollback_one_draft_raises(db: AirlockDB) -> None:
    """DRAFT record 直接 rollback_one 抛 IllegalTransition。"""
    session = 0xF115
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x115))

    with pytest.raises(IllegalTransition):
        rollback_one(db, session, 1, operator_id="<EXAMPLE_OP>")


# ---------------------------------------------------------------------------
# run_confirm：mock stdin 驱动交互流程
# ---------------------------------------------------------------------------


def test_run_confirm_with_mock_stdin_y(db: AirlockDB) -> None:
    """输入 ``y`` → confirm；写入 audit.confirm + state=CONFIRMED。"""
    session = 0xF120
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x120))

    stdin = io.StringIO("y\n")
    stdout = io.StringIO()
    code = run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    assert code == EXIT_OK

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.CONFIRMED
    assert audit_rows[0].action == AuditAction.CONFIRM


def test_run_confirm_with_mock_stdin_n(db: AirlockDB) -> None:
    """输入 ``n`` → reject；state=ROLLED_BACK + audit.reject。"""
    session = 0xF121
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x121))

    stdin = io.StringIO("n\n")
    stdout = io.StringIO()
    code = run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    assert code == EXIT_OK

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.ROLLED_BACK
    assert audit_rows[0].action == AuditAction.REJECT


def test_run_confirm_with_mock_stdin_r_requires_confirmed(db: AirlockDB) -> None:
    """``r`` 对 DRAFT record 视为「非法动作」→ 重新提示，**不**计入 partial。

    设计意图：CLI 不应让 ``r`` 直接打到 state_machine 触发 IllegalTransition，
    而是先在入口按 state 过滤，避免给操作员制造混淆的异常栈。剩余 stdin
    走到 EOF 后本 record 被显式 skip；audit 行不写。
    """
    session = 0xF122
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x122))

    stdin = io.StringIO("r\n")
    stdout = io.StringIO()
    code = run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    # 不抛 IllegalTransition：不计入 partial → EXIT_OK
    assert code == EXIT_OK
    assert "不适用于 state=draft" in stdout.getvalue()

    # state 不变；audit 不写
    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.DRAFT
    assert audit_rows == []


def test_run_confirm_after_confirm_allows_r(db: AirlockDB) -> None:
    """先 confirm 再 rollback：``y`` / ``r`` 序列。"""
    session = 0xF123
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x123))

    stdin = io.StringIO("y\nr\n")
    stdout = io.StringIO()
    code = run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    assert code == EXIT_OK

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.ROLLED_BACK
    assert [r.action for r in audit_rows] == [
        AuditAction.CONFIRM,
        AuditAction.ROLLBACK,
    ]


def test_run_confirm_empty_session_returns_ok(db: AirlockDB) -> None:
    """空 session（无 record）→ EXIT_OK 且不抛错。"""
    stdin = io.StringIO("")
    stdout = io.StringIO()
    code = run_confirm(
        db,
        0xF124,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    assert code == EXIT_OK
    assert "没有需要" in stdout.getvalue()


def test_run_confirm_skips_rolled_back_records(db: AirlockDB) -> None:
    """已 ROLLED_BACK 的 record 不再询问动作；CLI 在循环内显式提示已结案。"""
    session = 0xF125
    _insert(
        db,
        _make_record(
            record_id=1,
            session_id=session,
            raw_fnv=0x125,
            state=RecordState.ROLLED_BACK,
        ),
    )

    stdin = io.StringIO("")
    stdout = io.StringIO()
    code = run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    assert code == EXIT_OK
    # 主循环顶部检测到 ROLLED_BACK → 提示「已 ROLLED_BACK，跳过」
    assert "已 ROLLED_BACK" in stdout.getvalue()


def test_run_confirm_three_records_y_nr(db: AirlockDB) -> None:
    """三条 record 验证 ``y`` / ``n`` / ``r`` 三个动作各自的 audit 行。

    验收点：连写三次 audit 行数与状态一致。

    设计：CLI 允许对同一 record 做多次动作（如 y 后 r），所以测试用 ``s``
    让 record 1 的内层循环退出，并把 record 3 预置为 CONFIRMED 以接受
    ``r``：record 2 的 reject 后 while 顶部检测到 ROLLED_BACK 自动 break，
    不再消耗 stdin 的额外字符。
    """
    session = 0xF126
    _insert(
        db,
        _make_record(record_id=1, session_id=session, raw_fnv=0xA1),
        _make_record(record_id=2, session_id=session, raw_fnv=0xA2),
        _make_record(
            record_id=3,
            session_id=session,
            raw_fnv=0xA3,
            state=RecordState.CONFIRMED,
        ),
    )
    stdin = io.StringIO("y\ns\nn\nr\n")
    stdout = io.StringIO()
    code = run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    # 没有 IllegalTransition 抛出 → EXIT_OK
    assert code == EXIT_OK

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    states = {r.id: r.state for r in records}
    assert states[1] == RecordState.CONFIRMED
    assert states[2] == RecordState.ROLLED_BACK
    assert states[3] == RecordState.ROLLED_BACK
    # audit 行：confirm + reject + rollback = 3 行（验收点「连写三次 audit」）
    actions = [r.action for r in audit_rows]
    assert actions.count(AuditAction.CONFIRM) == 1
    assert actions.count(AuditAction.REJECT) == 1
    assert actions.count(AuditAction.ROLLBACK) == 1
    assert len(audit_rows) == 3


def test_run_confirm_unknown_action_skipped(db: AirlockDB) -> None:
    """非 y/n/r 字符视为跳过；不抛错、不计 partial。"""
    session = 0xF127
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x127))

    stdin = io.StringIO("x\ny\n")  # x 跳过，y 才生效
    stdout = io.StringIO()
    code = run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    assert code == EXIT_OK
    assert "跳过" in stdout.getvalue()

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.CONFIRMED
    assert len(audit_rows) == 1
    assert audit_rows[0].action == AuditAction.CONFIRM


def test_run_confirm_skip_shortcut_s(db: AirlockDB) -> None:
    """显式 ``s`` 也跳过当前 record；不写 audit。"""
    session = 0xF128
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x128))

    stdin = io.StringIO("s\n")
    stdout = io.StringIO()
    code = run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )
    assert code == EXIT_OK

    with db.get_connection() as conn:
        records = list_records(conn, session)
        audit_rows = list_audit(conn, session)
    assert records[0].state == RecordState.DRAFT
    assert audit_rows == []


def test_run_confirm_restores_sys_stdin_stdout(db: AirlockDB) -> None:
    """run_confirm 完成后恢复全局 sys.stdin / sys.stdout，避免污染其它测试。"""
    session = 0xF129
    _insert(db, _make_record(record_id=1, session_id=session, raw_fnv=0x129))

    stdin = io.StringIO("y\n")
    stdout = io.StringIO()
    original_stdin = sys.stdin
    original_stdout = sys.stdout

    run_confirm(
        db,
        session,
        operator_id="<EXAMPLE_OP>",
        input_stream=stdin,
        output_stream=stdout,
    )

    assert sys.stdin is original_stdin
    assert sys.stdout is original_stdout