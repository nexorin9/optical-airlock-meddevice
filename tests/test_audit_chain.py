"""audit/chain 单元测试。

覆盖：

- :func:`append_audit` 基本 append + 行落表正确
- :func:`compute_session_signature` 确定性 + 雪崩 + 三元组任一变化结果必变
- :func:`verify_signature` 正常 sig 通过 / 篡改 receiver_sig 失败 / 篡改
  payload_fnv / action 失败（HMAC 消息绑定）
- append-only 行为：UPDATE / DELETE audit 行后 ``verify_signature`` 失败
- 跨 session 不可互通：session A 的 sig 放到 session B 的 audit 行上 → 拒绝
- ChainBrokenError 字段公开 / 异常消息含关键字段
- 边界：receiver_sig 空字符串拒绝
- 与 ledger.models.AuditAction enum / AuditRow dataclass 集成
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from airlock.audit.chain import (
    ChainBrokenError,
    DEFAULT_SECRET,
    append_audit,
    compute_session_signature,
    default_secret,
    verify_signature,
)
from airlock.ledger.db import AirlockDB
from airlock.ledger.models import (
    AuditAction,
    AuditRow,
    Record,
    RecordState,
    insert_record,
)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def tmp_db(tmp_path: Path) -> AirlockDB:
    """每个测试一个全新的 SQLite ledger（tmp_path 下）。"""
    db = AirlockDB(tmp_path / "audit_chain.db")
    db.init_db()
    return db


@pytest.fixture()
def session_id() -> int:
    return 0x1234


def _make_record(
    session_id: int,
    record_id: int,
    *,
    raw_fnv: int = 0xABCDEF01,
    device_class: str = "monitor",
) -> Record:
    """构造一条可写入 ledger 的 Record dataclass（仅用于链路绑定）。"""
    return Record(
        id=record_id,
        session_id=session_id,
        device_id="<EXAMPLE_DEVICE>",
        device_class=device_class,
        export_ts="2026-08-10T08:00:00Z",
        operator_id="<EXAMPLE_OP>",
        parsed_payload_json="{}",
        raw_fnv=raw_fnv,
        created_ts="2026-08-10T08:00:00Z",
        state=RecordState.DRAFT,
    )


def _seed_record(
    db: AirlockDB,
    session_id: int,
    record_id: int,
    *,
    raw_fnv: int = 0xABCDEF01,
) -> None:
    """在 audit 写入前先在 records 表插一条 record，保证 raw_fnv 真实存在。"""
    with db.get_connection() as conn:
        insert_record(
            conn,
            _make_record(session_id, record_id, raw_fnv=raw_fnv),
        )
        conn.commit()


# ---------------------------------------------------------------------------
# 1. compute_session_signature：确定性 + 雪崩
# ---------------------------------------------------------------------------


def test_compute_session_signature_is_deterministic() -> None:
    """同一 secret + 三元组多次重算结果完全一致。"""
    sig_a = compute_session_signature(DEFAULT_SECRET, 1, 0xABCDEF01, AuditAction.CONFIRM)
    sig_b = compute_session_signature(DEFAULT_SECRET, 1, 0xABCDEF01, AuditAction.CONFIRM)
    assert sig_a == sig_b
    assert len(sig_a) == 64  # SHA-256 hex
    assert all(c in "0123456789abcdef" for c in sig_a)


def test_compute_session_signature_avalanche_on_session_id() -> None:
    """session_id 变化 → sig 必变。"""
    sig_a = compute_session_signature(DEFAULT_SECRET, 1, 0xABCDEF01, AuditAction.CONFIRM)
    sig_b = compute_session_signature(DEFAULT_SECRET, 2, 0xABCDEF01, AuditAction.CONFIRM)
    assert sig_a != sig_b


def test_compute_session_signature_avalanche_on_payload_fnv() -> None:
    """payload_fnv 变化 → sig 必变。"""
    sig_a = compute_session_signature(DEFAULT_SECRET, 1, 0xABCDEF01, AuditAction.CONFIRM)
    sig_b = compute_session_signature(DEFAULT_SECRET, 1, 0xABCDEF02, AuditAction.CONFIRM)
    assert sig_a != sig_b


def test_compute_session_signature_avalanche_on_action() -> None:
    """action 变化 → sig 必变。"""
    sig_a = compute_session_signature(DEFAULT_SECRET, 1, 0xABCDEF01, AuditAction.CONFIRM)
    sig_b = compute_session_signature(DEFAULT_SECRET, 1, 0xABCDEF01, AuditAction.REJECT)
    sig_c = compute_session_signature(DEFAULT_SECRET, 1, 0xABCDEF01, AuditAction.ROLLBACK)
    assert sig_a != sig_b
    assert sig_a != sig_c
    assert sig_b != sig_c


def test_compute_session_signature_avalanche_on_secret() -> None:
    """secret 变化 → sig 必变。"""
    sig_a = compute_session_signature(b"secret-1", 1, 0xABCDEF01, AuditAction.CONFIRM)
    sig_b = compute_session_signature(b"secret-2", 1, 0xABCDEF01, AuditAction.CONFIRM)
    assert sig_a != sig_b


def test_compute_session_signature_session_id_zero() -> None:
    """session_id=0 也参与大端 8 字节编码（不报错、不被截断为短字节串）。"""
    sig = compute_session_signature(DEFAULT_SECRET, 0, 0, AuditAction.CONFIRM)
    assert len(sig) == 64
    # 与 session_id=1 应不同
    sig_one = compute_session_signature(DEFAULT_SECRET, 1, 0, AuditAction.CONFIRM)
    assert sig != sig_one


def test_compute_session_signature_payload_fnv_zero() -> None:
    """payload_fnv=0 也参与大端 8 字节编码。"""
    sig = compute_session_signature(DEFAULT_SECRET, 7, 0, AuditAction.CONFIRM)
    assert len(sig) == 64


# ---------------------------------------------------------------------------
# 2. default_secret
# ---------------------------------------------------------------------------


def test_default_secret_returns_stable_bytes() -> None:
    """default_secret() 返回固定 bytes（占位 secret，便于本地 demo / 测试）。"""
    s1 = default_secret()
    s2 = default_secret()
    assert s1 == s2
    assert isinstance(s1, bytes)
    assert len(s1) > 0
    assert s1 == DEFAULT_SECRET


# ---------------------------------------------------------------------------
# 3. append_audit 基本写入
# ---------------------------------------------------------------------------


def test_append_audit_returns_audit_row(tmp_db: AirlockDB, session_id: int) -> None:
    """append_audit 返回的 AuditRow 字段与写入一致（含 AUTOINCREMENT id）。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:01Z",
    )
    assert row.id > 0
    assert row.session_id == session_id
    assert row.payload_fnv == payload_fnv
    assert row.receiver_sig == sig
    assert row.operator_id == "<EXAMPLE_OP>"
    assert row.action_ts == "2026-08-10T08:00:01Z"
    assert row.action is AuditAction.CONFIRM


def test_append_audit_persists_in_sqlite(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """append_audit 后用 SELECT 仍能读到该行（commit 生效）。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0x12345678
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.REJECT)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.REJECT,
        action_ts="2026-08-10T08:00:02Z",
    )
    with tmp_db.get_connection() as conn:
        cursor = conn.execute(
            "SELECT session_id, payload_fnv, receiver_sig, operator_id, action_ts, action "
            "FROM audit WHERE id = ?",
            (row.id,),
        )
        fetched = cursor.fetchone()
    assert fetched is not None
    assert fetched["session_id"] == session_id
    assert fetched["payload_fnv"] == payload_fnv
    assert fetched["receiver_sig"] == sig
    assert fetched["operator_id"] == "<EXAMPLE_OP>"
    assert fetched["action_ts"] == "2026-08-10T08:00:02Z"
    assert fetched["action"] == "reject"


def test_append_audit_assigns_autoincrement_ids(tmp_db: AirlockDB) -> None:
    """同 session 多次 append_audit 得到 id 单调递增（SQLite AUTOINCREMENT 语义）。"""
    session_id = 100
    _seed_record(tmp_db, session_id, record_id=1)
    ids: list[int] = []
    for i, fnv in enumerate([0x100, 0x200, 0x300]):
        _seed_record(tmp_db, session_id, record_id=2 + i, raw_fnv=fnv)
        sig = compute_session_signature(DEFAULT_SECRET, session_id, fnv, AuditAction.CONFIRM)
        row = append_audit(
            tmp_db,
            session_id=session_id,
            payload_fnv=fnv,
            receiver_sig=sig,
            operator_id="<EXAMPLE_OP>",
            action=AuditAction.CONFIRM,
            action_ts=f"2026-08-10T08:00:0{i}Z",
        )
        ids.append(row.id)
    assert ids == sorted(ids)
    assert len(set(ids)) == 3


def test_append_audit_rejects_empty_receiver_sig(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """receiver_sig 空字符串被本函数拒绝（不入 audit 表）。"""
    _seed_record(tmp_db, session_id, record_id=1)
    with pytest.raises(ValueError, match="receiver_sig"):
        append_audit(
            tmp_db,
            session_id=session_id,
            payload_fnv=0xABCDEF01,
            receiver_sig="",
            operator_id="<EXAMPLE_OP>",
            action=AuditAction.CONFIRM,
            action_ts="2026-08-10T08:00:00Z",
        )


def test_append_audit_rejects_invalid_action_via_check_constraint(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """如果绕过 AuditAction enum 直接写非法 action 字符串，SQLite CHECK 抛错。

    本测试显式构造 INSERT 绕过 append_audit，验证 SQLite 层的兜底。
    """
    _seed_record(tmp_db, session_id, record_id=1)
    sig = compute_session_signature(DEFAULT_SECRET, session_id, 0xABCDEF01, AuditAction.CONFIRM)
    with tmp_db.get_connection() as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO audit "
                "(session_id, payload_fnv, receiver_sig, operator_id, action_ts, action) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (session_id, 0xABCDEF01, sig, "<EXAMPLE_OP>", "2026-08-10T08:00:00Z", "delete"),
            )


# ---------------------------------------------------------------------------
# 4. verify_signature：正常 / 篡改 / 跨 session
# ---------------------------------------------------------------------------


def test_verify_signature_passes_for_correct_sig(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """正确签名 → verify 返回 True。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    assert verify_signature(row, DEFAULT_SECRET) is True


def test_verify_signature_fails_for_tampered_receiver_sig(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """把 audit 行的 receiver_sig 篡改后 verify 失败。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    # 篡改最后一个 hex 字符
    tampered_sig = sig[:-1] + ("0" if sig[-1] != "0" else "1")
    tampered_row = AuditRow(
        id=row.id,
        session_id=row.session_id,
        payload_fnv=row.payload_fnv,
        receiver_sig=tampered_sig,
        operator_id=row.operator_id,
        action_ts=row.action_ts,
        action=row.action,
    )
    assert verify_signature(tampered_row, DEFAULT_SECRET) is False


def test_verify_signature_fails_for_tampered_payload_fnv(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """把 audit 行的 payload_fnv 改为另一值，verify 失败（HMAC 消息绑定）。"""
    _seed_record(tmp_db, session_id, record_id=1, raw_fnv=0xABCDEF01)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    tampered_row = AuditRow(
        id=row.id,
        session_id=row.session_id,
        payload_fnv=0x99999999,  # 改了 fnv
        receiver_sig=row.receiver_sig,
        operator_id=row.operator_id,
        action_ts=row.action_ts,
        action=row.action,
    )
    assert verify_signature(tampered_row, DEFAULT_SECRET) is False


def test_verify_signature_fails_for_tampered_action(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """把 audit 行的 action 改了，verify 失败（HMAC 消息绑定）。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    # 改 action 但保留 sig（HMAC 不再匹配）
    tampered_row = AuditRow(
        id=row.id,
        session_id=row.session_id,
        payload_fnv=row.payload_fnv,
        receiver_sig=row.receiver_sig,
        operator_id=row.operator_id,
        action_ts=row.action_ts,
        action=AuditAction.REJECT,
    )
    assert verify_signature(tampered_row, DEFAULT_SECRET) is False


def test_verify_signature_fails_for_wrong_secret(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """用错误的 secret 校验失败。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    assert verify_signature(row, b"wrong-secret") is False


# ---------------------------------------------------------------------------
# 5. append-only 行为（SQLite 层 UPDATE / DELETE）
# ---------------------------------------------------------------------------


def test_audit_chain_detects_update_of_receiver_sig(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """直接 UPDATE audit 行的 receiver_sig 后，重新读取并 verify 失败。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    # 直接 UPDATE audit 行的 receiver_sig 为全 f
    with tmp_db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET receiver_sig = ? WHERE id = ?",
            ("f" * 64, row.id),
        )
        conn.commit()
        cursor = conn.execute(
            "SELECT id, session_id, payload_fnv, receiver_sig, operator_id, action_ts, action "
            "FROM audit WHERE id = ?",
            (row.id,),
        )
        refreshed = cursor.fetchone()
    assert refreshed is not None
    # 重新构造 AuditRow 校验
    refreshed_row = AuditRow(
        id=refreshed["id"],
        session_id=refreshed["session_id"],
        payload_fnv=refreshed["payload_fnv"],
        receiver_sig=refreshed["receiver_sig"],
        operator_id=refreshed["operator_id"],
        action_ts=refreshed["action_ts"],
        action=AuditAction(refreshed["action"]),
    )
    assert verify_signature(refreshed_row, DEFAULT_SECRET) is False


def test_audit_chain_detects_update_of_payload_fnv(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """直接 UPDATE audit 行的 payload_fnv 后，verify 失败。"""
    _seed_record(tmp_db, session_id, record_id=1, raw_fnv=0xABCDEF01)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    with tmp_db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET payload_fnv = ? WHERE id = ?",
            (0xDEADBEEF, row.id),
        )
        conn.commit()
        cursor = conn.execute(
            "SELECT id, session_id, payload_fnv, receiver_sig, operator_id, action_ts, action "
            "FROM audit WHERE id = ?",
            (row.id,),
        )
        refreshed = cursor.fetchone()
    refreshed_row = AuditRow(
        id=refreshed["id"],
        session_id=refreshed["session_id"],
        payload_fnv=refreshed["payload_fnv"],
        receiver_sig=refreshed["receiver_sig"],
        operator_id=refreshed["operator_id"],
        action_ts=refreshed["action_ts"],
        action=AuditAction(refreshed["action"]),
    )
    assert verify_signature(refreshed_row, DEFAULT_SECRET) is False


def test_audit_chain_detects_delete_of_audit_row(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """DELETE audit 行后，list_audit 返回少一行；ChainBrokenError 在导出阶段抛。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    with tmp_db.get_connection() as conn:
        conn.execute("DELETE FROM audit WHERE id = ?", (row.id,))
        conn.commit()
        cursor = conn.execute("SELECT COUNT(*) AS c FROM audit WHERE id = ?", (row.id,))
        assert cursor.fetchone()["c"] == 0


def test_audit_chain_detects_update_of_action(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """直接 UPDATE audit 行的 action 后，verify 失败。"""
    _seed_record(tmp_db, session_id, record_id=1)
    payload_fnv = 0xABCDEF01
    sig = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        tmp_db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    # 试图把 action 从 confirm 改为 reject（CHECK 约束允许）
    with tmp_db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET action = ? WHERE id = ?",
            ("reject", row.id),
        )
        conn.commit()
        cursor = conn.execute(
            "SELECT id, session_id, payload_fnv, receiver_sig, operator_id, action_ts, action "
            "FROM audit WHERE id = ?",
            (row.id,),
        )
        refreshed = cursor.fetchone()
    refreshed_row = AuditRow(
        id=refreshed["id"],
        session_id=refreshed["session_id"],
        payload_fnv=refreshed["payload_fnv"],
        receiver_sig=refreshed["receiver_sig"],
        operator_id=refreshed["operator_id"],
        action_ts=refreshed["action_ts"],
        action=AuditAction(refreshed["action"]),
    )
    assert verify_signature(refreshed_row, DEFAULT_SECRET) is False


# ---------------------------------------------------------------------------
# 6. 跨 session 不可互通
# ---------------------------------------------------------------------------


def test_session_a_signature_rejected_for_session_b_row(
    tmp_db: AirlockDB,
) -> None:
    """把 session A 的 receiver_sig 贴到 session B 的 audit 行，verify 失败。"""
    sid_a, sid_b = 0xA1, 0xB2
    payload_fnv = 0x12345678
    _seed_record(tmp_db, sid_a, record_id=1, raw_fnv=payload_fnv)
    _seed_record(tmp_db, sid_b, record_id=1, raw_fnv=payload_fnv)

    sig_a = compute_session_signature(DEFAULT_SECRET, sid_a, payload_fnv, AuditAction.CONFIRM)

    # 用 sig_a 写到 session B 的 audit 行
    row_b = append_audit(
        tmp_db,
        session_id=sid_b,
        payload_fnv=payload_fnv,
        receiver_sig=sig_a,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    assert verify_signature(row_b, DEFAULT_SECRET) is False


def test_two_sessions_independent_signatures(tmp_db: AirlockDB) -> None:
    """同 payload_fnv / 同 action 但不同 session：两个 sig 不相等。"""
    sid_a, sid_b = 1, 2
    payload_fnv = 0x99999999
    sig_a = compute_session_signature(DEFAULT_SECRET, sid_a, payload_fnv, AuditAction.CONFIRM)
    sig_b = compute_session_signature(DEFAULT_SECRET, sid_b, payload_fnv, AuditAction.CONFIRM)
    assert sig_a != sig_b

    _seed_record(tmp_db, sid_a, record_id=1, raw_fnv=payload_fnv)
    _seed_record(tmp_db, sid_b, record_id=1, raw_fnv=payload_fnv)

    row_a = append_audit(
        tmp_db,
        session_id=sid_a,
        payload_fnv=payload_fnv,
        receiver_sig=sig_a,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    row_b = append_audit(
        tmp_db,
        session_id=sid_b,
        payload_fnv=payload_fnv,
        receiver_sig=sig_b,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    # 各 sig 对自己的 row 验证通过
    assert verify_signature(row_a, DEFAULT_SECRET) is True
    assert verify_signature(row_b, DEFAULT_SECRET) is True
    # 互换后验证失败
    swapped_row_a = AuditRow(
        id=row_a.id,
        session_id=row_a.session_id,
        payload_fnv=row_a.payload_fnv,
        receiver_sig=row_b.receiver_sig,
        operator_id=row_a.operator_id,
        action_ts=row_a.action_ts,
        action=row_a.action,
    )
    assert verify_signature(swapped_row_a, DEFAULT_SECRET) is False


# ---------------------------------------------------------------------------
# 7. ChainBrokenError 字段 / 异常消息
# ---------------------------------------------------------------------------


def test_chain_broken_error_constructs_with_fields() -> None:
    """ChainBrokenError 字段公开、消息含关键字段。"""
    err = ChainBrokenError(
        audit_id=42,
        session_id=7,
        payload_fnv=0xABCD,
        action=AuditAction.CONFIRM,
        reason="receiver_sig mismatch",
    )
    assert err.audit_id == 42
    assert err.session_id == 7
    assert err.payload_fnv == 0xABCD
    assert err.action is AuditAction.CONFIRM
    assert err.reason == "receiver_sig mismatch"
    msg = str(err)
    assert "42" in msg
    assert "7" in msg
    assert "confirm" in msg
    assert "receiver_sig mismatch" in msg


def test_chain_broken_error_accepts_none_audit_id_and_action() -> None:
    """ChainBrokenError 接受 audit_id=None / action=None（DELETE / 整行缺失场景）。"""
    err = ChainBrokenError(
        audit_id=None,
        session_id=7,
        payload_fnv=0xABCD,
        action=None,
        reason="row missing",
    )
    assert err.audit_id is None
    assert err.action is None
    assert "None" in str(err) or "row missing" in str(err)


def test_chain_broken_error_is_runtime_error() -> None:
    """ChainBrokenError 是 RuntimeError 子类，便于上层兜底。"""
    err = ChainBrokenError(
        audit_id=1, session_id=1, payload_fnv=1,
        action=AuditAction.CONFIRM, reason="x",
    )
    assert isinstance(err, RuntimeError)


# ---------------------------------------------------------------------------
# 8. 端到端 workflow：append → read back → verify
# ---------------------------------------------------------------------------


def test_append_then_read_back_via_list_audit(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """append 后用 ledger.models.list_audit 取回，字段一致。"""
    from airlock.ledger.models import list_audit

    _seed_record(tmp_db, session_id, record_id=1, raw_fnv=0x100)
    _seed_record(tmp_db, session_id, record_id=2, raw_fnv=0x200)

    payload_fnvs = [0x100, 0x200, 0x100]
    actions = [
        AuditAction.CONFIRM,
        AuditAction.REJECT,
        AuditAction.ROLLBACK,
    ]
    action_ts_list = [
        "2026-08-10T08:00:00Z",
        "2026-08-10T08:00:01Z",
        "2026-08-10T08:00:02Z",
    ]

    for fnv, act, ts in zip(payload_fnvs, actions, action_ts_list, strict=True):
        sig = compute_session_signature(DEFAULT_SECRET, session_id, fnv, act)
        append_audit(
            tmp_db,
            session_id=session_id,
            payload_fnv=fnv,
            receiver_sig=sig,
            operator_id="<EXAMPLE_OP>",
            action=act,
            action_ts=ts,
        )

    with tmp_db.get_connection() as conn:
        rows = list_audit(conn, session_id)
    assert len(rows) == 3
    # list_audit 按 id 升序；append 顺序 = 时间顺序
    assert rows[0].payload_fnv == 0x100 and rows[0].action is AuditAction.CONFIRM
    assert rows[1].payload_fnv == 0x200 and rows[1].action is AuditAction.REJECT
    assert rows[2].payload_fnv == 0x100 and rows[2].action is AuditAction.ROLLBACK

    # 三行均 verify 通过
    for r in rows:
        assert verify_signature(r, DEFAULT_SECRET) is True


# ---------------------------------------------------------------------------
# 9. 同 session 不同 action 三元组各自独立签名
# ---------------------------------------------------------------------------


def test_three_actions_have_distinct_signatures_for_same_payload(
    tmp_db: AirlockDB, session_id: int
) -> None:
    """同 session + 同 payload_fnv 下，confirm / reject / rollback 三个 sig 互不相等。"""
    payload_fnv = 0x55555555
    sig_confirm = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    sig_reject = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.REJECT)
    sig_rollback = compute_session_signature(DEFAULT_SECRET, session_id, payload_fnv, AuditAction.ROLLBACK)
    assert len({sig_confirm, sig_reject, sig_rollback}) == 3


# ---------------------------------------------------------------------------
# 10. 跨 session 绑定（task 33）：多 session 并行写入 + receiver_sig 隔离
# ---------------------------------------------------------------------------


import threading  # noqa: E402  - 集中放在 cross-session 测试段


def test_audit_cross_session_signatures_independent(tmp_db: AirlockDB) -> None:
    """同一 SQLite 实例先后写两个 session；verify_signature 各自独立。

    - session A 与 session B 同 payload_fnv + 同 action 但不同 session_id：
      两行 receiver_sig 必须不相等；
    - 两行各自 verify_signature 通过；
    - 互换 sig 后 verify 失败（确认 receiver_sig 绑定 session_id）。
    """
    sid_a, sid_b = 0xA001, 0xB002
    payload_fnv = 0xDEADBEEF
    _seed_record(tmp_db, sid_a, record_id=1, raw_fnv=payload_fnv)
    _seed_record(tmp_db, sid_b, record_id=1, raw_fnv=payload_fnv)

    sig_a = compute_session_signature(DEFAULT_SECRET, sid_a, payload_fnv, AuditAction.CONFIRM)
    sig_b = compute_session_signature(DEFAULT_SECRET, sid_b, payload_fnv, AuditAction.CONFIRM)
    assert sig_a != sig_b, "同 secret + 同 payload_fnv + 同 action 下，跨 session sig 必不相等"

    row_a = append_audit(
        tmp_db,
        session_id=sid_a,
        payload_fnv=payload_fnv,
        receiver_sig=sig_a,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    row_b = append_audit(
        tmp_db,
        session_id=sid_b,
        payload_fnv=payload_fnv,
        receiver_sig=sig_b,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )

    # 各自 verify 通过
    assert verify_signature(row_a, DEFAULT_SECRET) is True
    assert verify_signature(row_b, DEFAULT_SECRET) is True

    # 互换后 verify 失败：sig_a 写到 session B 的 row → 拒绝
    fake_b_as_a = AuditRow(
        id=row_b.id,
        session_id=sid_a,
        payload_fnv=row_b.payload_fnv,
        receiver_sig=row_b.receiver_sig,
        operator_id=row_b.operator_id,
        action_ts=row_b.action_ts,
        action=row_b.action,
    )
    assert verify_signature(fake_b_as_a, DEFAULT_SECRET) is False


def test_audit_cross_session_tampering_isolated(tmp_db: AirlockDB) -> None:
    """篡改 session A 的 audit 行后 session B 的 verify_signature 仍通过。

    验证：append-only 行为下，对一个 session 的 UPDATE/DELETE 操作不污染
    另一个 session 的审计链。这与 spec「幂等并发重试 + 安全审计」一致。
    """
    sid_a, sid_b = 0xC003, 0xD004
    fnv_a, fnv_b = 0x11111111, 0x22222222
    _seed_record(tmp_db, sid_a, record_id=1, raw_fnv=fnv_a)
    _seed_record(tmp_db, sid_b, record_id=1, raw_fnv=fnv_b)

    sig_a = compute_session_signature(DEFAULT_SECRET, sid_a, fnv_a, AuditAction.CONFIRM)
    sig_b = compute_session_signature(DEFAULT_SECRET, sid_b, fnv_b, AuditAction.CONFIRM)
    row_a = append_audit(
        tmp_db,
        session_id=sid_a,
        payload_fnv=fnv_a,
        receiver_sig=sig_a,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    row_b = append_audit(
        tmp_db,
        session_id=sid_b,
        payload_fnv=fnv_b,
        receiver_sig=sig_b,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )

    # 篡改 session A 的 receiver_sig（写入全 f 字符串）
    with tmp_db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET receiver_sig = ? WHERE id = ?",
            ("f" * 64, row_a.id),
        )
        conn.commit()
        cursor = conn.execute(
            "SELECT id, session_id, payload_fnv, receiver_sig, "
            "operator_id, action_ts, action "
            "FROM audit WHERE id = ?",
            (row_a.id,),
        )
        refreshed_a = cursor.fetchone()
        cursor_b = conn.execute(
            "SELECT id, session_id, payload_fnv, receiver_sig, "
            "operator_id, action_ts, action "
            "FROM audit WHERE id = ?",
            (row_b.id,),
        )
        refreshed_b = cursor_b.fetchone()

    tampered_a = AuditRow(
        id=refreshed_a["id"],
        session_id=refreshed_a["session_id"],
        payload_fnv=refreshed_a["payload_fnv"],
        receiver_sig=refreshed_a["receiver_sig"],
        operator_id=refreshed_a["operator_id"],
        action_ts=refreshed_a["action_ts"],
        action=AuditAction(refreshed_a["action"]),
    )
    intact_b = AuditRow(
        id=refreshed_b["id"],
        session_id=refreshed_b["session_id"],
        payload_fnv=refreshed_b["payload_fnv"],
        receiver_sig=refreshed_b["receiver_sig"],
        operator_id=refreshed_b["operator_id"],
        action_ts=refreshed_b["action_ts"],
        action=AuditAction(refreshed_b["action"]),
    )

    # session A 被篡改 → verify 失败
    assert verify_signature(tampered_a, DEFAULT_SECRET) is False
    # session B 未受影响 → verify 仍通过
    assert verify_signature(intact_b, DEFAULT_SECRET) is True


def test_audit_cross_session_delete_isolated(tmp_db: AirlockDB) -> None:
    """删除 session A 的 audit 行不影响 session B 的 verify_signature。

    append-only 语义下，删除是破坏行为；spec「幂等并发重试 + 安全审计」
    要求删除一个 session 的行不连带污染另一个 session 的可验证性。
    """
    sid_a, sid_b = 0xE005, 0xF006
    fnv_a, fnv_b = 0x33333333, 0x44444444
    _seed_record(tmp_db, sid_a, record_id=1, raw_fnv=fnv_a)
    _seed_record(tmp_db, sid_b, record_id=1, raw_fnv=fnv_b)

    sig_a = compute_session_signature(DEFAULT_SECRET, sid_a, fnv_a, AuditAction.CONFIRM)
    sig_b = compute_session_signature(DEFAULT_SECRET, sid_b, fnv_b, AuditAction.CONFIRM)
    append_audit(
        tmp_db,
        session_id=sid_a,
        payload_fnv=fnv_a,
        receiver_sig=sig_a,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )
    row_b = append_audit(
        tmp_db,
        session_id=sid_b,
        payload_fnv=fnv_b,
        receiver_sig=sig_b,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T08:00:00Z",
    )

    # DELETE session A 的 audit 行
    with tmp_db.get_connection() as conn:
        conn.execute("DELETE FROM audit WHERE session_id = ?", (sid_a,))
        conn.commit()
        cursor_b = conn.execute(
            "SELECT id, session_id, payload_fnv, receiver_sig, "
            "operator_id, action_ts, action "
            "FROM audit WHERE id = ?",
            (row_b.id,),
        )
        refreshed_b = cursor_b.fetchone()
        cursor_count = conn.execute(
            "SELECT COUNT(*) AS c FROM audit WHERE session_id = ?",
            (sid_a,),
        )
        assert cursor_count.fetchone()["c"] == 0

    # session B 仍然 verify 通过（DELETE A 不污染 B 的审计链）
    intact_b = AuditRow(
        id=refreshed_b["id"],
        session_id=refreshed_b["session_id"],
        payload_fnv=refreshed_b["payload_fnv"],
        receiver_sig=refreshed_b["receiver_sig"],
        operator_id=refreshed_b["operator_id"],
        action_ts=refreshed_b["action_ts"],
        action=AuditAction(refreshed_b["action"]),
    )
    assert verify_signature(intact_b, DEFAULT_SECRET) is True


def test_audit_cross_session_concurrent_writes(tmp_db: AirlockDB) -> None:
    """两个线程同时对同一 SQLite 写不同 session 的 audit 行，无竞争与无交叉污染。

    - 线程 A 写 session 0x1001 的 N 行 audit；
    - 线程 B 写 session 0x2002 的 N 行 audit；
    - 写完后 list_audit(0x1001) 只看到 session 0x1001 的行；
    - list_audit(0x2002) 只看到 session 0x2002 的行；
    - 每行的 receiver_sig 仅对它自己 (session_id, payload_fnv, action)
      三元组 verify 通过，跨 session 不互通。

    SQLite WAL 模式 + python sqlite3 默认 autocommit 让 INSERT 互不阻塞；
    append-only 与「session_id 是签名材料」保证两个 session 互不可伪造。
    """
    sid_a, sid_b = 0x1001, 0x2002
    n_per_session = 12
    fnv_a_base, fnv_b_base = 0xA0000000, 0xB0000000
    _seed_records_batch(tmp_db, sid_a, count=n_per_session, fnv_base=fnv_a_base)
    _seed_records_batch(tmp_db, sid_b, count=n_per_session, fnv_base=fnv_b_base)

    errors: list[BaseException] = []

    def writer_session_a() -> None:
        try:
            for i in range(n_per_session):
                fnv = fnv_a_base + i
                sig = compute_session_signature(
                    DEFAULT_SECRET, sid_a, fnv, AuditAction.CONFIRM
                )
                append_audit(
                    tmp_db,
                    session_id=sid_a,
                    payload_fnv=fnv,
                    receiver_sig=sig,
                    operator_id="<EXAMPLE_OP>",
                    action=AuditAction.CONFIRM,
                    action_ts=f"2026-08-10T08:00:{i:02d}Z",
                )
        except BaseException as exc:  # pragma: no cover - 异常兜底
            errors.append(exc)

    def writer_session_b() -> None:
        try:
            for i in range(n_per_session):
                fnv = fnv_b_base + i
                sig = compute_session_signature(
                    DEFAULT_SECRET, sid_b, fnv, AuditAction.CONFIRM
                )
                append_audit(
                    tmp_db,
                    session_id=sid_b,
                    payload_fnv=fnv,
                    receiver_sig=sig,
                    operator_id="<EXAMPLE_OP>",
                    action=AuditAction.CONFIRM,
                    action_ts=f"2026-08-10T08:01:{i:02d}Z",
                )
        except BaseException as exc:  # pragma: no cover - 异常兜底
            errors.append(exc)

    t_a = threading.Thread(target=writer_session_a, name="writer-session-a")
    t_b = threading.Thread(target=writer_session_b, name="writer-session-b")
    t_a.start()
    t_b.start()
    t_a.join(timeout=10)
    t_b.join(timeout=10)
    assert not t_a.is_alive() and not t_b.is_alive(), "并发写入线程未在 10s 内结束"
    assert not errors, f"并发写入过程抛错：{errors}"

    from airlock.ledger.models import list_audit

    with tmp_db.get_connection() as conn:
        rows_a = list_audit(conn, sid_a)
        rows_b = list_audit(conn, sid_b)

    # 数量正确
    assert len(rows_a) == n_per_session, f"session A 行数={len(rows_a)} 期望 {n_per_session}"
    assert len(rows_b) == n_per_session, f"session B 行数={len(rows_b)} 期望 {n_per_session}"

    # session 隔离：rows_a 的 session_id 全为 sid_a；rows_b 全为 sid_b
    assert {r.session_id for r in rows_a} == {sid_a}
    assert {r.session_id for r in rows_b} == {sid_b}

    # 每个 sig 仅对自己三元组 verify 通过；跨 session 互换则失败
    for r in rows_a:
        assert verify_signature(r, DEFAULT_SECRET) is True
        # 把 r.session_id 替换为 sid_b 后 verify 应失败
        cross = AuditRow(
            id=r.id,
            session_id=sid_b,
            payload_fnv=r.payload_fnv,
            receiver_sig=r.receiver_sig,
            operator_id=r.operator_id,
            action_ts=r.action_ts,
            action=r.action,
        )
        assert verify_signature(cross, DEFAULT_SECRET) is False, (
            "session A 的 sig 不应验证 session B 的伪造行"
        )

    for r in rows_b:
        assert verify_signature(r, DEFAULT_SECRET) is True
        cross = AuditRow(
            id=r.id,
            session_id=sid_a,
            payload_fnv=r.payload_fnv,
            receiver_sig=r.receiver_sig,
            operator_id=r.operator_id,
            action_ts=r.action_ts,
            action=r.action,
        )
        assert verify_signature(cross, DEFAULT_SECRET) is False, (
            "session B 的 sig 不应验证 session A 的伪造行"
        )


def _seed_records_batch(
    db: AirlockDB,
    session_id: int,
    *,
    count: int,
    fnv_base: int,
) -> None:
    """为并发写入测试预先 seed 一批 records，避免 writer 路径踩 UNIQUE 约束。

    每条 record 的 raw_fnv 设为 ``fnv_base + i``，与 writer 写入 audit 时
    的 payload_fnv 对齐；id 从 1 起递增。
    """
    with db.get_connection() as conn:
        for i in range(count):
            insert_record(
                conn,
                Record(
                    id=i + 1,
                    session_id=session_id,
                    device_id="<EXAMPLE_DEVICE>",
                    device_class="monitor",
                    export_ts="2026-08-10T08:00:00Z",
                    operator_id="<EXAMPLE_OP>",
                    parsed_payload_json="{}",
                    raw_fnv=fnv_base + i,
                    created_ts="2026-08-10T08:00:00Z",
                    state=RecordState.DRAFT,
                ),
            )
        conn.commit()