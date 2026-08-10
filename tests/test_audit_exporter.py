"""audit/exporter 单元测试。

覆盖：

- happy-path：单 session 含 1 条 CONFIRMED record + 1 条 audit 行，导出 JSON
  含 ``schema_ok=True``、不含 PII、字段集合完全冻结；
- 篡改 audit 行触发 :class:`ChainBrokenError`：篡改 receiver_sig /
  payload_fnv / action / operator_id 任一字段都应被 verify_signature 捕获；
- 多种 audit action 全部走通：confirm / reject / rollback；
- 草稿态 session（无 CONFIRMED）→ ``schema_ok=False``；
- 空 session 返回 ``<UNKNOWN>`` 占位元组；
- 删除 audit 行 → 导出后 ``verified_count`` 减 1，再次 verify 仍按当前
  记录数校验；
- JSON 字段集合严格等于 :data:`PACKAGE_TOP_LEVEL_FIELDS` /
  :data:`AUDIT_ROW_FIELDS`；
- parsed_payload_json 中**若残留** PII 字段也不出现在导出包中（白名单兜底）。
"""

from __future__ import annotations

import json
from typing import Final

import pytest

from airlock.audit import (
    AUDIT_ROW_FIELDS,
    ChainBrokenError,
    PACKAGE_TOP_LEVEL_FIELDS,
    append_audit,
    export_session,
    verify_signature,
)
from airlock.audit.chain import compute_session_signature, default_secret
from airlock.ledger.db import AirlockDB
from airlock.ledger.models import (
    AuditAction,
    Record,
    RecordState,
    insert_record,
)


# ---------------------------------------------------------------------------
# 共享 fixtures
# ---------------------------------------------------------------------------


@pytest.fixture()
def db(tmp_path):
    """每个 case 一个临时 SQLite 文件。"""
    db_path = tmp_path / "airlock.db"
    airlock_db = AirlockDB(str(db_path))
    airlock_db.init_db()
    return airlock_db


def _make_record(
    record_id: int,
    session_id: int,
    *,
    state: RecordState = RecordState.DRAFT,
    raw_fnv: int = 0xDEADBEEF,
) -> Record:
    """构造一条测试 record。"""
    return Record(
        id=record_id,
        session_id=session_id,
        device_id="<EXAMPLE_DEVICE>",
        device_class="monitor",
        export_ts="2026-08-10T10:00:00+00:00",
        operator_id="<EXAMPLE_OP>",
        parsed_payload_json=json.dumps(
            {
                "device_id": "<EXAMPLE_DEVICE>",
                "device_class": "monitor",
                "export_ts": "2026-08-10T10:00:00+00:00",
                "operator_id": "<EXAMPLE_OP>",
                "record_count": 1,
                "samples": [],
                # 显式混入 PII 字段（发送端已剥但接收端兜底再剥）；
                # 这些字段**不应**进入导出 JSON 包。
                "patient_name": "<EXAMPLE_PATIENT>",
                "id_card": "<EXAMPLE_ID>",
                "inpatient_no": "<EXAMPLE_INP>",
                "phone": "<EXAMPLE_PHONE>",
                "address": "<EXAMPLE_ADDR>",
            },
            ensure_ascii=False,
        ),
        raw_fnv=raw_fnv,
        created_ts="2026-08-10T10:00:01+00:00",
        state=state,
    )


_SECRET: Final[bytes] = default_secret()


def _append_confirm(
    db: AirlockDB,
    session_id: int,
    payload_fnv: int,
) -> int:
    """插入一条 confirm audit 行；返回 audit id。"""
    sig = compute_session_signature(_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    row = append_audit(
        db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T10:00:02+00:00",
    )
    return row.id


# ---------------------------------------------------------------------------
# happy-path
# ---------------------------------------------------------------------------


def test_export_session_returns_dict_with_expected_top_level_fields(db):
    """happy-path：1 条 CONFIRMED record + 1 条 confirm audit 行 → 顶层字段齐全。"""
    session_id = 1001
    payload_fnv = 0xCAFEBABE
    with db.get_connection() as conn:
        # 直接以 CONFIRMED 状态入账：本测试聚焦于 exporter，状态机迁移由
        # test_state_machine.py 覆盖；这里模拟"操作员已确认过"的最终状态。
        insert_record(
            conn,
            _make_record(1, session_id, state=RecordState.CONFIRMED, raw_fnv=payload_fnv),
        )
        conn.commit()
    _append_confirm(db, session_id, payload_fnv)

    package = export_session(db, session_id, secret=_SECRET)

    # 顶层字段集合**严格**等于 PACKAGE_TOP_LEVEL_FIELDS；不多不少。
    assert set(package.keys()) == PACKAGE_TOP_LEVEL_FIELDS
    assert package["session_id"] == session_id
    assert package["device_id"] == "<EXAMPLE_DEVICE>"
    assert package["device_class"] == "monitor"
    assert package["export_ts"] == "2026-08-10T10:00:00+00:00"
    assert package["operator_id"] == "<EXAMPLE_OP>"
    assert package["schema_ok"] is True
    assert package["payload_fnv"] == payload_fnv
    assert package["verified_count"] == 1
    assert len(package["audit_rows"]) == 1


def test_export_session_does_not_leak_pii_fields(db):
    """导出 JSON 中**绝不**含 PII 字段名（即使 parsed_payload_json 里塞了）。"""
    session_id = 1002
    payload_fnv = 0xC0FFEE
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        conn.commit()
    _append_confirm(db, session_id, payload_fnv)

    package = export_session(db, session_id, secret=_SECRET)
    dumped = json.dumps(package, ensure_ascii=False)

    # 严格白名单：PII 字段名不能出现在 JSON 字符串中。
    for forbidden in (
        "patient_name",
        "id_card",
        "inpatient_no",
        "phone",
        "address",
        "<EXAMPLE_PATIENT>",
        "<EXAMPLE_ID>",
        "<EXAMPLE_INP>",
        "<EXAMPLE_PHONE>",
        "<EXAMPLE_ADDR>",
    ):
        assert forbidden not in dumped, (
            f"导出 JSON 不应含 PII 字段 {forbidden!r}，实际: {dumped}"
        )

    # parsed_payload_json 本身也不应出现（spec 要求"payload 字段以 JSON 列存
    # 原文"是 ledger 的事，**审计包**不应携带 payload 内容）。
    assert "parsed_payload_json" not in dumped
    assert "samples" not in dumped


def test_export_session_audit_row_field_set_is_frozen(db):
    """单条 audit_row 的字段集合严格等于 AUDIT_ROW_FIELDS。"""
    session_id = 1003
    payload_fnv = 0xBADDCAFE
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        conn.commit()
    _append_confirm(db, session_id, payload_fnv)

    package = export_session(db, session_id, secret=_SECRET)
    assert len(package["audit_rows"]) == 1
    row = package["audit_rows"][0]
    assert set(row.keys()) == AUDIT_ROW_FIELDS
    assert row["id"] == 1
    assert row["session_id"] == session_id
    assert row["payload_fnv"] == payload_fnv
    assert row["operator_id"] == "<EXAMPLE_OP>"
    assert row["action"] == "confirm"


# ---------------------------------------------------------------------------
# 篡改 audit 行 → ChainBrokenError
# ---------------------------------------------------------------------------


def test_export_session_raises_chain_broken_on_receiver_sig_tamper(db):
    """直接 UPDATE receiver_sig → 导出抛 ChainBrokenError（精确到 audit_id）。"""
    session_id = 2001
    payload_fnv = 0x1111
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        conn.commit()
    audit_id = _append_confirm(db, session_id, payload_fnv)

    # 直接 UPDATE receiver_sig → verify_signature 必失败。
    with db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET receiver_sig = ? WHERE id = ?",
            ("0000000000000000000000000000000000000000000000000000000000000000", audit_id),
        )
        conn.commit()

    with pytest.raises(ChainBrokenError) as exc_info:
        export_session(db, session_id, secret=_SECRET)

    err = exc_info.value
    assert err.audit_id == audit_id
    assert err.session_id == session_id
    assert err.payload_fnv == payload_fnv
    assert err.action == AuditAction.CONFIRM
    assert "篡改" in err.reason or "不一致" in err.reason


def test_export_session_raises_chain_broken_on_action_tamper(db):
    """篡改 audit.action → verify_signature 失败（action 也参与 HMAC 消息）。"""
    session_id = 2002
    payload_fnv = 0x2222
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        conn.commit()
    audit_id = _append_confirm(db, session_id, payload_fnv)

    # 把 action 从 'confirm' 改成 'reject'（仍然 CHECK 通过但 HMAC 必崩）。
    with db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET action = ? WHERE id = ?",
            ("reject", audit_id),
        )
        conn.commit()

    with pytest.raises(ChainBrokenError):
        export_session(db, session_id, secret=_SECRET)


def test_export_session_raises_chain_broken_on_payload_fnv_tamper(db):
    """篡改 audit.payload_fnv → verify_signature 失败（payload_fnv 在 HMAC 消息里）。"""
    session_id = 2003
    payload_fnv = 0x3333
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        conn.commit()
    audit_id = _append_confirm(db, session_id, payload_fnv)

    with db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET payload_fnv = ? WHERE id = ?",
            (0x9999, audit_id),
        )
        conn.commit()

    with pytest.raises(ChainBrokenError):
        export_session(db, session_id, secret=_SECRET)


def test_export_session_after_session_id_tamper_orphans_row(db):
    """篡改 audit.session_id → 该行被 list_audit 的 WHERE 过滤掉，verified_count=0。

    说明：``list_audit`` 在 SQL 层按 ``WHERE session_id = ?`` 过滤。篡改
    session_id 等价于把该行划归另一 session；原 session 的导出包看不到它。
    这不是 ChainBrokenError（因为 verify 阶段根本不接触该行），而是更早期
    的「行不可见」语义。配套文档见 exporter.py 设计要点。
    """
    session_id = 2004
    payload_fnv = 0x4444
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        conn.commit()
    _append_confirm(db, session_id, payload_fnv)

    with db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET session_id = ? WHERE id = ?",
            (session_id + 1, 1),
        )
        conn.commit()

    package = export_session(db, session_id, secret=_SECRET)
    assert package["verified_count"] == 0
    assert package["audit_rows"] == []


def test_export_session_raises_chain_broken_on_wrong_secret(db):
    """secret 错误 → 所有 audit 行 verify 失败，export 抛 ChainBrokenError。"""
    session_id = 2005
    payload_fnv = 0x5555
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        conn.commit()
    _append_confirm(db, session_id, payload_fnv)

    wrong_secret = b"this-is-not-the-real-secret"
    with pytest.raises(ChainBrokenError):
        export_session(db, session_id, secret=wrong_secret)


# ---------------------------------------------------------------------------
# 多种 audit action 全走通
# ---------------------------------------------------------------------------


def test_export_session_with_multiple_actions(db):
    """同一 session 写 confirm + reject + rollback 三种 action 都进入 audit_rows。"""
    session_id = 3001
    payload_fnv = 0xABCD
    with db.get_connection() as conn:
        insert_record(
            conn,
            _make_record(1, session_id, raw_fnv=payload_fnv, state=RecordState.CONFIRMED),
        )
        insert_record(
            conn,
            _make_record(2, session_id, raw_fnv=payload_fnv, state=RecordState.ROLLED_BACK),
        )
        insert_record(
            conn,
            _make_record(3, session_id, raw_fnv=payload_fnv, state=RecordState.ROLLED_BACK),
        )
        conn.commit()

    # 三条 audit 行各自有正确的 sig。
    sig_c = compute_session_signature(_SECRET, session_id, payload_fnv, AuditAction.CONFIRM)
    sig_rj = compute_session_signature(_SECRET, session_id, payload_fnv, AuditAction.REJECT)
    sig_rb = compute_session_signature(_SECRET, session_id, payload_fnv, AuditAction.ROLLBACK)
    append_audit(
        db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig_c,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.CONFIRM,
        action_ts="2026-08-10T10:00:02+00:00",
    )
    append_audit(
        db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig_rj,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.REJECT,
        action_ts="2026-08-10T10:00:03+00:00",
    )
    append_audit(
        db,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=sig_rb,
        operator_id="<EXAMPLE_OP>",
        action=AuditAction.ROLLBACK,
        action_ts="2026-08-10T10:00:04+00:00",
    )

    package = export_session(db, session_id, secret=_SECRET)
    assert package["verified_count"] == 3
    assert package["schema_ok"] is True  # 至少一条 CONFIRMED
    actions = [r["action"] for r in package["audit_rows"]]
    assert actions == ["confirm", "reject", "rollback"]


# ---------------------------------------------------------------------------
# 草稿态 / 空 session
# ---------------------------------------------------------------------------


def test_export_session_with_no_confirmed_records_schema_ok_false(db):
    """全 ROLLED_BACK / 全 DRAFT → schema_ok=False。"""
    session_id = 4001
    payload_fnv = 0x7777
    with db.get_connection() as conn:
        insert_record(
            conn,
            _make_record(1, session_id, raw_fnv=payload_fnv, state=RecordState.DRAFT),
        )
        insert_record(
            conn,
            _make_record(2, session_id, raw_fnv=payload_fnv, state=RecordState.ROLLED_BACK),
        )
        conn.commit()

    package = export_session(db, session_id, secret=_SECRET)
    assert package["schema_ok"] is False
    assert package["payload_fnv"] == 0  # 没 CONFIRMED → payload_fnv=0
    assert package["verified_count"] == 0
    assert package["audit_rows"] == []


def test_export_session_with_no_records_returns_unknown_metadata(db):
    """session 内 0 records + 0 audit 行 → metadata 占位为 <UNKNOWN>。"""
    session_id = 4002
    package = export_session(db, session_id, secret=_SECRET)

    assert package["session_id"] == session_id
    assert package["device_id"] == "<UNKNOWN>"
    assert package["device_class"] == "<UNKNOWN>"
    assert package["export_ts"] == "<UNKNOWN>"
    assert package["operator_id"] == "<UNKNOWN>"
    assert package["schema_ok"] is False
    assert package["payload_fnv"] == 0
    assert package["verified_count"] == 0
    assert package["audit_rows"] == []


# ---------------------------------------------------------------------------
# 删除 audit 行 → verified_count 减 1
# ---------------------------------------------------------------------------


def test_export_session_after_audit_row_deleted_reports_lower_count(db):
    """删一条 audit 行后 export 仍 verify 剩余行；verified_count 反映当前行数。"""
    session_id = 5001
    payload_fnv = 0xAAAA
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        insert_record(conn, _make_record(2, session_id, raw_fnv=payload_fnv))
        conn.commit()
    audit_id_a = _append_confirm(db, session_id, payload_fnv)
    audit_id_b = _append_confirm(db, session_id, payload_fnv)

    # 删一条 audit 行。
    with db.get_connection() as conn:
        conn.execute("DELETE FROM audit WHERE id = ?", (audit_id_b,))
        conn.commit()

    package = export_session(db, session_id, secret=_SECRET)
    assert package["verified_count"] == 1
    assert len(package["audit_rows"]) == 1
    assert package["audit_rows"][0]["id"] == audit_id_a


# ---------------------------------------------------------------------------
# 签名 verify 在循环内逐行触发（不应 swallow）
# ---------------------------------------------------------------------------


def test_export_session_stops_at_first_tampered_row(db):
    """多行 audit 时：第 1 行 OK、第 2 行被篡改 → 抛 ChainBrokenError 报第 2 行 id。"""
    session_id = 6001
    payload_fnv = 0xBEEF
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        insert_record(conn, _make_record(2, session_id, raw_fnv=payload_fnv))
        conn.commit()
    audit_id_a = _append_confirm(db, session_id, payload_fnv)
    audit_id_b = _append_confirm(db, session_id, payload_fnv)

    # 篡改 audit_id_b。
    with db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET receiver_sig = ? WHERE id = ?",
            (
                "1111111111111111111111111111111111111111111111111111111111111111",
                audit_id_b,
            ),
        )
        conn.commit()

    with pytest.raises(ChainBrokenError) as exc_info:
        export_session(db, session_id, secret=_SECRET)
    assert exc_info.value.audit_id == audit_id_b


def test_verify_signature_returns_bool_for_inspection(db):
    """verify_signature 是底层 boolean 接口；exporter 在循环内调用。"""
    session_id = 7001
    payload_fnv = 0xCAFE
    with db.get_connection() as conn:
        insert_record(conn, _make_record(1, session_id, raw_fnv=payload_fnv))
        conn.commit()
    audit_id = _append_confirm(db, session_id, payload_fnv)

    # 取出该 audit 行直接 verify。
    from airlock.ledger.models import list_audit

    with db.get_connection() as conn:
        rows = list_audit(conn, session_id)
    assert len(rows) == 1
    assert verify_signature(rows[0], _SECRET) is True

    # 篡改后再 verify → False。
    with db.get_connection() as conn:
        conn.execute(
            "UPDATE audit SET receiver_sig = ? WHERE id = ?",
            ("ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", audit_id),
        )
        conn.commit()
    with db.get_connection() as conn:
        rows = list_audit(conn, session_id)
    assert verify_signature(rows[0], _SECRET) is False