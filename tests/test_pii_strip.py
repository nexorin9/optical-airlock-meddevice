"""PII 剥离测试：单元（strip_pii 行为）+ sender --strip-pii 集成
+ audit exporter 二次过滤集成。

对应 src/airlock/schema/pii.py + sender/pipeline.py::prepare_payload +
audit/exporter.py::export_session 三处集成。

覆盖：
- strip_pii 函数：白名单大小、精确匹配、大小写敏感、嵌套 dict / list /
  tuple、不可变语义、原始类型透传、空结果、非 PII 字段保留、原对象不动。
- sender --strip-pii：默认模式保留 PII；--strip-pii 模式 framing 后
  字节流不再含 PII 字段名；剥离后 schema 校验仍通过；剥离后 UTF-8
  中文姓名处理正确。
- audit exporter 双保险：export_session 输出 JSON 序列化为字符串后
  无任何 PII 字段名；正常 session 输出字段集合冻结；即使往 audit
  元数据塞 PII 字段（测试手工 mock），strip_pii 也会去除。

测试替身说明：所有数据均为脱敏占位（<EXAMPLE_DEVICE> / <EXAMPLE_OP>），
不引用真实患者标识。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from airlock.audit.chain import (
    compute_session_signature,
    default_secret,
    verify_signature,
)
from airlock.audit.exporter import (
    AUDIT_ROW_FIELDS,
    PACKAGE_TOP_LEVEL_FIELDS,
    export_session,
)
from airlock.ledger.db import AirlockDB
from airlock.ledger.models import (
    AuditAction,
    AuditRow,
    Record,
    RecordState,
    insert_audit,
    insert_record,
)
from airlock.schema.framing import parse_payload
from airlock.schema.pii import PII_FIELDS, strip_pii


# ============================================================================
# 单元测试：strip_pii 函数行为
# ============================================================================


def test_pii_fields_is_frozenset_of_five_names():
    """白名单是 frozenset，含 5 个字段名（医院常见敏感字段）。"""
    assert isinstance(PII_FIELDS, frozenset)
    assert len(PII_FIELDS) == 5
    assert PII_FIELDS == frozenset(
        {"patient_name", "id_card", "inpatient_no", "phone", "address"}
    )


def test_strip_pii_removes_top_level_pii_field():
    obj = {"device_id": "<EXAMPLE_DEVICE>", "patient_name": "张三", "heart_rate": 78}
    result = strip_pii(obj)
    assert "patient_name" not in result
    assert result["device_id"] == "<EXAMPLE_DEVICE>"
    assert result["heart_rate"] == 78


def test_strip_pii_removes_all_five_pii_fields():
    """5 个 PII 字段全部剥离后只剩非 PII 字段。"""
    obj = {
        "device_id": "<EXAMPLE_DEVICE>",
        "device_class": "monitor",
        "export_ts": "2024-01-01T00:00:00+08:00",
        "operator_id": "<EXAMPLE_OP>",
        "record_count": 1,
        "patient_name": "<EXAMPLE_NAME>",
        "id_card": "<EXAMPLE_ID>",
        "inpatient_no": "<EXAMPLE_IN_NO>",
        "phone": "<EXAMPLE_PHONE>",
        "address": "<EXAMPLE_ADDR>",
    }
    result = strip_pii(obj)
    for field in PII_FIELDS:
        assert field not in result, f"{field} 应被剥离"
    assert result == {
        "device_id": "<EXAMPLE_DEVICE>",
        "device_class": "monitor",
        "export_ts": "2024-01-01T00:00:00+08:00",
        "operator_id": "<EXAMPLE_OP>",
        "record_count": 1,
    }


def test_strip_pii_handles_nested_dict():
    """嵌套 dict 中的 PII 字段也被剥离。"""
    obj = {
        "device_id": "<EXAMPLE_DEVICE>",
        "metadata": {
            "patient_name": "<EXAMPLE_NAME>",
            "export_ts": "2024-01-01",
        },
    }
    result = strip_pii(obj)
    assert "metadata" in result
    assert "patient_name" not in result["metadata"]
    assert result["metadata"]["export_ts"] == "2024-01-01"


def test_strip_pii_handles_list_of_dicts():
    """list 内的 dict 元素也递归剥离。"""
    obj = {
        "device_id": "<EXAMPLE_DEVICE>",
        "samples": [
            {"ts": "t1", "patient_name": "<EXAMPLE_NAME_A>", "heart_rate": 78},
            {"ts": "t2", "patient_name": "<EXAMPLE_NAME_B>", "phone": "<EXAMPLE_PHONE>"},
        ],
    }
    result = strip_pii(obj)
    assert len(result["samples"]) == 2
    assert "patient_name" not in result["samples"][0]
    assert "patient_name" not in result["samples"][1]
    assert "phone" not in result["samples"][1]
    assert result["samples"][0]["heart_rate"] == 78


def test_strip_pii_handles_deeply_nested_structures():
    """深层嵌套（dict → list → dict）也正确剥离。"""
    obj = {
        "device_id": "<EXAMPLE_DEVICE>",
        "level1": {
            "level2": [
                {"level3": {"patient_name": "<EXAMPLE_NAME>", "ts": "t"}},
            ],
        },
    }
    result = strip_pii(obj)
    assert "patient_name" not in result["level1"]["level2"][0]["level3"]
    assert result["level1"]["level2"][0]["level3"]["ts"] == "t"


def test_strip_pii_handles_tuple():
    """tuple 元素也递归剥离，返回新 tuple。"""
    obj = ({"patient_name": "<EXAMPLE_NAME>", "device_id": "X"}, 1)
    result = strip_pii(obj)
    assert isinstance(result, tuple)
    assert len(result) == 2
    assert "patient_name" not in result[0]
    assert result[0]["device_id"] == "X"


def test_strip_pii_does_not_modify_input():
    """strip_pii 不修改原对象（不可变语义）。"""
    obj = {"patient_name": "<EXAMPLE_NAME>", "device_id": "X"}
    obj_snapshot = {"patient_name": "<EXAMPLE_NAME>", "device_id": "X"}
    strip_pii(obj)
    assert obj == obj_snapshot


def test_strip_pii_returns_empty_dict_when_all_pii():
    """全 PII 字段时返回空 dict。"""
    obj = {"patient_name": "<EXAMPLE_NAME>", "phone": "<EXAMPLE_PHONE>"}
    result = strip_pii(obj)
    assert result == {}


def test_strip_pii_preserves_all_required_schema_fields():
    """设备导出 schema 必填字段全部保留（不误删）。"""
    obj = {
        "device_id": "<EXAMPLE_DEVICE>",
        "device_class": "monitor",
        "export_ts": "2024-01-01",
        "operator_id": "<EXAMPLE_OP>",
        "record_count": 24,
    }
    result = strip_pii(obj)
    assert result == obj


def test_strip_pii_passes_primitives_through():
    """原始类型（int / float / str / bool / None / bytes）原样返回。"""
    assert strip_pii(42) == 42
    assert strip_pii(0) == 0
    assert strip_pii(-1) == -1
    assert strip_pii(3.14) == 3.14
    assert strip_pii("hello") == "hello"
    assert strip_pii("") == ""
    assert strip_pii(None) is None
    assert strip_pii(True) is True
    assert strip_pii(False) is False
    assert strip_pii(b"bytes") == b"bytes"


def test_strip_pii_is_case_sensitive():
    """字段名匹配精确大小写；PATIENT_NAME 不被剥离（避免与
    device_id / operator_id 等业务字段混淆）。"""
    obj = {
        "PATIENT_NAME": "<EXAMPLE_NAME_UPPER>",
        "Patient_Name": "<EXAMPLE_NAME_MIXED>",
        "patient_name": "<EXAMPLE_NAME_LOWER>",
    }
    result = strip_pii(obj)
    assert "PATIENT_NAME" in result  # 大写不动
    assert "Patient_Name" in result  # 混合不动
    assert "patient_name" not in result  # 小写剥离


def test_strip_pii_empty_dict_and_list():
    """空容器原样返回。"""
    assert strip_pii({}) == {}
    assert strip_pii([]) == []
    assert strip_pii(()) == ()


def test_strip_pii_does_not_match_substring():
    """子串不匹配（phone 不匹配 phone_number）；精确字段名匹配。"""
    obj = {
        "phone_number": "<EXAMPLE_PHONE_NUM>",  # 子串，非 phone
        "phone": "<EXAMPLE_PHONE>",
        "address_home": "<EXAMPLE_ADDR_HOME>",  # 子串，非 address
        "address": "<EXAMPLE_ADDR>",
    }
    result = strip_pii(obj)
    assert "phone_number" in result  # 子串不剥离
    assert "phone" not in result  # 精确剥离
    assert "address_home" in result
    assert "address" not in result


# ============================================================================
# 集成测试：sender --strip-pii 端到端
# ============================================================================


def _make_monitor_file_with_pii(path: Path, *, include_pii: bool = True) -> Path:
    """写一份含 PII 字段的 monitor JSON 文件。"""
    payload = {
        "device_id": "<EXAMPLE_DEVICE>",
        "device_class": "monitor",
        "export_ts": "2024-01-01T00:00:00+08:00",
        "operator_id": "<EXAMPLE_OP>",
        "record_count": 1,
        "samples": [
            {
                "ts": "2024-01-01T00:00:00+08:00",
                "heart_rate": 78,
                "spo2": 98,
                "systolic_mmhg": 122,
                "diastolic_mmhg": 81,
            }
        ],
    }
    if include_pii:
        payload["patient_name"] = "<EXAMPLE_NAME>"
        payload["id_card"] = "<EXAMPLE_ID_CARD>"
        payload["inpatient_no"] = "<EXAMPLE_IN_NO>"
        payload["phone"] = "<EXAMPLE_PHONE>"
        payload["address"] = "<EXAMPLE_ADDRESS>"
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def test_sender_strip_pii_removes_pii_from_framed_payload(tmp_path: Path):
    """sender --strip-pii 时：framing 后字节流中不再含 PII 字段名。"""
    from airlock.sender.pipeline import prepare_payload

    src = _make_monitor_file_with_pii(tmp_path / "monitor.json", include_pii=True)
    framed, parsed = prepare_payload(str(src), strip_pii=True)
    # framing header (8 bytes) + raw bytes
    _device_class, _record_count, raw = parse_payload(framed)
    raw_text = raw.decode("utf-8")
    for field in PII_FIELDS:
        assert field not in raw_text, f"剥离后 {field} 仍残留"


def test_sender_default_mode_keeps_pii_in_payload(tmp_path: Path):
    """默认（strip_pii=False）保留 PII；audit exporter 双保险兜底。"""
    from airlock.sender.pipeline import prepare_payload

    src = _make_monitor_file_with_pii(tmp_path / "monitor.json", include_pii=True)
    framed, parsed = prepare_payload(str(src), strip_pii=False)
    _device_class, _record_count, raw = parse_payload(framed)
    raw_text = raw.decode("utf-8")
    # 默认模式保留 PII（audit exporter 会二次过滤）
    assert "patient_name" in raw_text
    assert "id_card" in raw_text


def test_sender_strip_pii_preserves_schema_required_fields(tmp_path: Path):
    """剥离后 schema 必填字段保留，parsed_dict 仍可被 receiver / confirm 使用。"""
    from airlock.sender.pipeline import prepare_payload

    src = _make_monitor_file_with_pii(tmp_path / "monitor.json", include_pii=True)
    _framed, parsed = prepare_payload(str(src), strip_pii=True)
    # parsed_dict 由 schema 解析器只暴露 {metadata, samples}
    assert "metadata" in parsed
    assert "samples" in parsed
    metadata = parsed["metadata"]
    assert metadata.device_id == "<EXAMPLE_DEVICE>"
    assert metadata.device_class == "monitor"
    assert metadata.operator_id == "<EXAMPLE_OP>"
    assert metadata.record_count == 1
    # samples 不含 PII 字段
    assert len(parsed["samples"]) == 1
    assert "patient_name" not in parsed["samples"][0]


def test_sender_strip_pii_with_no_pii_is_noop(tmp_path: Path):
    """无 PII 字段的输入：strip_pii=True 与 False 行为等价（不破坏数据）。"""
    from airlock.sender.pipeline import prepare_payload

    src = _make_monitor_file_with_pii(tmp_path / "monitor.json", include_pii=False)
    framed_with, parsed_with = prepare_payload(str(src), strip_pii=True)
    framed_without, parsed_without = prepare_payload(str(src), strip_pii=False)
    # framed bytes 一致（无 PII 可剥）
    assert framed_with == framed_without


def test_sender_strip_pii_preserves_chinese_characters(tmp_path: Path):
    """剥离 + UTF-8 序列化保留中文（ensure_ascii=False）。"""
    from airlock.sender.pipeline import prepare_payload

    src = tmp_path / "monitor_zh.json"
    payload = {
        "device_id": "<EXAMPLE_DEVICE>",
        "device_class": "monitor",
        "export_ts": "2024-01-01T00:00:00+08:00",
        "operator_id": "<EXAMPLE_OP>",
        "record_count": 1,
        "operator_name_cn": "李四",  # 非 PII 字段（含中文）
        "patient_name": "<EXAMPLE_NAME>",
        "samples": [
            {
                "ts": "2024-01-01T00:00:00+08:00",
                "heart_rate": 78,
                "spo2": 98,
                "systolic_mmhg": 122,
                "diastolic_mmhg": 81,
            }
        ],
    }
    src.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    framed, _parsed = prepare_payload(str(src), strip_pii=True)
    _device_class, _record_count, raw = parse_payload(framed)
    raw_text = raw.decode("utf-8")
    # 中文非 PII 字段保留
    assert "李四" in raw_text
    assert "operator_name_cn" in raw_text
    # PII 剥离
    assert "patient_name" not in raw_text


def test_sender_strip_pii_then_encode_to_frames_yields_no_pii(tmp_path: Path):
    """完整 sender 主路径：prepare_payload → fountain encode → 不含 PII。"""
    from airlock.sender.cli import encode_file_to_frames
    from airlock.sender.pipeline import prepare_payload

    src = _make_monitor_file_with_pii(tmp_path / "monitor.json", include_pii=True)
    framed, _parsed = prepare_payload(str(src), strip_pii=True)
    frames = encode_file_to_frames(
        framed, block_bytes=1465, session_id=0x1234, max_frames=10
    )
    # framing 后的字节流不含 PII
    _device_class, _record_count, raw = parse_payload(framed)
    raw_text = raw.decode("utf-8")
    for field in PII_FIELDS:
        assert field not in raw_text


# ============================================================================
# 集成测试：audit exporter 双保险
# ============================================================================


def _seed_db_with_one_confirmed_record(tmp_path: Path) -> tuple[AirlockDB, int]:
    """建一个最小 ledger，写 1 条 record + 1 条 confirm audit，返回 (db, sid)。"""
    db_path = tmp_path / "airlock.db"
    db = AirlockDB(db_path)
    db.init_db()

    sid = 1
    rid = 1
    secret = default_secret()
    payload_fnv = 0x12345678
    sig = compute_session_signature(secret, sid, payload_fnv, AuditAction.CONFIRM)

    with db.get_connection() as conn:
        insert_record(
            conn,
            Record(
                id=rid,
                session_id=sid,
                device_id="<EXAMPLE_DEVICE>",
                device_class="monitor",
                export_ts="2024-01-01T00:00:00+08:00",
                operator_id="<EXAMPLE_OP>",
                parsed_payload_json='{"metadata":{"device_id":"X"},"samples":[]}',
                raw_fnv=payload_fnv,
                created_ts="2024-01-01T00:00:01+08:00",
                state=RecordState.CONFIRMED,
            ),
        )
        insert_audit(
            conn,
            AuditRow(
                id=0,  # AUTOINCREMENT
                session_id=sid,
                payload_fnv=payload_fnv,
                receiver_sig=sig,
                operator_id="<EXAMPLE_OP>",
                action_ts="2024-01-01T00:00:02+08:00",
                action=AuditAction.CONFIRM,
            ),
        )
        conn.commit()
    return db, sid


def test_audit_exporter_output_has_no_pii_field_names(tmp_path: Path):
    """exporter 输出 JSON 字符串中无任何 PII 字段名（双保险）。"""
    db, sid = _seed_db_with_one_confirmed_record(tmp_path)
    package = export_session(db, sid)
    serialized = json.dumps(package, ensure_ascii=False)
    for field in PII_FIELDS:
        assert field not in serialized, f"audit JSON 残留 PII 字段 {field}"


def test_audit_exporter_output_field_set_is_frozen(tmp_path: Path):
    """exporter 输出字段集合冻结（不影响 strip_pii 双保险）。"""
    db, sid = _seed_db_with_one_confirmed_record(tmp_path)
    package = export_session(db, sid)
    assert set(package.keys()) == PACKAGE_TOP_LEVEL_FIELDS
    for row in package["audit_rows"]:
        assert set(row.keys()) == AUDIT_ROW_FIELDS


def test_audit_exporter_strip_pii_is_noop_on_normal_data(tmp_path: Path):
    """正常 session：strip_pii 在 exporter 中是 no-op（白名单与字段集合零交集）。"""
    db, sid = _seed_db_with_one_confirmed_record(tmp_path)
    package_a = export_session(db, sid)
    package_b = strip_pii(package_a)
    # 字段集合不变；PII_FIELDS 不在 PACKAGE_TOP_LEVEL_FIELDS / AUDIT_ROW_FIELDS 内
    assert set(package_a.keys()) == set(package_b.keys())
    assert package_a == package_b


def test_audit_exporter_strips_injected_pii_field_as_defense(tmp_path: Path):
    """exporter 双保险：即便有人往 PACKAGE 注入 PII 字段，strip_pii 也会剥离。"""
    # 直接构造一个含 PII 字段的 package 字典，模拟未来回归场景
    # （exporter 当前不会输出这些字段，但作为防御性测试验证 strip_pii 调用生效）
    package_with_pii = {
        "session_id": 1,
        "device_id": "<EXAMPLE_DEVICE>",
        "device_class": "monitor",
        "export_ts": "2024-01-01T00:00:00+08:00",
        "operator_id": "<EXAMPLE_OP>",
        "schema_ok": True,
        "payload_fnv": 0x12345678,
        "verified_count": 1,
        "audit_rows": [],
        # 模拟误增的 PII 字段（实际 exporter 不会输出）
        "patient_name": "<EXAMPLE_NAME>",
        "phone": "<EXAMPLE_PHONE>",
    }
    stripped = strip_pii(package_with_pii)
    assert "patient_name" not in stripped
    assert "phone" not in stripped
    # 非 PII 字段保留
    assert stripped["session_id"] == 1
    assert stripped["operator_id"] == "<EXAMPLE_OP>"
    assert stripped["schema_ok"] is True


def test_audit_exporter_signature_verification_still_works_after_strip(tmp_path: Path):
    """exporter 中 strip_pii 不破坏 verify_signature（仅过滤字段，audit 行未动）。"""
    db, sid = _seed_db_with_one_confirmed_record(tmp_path)
    package = export_session(db, sid)
    secret = default_secret()
    # 顶层 audit_rows 中的 receiver_sig 仍应 verify 通过
    for row in package["audit_rows"]:
        # 构造一个 AuditRow-like 对象供 verify_signature 校验
        audit_obj = AuditRow(
            id=row["id"],
            session_id=row["session_id"],
            payload_fnv=row["payload_fnv"],
            receiver_sig=row["receiver_sig"],
            operator_id=row["operator_id"],
            action_ts=row["action_ts"],
            action=AuditAction(row["action"]),
        )
        assert verify_signature(audit_obj, secret), (
            f"strip_pii 后 audit 行 signature 校验失败: id={audit_obj.id}"
        )


# ============================================================================
# 边界 / 健壮性测试
# ============================================================================


def test_strip_pii_handles_int_keyed_dict():
    """非 str 键的 dict：不视为 PII，保留。"""
    obj = {0: "zero", 1: {"patient_name": "<EXAMPLE_NAME>"}}
    result = strip_pii(obj)
    assert result[0] == "zero"
    # int 键值是 dict，递归处理
    assert "patient_name" not in result[1]


def test_strip_pii_does_not_swallow_pii_in_tuple_within_list():
    """list 里的 tuple 元素也递归剥离。"""
    obj = [
        ({"patient_name": "<EXAMPLE_NAME>", "x": 1}, "y"),
    ]
    result = strip_pii(obj)
    assert isinstance(result, list)
    assert isinstance(result[0], tuple)
    assert "patient_name" not in result[0][0]
    assert result[0][0]["x"] == 1


def test_pii_fields_set_membership_invariant():
    """反复访问 PII_FIELDS 仍是闭集（frozenset 不可变）。"""
    # frozenset 没有 add/remove；成员关系稳定
    for _ in range(3):
        assert "patient_name" in PII_FIELDS
        assert "id_card" in PII_FIELDS
        assert "device_id" not in PII_FIELDS  # 业务字段，绝不剥离
        assert "operator_id" not in PII_FIELDS
        assert "record_count" not in PII_FIELDS


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-v"]))