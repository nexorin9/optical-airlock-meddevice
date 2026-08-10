"""输注批次记录解析器单元测试（光码回流台）。

覆盖：
- happy-path：10 条批次（占位字段，无 PII）
- 顶层缺字段 / entries 非数组 / record_count 与 len(entries) 不一致
- entries 内缺字段 / 类型错 / rate_ml_h <= 0 / 越界上限 / 时间窗倒置
- device_class 不是 infusion 时被本解析器拒绝
- 字段闭集：未知字段不允许

本工具不解析药物疗效或剂量建议字段：测试只验证字段存在 / 类型 /
取值范围 / 时间窗合法性，不解读临床含义。
"""

from __future__ import annotations

import json

import pytest

from airlock.schema.base import SchemaFieldError, SchemaMetadataError
from airlock.schema.infusion import parse_infusion

PLACEHOLDER_DEVICE = "<EXAMPLE_DEVICE_INFUSION_017>"
PLACEHOLDER_OPERATOR = "<EXAMPLE_OP_NURSE_042>"
PLACEHOLDER_DRUG = "<EXAMPLE_DRUG_CODE>"
PLACEHOLDER_LOT = "<EXAMPLE_LOT>"
PLACEHOLDER_TS_BASE = "2026-08-10T08:00:00Z"


def _make_entry(idx: int, **overrides) -> dict:
    """构造一条占位批次；可覆盖单个字段用于负向用例。"""
    base = {
        "lot_no": f"{PLACEHOLDER_LOT}_{idx:03d}",
        "drug_code": PLACEHOLDER_DRUG,
        "start_ts": f"2026-08-10T08:{idx:02d}:00Z",
        "end_ts": f"2026-08-10T09:{idx:02d}:00Z",
        "rate_ml_h": 120,
    }
    base.update(overrides)
    return base


def _make_infusion_payload(record_count: int, entries: list[dict] | None = None) -> bytes:
    """构造完整的输注批次导出 JSON 字节流。"""
    if entries is None:
        entries = [_make_entry(i) for i in range(record_count)]
    payload = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "infusion",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": record_count,
        "entries": entries,
    }
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


# ---------- happy-path ----------


def test_parse_infusion_happy_path_10_entries():
    """10 条占位批次；record_count=10；start_ts < end_ts；rate_ml_h=120。"""
    file_bytes = _make_infusion_payload(10)
    result = parse_infusion(file_bytes)

    metadata = result["metadata"]
    assert metadata.device_id == PLACEHOLDER_DEVICE
    assert metadata.device_class == "infusion"
    assert metadata.record_count == 10

    entries = result["entries"]
    assert isinstance(entries, list)
    assert len(entries) == 10

    # start_ts < end_ts 全部成立
    for entry in entries:
        assert entry["start_ts"] < entry["end_ts"]
        assert entry["rate_ml_h"] == 120


def test_parse_infusion_happy_path_minimal_single_entry():
    """最小样例：record_count=1，1 条 entry。"""
    file_bytes = _make_infusion_payload(1)
    result = parse_infusion(file_bytes)
    assert len(result["entries"]) == 1
    assert result["entries"][0]["drug_code"] == PLACEHOLDER_DRUG


def test_parse_infusion_happy_path_does_not_echo_pii_fields():
    """parse_infusion 结果不携带 PII 字段（即使输入 JSON 含）。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "infusion",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 1,
        "patient_name": "<EXAMPLE_PATIENT>",
        "id_card": "<EXAMPLE_ID>",
        "inpatient_no": "<EXAMPLE_INPT>",
        "phone": "<EXAMPLE_PHONE>",
        "address": "<EXAMPLE_ADDR>",
        "entries": [_make_entry(0)],
    }
    result = parse_infusion(json.dumps(raw, ensure_ascii=False).encode("utf-8"))
    assert "patient_name" not in result
    assert "id_card" not in result
    assert "inpatient_no" not in result
    # 仅暴露 metadata + entries
    assert set(result.keys()) == {"metadata", "entries"}


def test_parse_infusion_accepts_minimal_positive_rate():
    """rate_ml_h = 1（最小合法正整数）通过。"""
    file_bytes = _make_infusion_payload(1, [_make_entry(0, rate_ml_h=1)])
    result = parse_infusion(file_bytes)
    assert result["entries"][0]["rate_ml_h"] == 1


# ---------- 顶层元数据错误 ----------


def test_parse_infusion_rejects_wrong_device_class():
    """本解析器拒绝非 infusion 的 device_class。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "monitor",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
        "entries": [],
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "device_class"
    assert "monitor" in str(exc.value)


def test_parse_infusion_rejects_missing_entries_field():
    """顶层缺 entries 字段必抛 SchemaFieldError。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "infusion",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "entries"


def test_parse_infusion_rejects_entries_not_list():
    """entries 必须是 list；dict / str / int 均拒绝。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "infusion",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
        "entries": {"lot_no": "x"},
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "entries"
    assert "list" in str(exc.value)


def test_parse_infusion_rejects_record_count_mismatch():
    """len(entries) != record_count 必抛 SchemaFieldError。"""
    # 声明 record_count=5，但只给 2 条 entry
    raw_bytes = _make_infusion_payload(
        record_count=5, entries=[_make_entry(0), _make_entry(1)]
    )
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries"
    assert "不一致" in str(exc.value)


# ---------- entry 行级错误 ----------


@pytest.mark.parametrize(
    "missing_key",
    ["lot_no", "drug_code", "start_ts", "end_ts", "rate_ml_h"],
)
def test_parse_infusion_rejects_missing_entry_field(missing_key):
    """entry 缺字段：5 个必填字段任意缺失必抛 SchemaFieldError。"""
    entry = _make_entry(0)
    del entry[missing_key]
    raw_bytes = _make_infusion_payload(1, [entry])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == missing_key


def test_parse_infusion_rejects_unknown_entry_field():
    """entry 含未声明字段（如剂量 / 疗效字段）必抛 SchemaFieldError（字段闭集）。"""
    entry = _make_entry(0)
    entry["dose_mg"] = 5  # 本解析器未声明该字段（不识别剂量建议）
    entry["clinical_note"] = "<EXAMPLE_NOTE>"  # 本解析器未声明该字段
    raw_bytes = _make_infusion_payload(1, [entry])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert "未声明字段" in str(exc.value)
    assert "dose_mg" in str(exc.value)
    assert "clinical_note" in str(exc.value)


def test_parse_infusion_rejects_rate_ml_h_zero():
    """rate_ml_h = 0 必抛（不允许零速率）。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, rate_ml_h=0)])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0].rate_ml_h"
    assert "> 0" in str(exc.value)


def test_parse_infusion_rejects_rate_ml_h_negative():
    """rate_ml_h < 0 必抛。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, rate_ml_h=-50)])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0].rate_ml_h"


def test_parse_infusion_rejects_rate_ml_h_above_max():
    """rate_ml_h > 上限（5000 mL/h）必抛（兜底拦截）。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, rate_ml_h=99999)])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0].rate_ml_h"
    assert "5000" in str(exc.value)


def test_parse_infusion_rejects_bool_in_rate_ml_h():
    """bool 不能混入 rate_ml_h（Python 中 bool 是 int 子类）。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, rate_ml_h=True)])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert "rate_ml_h" in exc.value.field


def test_parse_infusion_rejects_wrong_type_in_lot_no():
    """lot_no 必须是 str。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, lot_no=12345)])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "lot_no"


def test_parse_infusion_rejects_empty_lot_no_string():
    """lot_no 不能为空字符串。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, lot_no="   ")])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0].lot_no"


def test_parse_infusion_rejects_empty_drug_code_string():
    """drug_code 不能为空字符串。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, drug_code=" ")])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0].drug_code"


def test_parse_infusion_rejects_empty_start_ts_string():
    """start_ts 不能为空字符串。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, start_ts="  ")])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0].start_ts"


def test_parse_infusion_rejects_empty_end_ts_string():
    """end_ts 不能为空字符串。"""
    raw_bytes = _make_infusion_payload(1, [_make_entry(0, end_ts=" ")])
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0].end_ts"


def test_parse_infusion_rejects_entry_not_dict():
    """entries 内某元素非 dict 必抛。"""
    raw_bytes = _make_infusion_payload(1, ["not-a-dict"])  # type: ignore[list-item]
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0]"
    assert "dict" in str(exc.value)


# ---------- 时间窗合法性 ----------


def test_parse_infusion_rejects_inverted_time_window():
    """start_ts >= end_ts 必抛（同一批次事件时间窗必须合法）。"""
    raw_bytes = _make_infusion_payload(
        1, [_make_entry(0, start_ts="2026-08-10T09:00:00Z", end_ts="2026-08-10T08:00:00Z")]
    )
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0]"
    assert "严格早于" in str(exc.value)


def test_parse_infusion_rejects_equal_time_window():
    """start_ts == end_ts 必抛（不允许等号 —— "零时长批次"无意义）。"""
    same_ts = "2026-08-10T08:00:00Z"
    raw_bytes = _make_infusion_payload(
        1, [_make_entry(0, start_ts=same_ts, end_ts=same_ts)]
    )
    with pytest.raises(SchemaFieldError) as exc:
        parse_infusion(raw_bytes)
    assert exc.value.field == "entries[0]"


# ---------- 字节流层 ----------


def test_parse_infusion_rejects_empty_bytes():
    """空字节流必抛 SchemaFieldError。"""
    with pytest.raises(SchemaFieldError):
        parse_infusion(b"")


def test_parse_infusion_rejects_non_utf8_bytes():
    """非 UTF-8 字节流必抛。"""
    with pytest.raises(SchemaFieldError):
        parse_infusion(b"\xff\xfe\x00\x01")


def test_parse_infusion_rejects_invalid_json():
    """非法 JSON 必抛 JSONDecodeError（不 swallow）。"""
    import json as _json

    with pytest.raises(_json.JSONDecodeError):
        parse_infusion(b"{ this is not json")


# ---------- 异常类型层次 ----------


def test_metadata_error_is_subclass_of_field_error():
    """SchemaMetadataError 是 SchemaFieldError 子类（基类已定义；本任务做契约回归）。"""
    assert issubclass(SchemaMetadataError, SchemaFieldError)