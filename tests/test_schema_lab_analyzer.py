"""检验分析仪导出解析器单元测试（光码回流台）。

覆盖：
- happy-path：5 条样本（占位字段，无 PII）
- 顶层缺字段 / results 非数组 / record_count 与 len(results) 不一致
- results 内缺字段 / 类型错 / result_items 为空
- device_class 不是 lab_analyzer 时被本解析器拒绝
- 字段闭集：未知字段（result 与 result_item 两层）不允许
- result_items.value 接受 int / float / str；空字符串拒绝
- unit / reference_range 允许空字符串（与「无单位项 / 无参考范围项」兼容）

本工具不解读临床指标含义：测试只验证字段存在 / 类型 / 值合法性，
不判读数值是否异常。
"""

from __future__ import annotations

import json

import pytest

from airlock.schema.base import SchemaFieldError, SchemaMetadataError
from airlock.schema.lab_analyzer import parse_lab_analyzer

PLACEHOLDER_DEVICE = "<EXAMPLE_DEVICE_LAB_018>"
PLACEHOLDER_OPERATOR = "<EXAMPLE_OP_LAB_005>"
PLACEHOLDER_PANEL = "<EXAMPLE_PANEL>"
PLACEHOLDER_SAMPLE_BASE = "<EXAMPLE_SAMPLE_ID>"
PLACEHOLDER_ITEM_NAME = "<EXAMPLE_ITEM_K>"


def _make_item(**overrides) -> dict:
    """构造一条占位 result_item；可覆盖单个字段用于负向用例。"""
    base = {
        "item_name": PLACEHOLDER_ITEM_NAME,
        "value": 5.4,
        "unit": "mmol/L",
        "reference_range": "3.5-5.5",
    }
    base.update(overrides)
    return base


def _make_result(idx: int, **overrides) -> dict:
    """构造一条占位 result；可覆盖单个字段用于负向用例。"""
    base = {
        "sample_id": f"{PLACEHOLDER_SAMPLE_BASE}_{idx:03d}",
        "panel": PLACEHOLDER_PANEL,
        "result_items": [_make_item()],
        "analyzer_ts": f"2026-08-10T08:{idx:02d}:00Z",
    }
    base.update(overrides)
    return base


def _make_lab_payload(record_count: int, results: list[dict] | None = None) -> bytes:
    """构造完整的检验分析仪导出 JSON 字节流。"""
    if results is None:
        results = [_make_result(i) for i in range(record_count)]
    payload = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "lab_analyzer",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": record_count,
        "results": results,
    }
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


# ---------- happy-path ----------


def test_parse_lab_analyzer_happy_path_5_results():
    """5 条占位样本；record_count=5；每条含 1 个 result_item。"""
    file_bytes = _make_lab_payload(5)
    result = parse_lab_analyzer(file_bytes)

    metadata = result["metadata"]
    assert metadata.device_id == PLACEHOLDER_DEVICE
    assert metadata.device_class == "lab_analyzer"
    assert metadata.record_count == 5

    results = result["results"]
    assert isinstance(results, list)
    assert len(results) == 5

    # 每条 result 至少有 1 个 item
    for r in results:
        assert len(r["result_items"]) >= 1
        assert r["panel"] == PLACEHOLDER_PANEL


def test_parse_lab_analyzer_happy_path_minimal_single_result():
    """最小样例：record_count=1，1 条 result，1 个 item。"""
    file_bytes = _make_lab_payload(1)
    result = parse_lab_analyzer(file_bytes)
    assert len(result["results"]) == 1
    assert len(result["results"][0]["result_items"]) == 1


def test_parse_lab_analyzer_happy_path_multiple_items_per_result():
    """一条 result 含多个 result_item（典型检验项目）。"""
    result = _make_result(0, result_items=[
        _make_item(item_name="<K>", value=4.2, unit="mmol/L", reference_range="3.5-5.5"),
        _make_item(item_name="<Na>", value=140, unit="mmol/L", reference_range="135-145"),
        _make_item(item_name="<Cl>", value=102, unit="mmol/L", reference_range="98-107"),
    ])
    file_bytes = _make_lab_payload(1, [result])
    parsed = parse_lab_analyzer(file_bytes)
    assert len(parsed["results"][0]["result_items"]) == 3


def test_parse_lab_analyzer_happy_path_accepts_string_value():
    """value 可以是字符串（阴阳性 / 文字结果）。"""
    result = _make_result(
        0,
        result_items=[
            _make_item(
                item_name="<EXAMPLE_ITEM>",
                value="<EXAMPLE_POSITIVE>",
                unit="",
                reference_range="<EXAMPLE_NEGATIVE>",
            )
        ],
    )
    file_bytes = _make_lab_payload(1, [result])
    parsed = parse_lab_analyzer(file_bytes)
    assert parsed["results"][0]["result_items"][0]["value"] == "<EXAMPLE_POSITIVE>"


def test_parse_lab_analyzer_happy_path_accepts_int_value():
    """value 可以是 int。"""
    result = _make_result(
        0, result_items=[_make_item(item_name="<WBC>", value=6, unit="10^9/L", reference_range="4-10")]
    )
    file_bytes = _make_lab_payload(1, [result])
    parsed = parse_lab_analyzer(file_bytes)
    assert parsed["results"][0]["result_items"][0]["value"] == 6


def test_parse_lab_analyzer_happy_path_accepts_float_value():
    """value 可以是 float。"""
    result = _make_result(
        0, result_items=[_make_item(item_name="<K>", value=4.2, unit="mmol/L", reference_range="3.5-5.5")]
    )
    file_bytes = _make_lab_payload(1, [result])
    parsed = parse_lab_analyzer(file_bytes)
    assert parsed["results"][0]["result_items"][0]["value"] == 4.2


def test_parse_lab_analyzer_happy_path_accepts_empty_unit_and_range():
    """unit / reference_range 允许空字符串（无单位项 / 无参考范围项）。"""
    result = _make_result(
        0,
        result_items=[
            _make_item(item_name="<EXAMPLE>", value="<EXAMPLE_VALUE>", unit="", reference_range="")
        ],
    )
    file_bytes = _make_lab_payload(1, [result])
    parsed = parse_lab_analyzer(file_bytes)
    item = parsed["results"][0]["result_items"][0]
    assert item["unit"] == ""
    assert item["reference_range"] == ""


def test_parse_lab_analyzer_happy_path_does_not_echo_pii_fields():
    """parse_lab_analyzer 结果不携带 PII 字段（即使输入 JSON 含）。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "lab_analyzer",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 1,
        "patient_name": "<EXAMPLE_PATIENT>",
        "id_card": "<EXAMPLE_ID>",
        "inpatient_no": "<EXAMPLE_INPT>",
        "phone": "<EXAMPLE_PHONE>",
        "address": "<EXAMPLE_ADDR>",
        "results": [_make_result(0)],
    }
    result = parse_lab_analyzer(json.dumps(raw, ensure_ascii=False).encode("utf-8"))
    assert "patient_name" not in result
    assert "id_card" not in result
    assert "inpatient_no" not in result
    assert "phone" not in result
    assert "address" not in result
    # 仅暴露 metadata + results
    assert set(result.keys()) == {"metadata", "results"}


# ---------- 顶层元数据错误 ----------


def test_parse_lab_analyzer_rejects_wrong_device_class():
    """本解析器拒绝非 lab_analyzer 的 device_class。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "monitor",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
        "results": [],
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "device_class"
    assert "monitor" in str(exc.value)


def test_parse_lab_analyzer_rejects_missing_results_field():
    """顶层缺 results 字段必抛 SchemaFieldError。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "lab_analyzer",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "results"


def test_parse_lab_analyzer_rejects_results_not_list():
    """results 必须是 list；dict / str / int 均拒绝。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "lab_analyzer",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
        "results": {"sample_id": "x"},
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "results"
    assert "list" in str(exc.value)


def test_parse_lab_analyzer_rejects_record_count_mismatch():
    """len(results) != record_count 必抛 SchemaFieldError。"""
    # 声明 record_count=5，但只给 2 条 result
    raw_bytes = _make_lab_payload(
        record_count=5, results=[_make_result(0), _make_result(1)]
    )
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert exc.value.field == "results"
    assert "不一致" in str(exc.value)


# ---------- result 行级错误 ----------


@pytest.mark.parametrize(
    "missing_key",
    ["sample_id", "panel", "result_items", "analyzer_ts"],
)
def test_parse_lab_analyzer_rejects_missing_result_field(missing_key):
    """result 缺字段：4 个必填字段任意缺失必抛 SchemaFieldError。"""
    result = _make_result(0)
    del result[missing_key]
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert missing_key in exc.value.field


def test_parse_lab_analyzer_rejects_unknown_result_field():
    """result 含未声明字段（如临床结论 / 危急值字段）必抛 SchemaFieldError（字段闭集）。"""
    result = _make_result(0)
    result["critical_value_flag"] = True  # 本解析器未声明
    result["clinical_interpretation"] = "<EXAMPLE_INTERP>"  # 本解析器未声明
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "未声明字段" in str(exc.value)
    assert "critical_value_flag" in str(exc.value)
    assert "clinical_interpretation" in str(exc.value)


def test_parse_lab_analyzer_rejects_empty_result_items():
    """result_items 数组为空必抛（每条样本必须含至少 1 个检验项）。"""
    result = _make_result(0, result_items=[])
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert exc.value.field == "results[0].result_items"
    assert "不能为空" in str(exc.value)


def test_parse_lab_analyzer_rejects_result_items_not_list():
    """result_items 必须是 list。"""
    result = _make_result(0, result_items={"item_name": "x"})  # type: ignore[typeddict-item]
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "result_items" in exc.value.field


def test_parse_lab_analyzer_rejects_result_not_dict():
    """results 内某元素非 dict 必抛。"""
    raw_bytes = _make_lab_payload(1, ["not-a-dict"])  # type: ignore[list-item]
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert exc.value.field == "results[0]"
    assert "dict" in str(exc.value)


def test_parse_lab_analyzer_rejects_empty_sample_id():
    """sample_id 不能为空字符串。"""
    result = _make_result(0, sample_id="   ")
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert exc.value.field == "results[0].sample_id"


def test_parse_lab_analyzer_rejects_empty_panel():
    """panel 不能为空字符串。"""
    result = _make_result(0, panel=" ")
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert exc.value.field == "results[0].panel"


def test_parse_lab_analyzer_rejects_empty_analyzer_ts():
    """analyzer_ts 不能为空字符串。"""
    result = _make_result(0, analyzer_ts="  ")
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert exc.value.field == "results[0].analyzer_ts"


def test_parse_lab_analyzer_rejects_bool_in_sample_id():
    """bool 不能混入 sample_id（应作为 str 字段类型错）。"""
    result = _make_result(0, sample_id=True)  # type: ignore[arg-type]
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "sample_id" in exc.value.field


# ---------- result_item 行级错误 ----------


@pytest.mark.parametrize(
    "missing_key",
    ["item_name", "value", "unit", "reference_range"],
)
def test_parse_lab_analyzer_rejects_missing_item_field(missing_key):
    """result_item 缺字段：4 个必填字段任意缺失必抛 SchemaFieldError。"""
    item = _make_item()
    del item[missing_key]
    result = _make_result(0, result_items=[item])
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "result_items[0]" in exc.value.field
    assert missing_key in exc.value.field


def test_parse_lab_analyzer_rejects_unknown_item_field():
    """result_item 含未声明字段（如危急值标记）必抛 SchemaFieldError（字段闭集）。"""
    item = _make_item()
    item["critical"] = "<EXAMPLE_CRITICAL>"  # 本解析器未声明
    item["abnormal_flag"] = "H"  # 本解析器未声明
    result = _make_result(0, result_items=[item])
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "未声明字段" in str(exc.value)
    assert "critical" in str(exc.value)
    assert "abnormal_flag" in str(exc.value)


def test_parse_lab_analyzer_rejects_item_not_dict():
    """result_items 内某元素非 dict 必抛。"""
    result = _make_result(0, result_items=["not-a-dict"])  # type: ignore[list-item]
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "result_items[0]" in exc.value.field
    assert "dict" in str(exc.value)


def test_parse_lab_analyzer_rejects_empty_item_name():
    """item_name 不能为空字符串。"""
    result = _make_result(0, result_items=[_make_item(item_name="   ")])
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert exc.value.field == "results[0].result_items[0].item_name"


def test_parse_lab_analyzer_rejects_empty_string_value():
    """value 是 str 时不能为空字符串。"""
    result = _make_result(0, result_items=[_make_item(value="   ")])
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert exc.value.field == "results[0].result_items[0].value"


def test_parse_lab_analyzer_rejects_bool_as_value():
    """value 不能是 bool（Python 中 bool 是 int 子类；显式拒绝）。"""
    result = _make_result(0, result_items=[_make_item(value=True)])
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "result_items[0].value" in exc.value.field


def test_parse_lab_analyzer_rejects_value_list_type():
    """value 不接受 list（必须 int/float/str 之一）。"""
    result = _make_result(0, result_items=[_make_item(value=[1, 2, 3])])
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "result_items[0].value" in exc.value.field


def test_parse_lab_analyzer_rejects_unit_wrong_type():
    """unit 必须是 str。"""
    result = _make_result(0, result_items=[_make_item(unit=123)])  # type: ignore[arg-type]
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "unit" in exc.value.field


def test_parse_lab_analyzer_rejects_reference_range_wrong_type():
    """reference_range 必须是 str。"""
    result = _make_result(0, result_items=[_make_item(reference_range=123)])  # type: ignore[arg-type]
    raw_bytes = _make_lab_payload(1, [result])
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(raw_bytes)
    assert "reference_range" in exc.value.field


# ---------- 字节流层 ----------


def test_parse_lab_analyzer_rejects_empty_bytes():
    """空字节流必抛 SchemaFieldError。"""
    with pytest.raises(SchemaFieldError):
        parse_lab_analyzer(b"")


def test_parse_lab_analyzer_rejects_non_utf8_bytes():
    """非 UTF-8 字节流必抛。"""
    with pytest.raises(SchemaFieldError):
        parse_lab_analyzer(b"\xff\xfe\x00\x01")


def test_parse_lab_analyzer_rejects_invalid_json():
    """非法 JSON 必抛 JSONDecodeError（不 swallow）。"""
    import json as _json

    with pytest.raises(_json.JSONDecodeError):
        parse_lab_analyzer(b"{ this is not json")


# ---------- 异常类型层次 ----------


def test_metadata_error_is_subclass_of_field_error():
    """SchemaMetadataError 是 SchemaFieldError 子类（基类已定义；本任务做契约回归）。"""
    assert issubclass(SchemaMetadataError, SchemaFieldError)


# ---------- 与其他解析器的排他性 ----------


def test_parse_lab_analyzer_rejects_when_called_with_infusion_data():
    """与 infusion / monitor 解析器互斥：同一字节流 lab_analyzer 拒绝 infusion 数据。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "infusion",
        "export_ts": "2026-08-10T08:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
        "results": [],
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_lab_analyzer(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "device_class"
    assert "infusion" in str(exc.value)