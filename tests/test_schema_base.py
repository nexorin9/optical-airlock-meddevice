"""``airlock.schema.base`` 单元测试。

覆盖：
- happy-path：合法 JSON 顶层字段全部存在；
- 缺字段：任一必填字段缺失均抛 ``SchemaMetadataError``；
- 类型错：``device_id`` 非字符串、``record_count`` 非 int 等抛 ``SchemaMetadataError``；
- 非法 ``device_class``：白名单之外抛 ``SchemaMetadataError``；
- 缺 ``record_count``：单独点名（来自 task description）；
- 空字节流 / 非 UTF-8 / 非 JSON / 顶层非 dict 均抛错；
- 占位符风格：使用 ``<EXAMPLE_DEVICE>`` / ``<EXAMPLE_OP>`` 等占位字段，
  避免引入易被误认为真实数据的标识。

注：``SchemaMetadataError`` 继承自 ``SchemaFieldError``，断言时父类也成立。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

# 允许 `python tests/test_schema_base.py` 直接运行
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.schema.base import (  # noqa: E402
    DEVICE_CLASS_WHITELIST,
    RequiredFields,
    SchemaFieldError,
    SchemaMetadataError,
    validate_metadata_header,
)


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------

VALID_PAYLOAD = {
    "device_id": "<EXAMPLE_DEVICE>",
    "device_class": "monitor",
    "export_ts": "2026-08-10T08:00:00+08:00",
    "operator_id": "<EXAMPLE_OP>",
    "record_count": 24,
}


def _to_bytes(payload: dict) -> bytes:
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


# ---------------------------------------------------------------------------
# happy-path
# ---------------------------------------------------------------------------


def test_validate_metadata_header_happy_path_returns_namedtuple():
    result = validate_metadata_header(_to_bytes(VALID_PAYLOAD))
    assert isinstance(result, RequiredFields)
    assert result.device_id == "<EXAMPLE_DEVICE>"
    assert result.device_class == "monitor"
    assert result.export_ts == "2026-08-10T08:00:00+08:00"
    assert result.operator_id == "<EXAMPLE_OP>"
    assert result.record_count == 24


def test_required_fields_attribute_names_unchanged():
    """命名元组字段顺序固定，外部代码（audit exporter / receiver pipeline）依赖之。"""
    assert RequiredFields._fields == (
        "device_id",
        "device_class",
        "export_ts",
        "operator_id",
        "record_count",
    )


def test_device_class_whitelist_is_closed_set():
    """白名单是 frozenset，闭集；新增设备类型必须显式扩展。"""
    assert isinstance(DEVICE_CLASS_WHITELIST, frozenset)
    assert DEVICE_CLASS_WHITELIST == frozenset(
        {"monitor", "infusion", "lab_analyzer", "ventilator"}
    )


@pytest.mark.parametrize("device_class", ["monitor", "infusion", "lab_analyzer", "ventilator"])
def test_all_whitelisted_device_classes_accepted(device_class):
    payload = {**VALID_PAYLOAD, "device_class": device_class}
    result = validate_metadata_header(_to_bytes(payload))
    assert result.device_class == device_class


# ---------------------------------------------------------------------------
# 缺字段
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "missing_key",
    ["device_id", "device_class", "export_ts", "operator_id", "record_count"],
)
def test_missing_required_field_raises(missing_key):
    payload = {k: v for k, v in VALID_PAYLOAD.items() if k != missing_key}
    with pytest.raises(SchemaFieldError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    # 缺失的具体字段名要冒泡出来，便于上层打 audit
    assert excinfo.value.field == missing_key
    assert "缺失" in excinfo.value.reason


def test_missing_record_count_specifically_pointed_out():
    """task description 明确要求 record_count 缺失要抛 SchemaFieldError。"""
    payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "record_count"}
    with pytest.raises(SchemaMetadataError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    assert excinfo.value.field == "record_count"


# ---------------------------------------------------------------------------
# 类型错
# ---------------------------------------------------------------------------


def test_device_id_must_be_string():
    payload = {**VALID_PAYLOAD, "device_id": 12345}
    with pytest.raises(SchemaMetadataError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    assert excinfo.value.field == "device_id"
    assert "str" in excinfo.value.reason


def test_record_count_must_be_int():
    payload = {**VALID_PAYLOAD, "record_count": "24"}
    with pytest.raises(SchemaMetadataError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    assert excinfo.value.field == "record_count"
    assert "int" in excinfo.value.reason


def test_record_count_rejects_bool():
    """Python 中 ``bool`` 是 ``int`` 子类，必须显式拒绝，避免 ``True`` 误用。"""
    payload = {**VALID_PAYLOAD, "record_count": True}
    with pytest.raises(SchemaMetadataError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    assert excinfo.value.field == "record_count"


def test_record_count_must_be_non_negative():
    payload = {**VALID_PAYLOAD, "record_count": -1}
    with pytest.raises(SchemaMetadataError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    assert excinfo.value.field == "record_count"


def test_empty_string_field_rejected():
    payload = {**VALID_PAYLOAD, "operator_id": "   "}
    with pytest.raises(SchemaMetadataError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    assert excinfo.value.field == "operator_id"
    assert excinfo.value.value == "   "


# ---------------------------------------------------------------------------
# 非法 device_class
# ---------------------------------------------------------------------------


def test_invalid_device_class_raises():
    payload = {**VALID_PAYLOAD, "device_class": "ct_scanner"}
    with pytest.raises(SchemaFieldError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    assert excinfo.value.field == "device_class"
    assert "monitor" in excinfo.value.reason  # 至少含一个白名单元素


def test_empty_device_class_raises():
    payload = {**VALID_PAYLOAD, "device_class": ""}
    with pytest.raises(SchemaFieldError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    # 空字符串会先被 _require_str 拦截
    assert excinfo.value.field == "device_class"


# ---------------------------------------------------------------------------
# 输入字节流层面
# ---------------------------------------------------------------------------


def test_empty_bytes_raises():
    with pytest.raises(SchemaFieldError) as excinfo:
        validate_metadata_header(b"")
    assert excinfo.value.field == "payload"


def test_non_utf8_bytes_raises():
    with pytest.raises(SchemaFieldError) as excinfo:
        validate_metadata_header(b"\xff\xfe\xfd device_id")
    assert excinfo.value.field == "payload"


def test_non_json_raises_json_decode_error():
    """非法 JSON 由 json.loads 抛出，schema 层不吞；调用方必须感知。"""
    import json as _json

    with pytest.raises(_json.JSONDecodeError):
        validate_metadata_header(b"this is not json {")


def test_top_level_must_be_dict():
    """顶层是数组 / 字符串 / 数字一律抛错。"""
    with pytest.raises(SchemaFieldError) as excinfo:
        validate_metadata_header(b"[1, 2, 3]")
    assert excinfo.value.field == "payload"
    assert excinfo.value.reason == "顶层必须是 JSON 对象"


def test_top_level_string_raises():
    with pytest.raises(SchemaFieldError) as excinfo:
        validate_metadata_header(b'"just a string"')
    assert excinfo.value.field == "payload"


# ---------------------------------------------------------------------------
# 异常层次
# ---------------------------------------------------------------------------


def test_schema_metadata_error_is_subclass_of_schema_field_error():
    """所有上层模块依赖 ``SchemaFieldError`` 捕获；必须能多态捕获。"""
    assert issubclass(SchemaMetadataError, SchemaFieldError)


def test_exception_str_contains_field_and_reason():
    """异常消息含足够上下文，audit 日志能直接打印。"""
    payload = {**VALID_PAYLOAD, "device_class": "ct_scanner"}
    with pytest.raises(SchemaFieldError) as excinfo:
        validate_metadata_header(_to_bytes(payload))
    msg = str(excinfo.value)
    assert "device_class" in msg
    assert "ct_scanner" in msg