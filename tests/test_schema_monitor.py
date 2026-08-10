"""监护仪 24h 时序导出解析器单元测试（光码回流台）。

覆盖：
- happy-path：24 条样本，每 1 小时一条（占位字段，无 PII）
- 顶层缺字段 / samples 非数组 / record_count 与 len(samples) 不一致
- samples 内缺字段 / 类型错 / 越界 / ts 非单调递增
- device_class 不是 monitor 时被本解析器拒绝
- 字段闭集：未知字段不允许

本工具不识别诊疗字段含义：测试只验证字段存在 / 类型 / 值范围 /
单调性，不解读临床含义。
"""

from __future__ import annotations

import json

import pytest

from airlock.schema.base import SchemaFieldError, SchemaMetadataError
from airlock.schema.monitor import parse_monitor

PLACEHOLDER_DEVICE = "<EXAMPLE_DEVICE_MONITOR_001>"
PLACEHOLDER_OPERATOR = "<EXAMPLE_OP_NURSE_042>"
PLACEHOLDER_TS_BASE = "2026-08-10T00:00:00Z"


def _make_sample(hour: int, **overrides) -> dict:
    """构造一条占位样本；可覆盖单个字段用于负向用例。"""
    base = {
        "ts": f"{PLACEHOLDER_TS_BASE[:13]}:{hour:02d}:00Z",
        "heart_rate": 72,
        "spo2": 98,
        "systolic_mmhg": 120,
        "diastolic_mmhg": 80,
    }
    base.update(overrides)
    return base


def _make_monitor_payload(record_count: int, samples: list[dict] | None = None) -> bytes:
    """构造完整的监护仪导出 JSON 字节流。"""
    if samples is None:
        samples = [_make_sample(h) for h in range(record_count)]
    payload = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "monitor",
        "export_ts": "2026-08-10T01:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": record_count,
        "samples": samples,
    }
    return json.dumps(payload, ensure_ascii=False).encode("utf-8")


# ---------- happy-path ----------


def test_parse_monitor_happy_path_24_samples():
    """24 条占位样本，按 1 小时间隔；record_count=24。"""
    file_bytes = _make_monitor_payload(24)
    result = parse_monitor(file_bytes)

    metadata = result["metadata"]
    assert metadata.device_id == PLACEHOLDER_DEVICE
    assert metadata.device_class == "monitor"
    assert metadata.record_count == 24

    samples = result["samples"]
    assert isinstance(samples, list)
    assert len(samples) == 24

    # ts 单调递增：每小时 +1
    for i in range(1, 24):
        assert samples[i]["ts"] > samples[i - 1]["ts"]


def test_parse_monitor_happy_path_minimal_single_sample():
    """最小样本：record_count=1，1 条样本。"""
    file_bytes = _make_monitor_payload(1)
    result = parse_monitor(file_bytes)
    assert len(result["samples"]) == 1
    assert result["samples"][0]["heart_rate"] == 72


def test_parse_monitor_happy_path_does_not_echo_pii_fields():
    """parse_monitor 结果不携带 PII 字段（即使输入 JSON 含）。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "monitor",
        "export_ts": "2026-08-10T01:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 1,
        "patient_name": "<EXAMPLE_PATIENT>",
        "id_card": "<EXAMPLE_ID>",
        "inpatient_no": "<EXAMPLE_INPT>",
        "phone": "<EXAMPLE_PHONE>",
        "address": "<EXAMPLE_ADDR>",
        "samples": [_make_sample(0)],
    }
    result = parse_monitor(json.dumps(raw, ensure_ascii=False).encode("utf-8"))
    assert "patient_name" not in result
    assert "id_card" not in result
    assert "inpatient_no" not in result
    # 仅暴露 metadata + samples
    assert set(result.keys()) == {"metadata", "samples"}


# ---------- 顶层元数据错误 ----------


def test_parse_monitor_rejects_wrong_device_class():
    """本解析器拒绝非 monitor 的 device_class。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "infusion",
        "export_ts": "2026-08-10T01:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
        "samples": [],
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "device_class"
    assert "infusion" in str(exc.value)


def test_parse_monitor_rejects_missing_samples_field():
    """顶层缺 samples 字段必抛 SchemaFieldError。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "monitor",
        "export_ts": "2026-08-10T01:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "samples"


def test_parse_monitor_rejects_samples_not_list():
    """samples 必须是 list；dict / str / int 均拒绝。"""
    raw = {
        "device_id": PLACEHOLDER_DEVICE,
        "device_class": "monitor",
        "export_ts": "2026-08-10T01:00:00Z",
        "operator_id": PLACEHOLDER_OPERATOR,
        "record_count": 0,
        "samples": {"ts": "x"},
    }
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(json.dumps(raw).encode("utf-8"))
    assert exc.value.field == "samples"
    assert "list" in str(exc.value)


def test_parse_monitor_rejects_record_count_mismatch():
    """len(samples) != record_count 必抛 SchemaFieldError。"""
    # 声明 record_count=3，但只给 1 条样本
    raw_bytes = _make_monitor_payload(record_count=3, samples=[_make_sample(0)])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field == "samples"
    assert "不一致" in str(exc.value)


# ---------- sample 行级错误 ----------


def test_parse_monitor_rejects_missing_sample_field():
    """样本缺字段：spo2 缺失必抛 SchemaFieldError。"""
    sample = {
        "ts": f"{PLACEHOLDER_TS_BASE[:13]}:00:00Z",
        "heart_rate": 72,
        "systolic_mmhg": 120,
        "diastolic_mmhg": 80,
        # 缺 spo2
    }
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field == "spo2"


def test_parse_monitor_rejects_unknown_sample_field():
    """样本含未声明字段（如体温 / 呼吸频率）必抛 SchemaFieldError（字段闭集）。"""
    sample = _make_sample(0)
    sample["temperature_c"] = 36.5  # 本解析器未声明该字段
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert "未声明字段" in str(exc.value)
    assert "temperature_c" in str(exc.value)


def test_parse_monitor_rejects_heart_rate_out_of_range():
    """心率越界（< 0 或 > 300）必抛。"""
    sample = _make_sample(0, heart_rate=500)
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field.endswith("heart_rate")


def test_parse_monitor_rejects_spo2_out_of_range():
    """SpO2 越界（< 0 或 > 100）必抛。"""
    sample = _make_sample(0, spo2=150)
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field.endswith("spo2")


def test_parse_monitor_rejects_systolic_out_of_range():
    """收缩压越界必抛。"""
    sample = _make_sample(0, systolic_mmhg=400)
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field.endswith("systolic_mmhg")


def test_parse_monitor_rejects_diastolic_out_of_range():
    """舒张压越界必抛。"""
    sample = _make_sample(0, diastolic_mmhg=400)
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field.endswith("diastolic_mmhg")


def test_parse_monitor_rejects_bool_in_heart_rate():
    """bool 不能混入 heart_rate（Python 中 bool 是 int 子类）。"""
    sample = _make_sample(0, heart_rate=True)
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert "heart_rate" in exc.value.field


def test_parse_monitor_rejects_wrong_type_in_ts():
    """ts 必须是 str。"""
    sample = _make_sample(0)
    sample["ts"] = 12345
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field == "ts"


def test_parse_monitor_rejects_empty_ts_string():
    """ts 不能为空字符串。"""
    sample = _make_sample(0, ts="   ")
    raw_bytes = _make_monitor_payload(1, [sample])
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field.endswith(".ts")


def test_parse_monitor_rejects_sample_not_dict():
    """samples 内某元素非 dict 必抛。"""
    raw_bytes = _make_monitor_payload(1, ["not-a-dict"])  # type: ignore[list-item]
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field == "samples[0]"
    assert "dict" in str(exc.value)


# ---------- ts 单调性 ----------


def test_parse_monitor_rejects_non_monotonic_ts_backward():
    """ts 回退（当前条 < 前一条）必抛。"""
    samples = [
        _make_sample(0, ts=f"{PLACEHOLDER_TS_BASE[:13]}:01:00Z"),
        _make_sample(1, ts=f"{PLACEHOLDER_TS_BASE[:13]}:00:00Z"),
    ]
    raw_bytes = _make_monitor_payload(2, samples)
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field == "samples[1].ts"
    assert "单调递增" in str(exc.value)


def test_parse_monitor_rejects_non_monotonic_ts_duplicate():
    """ts 重复（当前条 == 前一条）必抛（不允许等号，仅严格大于）。"""
    same_ts = f"{PLACEHOLDER_TS_BASE[:13]}:00:00Z"
    samples = [_make_sample(0, ts=same_ts), _make_sample(1, ts=same_ts)]
    raw_bytes = _make_monitor_payload(2, samples)
    with pytest.raises(SchemaFieldError) as exc:
        parse_monitor(raw_bytes)
    assert exc.value.field == "samples[1].ts"


# ---------- 字节流层 ----------


def test_parse_monitor_rejects_empty_bytes():
    """空字节流必抛 SchemaFieldError。"""
    with pytest.raises(SchemaFieldError):
        parse_monitor(b"")


def test_parse_monitor_rejects_non_utf8_bytes():
    """非 UTF-8 字节流必抛。"""
    with pytest.raises(SchemaFieldError):
        parse_monitor(b"\xff\xfe\x00\x01")


def test_parse_monitor_rejects_invalid_json():
    """非法 JSON 必抛 JSONDecodeError（不 swallow）。"""
    import json as _json

    with pytest.raises(_json.JSONDecodeError):
        parse_monitor(b"{ this is not json")


# ---------- 异常类型层次 ----------


def test_metadata_error_is_subclass_of_field_error():
    """SchemaMetadataError 是 SchemaFieldError 子类（基类已定义；本任务做契约回归）。"""
    assert issubclass(SchemaMetadataError, SchemaFieldError)