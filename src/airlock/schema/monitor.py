"""监护仪 24h 时序导出解析器（光码回流台）。

负责解析 ``device_class == "monitor"`` 的设备导出 JSON：

- 顶层首部必须满足 :func:`airlock.schema.base.validate_metadata_header`
  的字段约束（``device_id`` / ``device_class`` / ``export_ts`` /
  ``operator_id`` / ``record_count``）；
- 必须含 ``samples`` 数组，每条样本含 ``ts``（ISO-8601 字符串）、
  ``heart_rate``（心率，整数）、``spo2``（血氧饱和度，0–100）、
  ``systolic_mmhg``（收缩压，整数）、``diastolic_mmhg``（舒张压，整数）；
- ``len(samples) == record_count``；
- ``ts`` 必须**单调递增**（旧 → 新），重复 / 回退均拒绝。

**本工具不识别、不输出任何诊疗字段含义**：解析器只验证字段存在与
值类型合法；心率/SpO2/血压数值由临床人员判读。本工具也不会携带或
输出患者姓名 / 身份证 / 住院号等敏感字段 —— 若 ``file_bytes`` 中误
带 ``patient_name`` / ``id_card`` / ``inpatient_no`` / ``phone`` /
``address``，解析器**照常**接受（由 T30 PII 剥离层负责清洗），但
``parse_monitor`` 的结果里也不会复制这些字段（保持最小解析）。

异常全部抛 :class:`SchemaFieldError`，由调用方（receiver 主循环）
冒泡到 audit 链路，不 swallow。
"""

from __future__ import annotations

import json
from typing import Any

from airlock.schema.base import (
    RequiredFields,
    SchemaFieldError,
    validate_metadata_header,
)

# samples[] 每条记录允许的字段名（闭集）。
_MONITOR_SAMPLE_FIELDS = frozenset(
    {"ts", "heart_rate", "spo2", "systolic_mmhg", "diastolic_mmhg"}
)

# 临床安全取值范围（解析层只做最低限度的合理性校验；不替临床判读）。
# 心率合理范围 0–300 bpm；SpO2 0–100 %；血压 0–300 mmHg。
_HEART_RATE_RANGE = (0, 300)
_SPO2_RANGE = (0, 100)
_BP_RANGE = (0, 300)


def _require_sample_field(sample: dict, key: str, value_type: type) -> Any:
    """从一条 sample 中取必填字段；类型错或缺失抛 SchemaFieldError。"""
    if key not in sample:
        raise SchemaFieldError(key, "样本字段缺失")
    value = sample[key]
    if isinstance(value, bool):
        # bool 是 int 子类，显式拒绝 True/False 混入数值字段
        raise SchemaFieldError(key, "类型必须为 " + value_type.__name__, value)
    if not isinstance(value, value_type):
        raise SchemaFieldError(key, "类型必须为 " + value_type.__name__, value)
    return value


def _validate_one_sample(idx: int, sample: Any) -> None:
    """校验单条 sample：必须是 dict、字段闭集、值类型合法、值在临床安全范围。"""
    if not isinstance(sample, dict):
        raise SchemaFieldError(
            f"samples[{idx}]", "样本必须是 dict", type(sample).__name__
        )

    # 字段闭集：未知字段不允许（防悄然引入诊疗字段含义）
    unknown = set(sample.keys()) - _MONITOR_SAMPLE_FIELDS
    if unknown:
        raise SchemaFieldError(
            f"samples[{idx}]",
            "存在未声明字段：" + ",".join(sorted(unknown)),
            sorted(unknown),
        )

    ts = _require_sample_field(sample, "ts", str)
    if not ts.strip():
        raise SchemaFieldError(f"samples[{idx}].ts", "ts 值不能为空", ts)

    heart_rate = _require_sample_field(sample, "heart_rate", int)
    if not _HEART_RATE_RANGE[0] <= heart_rate <= _HEART_RATE_RANGE[1]:
        raise SchemaFieldError(
            f"samples[{idx}].heart_rate",
            f"值必须在 {_HEART_RATE_RANGE[0]}–{_HEART_RATE_RANGE[1]} bpm 之间",
            heart_rate,
        )

    spo2 = _require_sample_field(sample, "spo2", int)
    if not _SPO2_RANGE[0] <= spo2 <= _SPO2_RANGE[1]:
        raise SchemaFieldError(
            f"samples[{idx}].spo2",
            f"值必须在 {_SPO2_RANGE[0]}–{_SPO2_RANGE[1]} 之间",
            spo2,
        )

    systolic = _require_sample_field(sample, "systolic_mmhg", int)
    if not _BP_RANGE[0] <= systolic <= _BP_RANGE[1]:
        raise SchemaFieldError(
            f"samples[{idx}].systolic_mmhg",
            f"值必须在 {_BP_RANGE[0]}–{_BP_RANGE[1]} mmHg 之间",
            systolic,
        )

    diastolic = _require_sample_field(sample, "diastolic_mmhg", int)
    if not _BP_RANGE[0] <= diastolic <= _BP_RANGE[1]:
        raise SchemaFieldError(
            f"samples[{idx}].diastolic_mmhg",
            f"值必须在 {_BP_RANGE[0]}–{_BP_RANGE[1]} mmHg 之间",
            diastolic,
        )


def parse_monitor(file_bytes: bytes) -> dict:
    """解析监护仪 24h 时序导出 JSON。

    :param file_bytes: 设备导出的原始字节流（UTF-8 JSON）。
    :returns: ``dict``，含 ``metadata`` (:class:`RequiredFields`) 与
        ``samples``（list[dict]，已校验字段）。解析结果**不**携带
        ``patient_name`` / ``id_card`` / ``inpatient_no`` / ``phone`` /
        ``address`` 等敏感字段（即使原 JSON 含，也会被丢弃 —— 由
        T30 strip_pii 二次过滤）。
    :raises SchemaFieldError: 首部字段非法、``device_class`` 不是
        ``monitor``、``samples`` 缺失 / 非数组、``record_count`` 与
        ``len(samples)`` 不一致、``ts`` 非单调递增或单条样本字段
        缺失 / 类型错 / 越界。
    :raises json.JSONDecodeError: 输入不是合法 JSON。
    """
    # 首部元数据校验（device_id / device_class / export_ts /
    # operator_id / record_count + device_class 白名单）。
    header = validate_metadata_header(file_bytes)

    if header.device_class != "monitor":
        # 解析器只接受 monitor；其他 device_class 由对应的 infusion / lab_analyzer 解析器处理。
        raise SchemaFieldError(
            "device_class",
            f"monitor 解析器拒绝 device_class={header.device_class!r}",
            header.device_class,
        )

    # 已校验过顶层为 dict；此处直接取。
    payload = json.loads(file_bytes.decode("utf-8"))

    if "samples" not in payload:
        raise SchemaFieldError("samples", "顶层字段缺失")
    samples = payload["samples"]
    if not isinstance(samples, list):
        raise SchemaFieldError("samples", "类型必须为 list", type(samples).__name__)

    if len(samples) != header.record_count:
        raise SchemaFieldError(
            "samples",
            f"len(samples)={len(samples)} 与 record_count={header.record_count} 不一致",
        )

    # 逐条校验；记录前一条 ts 用于单调性检查。
    prev_ts: str | None = None
    for idx, sample in enumerate(samples):
        _validate_one_sample(idx, sample)
        ts = sample["ts"]
        if prev_ts is not None and ts <= prev_ts:
            raise SchemaFieldError(
                f"samples[{idx}].ts",
                "ts 必须单调递增（旧 → 新）",
                {"prev": prev_ts, "current": ts},
            )
        prev_ts = ts

    return {
        "metadata": header,
        "samples": samples,
    }