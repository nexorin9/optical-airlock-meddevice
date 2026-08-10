"""输注批次记录解析器（光码回流台）。

负责解析 ``device_class == "infusion"`` 的设备导出 JSON：

- 顶层首部必须满足 :func:`airlock.schema.base.validate_metadata_header`
  的字段约束（``device_id`` / ``device_class`` / ``export_ts`` /
  ``operator_id`` / ``record_count``）；
- 必须含 ``entries`` 数组，每条记录含 ``lot_no``（批次号字符串）、
  ``drug_code``（药品代码字符串）、``start_ts`` / ``end_ts``（ISO-8601
  字符串）、``rate_ml_h``（输注速率，整数 mL/h，**必须 > 0**）；
- ``len(entries) == record_count``；
- ``start_ts`` 必须**严格早于** ``end_ts``（同一批次事件时间窗合法）。

**本工具不解析药物疗效或剂量建议字段**：解析器只验证字段存在与
值类型合法；速率合理范围由临床人员判读。本工具也不会携带或输出患者
姓名 / 身份证 / 住院号等敏感字段 —— 若 ``file_bytes`` 中误带
``patient_name`` / ``id_card`` / ``inpatient_no`` / ``phone`` /
``address``，``parse_infusion`` 结果里也不会复制这些字段（保持最小
解析；由 T30 PII 剥离层二次过滤）。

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

# entries[] 每条记录允许的字段名（闭集）。
# 不识别药物疗效 / 剂量建议 / 滴定速率区间等字段。
_INFUSION_ENTRY_FIELDS = frozenset(
    {"lot_no", "drug_code", "start_ts", "end_ts", "rate_ml_h"}
)

# rate_ml_h 合理上限（仅做"这显然不是传感器读数"的兜底拦截，不替代临床判读）。
_RATE_ML_H_MAX = 5000


def _require_entry_field(entry: dict, key: str, value_type: type) -> Any:
    """从一条 entry 中取必填字段；类型错或缺失抛 SchemaFieldError。"""
    if key not in entry:
        raise SchemaFieldError(key, "条目字段缺失")
    value = entry[key]
    if isinstance(value, bool):
        # bool 是 int 子类，显式拒绝 True/False 混入数值字段
        raise SchemaFieldError(key, "类型必须为 " + value_type.__name__, value)
    if not isinstance(value, value_type):
        raise SchemaFieldError(key, "类型必须为 " + value_type.__name__, value)
    return value


def _validate_one_entry(idx: int, entry: Any) -> None:
    """校验单条 entry：必须是 dict、字段闭集、值类型合法、值在临床安全范围。"""
    if not isinstance(entry, dict):
        raise SchemaFieldError(
            f"entries[{idx}]", "条目必须是 dict", type(entry).__name__
        )

    # 字段闭集：未知字段不允许（防悄然引入剂量 / 疗效字段含义）
    unknown = set(entry.keys()) - _INFUSION_ENTRY_FIELDS
    if unknown:
        raise SchemaFieldError(
            f"entries[{idx}]",
            "存在未声明字段：" + ",".join(sorted(unknown)),
            sorted(unknown),
        )

    lot_no = _require_entry_field(entry, "lot_no", str)
    if not lot_no.strip():
        raise SchemaFieldError(f"entries[{idx}].lot_no", "lot_no 值不能为空", lot_no)

    drug_code = _require_entry_field(entry, "drug_code", str)
    if not drug_code.strip():
        raise SchemaFieldError(
            f"entries[{idx}].drug_code", "drug_code 值不能为空", drug_code
        )

    start_ts = _require_entry_field(entry, "start_ts", str)
    if not start_ts.strip():
        raise SchemaFieldError(
            f"entries[{idx}].start_ts", "start_ts 值不能为空", start_ts
        )

    end_ts = _require_entry_field(entry, "end_ts", str)
    if not end_ts.strip():
        raise SchemaFieldError(
            f"entries[{idx}].end_ts", "end_ts 值不能为空", end_ts
        )

    if start_ts >= end_ts:
        raise SchemaFieldError(
            f"entries[{idx}]",
            "start_ts 必须严格早于 end_ts",
            {"start_ts": start_ts, "end_ts": end_ts},
        )

    rate_ml_h = _require_entry_field(entry, "rate_ml_h", int)
    # rate_ml_h 必须 > 0（不允许 0 速率、不允许负数 —— 与字段语义"输注速率"一致）
    if rate_ml_h <= 0:
        raise SchemaFieldError(
            f"entries[{idx}].rate_ml_h",
            "rate_ml_h 必须 > 0",
            rate_ml_h,
        )
    # 合理上限兜底
    if rate_ml_h > _RATE_ML_H_MAX:
        raise SchemaFieldError(
            f"entries[{idx}].rate_ml_h",
            f"rate_ml_h 不得大于 {_RATE_ML_H_MAX} mL/h",
            rate_ml_h,
        )


def parse_infusion(file_bytes: bytes) -> dict:
    """解析输注批次记录导出 JSON。

    :param file_bytes: 设备导出的原始字节流（UTF-8 JSON）。
    :returns: ``dict``，含 ``metadata`` (:class:`RequiredFields`) 与
        ``entries``（list[dict]，已校验字段）。解析结果**不**携带
        ``patient_name`` / ``id_card`` / ``inpatient_no`` / ``phone`` /
        ``address`` 等敏感字段（即使原 JSON 含，也会被丢弃 —— 由
        T30 strip_pii 二次过滤）。
    :raises SchemaFieldError: 首部字段非法、``device_class`` 不是
        ``infusion``、``entries`` 缺失 / 非数组、``record_count`` 与
        ``len(entries)`` 不一致、单条 entry 字段缺失 / 类型错 /
        ``rate_ml_h <= 0`` / 时间窗不合法。
    :raises json.JSONDecodeError: 输入不是合法 JSON。
    """
    # 首部元数据校验（device_id / device_class / export_ts /
    # operator_id / record_count + device_class 白名单）。
    header = validate_metadata_header(file_bytes)

    if header.device_class != "infusion":
        # 解析器只接受 infusion；其他 device_class 由对应的 monitor / lab_analyzer 解析器处理。
        raise SchemaFieldError(
            "device_class",
            f"infusion 解析器拒绝 device_class={header.device_class!r}",
            header.device_class,
        )

    # 已校验过顶层为 dict；此处直接取。
    payload = json.loads(file_bytes.decode("utf-8"))

    if "entries" not in payload:
        raise SchemaFieldError("entries", "顶层字段缺失")
    entries = payload["entries"]
    if not isinstance(entries, list):
        raise SchemaFieldError(
            "entries", "类型必须为 list", type(entries).__name__
        )

    if len(entries) != header.record_count:
        raise SchemaFieldError(
            "entries",
            f"len(entries)={len(entries)} 与 record_count={header.record_count} 不一致",
        )

    # 逐条校验。
    for idx, entry in enumerate(entries):
        _validate_one_entry(idx, entry)

    return {
        "metadata": header,
        "entries": entries,
    }