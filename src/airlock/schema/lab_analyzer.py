"""检验分析仪导出解析器（光码回流台）。

负责解析 ``device_class == "lab_analyzer"`` 的设备导出 JSON：

- 顶层首部必须满足 :func:`airlock.schema.base.validate_metadata_header`
  的字段约束（``device_id`` / ``device_class`` / ``export_ts`` /
  ``operator_id`` / ``record_count``）；
- 必须含 ``results`` 数组，每条样本含 ``sample_id``（样本编号字符串）、
  ``panel``（检验项目组字符串，如 ``"血常规"`` / ``"生化全套"``）、
  ``result_items``（array，每项含 ``item_name`` / ``value`` / ``unit`` /
  ``reference_range``）与 ``analyzer_ts``（分析仪时间戳，ISO-8601 字符串）；
- ``len(results) == record_count``；
- ``result_items`` 数组**非空**（不允许空结果样本）。

**本工具不解读临床指标含义**：解析器只验证字段存在与值类型合法；
数值是否异常、单位是否合理、参考范围是否匹配由临床人员判读。本工具
也不会携带或输出患者姓名 / 身份证 / 住院号等敏感字段 —— 若
``file_bytes`` 中误带 ``patient_name`` / ``id_card`` / ``inpatient_no``
/ ``phone`` / ``address``，``parse_lab_analyzer`` 结果里也不会复制
这些字段（保持最小解析；由 T30 PII 剥离层二次过滤）。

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

# results[] 每条记录允许的字段名（闭集）。
# 不识别临床指标含义 / 阴阳性解读 / 危急值标记等字段。
_LAB_RESULT_FIELDS = frozenset(
    {"sample_id", "panel", "result_items", "analyzer_ts"}
)

# result_items[] 每项允许的字段名（闭集）。
# 不识别危急值标记 / 阴阳性解读字段。
_LAB_ITEM_FIELDS = frozenset(
    {"item_name", "value", "unit", "reference_range"}
)


def _format_type_name(value_type) -> str:
    """把类型 / 类型元组格式化为可读字符串。"""
    if isinstance(value_type, tuple):
        return "/".join(t.__name__ for t in value_type)
    return value_type.__name__


def _require_field(holder: dict, holder_path: str, key: str, value_type) -> Any:
    """从一条 record 中取必填字段；类型错或缺失抛 SchemaFieldError。

    ``value_type`` 可以是单个 ``type`` 或类型元组（如 ``(int, float, str)``）；
    若元组中含 ``int``，则显式拒绝 ``bool``（Python 中 ``bool`` 是 ``int``
    子类，避免 ``True``/``False`` 混入数值字段）。
    """
    if key not in holder:
        raise SchemaFieldError(f"{holder_path}.{key}", "字段缺失")
    value = holder[key]
    # bool 拒绝：仅在 value_type 接受 int 时启用
    accepts_int = value_type is int or (
        isinstance(value_type, tuple) and int in value_type
    )
    if accepts_int and isinstance(value, bool):
        raise SchemaFieldError(
            f"{holder_path}.{key}",
            "类型必须为 " + _format_type_name(value_type),
            value,
        )
    if not isinstance(value, value_type):
        raise SchemaFieldError(
            f"{holder_path}.{key}",
            "类型必须为 " + _format_type_name(value_type),
            value,
        )
    return value


def _validate_one_item(result_idx: int, item_idx: int, item: Any) -> None:
    """校验单条 result_item：必须是 dict、字段闭集、值类型合法。"""
    item_holder = f"results[{result_idx}].result_items[{item_idx}]"
    if not isinstance(item, dict):
        raise SchemaFieldError(
            item_holder, "result_item 必须是 dict", type(item).__name__
        )

    # 字段闭集：未知字段不允许（防悄然引入危急值 / 阴阳性标记等含义字段）
    unknown = set(item.keys()) - _LAB_ITEM_FIELDS
    if unknown:
        raise SchemaFieldError(
            item_holder,
            "存在未声明字段：" + ",".join(sorted(unknown)),
            sorted(unknown),
        )

    item_name = _require_field(item, item_holder, "item_name", str)
    if not item_name.strip():
        raise SchemaFieldError(
            f"{item_holder}.item_name", "item_name 值不能为空", item_name
        )

    # value 允许 int / float / str：数值结果用数字，阴阳性 / 文字结果用字符串。
    value = _require_field(item, item_holder, "value", (int, float, str))
    if isinstance(value, str) and not value.strip():
        raise SchemaFieldError(
            f"{item_holder}.value", "value（str 时）不能为空", value
        )

    # unit 必须是 str（允许空串 —— 部分项目如"血型"无单位）。
    unit = _require_field(item, item_holder, "unit", str)
    # 允许空字符串（不抛错），与「无单位项」兼容。

    # reference_range 必须是 str（允许空串 —— 部分项目无参考范围）。
    reference_range = _require_field(item, item_holder, "reference_range", str)
    # 允许空字符串（不抛错），与「无参考范围项」兼容。


def _validate_one_result(idx: int, result: Any) -> None:
    """校验单条 result：必须是 dict、字段闭集、result_items 非空、字段类型合法。"""
    holder = f"results[{idx}]"
    if not isinstance(result, dict):
        raise SchemaFieldError(holder, "样本必须是 dict", type(result).__name__)

    # 字段闭集：未知字段不允许（防悄然引入临床结论字段）
    unknown = set(result.keys()) - _LAB_RESULT_FIELDS
    if unknown:
        raise SchemaFieldError(
            holder,
            "存在未声明字段：" + ",".join(sorted(unknown)),
            sorted(unknown),
        )

    sample_id = _require_field(result, holder, "sample_id", str)
    if not sample_id.strip():
        raise SchemaFieldError(
            f"{holder}.sample_id", "sample_id 值不能为空", sample_id
        )

    panel = _require_field(result, holder, "panel", str)
    if not panel.strip():
        raise SchemaFieldError(f"{holder}.panel", "panel 值不能为空", panel)

    analyzer_ts = _require_field(result, holder, "analyzer_ts", str)
    if not analyzer_ts.strip():
        raise SchemaFieldError(
            f"{holder}.analyzer_ts", "analyzer_ts 值不能为空", analyzer_ts
        )

    result_items = _require_field(result, holder, "result_items", list)
    if len(result_items) == 0:
        # 不允许空结果样本（空 result_items[] 无意义 —— 与 T8/T9 的「非空」一致）
        raise SchemaFieldError(
            f"{holder}.result_items",
            "result_items 不能为空（每条样本必须至少含 1 个检验项）",
            [],
        )

    # 逐项校验
    for item_idx, item in enumerate(result_items):
        _validate_one_item(idx, item_idx, item)


def parse_lab_analyzer(file_bytes: bytes) -> dict:
    """解析检验分析仪导出 JSON。

    :param file_bytes: 设备导出的原始字节流（UTF-8 JSON）。
    :returns: ``dict``，含 ``metadata`` (:class:`RequiredFields`) 与
        ``results``（list[dict]，已校验字段）。解析结果**不**携带
        ``patient_name`` / ``id_card`` / ``inpatient_no`` / ``phone`` /
        ``address`` 等敏感字段（即使原 JSON 含，也会被丢弃 —— 由
        T30 strip_pii 二次过滤）。
    :raises SchemaFieldError: 首部字段非法、``device_class`` 不是
        ``lab_analyzer``、``results`` 缺失 / 非数组、``record_count`` 与
        ``len(results)`` 不一致、单条 result 字段缺失 / 类型错 /
        ``result_items`` 为空。
    :raises json.JSONDecodeError: 输入不是合法 JSON。
    """
    # 首部元数据校验（device_id / device_class / export_ts /
    # operator_id / record_count + device_class 白名单）。
    header = validate_metadata_header(file_bytes)

    if header.device_class != "lab_analyzer":
        # 解析器只接受 lab_analyzer；其他 device_class 由对应的 monitor / infusion 解析器处理。
        raise SchemaFieldError(
            "device_class",
            f"lab_analyzer 解析器拒绝 device_class={header.device_class!r}",
            header.device_class,
        )

    # 已校验过顶层为 dict；此处直接取。
    payload = json.loads(file_bytes.decode("utf-8"))

    if "results" not in payload:
        raise SchemaFieldError("results", "顶层字段缺失")
    results = payload["results"]
    if not isinstance(results, list):
        raise SchemaFieldError(
            "results", "类型必须为 list", type(results).__name__
        )

    if len(results) != header.record_count:
        raise SchemaFieldError(
            "results",
            f"len(results)={len(results)} 与 record_count={header.record_count} 不一致",
        )

    # 逐条校验。
    for idx, result in enumerate(results):
        _validate_one_result(idx, result)

    return {
        "metadata": header,
        "results": results,
    }