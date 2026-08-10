"""设备导出首部校验框架。

定义：
- ``RequiredFields``：设备导出 JSON 顶层必须存在的字段命名元组；
- ``SchemaFieldError`` / ``SchemaMetadataError``：本层抛出的异常类型；
- ``validate_metadata_header(file_bytes)``：解析设备导出 JSON 字节流，校验
  顶层字段与 ``device_class`` 白名单，返回 ``RequiredFields``。

首版不实连真实厂商协议，仅做正式接口规范与测试替身。后续接入真实厂商
（迈瑞、Philips、Roche 等）只替换解析器；字段约束不变。

约束：
- 缺失字段、类型错、非法 ``device_class``、缺 ``record_count`` 一律抛
  ``SchemaFieldError``，不静默吞掉。
- ``device_class`` 白名单是闭集：``monitor`` / ``infusion`` /
  ``lab_analyzer`` / ``ventilator``。新增设备类型须显式扩展并升级
  schema 版本号。
"""

from __future__ import annotations

import json
from collections import namedtuple
from typing import Any

# device_class 白名单（闭集）。
DEVICE_CLASS_WHITELIST = frozenset({"monitor", "infusion", "lab_analyzer", "ventilator"})


class SchemaFieldError(ValueError):
    """schema 字段缺失或非法值。

    由 ``validate_metadata_header`` 或具体解析器抛出。**禁止** swallow：
    上层（sender / receiver 主循环）必须把异常冒泡到 audit 链路，
    并阻止草稿态记录落入 ledger。
    """

    def __init__(self, field: str, reason: str, value: Any = None):
        self.field = field
        self.reason = reason
        self.value = value
        msg = f"schema 字段非法：{field} ({reason})"
        if value is not None:
            msg += f"；received={value!r}"
        super().__init__(msg)


class SchemaMetadataError(SchemaFieldError):
    """首部元数据层（顶层字段）错误。区别于行级字段错误。"""


# 设备导出 JSON 顶层必填字段集合。
RequiredFields = namedtuple(
    "RequiredFields",
    ["device_id", "device_class", "export_ts", "operator_id", "record_count"],
)


def _require_str(payload: dict, key: str) -> str:
    """从 dict 中取非空字符串字段；缺失或类型错抛 SchemaMetadataError。"""
    if key not in payload:
        raise SchemaMetadataError(key, "顶层字段缺失")
    value = payload[key]
    if not isinstance(value, str):
        raise SchemaMetadataError(key, "类型必须为 str", value)
    if not value.strip():
        raise SchemaMetadataError(key, "值不能为空", value)
    return value


def _require_int(payload: dict, key: str) -> int:
    """从 dict 中取非负整数字段；缺失或类型错抛 SchemaMetadataError。"""
    if key not in payload:
        raise SchemaMetadataError(key, "顶层字段缺失")
    value = payload[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise SchemaMetadataError(key, "类型必须为 int", value)
    if value < 0:
        raise SchemaMetadataError(key, "值不能为负数", value)
    return value


def validate_metadata_header(file_bytes: bytes) -> RequiredFields:
    """校验设备导出 JSON 字节流的首部元数据。

    协议：第一字节 ``{`` 即 JSON 对象；顶层必须含
    ``device_id`` / ``device_class`` / ``export_ts`` / ``operator_id`` /
    ``record_count`` 五个字段。``device_class`` 必须在
    :data:`DEVICE_CLASS_WHITELIST` 内。

    :param file_bytes: 设备导出的原始字节流（UTF-8 JSON）。
    :returns: 已校验的 :class:`RequiredFields` 命名元组。
    :raises SchemaMetadataError: 顶层字段缺失、类型错或 ``device_class`` 越界。
    :raises json.JSONDecodeError: 输入不是合法 JSON（由 ``json.loads`` 抛出）。
    """
    if not file_bytes:
        raise SchemaMetadataError("payload", "字节流为空", b"")

    # 严格 UTF-8 解码；中文/特殊字符必须显式失败而非替换。
    try:
        text = file_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SchemaMetadataError("payload", "UTF-8 解码失败") from exc

    # 仅接受 JSON 顶层 dict。
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        # 不吞掉，让调用方感知原始位置
        raise
    if not isinstance(payload, dict):
        raise SchemaMetadataError("payload", "顶层必须是 JSON 对象", type(payload).__name__)

    device_id = _require_str(payload, "device_id")
    device_class = _require_str(payload, "device_class")
    if device_class not in DEVICE_CLASS_WHITELIST:
        raise SchemaMetadataError(
            "device_class",
            f"必须在 {sorted(DEVICE_CLASS_WHITELIST)} 之内",
            device_class,
        )

    export_ts = _require_str(payload, "export_ts")
    operator_id = _require_str(payload, "operator_id")
    record_count = _require_int(payload, "record_count")

    return RequiredFields(
        device_id=device_id,
        device_class=device_class,
        export_ts=export_ts,
        operator_id=operator_id,
        record_count=record_count,
    )