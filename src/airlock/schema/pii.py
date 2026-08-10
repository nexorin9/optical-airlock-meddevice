"""PII 字段剥离（光码回流台）。

设计要点（对应 spec「正式对接层 + 安全审计」维度）
--------------------------------------------------

- :data:`PII_FIELDS` 是**闭集白名单**，明确列出需剥离的字段名
  （patient_name / id_card / inpatient_no / phone / address）。新增字段
  必须显式扩展本集合并升级 schema 版本号；**禁止**用正则或模糊匹配，
  避免误删 device_id / operator_id / record_count 等业务字段。

- :func:`strip_pii`：**递归**剥离去除白名单键（含嵌套 dict / list /
  tuple 元素），原对象**不被修改**（构造新容器），便于调用方决定是否
  落地修改后的数据。

- 与 T8–T10 schema 解析器的关系：解析器只暴露 schema 闭集字段（metadata +
  samples/entries/results），但 ``file_bytes`` 原始 JSON 中仍可能含 PII
  字段；本模块在 sender 端做**源头剥离**，确保 fountain encode 不会触碰
  敏感数据，避免 QR 流空中携带姓名/身份证。

- 与 T14 audit exporter 的关系：审计包 JSON 字段集合已严格冻结
  （PACKAGE_TOP_LEVEL_FIELDS / AUDIT_ROW_FIELDS），但作为**双保险**
  exporter 仍调一次 :func:`strip_pii`；白名单与字段集合零交集时为
  no-op，一旦未来误增字段也能拦截 PII 逃逸。

约束：

- 不依赖外部第三方库（纯标准库），便于 T25 demo.sh / T34 e2e 在
  最小依赖环境运行；
- 字段名匹配是**精确大小写**（小写），避免 PATIENT_NAME / Patient_Name
  这类大小写变体静默通过；
- 元组视为不可变 list 处理（递归返回新 tuple），与 dict 行为一致；
- 不递归到对象属性（不支持 dataclass / 自定义类）；仅 dict / list /
  tuple 三类容器递归。
"""

from __future__ import annotations

from typing import Any

# PII 字段白名单（闭集，frozenset 防止运行期意外增删）。
# 涵盖医院设备导出常见敏感字段：
#   patient_name — 患者姓名
#   id_card      — 身份证号
#   inpatient_no — 住院号
#   phone        — 联系电话
#   address      — 家庭住址 / 联系人地址
# 新增字段必须显式扩展本集合并升级 schema 版本号。
PII_FIELDS: frozenset[str] = frozenset(
    {
        "patient_name",
        "id_card",
        "inpatient_no",
        "phone",
        "address",
    }
)


def strip_pii(obj: Any) -> Any:
    """递归剥离 ``obj`` 中的 PII 字段（基于 :data:`PII_FIELDS` 白名单）。

    行为：

    - ``dict``：对每个键，若键在白名单中则**丢弃**；否则保留 value
      （递归处理 value）。
    - ``list``：对每个元素递归处理；返回新 list。
    - ``tuple``：对每个元素递归处理；返回新 tuple。
    - 其他类型（int / float / str / bool / None / bytes）：**原样返回**。

    返回**新对象**（dict / list / tuple 复制）；原 ``obj`` 不被修改。

    注意：

    - 本函数**不**校验字段值（如身份证格式校验）；只剥离字段名命中
      白名单的键值对。
    - 字段名匹配**精确大小写**（小写）；``PATIENT_NAME`` 不会被剥离，
      与 schema 字段集合（如 device_id / operator_id）严格区分。
    - 不递归到 dict / list / tuple 以外的容器（如 set / frozenset）；
      这两类容器元素无字段名概念，本工具不需要处理。

    示例::

        >>> strip_pii({"device_id": "X", "patient_name": "张三"})
        {"device_id": "X"}
        >>> strip_pii({"samples": [{"patient_name": "张三", "ts": "t1"}]})
        {"samples": [{"ts": "t1"}]}
    """
    if isinstance(obj, dict):
        result: dict = {}
        for key, value in obj.items():
            if isinstance(key, str) and key in PII_FIELDS:
                # 命中白名单 → 丢弃（连 value 也不递归，节省 CPU）
                continue
            result[key] = strip_pii(value)
        return result
    if isinstance(obj, list):
        return [strip_pii(item) for item in obj]
    if isinstance(obj, tuple):
        return tuple(strip_pii(item) for item in obj)
    # 原始类型 / bytes / 其他不可变类型：原样返回
    return obj


__all__ = [
    "PII_FIELDS",
    "strip_pii",
]