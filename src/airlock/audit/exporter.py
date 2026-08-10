"""audit 包导出：把单 session 的元数据 + audit 行打包成 JSON 审计包。

设计要点（对应 spec「安全审计」与「输出闭环」维度）
--------------------------------------------------

- :func:`export_session` 读取 :class:`AirlockDB` 中某 session 的全部
  records（取 metadata 字段）+ audit 行，对每条 audit 行用 secret 重算
  HMAC-SHA256 签名并与 ``receiver_sig`` 比对，**任一行篡改**抛
  :class:`ChainBrokenError`，**不让脏数据逃逸**。

- 输出 JSON 字段集合**完全固定**：``session_id`` / ``device_id`` /
  ``device_class`` / ``export_ts`` / ``operator_id`` / ``schema_ok`` /
  ``payload_fnv`` / ``verified_count`` / ``audit_rows``。其他键一律不出现，
  防止 parsed_payload_json 中残留的 PII 字段借机逃逸到信息科归档系统。

- 显式 **不含 PII**：parsed_payload_json 不进入审计包；接收端在做
  schema 校验时已剥离 patient_name / id_card / inpatient_no / phone /
  address 等敏感字段（T7–T10 schema 解析器的闭合规则），本模块再
  做一次白名单兜底。

- :func:`_audit_row_to_dict` 是 audit 行的**唯一**序列化入口：字段名
  固定、值类型固定，便于信息科归档系统按 JSON Schema 强校验。

- 本模块**不依赖** click / argparse 等 CLI 框架；纯函数 + dataclass，
  便于 T25 demo.sh 与 T34 e2e 测试直接调。
"""

from __future__ import annotations

from typing import Any

from airlock.audit.chain import ChainBrokenError, default_secret, verify_signature
from airlock.ledger.db import AirlockDB
from airlock.ledger.models import (
    AuditAction,
    AuditRow,
    Record,
    RecordState,
    list_audit,
    list_records,
)
from airlock.schema.pii import strip_pii


# 审计包 JSON 顶层字段集合（**完全冻结**）。
# 任何不在该集合内的字段都不允许出现在 :func:`export_session` 的输出中，
# 防止 parsed_payload_json 中残留的 PII 字段或未来新增字段意外逃逸到
# 信息科归档系统。
PACKAGE_TOP_LEVEL_FIELDS: frozenset[str] = frozenset(
    {
        "session_id",
        "device_id",
        "device_class",
        "export_ts",
        "operator_id",
        "schema_ok",
        "payload_fnv",
        "verified_count",
        "audit_rows",
    }
)

# 单条 audit 行的 JSON 字段集合（**完全冻结**）。
AUDIT_ROW_FIELDS: frozenset[str] = frozenset(
    {
        "id",
        "session_id",
        "payload_fnv",
        "receiver_sig",
        "operator_id",
        "action_ts",
        "action",
    }
)


def _audit_row_to_dict(row: AuditRow) -> dict[str, Any]:
    """把 :class:`AuditRow` 序列化为字段固定的 dict。

    - action 序列化为枚举字符串（``confirm`` / ``reject`` / ``rollback``），
      便于信息科归档系统直接阅读；
    - 字段顺序固定（按 :data:`AUDIT_ROW_FIELDS` 字典序），便于人工 diff。
    """
    return {
        "id": row.id,
        "session_id": row.session_id,
        "payload_fnv": row.payload_fnv,
        "receiver_sig": row.receiver_sig,
        "operator_id": row.operator_id,
        "action_ts": row.action_ts,
        "action": row.action.value,
    }


def _extract_metadata(
    records: list[Record],
) -> tuple[str, str, str, str, int]:
    """从 records 列表提取 audit 包所需的 metadata 字段。

    - 同一 session 内所有 record 的 metadata 应一致（同一设备/同一操作员
      /同一导出时间）；若不一致，以最早写入的 record 为准；
    - 若 session 内没有任何 record，返回 (``<UNKNOWN>``, ``<UNKNOWN>``,
      ``<UNKNOWN>``, ``<UNKNOWN>``, ``0``) 占位元组；
    - record_count 取 ``records[0].parsed_payload_json`` 不靠谱（JSON 文本
      里可能不存在或格式不规范），因此**直接采用 len(records)** 作为
      payload_fnv 对应的 record 数。
    """
    if not records:
        return ("<UNKNOWN>", "<UNKNOWN>", "<UNKNOWN>", "<UNKNOWN>", 0)
    # 取第一条 record 的元数据；T11 的设计保证同一 session 内 metadata
    # 由 sender 一次性生成，因此这里读第一条即代表全 session。
    first = records[0]
    return (
        first.device_id,
        first.device_class,
        first.export_ts,
        first.operator_id,
        len(records),
    )


def _schema_ok(records: list[Record]) -> bool:
    """判定 session 是否通过 schema 校验。

    - 任一 record 仍为 DRAFT 状态 → schema_ok=False（操作员还没确认）；
    - 至少一条 record 已被 CONFIRMED → schema_ok=True（操作员已确认过
      至少一条，对应 audit.action='confirm' 已写入）；
    - 全 ROLLED_BACK → schema_ok=False（操作员全部拒绝，无确认通过）；
    - session 内无 record → schema_ok=False。

    注意：``schema_ok`` 命名与 spec 中"schema 校验通过标记"一致。发送端
    在写入 records 之前已完成 schema 校验（T7–T10），因此 records 落表本身
    即代表 schema 已通过；本字段在此基础上**额外**反映"操作员确认过至少
    一条"语义，便于信息科归档系统一眼看到本 session 是否被人工复核。
    """
    if not records:
        return False
    return any(r.state == RecordState.CONFIRMED for r in records)


def _payload_fnv(records: list[Record]) -> int:
    """取 session 内第一条 CONFIRMED record 的 raw_fnv 作为审计 payload_fnv。

    - 若 session 内没有 CONFIRMED record，返回 0（"未确认故无 payload"）；
    - 若多条 CONFIRMED record 的 raw_fnv 不同（理论上 sender 一次会话只会
      发一种 payload），取第一条 CONFIRMED 的 raw_fnv，并记录到测试中
      用于人工复核。
    """
    for r in records:
        if r.state == RecordState.CONFIRMED:
            return int(r.raw_fnv)
    return 0


def export_session(
    db: AirlockDB,
    session_id: int,
    *,
    secret: bytes | None = None,
) -> dict[str, Any]:
    """导出单 session 的审计包 JSON。

    参数
    ----

    - ``db``: 已 :meth:`AirlockDB.init_db` 的 ledger 实例。
    - ``session_id``: 当前要导出的光闸会话号；非负整数。
    - ``secret``: HMAC 校验用的共享密钥；为 ``None`` 时回退到
      :func:`airlock.audit.chain.default_secret` 占位值（仅用于本地
      测试与 demo）。部署场景应从 ``AIRLOCK_RECEIVER_SECRET`` 注入。

    返回
    ----

    字段集合固定的 :class:`dict`；调用方可用 :func:`json.dumps` 直接序列化。

    异常
    ----

    - :class:`ChainBrokenError`: 任一 audit 行的 receiver_sig 与 secret
      重算结果不一致；调用方应中止导出并告警，**不允许**带脏包逃逸到
      信息科归档系统。
    """
    if secret is None:
        secret = default_secret()

    with db.get_connection() as conn:
        records = list_records(conn, session_id)
        audit_rows = list_audit(conn, session_id)

    # 1. 逐行 verify：任一行失败立即抛 ChainBrokenError，定位精确到 audit_id。
    for row in audit_rows:
        if not verify_signature(row, secret):
            raise ChainBrokenError(
                audit_id=row.id,
                session_id=row.session_id,
                payload_fnv=row.payload_fnv,
                action=row.action,
                reason="receiver_sig 与 secret 重算结果不一致（audit 行被篡改或 secret 错误）",
            )

    # 2. 提取 metadata（顶层 4 字段 + record_count）。
    device_id, device_class, export_ts, operator_id, record_count = _extract_metadata(
        records
    )

    # 3. schema_ok + payload_fnv：基于 CONFIRMED 记录推导。
    schema_ok = _schema_ok(records)
    payload_fnv = _payload_fnv(records)

    # 4. 组装 audit 包：严格按 PACKAGE_TOP_LEVEL_FIELDS 字段集合输出。
    package: dict[str, Any] = {
        "session_id": session_id,
        "device_id": device_id,
        "device_class": device_class,
        "export_ts": export_ts,
        "operator_id": operator_id,
        "schema_ok": schema_ok,
        "payload_fnv": payload_fnv,
        "verified_count": len(audit_rows),
        "audit_rows": [_audit_row_to_dict(r) for r in audit_rows],
    }

    # 5. T30 双保险：发送端即便未启用 --strip-pii，exporter 仍过一次
    #    strip_pii 把任何 PII 字段从 package 中剥离（白名单与
    #    PACKAGE_TOP_LEVEL_FIELDS / AUDIT_ROW_FIELDS 零交集时本调用为
    #    no-op；未来若误增字段命中白名单也能立刻拦截）。
    package = strip_pii(package)

    # 6. 防御性二次校验：输出字段集合必须严格等于 PACKAGE_TOP_LEVEL_FIELDS。
    #    防止未来误增字段未及时更新测试（_schema_ok / _payload_fnv 返回
    #    dict 时不会增加顶层字段，但保险起见显式断言）。
    extra_keys = set(package.keys()) - PACKAGE_TOP_LEVEL_FIELDS
    if extra_keys:
        raise RuntimeError(
            f"audit 包出现未知顶层字段: {sorted(extra_keys)}"
        )

    # 7. 防御性二次校验：每条 audit_row 的字段集合必须严格等于 AUDIT_ROW_FIELDS。
    for row_dict in package["audit_rows"]:
        extra = set(row_dict.keys()) - AUDIT_ROW_FIELDS
        if extra:
            raise RuntimeError(
                f"audit 行出现未知字段: {sorted(extra)}"
            )

    return package


# 显式 re-export 列表，避免上层误从 chain 引入同名函数而绕过 verify。
__all__ = [
    "AUDIT_ROW_FIELDS",
    "PACKAGE_TOP_LEVEL_FIELDS",
    "export_session",
]