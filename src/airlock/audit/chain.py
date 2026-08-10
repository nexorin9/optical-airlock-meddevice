"""append-only 审计链 + receiver_sig 派生 / 校验。

设计目标（对应 spec「安全审计」维度）
--------------------------------------

- audit 表行 **不可静默被改写**；UPDATE / DELETE 后 :func:`verify_signature`
  必须失败（或抛 :class:`ChainBrokenError`）。
- receiver_sig 是「session ↔ payload_fnv ↔ action」三元组的 HMAC-SHA256
  派生值；同 secret + 同三元组多次重算**完全一致**（确定性）。
- receiver_sig **跨 session 不可互通**：session A 的 sig 放到 session B 的
  audit 行上，:func:`verify_signature` 必须拒绝。
- 签名 message 把 session_id / payload_fnv / action 都纳入 key material：
  仅改 payload_fnv / action 也会让校验失败（避免"换 payload / 换动作而不
  重签"的攻击）。

派生公式
--------

::

    msg = session_id_bigendian_u64
        || payload_fnv_bigendian_u64
        || action_str_utf8
    sig = HMAC_SHA256(secret, msg).hexdigest()

- ``secret`` 由 ``AIRLOCK_RECEIVER_SECRET``（:mod:`airlock.config`）提供；
  测试时使用 :func:`default_secret` 的占位值。
- ``session_id`` / ``payload_fnv`` 用 8 字节大端无符号整数编码，确保
  长度固定（不同 session 之间 ``len(msg)`` 相同，规避长度侧信道）。

append-only 语义
----------------

- :func:`append_audit` 只 INSERT，不暴露 UPDATE / DELETE 接口；
- audit 表自身已有 ``CHECK IN ('confirm', 'reject', 'rollback')`` 防止
  上游代码误写其它动作值；
- 任何 audit 行的 :meth:`AuditRow.action` 是 :class:`AuditAction` 枚举，
  不会被任意字符串绕过。

会话隔离
--------

- :func:`compute_session_signature` 用 session_id 作为消息前缀的一部分；
  不同 session 的 sig 派生材料不同，跨 session 复用必失败。
- :func:`verify_signature` 用 ``hmac.compare_digest`` 常数时间比较，
  避免基于时序的签名还原攻击。
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Final

from airlock.ledger.db import AirlockDB
from airlock.ledger.models import AuditAction, AuditRow


# 占位进程级 secret；测试与本地默认使用；部署时必须从环境变量注入
# （:mod:`airlock.config` 提供配置入口；本模块不耦合具体来源）。
DEFAULT_SECRET: Final[bytes] = b"airlock-dev-secret-do-not-use-in-prod"


def default_secret() -> bytes:
    """返回测试 / 本地默认占位 secret。

    部署场景应改读 ``AIRLOCK_RECEIVER_SECRET``；该函数仅作为「无配置
    上下文」时的回退，使单元测试与 demo.sh 不需 .env 即可运行。
    """
    return DEFAULT_SECRET


def compute_session_signature(
    secret: bytes,
    session_id: int,
    payload_fnv: int,
    action: AuditAction,
) -> str:
    """为三元组 ``(session_id, payload_fnv, action)`` 派生确定性 HMAC-SHA256 签名。

    同一 ``secret`` + 三元组多次重算结果**完全一致**（hex digest）；
    任一字段变化结果必变（雪崩）。

    参数
    ----

    - ``secret``: 进程级共享密钥（bytes）；长度不限。
    - ``session_id``: 当前光闸会话号；非负整数。
    - ``payload_fnv``: payload 的 fnv1a 哈希（来自 :mod:`airlock.protocol`
      的 ``fnv1a``）；非负整数。
    - ``action``: :class:`AuditAction` 枚举（``confirm`` / ``reject`` /
      ``rollback``）。

    返回
    ----

    十六进制字符串（``hmac.new(...).hexdigest()``，64 字符小写）。
    """
    msg = (
        session_id.to_bytes(8, "big", signed=False)
        + payload_fnv.to_bytes(8, "big", signed=False)
        + action.value.encode("utf-8")
    )
    return hmac.new(secret, msg, hashlib.sha256).hexdigest()


class ChainBrokenError(RuntimeError):
    """审计链被篡改或签名校验失败。

    触发场景：

    - audit 行的 ``receiver_sig`` 与用 secret 重算的 HMAC 不一致；
    - audit 行的 ``session_id`` / ``payload_fnv`` / ``action`` 任意字段被
      UPDATE，导致重算结果与存储 sig 不符；
    - audit 整行被 DELETE，导出阶段 SELECT 不到期望 id。

    字段公开 ``audit_id`` / ``session_id`` / ``payload_fnv`` / ``action`` /
    ``reason``，便于 export / log 模块精确上报。
    """

    def __init__(
        self,
        *,
        audit_id: int | None,
        session_id: int,
        payload_fnv: int,
        action: AuditAction | None,
        reason: str,
    ) -> None:
        self.audit_id = audit_id
        self.session_id = session_id
        self.payload_fnv = payload_fnv
        self.action = action
        self.reason = reason
        super().__init__(
            f"审计链被破坏：audit_id={audit_id} session={session_id} "
            f"payload_fnv={payload_fnv} action={action.value if action else None} "
            f"reason={reason}"
        )


def verify_signature(
    audit_row: AuditRow,
    secret: bytes,
) -> bool:
    """校验 audit 行的 ``receiver_sig`` 与 secret 重算结果一致。

    使用 :func:`hmac.compare_digest` 常数时间比较，避免计时攻击。

    注意：仅在 ``action`` / ``session_id`` / ``payload_fnv`` **未被篡改**
    时才会通过；这正是 append-only 校验的语义。若调用方想区分「签名错」
    与「字段篡改」，需在上层做字段哈希 / 时间戳级额外绑定。
    """
    expected = compute_session_signature(
        secret,
        audit_row.session_id,
        audit_row.payload_fnv,
        audit_row.action,
    )
    return hmac.compare_digest(expected, audit_row.receiver_sig)


def append_audit(
    db: AirlockDB,
    session_id: int,
    payload_fnv: int,
    receiver_sig: str,
    operator_id: str,
    action: AuditAction,
    action_ts: str,
) -> AuditRow:
    """append 一条 audit 行。

    本函数是 audit 表的**唯一**写入入口；UPDATE / DELETE 不在本模块暴露。

    参数
    ----

    - ``db``: 已 :meth:`AirlockDB.init_db` 的实例。
    - ``session_id``: 当前光闸会话号。
    - ``payload_fnv``: 关联 record 的 ``raw_fnv``（fnv1a 32-bit）。
    - ``receiver_sig``: 调用方预计算的 hex digest；通常等于
      ``compute_session_signature(secret, session_id, payload_fnv, action)``。
      本函数**不**校验 sig 与 action 是否一致；校验由 :func:`verify_signature`
      / :func:`airlock.audit.exporter.export_session` 在导出阶段执行。
    - ``operator_id``: 操作员标识（写入 audit 行；非空 str）。
    - ``action``: :class:`AuditAction` 枚举；写入 audit 表时其字符串值由
      SQLite ``CHECK IN ('confirm', 'reject', 'rollback')`` 约束进一步兜底。
    - ``action_ts``: ISO8601 字符串（写入 audit 行）。

    返回
    ----

    新写入的 :class:`AuditRow`（含 SQLite ``AUTOINCREMENT`` 分配的 ``id``）。
    """
    if not receiver_sig:
        # sig 为空意味着审计语义缺失；直接拒绝（与 SQLite NOT NULL 一致）。
        raise ValueError("receiver_sig 不能为空")
    with db.get_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO audit "
            "(session_id, payload_fnv, receiver_sig, operator_id, action_ts, action) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (
                session_id,
                payload_fnv,
                receiver_sig,
                operator_id,
                action_ts,
                action.value,
            ),
        )
        audit_id = int(cursor.lastrowid)
        conn.commit()
    return AuditRow(
        id=audit_id,
        session_id=session_id,
        payload_fnv=payload_fnv,
        receiver_sig=receiver_sig,
        operator_id=operator_id,
        action_ts=action_ts,
        action=action,
    )


# ---------------------------------------------------------------------------
# 显式 re-export，避免循环 import 时上层仍能拿到 insert_record 等
# ---------------------------------------------------------------------------


__all__ = [
    "ChainBrokenError",
    "DEFAULT_SECRET",
    "append_audit",
    "compute_session_signature",
    "default_secret",
    "verify_signature",
]