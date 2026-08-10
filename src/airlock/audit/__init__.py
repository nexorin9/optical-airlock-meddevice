"""audit 子包：append-only 审计链 + 审计包导出。

- :mod:`chain`    把 ``audit`` 表封装成 append-only 链，附 HMAC-SHA256 签名
                  派生与校验，闭合 spec「安全审计」维度。
- :mod:`exporter` 把单 session 的 audit / records / metadata 打成可外发
                  审计包 JSON（含 schema_ok 标记、不含 PII）。

设计要点：

- audit 表由 :mod:`airlock.ledger.db` 维护（append-only + ``CHECK IN
  ('confirm', 'reject', 'rollback')``），本子包不引入新表，只在新表之上
  施加签名绑定 + 篡改检测；
- 签名 = HMAC-SHA256(secret, session_id || payload_fnv || action) 的十六进制
  表示；同 secret + 同 session + 同 payload_fnv + 同 action 多次重算一致；
- secret 由 :mod:`airlock.config` 提供（``AIRLOCK_RECEIVER_SECRET``），本
  模块不耦合具体来源；
- ``verify_signature`` 使用 :func:`hmac.compare_digest` 避免计时攻击；
- ``ChainBrokenError`` 是 export 阶段（T14）抛出「链路被篡改」错误的
  统一入口；本模块定义它并 re-export。
"""

from airlock.audit.chain import (
    ChainBrokenError,
    append_audit,
    compute_session_signature,
    default_secret,
    verify_signature,
)
from airlock.audit.exporter import (
    AUDIT_ROW_FIELDS,
    PACKAGE_TOP_LEVEL_FIELDS,
    export_session,
)

__all__ = [
    "AUDIT_ROW_FIELDS",
    "ChainBrokenError",
    "PACKAGE_TOP_LEVEL_FIELDS",
    "append_audit",
    "compute_session_signature",
    "default_secret",
    "export_session",
    "verify_signature",
]