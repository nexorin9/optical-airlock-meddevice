"""光码回流台 SQLite ledger。

本子包负责草稿态 records 与 append-only audit 行的本地持久化：

- ``AirlockDB``：打开 / 初始化 SQLite 数据库（幂等迁移）。
- ``Record`` / ``AuditRow``：分别对应 ``records`` 表与 ``audit`` 表的 dataclass。
- ``insert_record`` / ``insert_audit`` / ``list_records``：状态机之前
  的低层写入接口；唯一性约束触发的 ``sqlite3.IntegrityError`` **不吞**，
  上层 state_machine 会基于它判断「并发 confirm」语义。

约束：
- ``records.PRIMARY KEY (session_id, id)`` 即 ``UNIQUE(session_id, id)``：
  同一 session 内不允许出现重复 id（防止 peel 重放或摄像头重扫描导致
  同一 record 重复入账）。
- ``audit`` 表 append-only：append_audit 只 INSERT；UPDATE / DELETE 由
  receiver_sig 校验发现异常并抛 ``ChainBrokenError``。
- ``confirmed`` 视图基于 ``audit.action='confirm'`` 聚合，禁止直接 INSERT。
"""

from airlock.ledger.db import AirlockDB
from airlock.ledger.models import (
    AuditAction,
    AuditRow,
    Record,
    RecordState,
    insert_audit,
    insert_record,
    list_audit,
    list_records,
)

__all__ = [
    "AirlockDB",
    "AuditAction",
    "AuditRow",
    "Record",
    "RecordState",
    "insert_audit",
    "insert_record",
    "list_audit",
    "list_records",
]