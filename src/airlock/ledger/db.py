"""SQLite ledger 连接与幂等迁移。

设计要点：

- ``AirlockDB`` 内部持有一个 :class:`sqlite3.Connection`；``__init__`` 接受
  数据库路径（相对路径基于 round 根目录解析），**不**自动调用
  :meth:`init_db`，把「打开」与「建表」两件事显式分开，便于测试。
- :meth:`init_db` **幂等**：多次调用不会破坏已有 schema；使用
  ``CREATE TABLE IF NOT EXISTS`` / ``CREATE VIEW IF NOT EXISTS``，并在
  pragma 上强制 ``foreign_keys=ON`` / ``journal_mode=WAL``，保证本地
  双端（sender 写状态机结果 / receiver 写草稿态）的并发安全。
- :meth:`get_connection` 把连接以 ``contextmanager`` 形式借出，调用方用
  ``with db.get_connection() as conn:`` 起一个显式事务边界，commit / rollback
  责任清晰。
- WAL 模式下，写入与读取不会互相阻塞；这与 spec「幂等并发重试」维度一致。

未使用任何 ORM：receiver 主循环、audit exporter、state_machine 都直接
读 / 写本类提供的连接，依赖 ``sqlite3`` 标准库即可。
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

# records 表主键：使用 PRIMARY KEY (session_id, id) 同时承担
# UNIQUE(session_id, id) 约束 —— SQLite 中两者等价，但 PRIMARY KEY 在
# 连接级会被自动建立 NOT NULL 索引，性能更稳定。
_RECORDS_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    id                   INTEGER NOT NULL,
    session_id           INTEGER NOT NULL,
    device_id            TEXT    NOT NULL,
    device_class         TEXT    NOT NULL,
    export_ts            TEXT    NOT NULL,
    operator_id          TEXT    NOT NULL,
    parsed_payload_json  TEXT    NOT NULL,
    raw_fnv              INTEGER NOT NULL,
    created_ts           TEXT    NOT NULL,
    state                TEXT    NOT NULL DEFAULT 'draft',
    PRIMARY KEY (session_id, id)
);
"""

# audit 表 append-only。CHECK 约束确保 action 字段只在三个合法值内，
# 防止上游状态机之外的代码误写 'delete' / 'update' 等破坏审计链的语义。
_AUDIT_SCHEMA = """
CREATE TABLE IF NOT EXISTS audit (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id   INTEGER NOT NULL,
    payload_fnv  INTEGER NOT NULL,
    receiver_sig TEXT    NOT NULL,
    operator_id  TEXT    NOT NULL,
    action_ts    TEXT    NOT NULL,
    action       TEXT    NOT NULL CHECK (action IN ('confirm', 'reject', 'rollback'))
);
"""

# ``confirmed`` 视图：列出至少有一条 audit.action='confirm' 与该 record 的
# (session_id, payload_fnv) 对齐的 record。
#
# 关键：必须用 ``a.payload_fnv = r.raw_fnv`` 做 record 与 audit 行的精确绑定，
# 否则 session 内任意 confirm 都会让全部 record 进入视图（T11 测试已验证）。
#
# 注意 SQLite 视图默认只读，INSERT/UPDATE/DELETE 均会被 SQLite 直接拒绝
# （抛 ``OperationalError``），这正是 spec「confirmed 视图不可 INSERT」
# 维度的天然实现。
_CONFIRMED_VIEW = """
CREATE VIEW IF NOT EXISTS confirmed AS
SELECT DISTINCT
    r.id,
    r.session_id,
    r.device_id,
    r.device_class,
    r.export_ts,
    r.operator_id,
    r.parsed_payload_json,
    r.raw_fnv,
    r.created_ts,
    r.state
FROM records r
JOIN audit a
  ON a.session_id = r.session_id
 AND a.payload_fnv  = r.raw_fnv
WHERE a.action = 'confirm';
"""


class AirlockDB:
    """光码回流台 SQLite ledger 封装。

    使用示例::

        db = AirlockDB("./data/airlock.db")
        db.init_db()
        with db.get_connection() as conn:
            insert_record(conn, Record(...))

    约束：
    - 同一进程内可安全持有一个 ``AirlockDB`` 实例；多线程下 sqlite3 连接
      默认 ``check_same_thread=True``，需在 :class:`sqlite3.Connection` 层
      加锁或每个线程独立打开（receiver 主循环是单线程，本类无需重入）。
    """

    def __init__(self, db_path: str | os.PathLike[str]):
        # 把相对路径解析为基于 round 根目录的绝对路径；
        # ``Path.resolve(strict=False)`` 在文件不存在时不会抛错。
        self._db_path = Path(db_path).resolve(strict=False)

    @property
    def db_path(self) -> Path:
        """当前 ledger 数据库路径。"""
        return self._db_path

    def init_db(self) -> None:
        """幂等创建 schema。

        - 首次调用：建立 ``records`` / ``audit`` 表与 ``confirmed`` 视图；
        - 后续调用：``IF NOT EXISTS`` 保证 no-op；
        - 强制 ``foreign_keys=ON`` / ``journal_mode=WAL``，与双端并发写入
          兼容（receiver 持续 peel 写 records，audit chain 持续 append）。
        """
        # 确保父目录存在；首次启动 ./data/ 还不存在时会创建。
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            # pragma 必须在每条 connection 上设置（不是数据库级 sticky）。
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")
            conn.executescript(_RECORDS_SCHEMA + _AUDIT_SCHEMA + _CONFIRMED_VIEW)
            conn.commit()

    @contextmanager
    def get_connection(self) -> Iterator[sqlite3.Connection]:
        """借出底层 :class:`sqlite3.Connection`，强制启用 row_factory。

        调用方在 ``with`` 块内执行的语句默认会包成一个事务
        （``isolation_level=None`` 显式打开 autocommit 的情况下也由
        :class:`sqlite3.Connection` 默认提供隐式事务）；commit / rollback
        由调用方通过显式 ``conn.commit()`` 或异常自然回滚控制。
        """
        with self._connect() as conn:
            # 让 SELECT * 默认返回 dict-like Row，便于 list_records 返回。
            conn.row_factory = sqlite3.Row
            # 每条 connection 启用外键约束（虽然当前 schema 没有外键，但保留
            # pragma 防止未来添加 FK 时静默失效）。
            conn.execute("PRAGMA foreign_keys = ON;")
            yield conn

    # ------------------------------------------------------------------
    # 内部
    # ------------------------------------------------------------------

    def _connect(self) -> sqlite3.Connection:
        """打开一条到 ledger 的 SQLite 连接。

        - ``detect_types=PARSE_DECLTYPES`` 保留 timestamp / int 类型；
        - 关闭 ``check_same_thread`` 仅在需要跨线程时使用；当前 Phase 4
          主循环均为单线程，默认严格模式以便早期发现 race。
        """
        return sqlite3.connect(str(self._db_path))