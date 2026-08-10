"""光码回流台日志初始化。

设计目标（对应 spec「审计 / 留痕 + 操作可观测」维度）
---------------------------------------------------------

- 每个组件（``sender`` / ``receiver`` / ``confirm`` / ``audit-export`` …）在
  **每次进程启动** 时打开一份新日志文件：``logs/<component>-<ISO8601 ts>.log``。
- 同一进程内对同一组件重复 :func:`setup_logging` 调用，**不会覆盖**已写文件；
  每次都生成一份新的时间戳文件，便于事后回溯"哪一次启动发生了什么"。
- 日志级别 ``INFO`` / ``WARN`` / ``ERROR``；hash mismatch / session restart /
  chain broken 由调用方走 ``logger.warning(...)`` / ``logger.error(...)``，
  本模块**不**强行过滤 — 业务层显式调用即可。
- 日志目录默认从环境变量 ``AIRLOCK_LOG_DIR`` 读取（与 :mod:`airlock.config`
  保持一致），缺省 ``./logs``；目录不存在时自动创建（``mkdir -p``）。
- 本模块**不**捕获根 logger，避免污染 pytest / 第三方库的日志；返回的
  子 logger 形如 ``airlock.<component>``，便于业务层 ``logging.getLogger(...)``
  在任意模块复用。

约束
----

- **不**写日志到控制台：仅写文件，便于本地/CI 各自保留历史日志；
- **不**持有全局单例：每次 :func:`setup_logging` 都是独立 ``logging.FileHandler``；
- **不**使用 ``logging.basicConfig``：避免影响 pytest 的 caplog。
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# 合法组件名（与 CLI 子命令对齐）。其他值仍允许，但用于提示典型用法。
KNOWN_COMPONENTS: frozenset[str] = frozenset(
    {"sender", "receiver", "confirm", "audit-export", "fountain", "schema", "ledger", "audit"}
)

# 日志格式：ISO8601 时间戳 + 级别 + 组件 + 消息
_LOG_FORMAT = "%(asctime)sZ %(levelname)s %(name)s %(message)s"
_DATE_FORMAT = "%Y-%m-%dT%H:%M:%S"

# 缺省 log_dir（与 airlock.config.DEFAULT_LOG_DIR 保持一致；本模块不强耦合 config）
_DEFAULT_LOG_DIR = "./logs"

# 已绑定的子 logger 集合（防止同一组件在同次启动内重复添加 FileHandler）
_BOUND_LOGGERS: set[str] = set()


def _now_iso() -> str:
    """生成文件名友好的 ISO8601 时间戳（UTC，秒级，':' 替换为 '-'）。"""
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H-%M-%S")
    return ts


def _resolve_log_dir(log_dir: Optional[str]) -> Path:
    """解析日志目录：``log_dir`` 参数 → ``AIRLOCK_LOG_DIR`` 环境变量 → 缺省。

    返回 :class:`pathlib.Path`；**不**自动 ``mkdir``，留给 :func:`setup_logging`
    调用方统一处理。
    """
    raw = log_dir or os.environ.get("AIRLOCK_LOG_DIR") or _DEFAULT_LOG_DIR
    return Path(raw)


def _format_component(component: str) -> str:
    """规范化组件名：剔除空白 / 路径分隔符，避免文件名越界。"""
    safe = component.strip().replace(os.sep, "_").replace("/", "_")
    if not safe:
        raise ValueError("component 不能为空")
    return safe


def setup_logging(
    component: str,
    log_dir: Optional[str] = None,
    level: int = logging.INFO,
) -> logging.Logger:
    """为指定组件创建/获取一份**独立**日志文件 logger。

    行为：

    - 首次调用 ``setup_logging("receiver")`` 在 ``<log_dir>/receiver-<ts>.log``
      创建一个新 ``FileHandler`` 并绑到 ``airlock.receiver`` logger；
    - 同进程再次调用 ``setup_logging("receiver")`` 时，**不会**覆盖已有文件；
      第二次及之后会挂到匿名 logger ``airlock.receiver.<ts>``，对应文件
      ``<log_dir>/receiver.<ts>.log``（点号分隔，与首次的连字符分隔不同）。
      同一进程内可保留多份历史日志，互不影响；
    - 启动 banner（``session started component=...``）便于事后从文件中
      grep 定位某次启动周期。

    参数
    ----

    - ``component``: 组件标识（如 ``receiver`` / ``sender`` / ``audit-export``）。
      空字符串抛 :class:`ValueError`。
    - ``log_dir``: 日志输出目录。``None`` 时按 ``AIRLOCK_LOG_DIR`` 环境变量 →
      ``./logs`` 兜底。
    - ``level``: 日志级别（默认 ``logging.INFO``）。

    返回
    ----

    配置好的 :class:`logging.Logger`，其 ``propagate=False`` 以免冒泡到根 logger。
    """
    safe_component = _format_component(component)
    dir_path = _resolve_log_dir(log_dir)
    dir_path.mkdir(parents=True, exist_ok=True)

    logger_name = f"airlock.{safe_component}"

    # 同一 logger 名在同一启动周期内不重复挂 handler；后续调用走 alias 路径
    if logger_name not in _BOUND_LOGGERS:
        ts = _now_iso()
        file_path = dir_path / f"{safe_component}-{ts}.log"
        logger = logging.getLogger(logger_name)
        logger.setLevel(level)
        handler = logging.FileHandler(file_path, encoding="utf-8", mode="w")
        handler.setLevel(level)
        handler.setFormatter(logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT))
        logger.addHandler(handler)
        logger.propagate = False
        _BOUND_LOGGERS.add(logger_name)
        # 启动 banner：方便事后从文件中 grep "session started"
        logger.info(
            "session started component=%s file=%s level=%s",
            safe_component,
            file_path.name,
            logging.getLevelName(level),
        )
        return logger

    # alias 路径：同一进程二次调用 setup_logging(<same component>)，
    # **不**覆盖已有文件，挂到新匿名 logger `airlock.<component>.<ts>`，
    # 文件名采用点号分隔 `<component>.<ts>.log`，与首次的连字符分隔
    # `<component>-<ts>.log` **不冲突**。
    ts = _now_iso()
    alt_name = f"{logger_name}.{ts}"
    alt_logger = logging.getLogger(alt_name)
    alt_logger.setLevel(level)
    alt_file = dir_path / f"{safe_component}.{ts}.log"
    alt_handler = logging.FileHandler(alt_file, encoding="utf-8", mode="w")
    alt_handler.setLevel(level)
    alt_handler.setFormatter(logging.Formatter(_LOG_FORMAT, datefmt=_DATE_FORMAT))
    alt_logger.addHandler(alt_handler)
    alt_logger.propagate = False
    alt_logger.info(
        "session started component=%s file=%s level=%s (alias)",
        safe_component,
        alt_file.name,
        logging.getLevelName(level),
    )
    return alt_logger


def reset_logging_state() -> None:
    """清空 ``_BOUND_LOGGERS`` 跟踪集合。**仅**用于测试与热重启。"""
    _BOUND_LOGGERS.clear()


__all__ = [
    "KNOWN_COMPONENTS",
    "reset_logging_state",
    "setup_logging",
]