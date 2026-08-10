"""confirm workflow：操作员交互式确认 / 拒绝 / 回退草稿态 records。

本包只负责「交互 + 调度 state_machine」，不重新实现迁移表与 audit 行派生：
- 合法迁移由 :mod:`airlock.ledger.state_machine` 统一把关；
- audit 行的 ``receiver_sig`` 由 :mod:`airlock.audit.chain` 提供
  :func:`compute_session_signature`；
- records 列表读取由 :mod:`airlock.ledger.models` 提供 :func:`list_records`。

CLI 入口由 :func:`run_confirm` 暴露为一个 click 子命令；测试可直接调用
:func:`list_drafts` / :func:`confirm_one` / :func:`reject_one` /
:func:`rollback_one` 验证不依赖 stdin 的纯函数路径。
"""

from __future__ import annotations

from airlock.confirm.workflow import (
    confirm_one,
    list_drafts,
    reject_one,
    rollback_one,
    run_confirm,
)

__all__ = [
    "confirm_one",
    "list_drafts",
    "reject_one",
    "rollback_one",
    "run_confirm",
]