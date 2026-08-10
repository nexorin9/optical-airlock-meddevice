"""sender 子包 —— airlock-send 命令与帧调度器。

源码参考：github_ref/decimen-optical-transfer/send/main.ts

本子包负责：
- :class:`airlock.sender.scheduler.SenderScheduler`：generation counter
  防僵尸流 + LOOKAHEAD 节奏控制
- :mod:`airlock.sender.cli`：`airlock-send` click 子命令 + 离线帧列表
  生成（用于测试 / 自动化，无 GUI 环境）

sender 主循环：``schema 校验 → LTEncoder.encode(seq) → packFrame →
scheduler → renderer``。T17 ``pipeline`` 与 ``renderer`` 负责
``encode → pack → QR 渲染``；本任务先把 CLI 与 scheduler 落地。
"""

from __future__ import annotations

from airlock.sender.cli import main, send_file
from airlock.sender.scheduler import (
    LOOKAHEAD,
    QUEUE_CAPACITY,
    SenderScheduler,
    StaleGeneration,
)

__all__ = [
    "LOOKAHEAD",
    "QUEUE_CAPACITY",
    "SenderScheduler",
    "StaleGeneration",
    "main",
    "send_file",
]