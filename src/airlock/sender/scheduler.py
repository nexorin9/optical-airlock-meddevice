"""发送端帧调度器 —— generation counter 防僵尸流 + LOOKAHEAD 节奏控制。

源码参考：github_ref/decimen-optical-transfer/send/main.ts （lines 19–144）

为什么需要 generation counter：
    sender 端任何"重启"事件（settings change、配置 reload、人工 stop）
    都让"曾经启过的发送循环"全部立即失效，避免新旧两个循环互相覆盖
    同一帧队列造成接收端 peel 状态错乱。TS 实现用模块级 ``generation``
    整数，每次 ``startStream`` 自增 1；主循环内每帧用 ``if (gen !==
    generation) return`` 自检。

为什么需要 LOOKAHEAD 节奏控制：
    QR 渲染是异步的（浏览器 requestAnimationFrame / 桌面 tkinter after）；
    渲染跟不上 LT 编码速度时，发送会"挤压"在帧队列里，QR 流滞后于
    编码。TS 实现维护 ``queue: ImageData[]`` 并以 ``while (queue.length <
    LOOKAHEAD) queue.push(makeFrame())`` 节流，保证队列里始终保持
    ``LOOKAHEAD = 3`` 帧的预生产量。

Python 调度器（本文件）做了三层抽象：
    - :class:`SenderScheduler`：纯逻辑层，不绑定具体渲染后端；
      用 generation counter 防僵尸流，用 QUEUE 容量约束 + lookahead
      控制节奏；下一帧由 :meth:`SenderScheduler.next_frame` 给出，
      每给一帧 +1 seq；调用方调 :meth:`SenderScheduler.bump_generation`
      触发"重启"事件，所有旧 generation 立即失效（抛
      :class:`StaleGeneration` 或由 :meth:`is_current` 标记）。
    - T17 :mod:`airlock.sender.pipeline` 包装 SenderScheduler 接入
      tkinter 渲染主循环；T25 ``scripts/demo.sh`` 用 ``--no-gui`` 走
      离线帧列表路径。
"""

from __future__ import annotations

from collections import deque
from threading import Lock
from typing import Optional

# 与 TS send/main.ts `LOOKAHEAD = 3` 字面一致。
# 渲染队列容量上界 = QUEUE_CAPACITY；保持 LOOKAHEAD 帧预生产量。
LOOKAHEAD = 3
QUEUE_CAPACITY = 3


class StaleGeneration(RuntimeError):
    """调用方持有旧 generation 引用，被新 generation 顶替时抛出。

    由 :meth:`SenderScheduler.next_frame` / :meth:`SenderScheduler.has_more`
    在自检发现 ``local_gen != current_gen`` 时抛出；调用方应停止并清理。

    字段：
        local_gen: 调用方持有的旧 generation
        current_gen: 当前活动的 generation
    """

    def __init__(self, local_gen: int, current_gen: int):
        self.local_gen = local_gen
        self.current_gen = current_gen
        super().__init__(
            f"sender generation 已失效：local_gen={local_gen} "
            f"≠ current_gen={current_gen}"
        )


class SenderScheduler:
    """发送端帧调度器 —— generation counter + LOOKAHEAD 节奏控制。

    用法：
        sched = SenderScheduler()
        gen = sched.bump_generation()      # 启动新一轮发送循环
        # render / encode 主循环：
        while sched.is_current(gen):
            if sched.queue_full():
                ...                          # 渲染端忙，跳过编码
            frame = ...                      # 由 LTEncoder + packFrame 产出
            sched.push_to_queue(frame)
            sched.set_has_more(True)

    线程模型：本类所有方法线程安全；背后用 :class:`threading.Lock` 保护
    generation / queue 状态。GUI 主线程（render）与编码线程（LT encode）
    可并发调用。
    """

    def __init__(self, lookahead: int = LOOKAHEAD) -> None:
        if lookahead <= 0:
            raise ValueError("lookahead 必须 > 0")
        self._lookahead = lookahead
        self._capacity = lookahead  # 与 TS 一致：queue cap == LOOKAHEAD
        self._lock = Lock()
        self._generation = 0
        self._queue: deque[bytes] = deque()
        self._has_more = True  # 发送循环是否还在产出新帧

    # ---------- generation counter ----------

    def bump_generation(self) -> int:
        """启动新一轮发送循环；返回新的 generation 编号（≥1）。

        任何旧 generation 上的 next_frame / has_more 立即失效。
        """
        with self._lock:
            self._generation += 1
            # 新 generation 时清空旧队列，避免新循环被旧帧污染
            self._queue.clear()
            self._has_more = True
            return self._generation

    @property
    def current_generation(self) -> int:
        with self._lock:
            return self._generation

    def is_current(self, local_gen: int) -> bool:
        """调用方持有的 generation 是否仍是当前活动 generation。"""
        with self._lock:
            return local_gen == self._generation

    # ---------- 队列节奏控制 ----------

    @property
    def queue_size(self) -> int:
        with self._lock:
            return len(self._queue)

    def queue_full(self) -> bool:
        """队列是否已达到 LOOKAHEAD 上界（与 TS ``queue.length <
        LOOKAHEAD`` 互补）。"""
        with self._lock:
            return len(self._queue) >= self._capacity

    def push_to_queue(self, frame: bytes) -> None:
        """向队列压入一帧；若队列已满抛 RuntimeError。"""
        with self._lock:
            if len(self._queue) >= self._capacity:
                raise RuntimeError(
                    f"sender queue 已满（容量={self._capacity}）；"
                    "应先消费帧再编码"
                )
            self._queue.append(frame)

    def pop_from_queue(self) -> Optional[bytes]:
        """从队列取出一帧；空队列返回 None。"""
        with self._lock:
            if not self._queue:
                return None
            return self._queue.popleft()

    # ---------- 主循环辅助 ----------

    def set_has_more(self, has_more: bool) -> None:
        """标记编码循环是否还在产出新帧（False 后渲染端在队列空时退出）。"""
        with self._lock:
            self._has_more = has_more

    @property
    def has_more(self) -> bool:
        with self._lock:
            return self._has_more

    def next_frame(self, local_gen: int) -> bytes:
        """取队列头部帧；空队列返回 None。

        与 TS ``queue.shift()`` 不同：本方法在 generation 已失效时立即抛
        :class:`StaleGeneration`，不悄悄返回 None（避免调用方在死循环里
        错过退出时机）。
        """
        with self._lock:
            if local_gen != self._generation:
                raise StaleGeneration(local_gen, self._generation)
            if not self._queue:
                return None
            return self._queue.popleft()

    def drain(self, local_gen: int) -> list[bytes]:
        """把当前队列全部取出（用于 --no-gui 离线一次性导出）。

        与 :meth:`next_frame` 一样，generation 失效抛 :class:`StaleGeneration`。
        """
        with self._lock:
            if local_gen != self._generation:
                raise StaleGeneration(local_gen, self._generation)
            frames = list(self._queue)
            self._queue.clear()
            return frames