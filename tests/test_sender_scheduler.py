"""sender.scheduler 单元测试 —— generation counter + LOOKAHEAD 节奏控制。

源码参考：github_ref/decimen-optical-transfer/send/main.ts （lines 19–144）

测试覆盖：
- LOOKAHEAD / QUEUE_CAPACITY 常量值
- generation counter 自增 + 旧 generation 立即失效
- is_current / next_frame / drain 在 stale generation 时抛
  StaleGeneration
- 队列容量约束（queue_full / push_to_queue 拒绝溢出）
- 多线程并发 bump_generation 后只剩最新 generation 是 current
"""

from __future__ import annotations

import threading

import pytest

from airlock.sender.scheduler import (
    LOOKAHEAD,
    QUEUE_CAPACITY,
    SenderScheduler,
    StaleGeneration,
)


# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------


def test_lookahead_constant_matches_typescript_main():
    """LOOKAHEAD 必须 == 3，与 TS send/main.ts 字面一致。"""
    assert LOOKAHEAD == 3


def test_queue_capacity_constant_matches_lookahead():
    """QUEUE_CAPACITY == LOOKAHEAD（TS queue cap 与 LOOKAHEAD 同值）。"""
    assert QUEUE_CAPACITY == LOOKAHEAD


# ---------------------------------------------------------------------------
# 构造与基础
# ---------------------------------------------------------------------------


def test_initial_generation_is_zero():
    sched = SenderScheduler()
    assert sched.current_generation == 0


def test_initial_queue_is_empty_and_not_full():
    sched = SenderScheduler()
    assert sched.queue_size == 0
    assert sched.queue_full() is False


def test_initial_has_more_is_true():
    """初始 has_more=True（发送循环默认会继续）。"""
    sched = SenderScheduler()
    assert sched.has_more is True


def test_lookahead_zero_or_negative_rejected():
    with pytest.raises(ValueError):
        SenderScheduler(lookahead=0)
    with pytest.raises(ValueError):
        SenderScheduler(lookahead=-1)


# ---------------------------------------------------------------------------
# bump_generation 与 is_current
# ---------------------------------------------------------------------------


def test_bump_generation_returns_monotonic_increasing():
    sched = SenderScheduler()
    g1 = sched.bump_generation()
    g2 = sched.bump_generation()
    g3 = sched.bump_generation()
    assert g1 < g2 < g3
    assert sched.current_generation == g3


def test_bump_generation_first_value_starts_at_one():
    """与 TS ``let generation = 0`` + ``++generation`` 一致：首次返回 1。"""
    sched = SenderScheduler()
    assert sched.bump_generation() == 1


def test_is_current_false_after_bump():
    sched = SenderScheduler()
    g_old = sched.bump_generation()
    sched.bump_generation()  # 顶替
    assert sched.is_current(g_old) is False


def test_is_current_true_for_latest():
    sched = SenderScheduler()
    g_new = sched.bump_generation()
    assert sched.is_current(g_new) is True


def test_bump_generation_clears_queue():
    """新 generation 清空旧队列，避免旧帧污染新循环。"""
    sched = SenderScheduler(lookahead=3)
    sched.push_to_queue(b"\x01")
    sched.push_to_queue(b"\x02")
    assert sched.queue_size == 2
    sched.bump_generation()
    assert sched.queue_size == 0


def test_bump_generation_resets_has_more():
    sched = SenderScheduler()
    sched.set_has_more(False)
    sched.bump_generation()
    assert sched.has_more is True


# ---------------------------------------------------------------------------
# 队列节奏
# ---------------------------------------------------------------------------


def test_queue_full_after_capacity_frames_pushed():
    sched = SenderScheduler(lookahead=3)
    assert sched.queue_full() is False
    sched.push_to_queue(b"\x01")
    assert sched.queue_full() is False
    sched.push_to_queue(b"\x02")
    assert sched.queue_full() is False
    sched.push_to_queue(b"\x03")
    assert sched.queue_full() is True


def test_push_to_queue_overflow_raises():
    sched = SenderScheduler(lookahead=2)
    sched.push_to_queue(b"\x01")
    sched.push_to_queue(b"\x02")
    with pytest.raises(RuntimeError):
        sched.push_to_queue(b"\x03")


def test_pop_from_queue_fifo_order():
    sched = SenderScheduler()
    sched.push_to_queue(b"\xaa")
    sched.push_to_queue(b"\xbb")
    assert sched.pop_from_queue() == b"\xaa"
    assert sched.pop_from_queue() == b"\xbb"
    assert sched.pop_from_queue() is None


def test_pop_from_empty_queue_returns_none():
    sched = SenderScheduler()
    assert sched.pop_from_queue() is None


def test_queue_size_reflects_push_and_pop():
    sched = SenderScheduler()
    assert sched.queue_size == 0
    sched.push_to_queue(b"\x01")
    assert sched.queue_size == 1
    sched.pop_from_queue()
    assert sched.queue_size == 0


# ---------------------------------------------------------------------------
# next_frame / drain：stale generation 抛 StaleGeneration
# ---------------------------------------------------------------------------


def test_next_frame_returns_pushed_frame_when_current():
    sched = SenderScheduler()
    g = sched.bump_generation()
    sched.push_to_queue(b"\xde\xad")
    assert sched.next_frame(g) == b"\xde\xad"


def test_next_frame_returns_none_when_empty_and_current():
    sched = SenderScheduler()
    g = sched.bump_generation()
    assert sched.next_frame(g) is None


def test_next_frame_raises_stale_when_superseded():
    sched = SenderScheduler()
    g_old = sched.bump_generation()
    sched.bump_generation()
    with pytest.raises(StaleGeneration) as exc_info:
        sched.next_frame(g_old)
    assert exc_info.value.local_gen == g_old
    assert exc_info.value.current_gen != g_old


def test_drain_returns_all_pushed_frames():
    sched = SenderScheduler()
    g = sched.bump_generation()
    for i in range(3):
        sched.push_to_queue(bytes([i]))
    drained = sched.drain(g)
    assert drained == [b"\x00", b"\x01", b"\x02"]
    assert sched.queue_size == 0


def test_drain_raises_stale_when_superseded():
    sched = SenderScheduler()
    g_old = sched.bump_generation()
    sched.bump_generation()
    with pytest.raises(StaleGeneration):
        sched.drain(g_old)


# ---------------------------------------------------------------------------
# has_more 标记
# ---------------------------------------------------------------------------


def test_set_has_more_updates_state():
    sched = SenderScheduler()
    sched.set_has_more(False)
    assert sched.has_more is False
    sched.set_has_more(True)
    assert sched.has_more is True


# ---------------------------------------------------------------------------
# 并发：多线程并发 bump_generation 后只剩最新 generation 是 current
# ---------------------------------------------------------------------------


def test_concurrent_bump_leaves_only_latest_as_current():
    sched = SenderScheduler()
    results: list[int] = []
    barrier = threading.Barrier(8)

    def worker() -> None:
        barrier.wait()
        results.append(sched.bump_generation())

    threads = [threading.Thread(target=worker) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert len(results) == 8
    # 所有 generation 都不同；最大的就是 current
    latest = max(results)
    assert sched.current_generation == latest
    assert sched.is_current(latest) is True
    for g in results:
        if g != latest:
            assert sched.is_current(g) is False


def test_concurrent_push_and_pop_consistent():
    """并发 push + pop 不破坏队列不变式（push/pop 守恒 + size 在 [0, capacity]）。"""
    sched = SenderScheduler(lookahead=10)
    iterations = 200
    push_success = [0]
    pop_consumed = [0]  # only counts pops that actually returned an item
    full_observations: list[int] = []
    size_observations: list[int] = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)

    def pusher() -> None:
        barrier.wait()
        for i in range(iterations):
            try:
                sched.push_to_queue(bytes([i & 0xFF]))
                with lock:
                    push_success[0] += 1
                    size_observations.append(sched.queue_size)
            except RuntimeError:
                with lock:
                    full_observations.append(sched.queue_size)

    def popper() -> None:
        barrier.wait()
        for _ in range(iterations):
            item = sched.pop_from_queue()
            if item is not None:
                with lock:
                    pop_consumed[0] += 1
                    size_observations.append(sched.queue_size)

    t_push = threading.Thread(target=pusher)
    t_pop = threading.Thread(target=popper)
    t_push.start()
    t_pop.start()
    t_push.join()
    t_pop.join()

    # 守恒：成功 push 减去成功 pop == 残留队列大小
    remaining = sched.queue_size
    assert (
        push_success[0] - pop_consumed[0] == remaining
    ), f"守恒失败：push={push_success[0]} pop_consumed={pop_consumed[0]} 残留={remaining}"
    # 所有观测到的 size 都在 [0, capacity]
    assert all(0 <= s <= 10 for s in size_observations)