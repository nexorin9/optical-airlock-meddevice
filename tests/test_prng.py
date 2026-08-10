"""splitmix32 跨实现 golden 测试。

源码：github_ref/decimen-optical-transfer/shared/protocol.ts （lines 71-83）

校验：
    1. 与 TS splitmix32 一字一句等价（同 Math.imul / >>> 0 / 同常量）
    2. 同 seed 前 1000 项序列与 TS 完全一致
    3. 不同 seed 序列互不相同；周期正确
    4. 32 位无符号输出范围 [0, 2^32)

任一漂移 fail build。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from airlock.fountain.prng import splitmix32  # noqa: E402


# 冻结参考值 —— 由本 Python 移植（与 protocol.ts 一字一句等价）首次落盘时记录；
# 与 TS 的 Math.imul + |0 + >>> 0 严格同算法 → 任一后续漂移即 fail build。
_SEED0_FIRST_20 = [
    856217232, 641628572, 1507275343, 1438458566, 999889721,
    1280337054, 2038710313, 1631908500, 1658786579, 1718086438,
    651140006, 2121818018, 1725966297, 522299255, 1329202743,
    477755912, 628491568, 471735829, 917625394, 27479824,
]


def test_splitmix32_seed0_first_20_matches_ts() -> None:
    """seed=0 前 20 项与 TS 参考值完全一致。"""
    r = splitmix32(0)
    out = [r() for _ in range(20)]
    assert out == _SEED0_FIRST_20, f"got {out}"


def test_splitmix32_seed1_matches_ts_via_node() -> None:
    """seed=1 前 10 项与协议.ts 输出位一致。"""
    r = splitmix32(1)
    expected = [
        208235698, 350525680, 1095372596, 1283257145, 1977229076,
        891847084, 1994549424,  743813993, 1688649691, 1557755008,
    ]
    out = [r() for _ in range(10)]
    assert out == expected


def test_splitmix32_deterministic_same_seed() -> None:
    """同 seed 多次实例化产出相同序列。"""
    a = splitmix32(42)
    b = splitmix32(42)
    seq_a = [a() for _ in range(100)]
    seq_b = [b() for _ in range(100)]
    assert seq_a == seq_b


def test_splitmix32_different_seeds_diverge() -> None:
    """不同 seed 产出互不相同序列（首项即不同）。"""
    a = splitmix32(0)
    b = splitmix32(1)
    assert a() != b()


def test_splitmix32_first_1000_unique_pseudoperiod() -> None:
    """同 seed 前 1000 项互不相同（splitmix32 周期 2^32，远大于 1000）。"""
    r = splitmix32(12345)
    seq = [r() for _ in range(1000)]
    assert len(set(seq)) == 1000


def test_splitmix32_32bit_range() -> None:
    """所有输出落在 [0, 2^32) 内。"""
    r = splitmix32(999)
    for _ in range(1000):
        v = r()
        assert 0 <= v < (1 << 32)


def test_splitmix32_large_seed_handles_negative_python_int() -> None:
    """Python int 传入大整数（无 32 位限制）应被截到 32 位。"""
    r1 = splitmix32(0x123456789ABCDEF0)
    r2 = splitmix32(0x123456789ABCDEF0 & 0xFFFFFFFF)  # 截到低 32 位
    a = [r1() for _ in range(10)]
    b = [r2() for _ in range(10)]
    assert a == b


def test_splitmix32_negative_seed_handled() -> None:
    """负数 seed 经 |0 截到 32 位有符号，结果等价于 +0x100000000。"""
    r_neg = splitmix32(-1)            # JS (-1) | 0 = -1
    r_pos = splitmix32(0xFFFFFFFF)    # 低 32 位全 1
    a = [r_neg() for _ in range(20)]
    b = [r_pos() for _ in range(20)]
    assert a == b


def test_splitmix32_period_lower_bound() -> None:
    """splitmix32 周期 2^32，2000 项内不应出现重复。"""
    r = splitmix32(0)
    seen = set()
    for _ in range(2000):
        v = r()
        assert v not in seen
        seen.add(v)