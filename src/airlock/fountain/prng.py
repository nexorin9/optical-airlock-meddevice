"""splitmix32 —— 32 位整数纯 PRNG。

源码：github_ref/decimen-optical-transfer/shared/protocol.ts （lines 71-83）

特性：
    只用整数乘法/异或/无符号右移，与 JavaScript 引擎确定性一致。
    用于驱动喷泉码度（degree）抽样与 frameIndices Fisher-Yates 选择。

跨实现 golden：
    tests/test_prng.py 同 seed 前 1000 项序列与 TS 完全一致；
    不同 seed 序列互不相同；周期正确。
"""

from __future__ import annotations

# 32 位掩码
_MASK32 = 0xFFFFFFFF

# 与 protocol.ts splitmix32 完全一致
_DELTA = 0x9E3779B9
_GAMMA1 = 0x21F0AAAD
_GAMMA2 = 0x735A2D97


def _i32(x: int) -> int:
    """无符号 32 位 → 有符号 32 位（Python int）。"""
    x &= _MASK32
    if x >= 0x80000000:
        return x - 0x100000000
    return x


def _u32(x: int) -> int:
    """有符号 32 位 → 无符号 32 位（Python int）。"""
    return x & _MASK32


def _imul(a: int, b: int) -> int:
    """JavaScript Math.imul —— 32 位有符号整数乘法，返回 32 位有符号结果。"""
    # Python int 乘法是无界的；用掩码截到 32 位后转回有符号
    prod = (a * b) & _MASK32
    return _i32(prod)


def splitmix32(seed: int) -> "callable":
    """返回无参函数：每次调用吐 0..2^32-1 的伪随机数。"""
    s = _i32(seed)

    def next_u32() -> int:
        nonlocal s
        # s = (s + 0x9E3779B9) | 0   (有符号 32 位)
        s = _i32(s + _DELTA)
        # t = s ^ (s >>> 16)
        t = _i32(s ^ (s >> 16))
        # t = Math.imul(t, 0x21f0aaad)
        t = _imul(t, _GAMMA1)
        # t ^= t >>> 15
        t = _i32(t ^ (t >> 15))
        # t = Math.imul(t, 0x735a2d97)
        t = _imul(t, _GAMMA2)
        # t ^= t >>> 15
        t = _i32(t ^ (t >> 15))
        # return t >>> 0  （无符号 32 位）
        return _u32(t)

    return next_u32