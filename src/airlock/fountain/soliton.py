"""Robust-soliton 度（degree）分布 + 帧索引（frameIndices）。

源码：github_ref/decimen-optical-transfer/shared/fountain.ts （lines 45-107）

为什么需要 robust-soliton：
    纯理想 soliton 分布的尾段过薄，接收端常因少数块未到而陷入等待。
    robust-soliton 在中间度（d ≈ K/R）处加一个 "spike"，让 peel cascade
    启动更快且尾部收尾更稳。

frameIndices：
    给定 (sessionId, seq) → 派生 PRNG seed → splitmix32 → 逆 CDF 抽样度
    d，再 Fisher-Yates（d 大时）或集合去重抽样（d 小时）得到 XOR 的源块索引集合。
    索引集合与 TS 实现必须 bit-identical，否则 sender/receiver 静默失同步。

跨实现 golden：
    tests/test_fountain_encode.py 验证 frameIndices 输出与 TS 参考一致；
    encode 输出 XOR 等式成立（与 LT 定义自洽）；同 sessionId/seq 多次调用结果一致。
"""

from __future__ import annotations

import math

from airlock.fountain.dlog import dlog
from airlock.fountain.prng import _i32, _imul

# 与 fountain.ts 一字一句一致
SOLITON_C = 0.1
SOLITON_DELTA = 0.5


def soliton_cdf(k: int) -> list[float]:
    """Robust-soliton degree CDF —— 与 TS solitonCdf 严格等价。

    算法（fountain.ts lines 49-69）：
        R = max(1, C * ln(k/δ) * sqrt(k))
        spike = min(k, ceil(k/R))
        for d in 1..k:
            rho = 1/k if d==1 else 1/(d*(d-1))
            tau = R/(d*k)                       if d < spike
                 R * max(0, ln(R/δ)) / k        if d == spike
                 0                               otherwise
            total += rho + tau
            cdf[d-1] = total
        cdf[i] = cdf[i] / total  (归一)
        cdf[k-1] = 1              (端点吸收)
    """
    cdf = [0.0] * k
    if k == 1:
        cdf[0] = 1.0
        return cdf

    R = max(1.0, SOLITON_C * dlog(k / SOLITON_DELTA) * math.sqrt(k))
    spike = min(k, math.ceil(k / R))

    total = 0.0
    for d in range(1, k + 1):
        rho = 1.0 / k if d == 1 else 1.0 / (d * (d - 1))
        if d < spike:
            tau = R / (d * k)
        elif d == spike:
            tau = (R * max(0.0, dlog(R / SOLITON_DELTA))) / k
        else:
            tau = 0.0
        total += rho + tau
        cdf[d - 1] = total

    for i in range(k):
        cdf[i] = cdf[i] / total
    cdf[k - 1] = 1.0
    return cdf


def _frame_seed(session_id: int, seq: int) -> int:
    """与 TS frameSeed 严格等价。

    算法（fountain.ts lines 71-75）：
        h = Math.imul(sessionId + 1, 0x9e3779b1) ^ (seq + 0x85ebca6b)
        h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35)
        return h ^ (h >>> 16)
    """
    h = _imul(_i32(session_id) + 1, 0x9E3779B1) ^ _i32(seq + 0x85EBCA6B)
    h = _imul(h ^ (h >> 13), 0xC2B2AE35)
    return h ^ (h >> 16)


def frame_indices(k: int, cdf: list[float], session_id: int, seq: int) -> list[int]:
    """XOR 进 frame `seq` 的源块索引集合 —— 与 TS frameIndices bit-identical。

    算法（fountain.ts lines 78-107）：
        rnd = splitmix32(frameSeed(sessionId, seq))
        u = rnd() * 2^-32        (u ∈ [0, 1) )
        逆 CDF 二分求 d（lo+1，d = min(k, lo+1)）
        if d > k>>3:
            Fisher-Yates over identity array
        else:
            Set-based sampling with replacement (允许 rnd() % k 重复尝试直到 size==d)
    """
    from airlock.fountain.prng import splitmix32  # 局部 import 防循环

    rnd = splitmix32(_frame_seed(session_id, seq))

    # 逆 CDF 抽样 u ∈ [0, 1)
    u = rnd() * (2 ** -32)

    lo = 0
    hi = k - 1
    while lo < hi:
        mid = (lo + hi) >> 1
        if cdf[mid] >= u:
            hi = mid
        else:
            lo = mid + 1
    d = min(k, lo + 1)

    if d > (k >> 3):
        # 大度：partial Fisher-Yates over identity array
        scratch = list(range(k))
        out = [0] * d
        for i in range(d):
            j = i + (rnd() % (k - i))
            t = scratch[i]
            scratch[i] = scratch[j]
            scratch[j] = t
            out[i] = scratch[i]
        return out

    # 小度：集合去重抽样
    s = set()
    while len(s) < d:
        s.add(rnd() % k)
    return list(s)