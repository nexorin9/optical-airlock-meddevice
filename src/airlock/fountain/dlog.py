"""确定性自然对数 dlog(x)。

源码：github_ref/decimen-optical-transfer/shared/fountain.ts （lines 20-43）

为什么不用 math.log：
    JavaScript 的 Math.log 在不同引擎（V8 vs JavaScriptCore）上
    实现近似化方法不同，可能相差 1 ulp，导致 sender/receiver
    解码分布不一致而静默失同步。dlog 只用 IEEE-754 精确运算：
    范围归约（除 2 / 乘 2）+ atanh 级数（11 项奇数项）。

跨实现 golden：
    tests/test_dlog.py 用 k=64/256/1024 与 TS 参考实现做差 < 1e-12 对照。
"""

from __future__ import annotations

# 与 fountain.ts 一字一句一致；JS Number → Python float
LN2 = 0.6931471805599453


def dlog(x: float) -> float:
    """ln(x) —— IEEE-754 定点展开。

    范围归约把 m 压到 [0.75, 1.5)，记录指数 e；
    atanh((m-1)/(m+1)) = 2 * (z + z^3/3 + z^5/5 + ... + z^21/21)。
    """
    if x <= 0.0:
        raise ValueError("dlog domain: x must be > 0")
    e = 0
    m = x
    # 上向归约：m >= 1.5 时除 2，e 加 1
    while m >= 1.5:
        m /= 2.0
        e += 1
    # 下向归约：m < 0.75 时乘 2，e 减 1
    while m < 0.75:
        m *= 2.0
        e -= 1
    z = (m - 1.0) / (m + 1.0)
    z2 = z * z
    term = z
    s = 0.0
    # n = 1, 3, 5, ..., 21 （11 项）
    for n in range(1, 22, 2):
        s += term / n
        term *= z2
    return e * LN2 + 2.0 * s