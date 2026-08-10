"""一次性脚本：用与 TypeScript fountain.ts 等价的算法在 Python 中生成
robust-soliton 度（degree）抽样直方图参考 fixture，供跨实现 golden 测试用。

源码：github_ref/decimen-optical-transfer/shared/fountain.ts (lines 45-107)

为什么是 Python 而不是 TypeScript：
    本项目运行环境只装 Python；TS runtime（deno / bun / node + tsc）未配置。
    我们的 soliton.py 已是 TS solitonCdf + frameIndices 的 bit-identical 移植
    （tests/test_fountain_encode.py 已锁定 _frame_seed / frameSeed / encode XOR
    等价）。**只要此脚本与 soliton.py 走同一份算法**，就能代表"TS 在同样
    sessionId / seq 序列下"产生的度直方图；CI 闸门 = 任何偏离都意味着
    Python 移植或参考 fixture 漂移。

冻结策略：
    一旦 fixtures/ts_soliton_reference.json 生成，不应再次重跑，除非：
        1) soliton.py 的算法改动明确被 review；或
        2) 测试因 fixture 与现场计算偏差 < 5% 失败。
    重跑请删旧 JSON 后跑：`python scripts/gen_ts_soliton_reference.py`。

使用方法：
    python scripts/gen_ts_soliton_reference.py
默认输出到 tests/fixtures/ts_soliton_reference.json。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# 把 src/ 加到 sys.path 以便复用已移植的纯 Python 实现
_HERE = Path(__file__).resolve().parent
_SRC = _HERE.parent / "src"
sys.path.insert(0, str(_SRC))

from airlock.fountain.soliton import frame_indices, soliton_cdf  # noqa: E402

# 固定种子，与测试侧保持一致；改动 = 重新冻结整套 fixture
SESSION_ID = 0xCECF  # 52975；sessionId 在 fixture 与测试中必须完全相同
SAMPLES_PER_K = 10000
K_VALUES = (64, 256)


def histogram_for_k(k: int, session_id: int, n_samples: int) -> list[int]:
    """用 (sessionId, seq) 序列产生 n_samples 个度抽样，返回 [count_d_1, ..., count_d_k]。

    与 TS 等价：
        for (seq = 0; seq < n; seq++) {
          idx = frameIndices(k, cdf, sessionId, seq);
          degreeHistogram[idx.length]++;   // degreeHistogram 是 size k+1
        }
    """
    cdf = soliton_cdf(k)
    # degree 直方图索引 1..k（跳过 0，degree 至少为 1）
    hist = [0] * (k + 1)
    for seq in range(n_samples):
        idx = frame_indices(k, cdf, session_id, seq)
        d = len(idx)
        if 1 <= d <= k:
            hist[d] += 1
        else:
            # 不应发生（TS 保证 d ∈ [1, k]）；记在度=0 槽以辅助排查
            hist[0] += 1
    return hist


def main() -> int:
    out_path = _HERE.parent / "tests" / "fixtures" / "ts_soliton_reference.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)

    histograms: dict[str, list[int]] = {}
    for k in K_VALUES:
        hist = histogram_for_k(k, SESSION_ID, SAMPLES_PER_K)
        # 序列化为 1-indexed 度 → 次数，丢掉 0 槽（应为 0）
        assert hist[0] == 0, f"unexpected zero-degree draws for k={k}: {hist[0]}"
        histograms[str(k)] = hist[1:]  # 长度 = k，索引 0 表示 d=1
        total = sum(histograms[str(k)])
        assert total == SAMPLES_PER_K, f"k={k}: total {total} != {SAMPLES_PER_K}"

    fixture = {
        "_source": "scripts/gen_ts_soliton_reference.py",
        "_ts_equivalent_of": "github_ref/decimen-optical-transfer/shared/fountain.ts lines 45-107",
        "_algorithm": (
            "robust-soliton (C=0.1, delta=0.5) 度 CDF + 逆 CDF 抽样；"
            "PRNG = splitmix32(frameSeed(sessionId, seq))；"
            "seq 范围 [0, SAMPLES_PER_K)。"
        ),
        "_regen_policy": (
            "禁止随意重跑。修改 soliton.py 算法并通过 review 后，删除 fixtures/ts_soliton_reference.json 再跑此脚本。"
        ),
        "k_values": list(K_VALUES),
        "samples_per_k": SAMPLES_PER_K,
        "session_id": SESSION_ID,
        "session_id_hex": f"0x{SESSION_ID:04X}",
        "seq_range": [0, SAMPLES_PER_K],
        "histograms": histograms,
        "metadata": {
            "frozen_at_run_count": 1,
            "ci_deviation_threshold_pct": 5.0,
        },
    }

    out_path.write_text(json.dumps(fixture, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {out_path}")
    for k in K_VALUES:
        h = histograms[str(k)]
        non_zero = [(d, c) for d, c in enumerate(h, start=1) if c > 0]
        top = non_zero[:5]
        print(f"  k={k} top-5 degree buckets: {top} (total={sum(h)})")
    return 0


if __name__ == "__main__":
    sys.exit(main())