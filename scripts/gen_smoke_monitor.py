"""生成 T16 smoke test 用的小型 monitor 样例（schema 与 T8 monitor.py 对齐）。

仅用于 CLI 烟雾测试：24 条样本，每条含 T8 闭集字段
（ts / heart_rate / spo2 / systolic_mmhg / diastolic_mmhg）。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def main(out: str = "tests/fixtures/smoke_monitor.json") -> int:
    payload = {
        "device_id": "<EXAMPLE_DEVICE>",
        "device_class": "monitor",
        "export_ts": "2026-08-10T00:00:00Z",
        "operator_id": "<EXAMPLE_OP>",
        "record_count": 24,
        "samples": [],
    }
    for i in range(24):
        payload["samples"].append(
            {
                "ts": f"2026-08-10T00:{i:02d}:00Z",
                "heart_rate": 60 + i,
                "spo2": 95 + (i % 5),
                "systolic_mmhg": 110 + i,
                "diastolic_mmhg": 70 + i,
            }
        )
    Path(out).parent.mkdir(parents=True, exist_ok=True)
    Path(out).write_bytes(json.dumps(payload).encode("utf-8"))
    print(f"✓ wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))