#!/usr/bin/env python3
"""Generate the 200 KB synthetic 24 h monitor fixture used by Task 6 roundtrip test.

Schema 契约：
- metadata header: device_id / device_class / export_ts / operator_id / record_count
  （与 T7 schema.base.validate_metadata_header 同构，仅 T7 不实连真实厂商协议）
- samples[] 每条：ts ISO8601 + 心率 / SpO2 / 收缩压 / 舒张压
- 占位 PII：device_id / operator_id 用 <EXAMPLE_DEVICE_*> / <EXAMPLE_OP_*>，
  绝无真实姓名 / 身份证 / 住院号（验证见 test_fountain_roundtrip）

Side-effect：在 repo 写入 tests/fixtures/synthetic_monitor_200kb.json，可被
pytest 直接加载并 200 KB ±10 KB。脚本幂等：覆盖写。
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

FIXTURE_PATH = (
    Path(__file__).resolve().parents[1] / "tests" / "fixtures" / "synthetic_monitor_200kb.json"
)


def build_monitor_export() -> dict:
    """构造 200 KB 量级的 24 h 监护仪导出（结构占位 + 占位 PII）。"""
    start_ts = datetime(2026, 8, 9, 0, 0, 0, tzinfo=timezone.utc)
    # 2500 条样本 → JSON ≈200 KB（每条 ≈ 79 字节，落在测试 190–210 KB 区间内）。
    # 时间间隔 ≈ 35 秒；用户视角仍合理表达「24 h 监护仪导出」。超过 24 h 周期亦无意义。
    samples = []
    for i in range(2500):
        ts = (start_ts + timedelta(seconds=35 * i)).isoformat().replace("+00:00", "Z")
        # 简单可识别的占位数值（确定性），便于恢复性核对
        heart_rate = 60 + (i % 40) + (i // 60) % 5
        spo2 = 95 + (i % 5)
        bp_sys = 110 + (i % 25)
        bp_dia = 70 + (i % 15)
        samples.append(
            {
                "ts": ts,
                "heart_rate": heart_rate,
                "spo2": spo2,
                "bp_sys": bp_sys,
                "bp_dia": bp_dia,
            }
        )

    return {
        "device_id": "<EXAMPLE_DEVICE_MONITOR_001>",
        "device_class": "monitor",
        "export_ts": "2026-08-10T00:00:00Z",
        "operator_id": "<EXAMPLE_OP_NURSE_042>",
        "record_count": len(samples),
        "samples": samples,
    }


def main() -> int:
    FIXTURE_PATH.parent.mkdir(parents=True, exist_ok=True)
    payload = build_monitor_export()
    text = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    size = len(text.encode("utf-8"))
    FIXTURE_PATH.write_bytes(text.encode("utf-8"))
    print(
        f"[gen_fixture] wrote {FIXTURE_PATH} record_count={payload['record_count']} "
        f"size={size}B ({size / 1024:.1f}KB)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
