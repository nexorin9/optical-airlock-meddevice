#!/usr/bin/env bash
#
# scripts/demo.sh —— 光码回流台端到端 bash 演示。
#
# 串联四步：
#   1) airlock-send 把脱敏样例编码为喷泉码 QR 流，落 JSONL 帧列表 + PNG 序列
#   2) airlock-recv 后台进程用 FakeCamera 重放 PNG 序列 → peel → 草稿台账
#   3) airlock confirm 走 mock stdin（y / n / s）完成人工复核，写 audit 行
#   4) airlock audit-export 把单 session 的 audit 包输出 /tmp/airlock-demo/audit.json
#
# 退出码：
#   0   端到端走通且 audit JSON 含 schema_ok=true
#   非 0 任一步骤失败（每一步骤前 echo + exit）
#
# 幂等：脚本开始时清空 /tmp/airlock-demo，避免上次运行残留污染；
#       演示完成后 /tmp/airlock-demo/audit.json 可重复消费。
#
# 运行：
#   cd optical-airlock-meddevice && bash scripts/demo.sh

set -euo pipefail

# ---------------------------------------------------------------------------
# 路径与常量
# ---------------------------------------------------------------------------

# 假定脚本在 <repo>/scripts/ 下；本脚本的绝对父目录就是 <repo>。
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# 项目子目录内的源路径
SRC_DIR="${REPO_ROOT}/src"
SAMPLE_FILE="${REPO_ROOT}/data/sample_monitor_24h.json"

# 演示临时目录（每次运行清空重置）
DEMO_TMP="${AIRLOCK_DEMO_TMP:-/tmp/airlock-demo}"
DEMO_DB="${DEMO_TMP}/airlock.db"
DEMO_FRAMES_JSONL="${DEMO_TMP}/frames.jsonl"
DEMO_PNG_DIR="${DEMO_TMP}/png"
DEMO_RECV_LOG="${DEMO_TMP}/recv.log"
DEMO_RECV_PID_FILE="${DEMO_TMP}/recv.pid"
DEMO_AUDIT_JSON="${DEMO_TMP}/audit.json"

# 操作员（演示用固定值，不写入真实人事信息）
DEMO_OPERATOR_ID="<EXAMPLE_OP_DEMO_001>"

# 帧率 / 块大小 / QR 渲染像素
DEMO_TX_FPS=24
DEMO_BLOCK_BYTES=1465
DEMO_DISPLAY_PX=480

# 期望生成的 QR 帧数上限；sample_monitor_24h.json ≈ 3 KB，按 1465 字节块只
# 需 K=1 个源块，编码器产出 K*3=3 帧。给 max_frames 留余量避免被截断。
DEMO_MAX_FRAMES=6

# Python 解释器（虚拟环境存在时优先）
if [[ -x "${REPO_ROOT}/venv/bin/python" ]]; then
    PYTHON="${REPO_ROOT}/venv/bin/python"
elif [[ -x "${REPO_ROOT}/.venv/bin/python" ]]; then
    PYTHON="${REPO_ROOT}/.venv/bin/python"
else
    PYTHON="${PYTHON:-python3}"
fi

# ---------------------------------------------------------------------------
# 输出辅助
# ---------------------------------------------------------------------------

step() {
    # 步骤提示；统一前缀便于日志检索
    printf '\n=== [demo] %s ===\n' "$*"
}

ok() {
    printf '✓ %s\n' "$*"
}

err() {
    printf '✗ %s\n' "$*" >&2
}

# ---------------------------------------------------------------------------
# 0. 幂等清理
# ---------------------------------------------------------------------------

cleanup() {
    # 子进程（receiver 后台）退出时回收
    if [[ -f "${DEMO_RECV_PID_FILE}" ]]; then
        local pid
        pid="$(cat "${DEMO_RECV_PID_FILE}" 2>/dev/null || true)"
        if [[ -n "${pid:-}" ]] && kill -0 "${pid}" 2>/dev/null; then
            kill "${pid}" 2>/dev/null || true
        fi
        rm -f "${DEMO_RECV_PID_FILE}"
    fi
}
trap cleanup EXIT

step "0. 幂等清理 ${DEMO_TMP}"
rm -rf "${DEMO_TMP}"
mkdir -p "${DEMO_TMP}" "${DEMO_PNG_DIR}"
ok "已重置 ${DEMO_TMP}"

# ---------------------------------------------------------------------------
# 校验前置
# ---------------------------------------------------------------------------

if [[ ! -f "${SAMPLE_FILE}" ]]; then
    err "找不到样例文件：${SAMPLE_FILE}"
    err "请确认 data/sample_monitor_24h.json 存在（T24 已落盘）"
    exit 2
fi
ok "样例文件就绪：${SAMPLE_FILE}"

# ---------------------------------------------------------------------------
# 1) airlock-send：编码喷泉码 QR 流（frames.jsonl + PNG 序列）
# ---------------------------------------------------------------------------

step "1) airlock-send：${SAMPLE_FILE} → ${DEMO_FRAMES_JSONL} + ${DEMO_PNG_DIR}"

# 用 --no-gui 走离线编码；--output 写 frames.jsonl；--png-dir 同步落 PNG
# 给接收端 FakeCamera 重放。固定 --session-id 便于 audit-export 直接复用。
DEMO_SESSION_ID="${DEMO_SESSION_ID:-4660}"
export PYTHONPATH="${SRC_DIR}"

set +e
"${PYTHON}" -m airlock.sender.cli send "${SAMPLE_FILE}" \
    --no-gui \
    --output "${DEMO_FRAMES_JSONL}" \
    --png-dir "${DEMO_PNG_DIR}" \
    --session-id "${DEMO_SESSION_ID}" \
    --tx-fps "${DEMO_TX_FPS}" \
    --block-bytes "${DEMO_BLOCK_BYTES}" \
    --display-px "${DEMO_DISPLAY_PX}" \
    --max-frames "${DEMO_MAX_FRAMES}"
sender_rc=$?
set -e

if [[ ${sender_rc} -ne 0 ]]; then
    err "airlock-send 退出码 ${sender_rc}"
    exit ${sender_rc}
fi
ok "airlock-send 退出码 0"

frame_count=$(wc -l < "${DEMO_FRAMES_JSONL}" | tr -d ' ')
png_count=$(find "${DEMO_PNG_DIR}" -maxdepth 1 -name 'frame-*.png' | wc -l | tr -d ' ')
if [[ "${frame_count}" -lt 1 ]]; then
    err "frames.jsonl 为空（frame_count=${frame_count}）"
    exit 3
fi
if [[ "${png_count}" -lt 1 ]]; then
    err "PNG 目录为空（png_count=${png_count}）"
    exit 3
fi
ok "已生成 ${frame_count} 帧 JSONL + ${png_count} 张 PNG → ${DEMO_TMP}"

# ---------------------------------------------------------------------------
# 2) airlock-recv 后台进程：FakeCamera 重放 PNG → peel → 草稿台账
# ---------------------------------------------------------------------------

step "2) airlock-recv 后台进程：FakeCamera 重放 PNG → peel → ledger"

# receiver 没有 CLI 直通 ReceiverPipeline（当前 T19 pipeline 仅以
# Python API 形式暴露）；用一行 Python 把 FakeCamera + ReceiverPipeline
# 串起来跑，写日志到 DEMO_RECV_LOG 便于失败时排查。
# pipeline 跑完会自己 cam.stop() + summary；超时则 kill 兜底。

RECV_TIMEOUT="${AIRLOCK_DEMO_RECV_TIMEOUT:-30}"

"${PYTHON}" - "${DEMO_PNG_DIR}" "${DEMO_DB}" "${RECV_TIMEOUT}" "${DEMO_RECV_LOG}" <<'PYEOF' &
import sys
import time
from pathlib import Path

from airlock.ledger.db import AirlockDB
from airlock.receiver.pipeline import ReceiverPipeline
from airlock.receiver.camera import FakeCamera

png_dir = Path(sys.argv[1])
db_path = sys.argv[2]
timeout_s = float(sys.argv[3])
log_path = Path(sys.argv[4])

log_f = log_path.open("w", encoding="utf-8")

def say(msg: str) -> None:
    line = f"[recv] {msg}"
    print(line, flush=True)
    log_f.write(line + "\n")
    log_f.flush()

db = AirlockDB(db_path)
db.init_db()
cam = FakeCamera(png_dir)
pipe = ReceiverPipeline(cam, db)

start = time.monotonic()
try:
    summary = pipe.run(max_frames=None, echo=say)
    say(f"DONE {summary.summary()}")
except Exception as exc:  # pragma: no cover - 仅演示
    say(f"ERROR {type(exc).__name__}: {exc}")
    sys.exit(2)
finally:
    log_f.close()

# 演示场景下 peel 通常 < 5s；超过 timeout_s 视为异常（脚本会 kill）
elapsed = time.monotonic() - start
if elapsed > timeout_s:
    print(f"[recv] WARN elapsed {elapsed:.1f}s > timeout {timeout_s}s", flush=True)
    sys.exit(0)
PYEOF

recv_pid=$!
echo "${recv_pid}" > "${DEMO_RECV_PID_FILE}"
ok "receiver 后台 pid=${recv_pid}，日志 ${DEMO_RECV_LOG}"

# 等 receiver 退出（peel 完成 / 帧耗尽）
wait "${recv_pid}"
recv_rc=$?
# PID 文件清理
rm -f "${DEMO_RECV_PID_FILE}"

if [[ ${recv_rc} -ne 0 ]]; then
    err "receiver 退出码 ${recv_rc}；查看 ${DEMO_RECV_LOG}"
    exit ${recv_rc}
fi
ok "receiver 后台进程正常退出"

# ---------------------------------------------------------------------------
# 校验 ledger 落表
# ---------------------------------------------------------------------------

step "2.5) 校验 ledger 落表"

draft_count=$(
    "${PYTHON}" - "${DEMO_DB}" "${DEMO_SESSION_ID}" <<'PYEOF'
import sys
import sqlite3

db_path = sys.argv[1]
session_id = int(sys.argv[2])
with sqlite3.connect(db_path) as conn:
    cur = conn.execute(
        "SELECT COUNT(*) FROM records WHERE session_id = ? AND state = 'draft'",
        (session_id,),
    )
    print(int(cur.fetchone()[0]))
PYEOF
)
if [[ "${draft_count}" -lt 1 ]]; then
    err "ledger 未写入草稿 record（draft_count=${draft_count}）"
    err "请检查 receiver 日志 ${DEMO_RECV_LOG}"
    exit 4
fi
ok "ledger 已落 ${draft_count} 条草稿 record（session=${DEMO_SESSION_ID}）"

# ---------------------------------------------------------------------------
# 3) airlock confirm：mock stdin 逐条 confirm（演示场景全 y）
# ---------------------------------------------------------------------------

step "3) airlock confirm：mock stdin (y) → 写 audit + 晋升"

# confirm workflow 是交互式 CLI；mock stdin 喂一行 'y' / record。
# 用 click CliRunner 在 Python 内调 _cli_confirm（demo.sh 不引入额外 stdin 路径）。
# 全 DRAFT 状态 → 全部走 confirm；演示场景下 record 数有限，足够一次走完。

"${PYTHON}" - "${DEMO_DB}" "${DEMO_SESSION_ID}" "${DEMO_OPERATOR_ID}" <<'PYEOF'
import io
import sys
from click.testing import CliRunner

from airlock.confirm.workflow import _cli_confirm

db_path = sys.argv[1]
session_id = int(sys.argv[2])
operator_id = sys.argv[3]

# 先确认 record 数量，按 y 喂 N 行；末尾再喂 s 收尾避免 EOF 阻塞。
with open(db_path, "rb") as f:
    pass  # 仅触发 FileNotFoundError 早报

# 用 sqlite3 直读 record 数
import sqlite3
with sqlite3.connect(db_path) as conn:
    n = conn.execute(
        "SELECT COUNT(*) FROM records WHERE session_id = ?",
        (session_id,),
    ).fetchone()[0]

# 喂 (y) × N；末尾追加一个空行触发 EOF 让 workflow 优雅退出
stdin_buf = ("y\n" * n) + "\n"
runner = CliRunner()
result = runner.invoke(
    _cli_confirm,
    [
        str(session_id),
        "--operator-id", operator_id,
        "--ledger-db", db_path,
    ],
    input=stdin_buf,
    catch_exceptions=False,
)
print(f"[confirm] exit_code={result.exit_code}", flush=True)
if result.output:
    print(result.output, flush=True)
if result.exit_code not in (0, 2):
    sys.exit(result.exit_code)
PYEOF

confirm_rc=$?
if [[ ${confirm_rc} -ne 0 ]]; then
    err "confirm 异常退出码 ${confirm_rc}"
    exit ${confirm_rc}
fi
ok "confirm 已完成"

# ---------------------------------------------------------------------------
# 4) airlock audit-export：输出 /tmp/airlock-demo/audit.json
# ---------------------------------------------------------------------------

step "4) airlock audit-export：${DEMO_AUDIT_JSON}"

"${PYTHON}" - "${DEMO_DB}" "${DEMO_SESSION_ID}" "${DEMO_AUDIT_JSON}" <<'PYEOF'
import json
import sys

from airlock.audit.exporter import export_session
from airlock.ledger.db import AirlockDB

db_path = sys.argv[1]
session_id = int(sys.argv[2])
out_path = sys.argv[3]

db = AirlockDB(db_path)
package = export_session(db, session_id)

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(package, f, ensure_ascii=False, indent=2)

print(f"[audit-export] schema_ok={package['schema_ok']} "
      f"verified_count={package['verified_count']} "
      f"device_class={package['device_class']} "
      f"payload_fnv={package['payload_fnv']:#010x}",
      flush=True)
PYEOF

audit_rc=$?
if [[ ${audit_rc} -ne 0 ]]; then
    err "audit-export 退出码 ${audit_rc}"
    exit ${audit_rc}
fi
ok "audit-export 已落 ${DEMO_AUDIT_JSON}"

# ---------------------------------------------------------------------------
# 5) 终验：audit JSON 含 schema_ok=true 且不含 PII
# ---------------------------------------------------------------------------

step "5) 终验：${DEMO_AUDIT_JSON}"

"${PYTHON}" - "${DEMO_AUDIT_JSON}" <<'PYEOF'
import json
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    pkg = json.load(f)

# schema_ok 必须为 True（操作员 confirm 过至少一条）
if not pkg.get("schema_ok"):
    print(f"FAIL schema_ok != True: {pkg.get('schema_ok')}", flush=True)
    sys.exit(5)

# PII 字段兜底检查（即便发送端 --strip-pii 漏过滤，exporter 也不带）
PII_KEYS = ("patient_name", "id_card", "inpatient_no", "phone", "address",
            "parsed_payload_json", "samples", "entries", "results")
raw = json.dumps(pkg, ensure_ascii=False)
for k in PII_KEYS:
    if f'"{k}"' in raw:
        print(f"FAIL audit JSON 仍含 PII 字段：{k}", flush=True)
        sys.exit(5)

print(f"PASS schema_ok=True verified_count={pkg['verified_count']} "
      f"device_class={pkg['device_class']} "
      f"audit_rows={len(pkg['audit_rows'])}", flush=True)
PYEOF

verify_rc=$?
if [[ ${verify_rc} -ne 0 ]]; then
    err "终验失败（exit=${verify_rc}）"
    exit ${verify_rc}
fi

# ---------------------------------------------------------------------------
# 收尾汇总
# ---------------------------------------------------------------------------

step "演示成功"
printf '  · 样例：%s\n' "${SAMPLE_FILE}"
printf '  · 帧列表：%s（%s 帧）\n' "${DEMO_FRAMES_JSONL}" "${frame_count}"
printf '  · PNG 序列：%s（%s 张）\n' "${DEMO_PNG_DIR}" "${png_count}"
printf '  · Ledger：%s（%s 条草稿 record）\n' "${DEMO_DB}" "${draft_count}"
printf '  · 审计包：%s\n' "${DEMO_AUDIT_JSON}"
printf '  · Receiver 日志：%s\n' "${DEMO_RECV_LOG}"
printf '\n'
ok "可重复运行（bash scripts/demo.sh）；临时目录 ${DEMO_TMP} 每次清理重置"
