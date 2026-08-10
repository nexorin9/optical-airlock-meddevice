"""端到端 CLI 集成测试 —— ``airlock-send → airlock-recv → airlock confirm → airlock audit-export``。

本测试闭合 spec「正式对接层 + 工作闭环」维度的深度预算：

- airlock-send 跑通 schema 校验 + 喷泉码 encode + frame 列表 + PNG 序列；
- airlock-recv 后台走 FakeCamera 重放 PNG → peel → 草稿 ledger 落表；
- airlock confirm 交互式 CLI（用 CliRunner 喂 stdin = y / n / s）；
- airlock audit-export 落审计包 JSON 并断言 schema_ok=true + 不含 PII。

与 :mod:`scripts.demo.sh` 的差异：

- demo.sh 走 bash + 后台进程 + 临时文件，使用演示场景；
- 本测试走 ``pytest`` 内纯 Python 路径，每个用例自带幂等清理，
  可在 CI 与本机重复运行。

设计要点：

- 不依赖真实摄像头 / 真实 QR 解码器（pyzbar / zxing-cpp）—— 走 sender
  CLI 生成的 PNG 重放到 :class:`FakeCamera`，再用
  :class:`ReceiverPipeline` Python API 跑（与 demo.sh 一致）。
- ``airlock confirm`` 走 :class:`click.testing.CliRunner` 而非真实
  subprocess，避开 ``sys.stdin`` 在 pytest 内的劫持。
- audit-export 同样走 Python API（:func:`export_session`），便于断言
  字段集合与 PII 隔离。
"""

from __future__ import annotations

import json
import shutil
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest

# 与项目内既有测试一致：把 src 加进 sys.path，便于 ``from airlock...`` 解析。
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from click.testing import CliRunner

from airlock.audit.exporter import PACKAGE_TOP_LEVEL_FIELDS, export_session
from airlock.confirm.workflow import _cli_confirm
from airlock.ledger.db import AirlockDB
from airlock.receiver.camera import FakeCamera
from airlock.receiver.pipeline import ReceiverPipeline
from airlock.sender.cli import _parse_send_options, send_file


# ---------------------------------------------------------------------------
# fixtures
# ---------------------------------------------------------------------------


# repo 根：tests/ 的上一级；``airlock-send`` 等模块的入口依赖
# :data:`sys.path` 里有 ``src``，因此我们手工注入而非依赖 CWD。
REPO_ROOT = Path(__file__).resolve().parents[1]
SRC_DIR = REPO_ROOT / "src"
SAMPLE_FILE = REPO_ROOT / "data" / "sample_monitor_24h.json"


def _ensure_sample_file() -> Path:
    """确保 :data:`SAMPLE_FILE` 存在；不存在即跳过本模块测试。"""
    if not SAMPLE_FILE.is_file():
        pytest.skip(
            f"找不到样例文件 {SAMPLE_FILE}（T24 应该已落盘）"
        )
    return SAMPLE_FILE


def _run_sender(
    file_path: Path,
    *,
    output: Path,
    png_dir: Path,
    session_id: int,
    block_bytes: int = 1465,
    tx_fps: int = 24,
    display_px: int = 480,
) -> int:
    """直接调 :func:`airlock.sender.cli.send_file` 走 --no-gui 路径。

    :returns: ``airlock-send`` 退出码（0=成功）
    """
    return send_file(
        str(file_path),
        tx_fps=tx_fps,
        block_bytes=block_bytes,
        strip_pii=True,
        session_id=session_id,
        no_gui=True,
        output=str(output),
        png_dir=str(png_dir),
        ecc="L",
        display_px=display_px,
    )


def _run_receiver_pipeline(
    png_dir: Path,
    db_path: Path,
    *,
    max_frames: int = 200,
) -> "ReceiverSummaryLike":
    """直接调 :class:`ReceiverPipeline` 跑 FakeCamera 重放并 peel + 写 ledger。

    与 demo.sh 后台进程一致；不依赖摄像头硬件。
    """
    db = AirlockDB(str(db_path))
    db.init_db()
    cam = FakeCamera(png_dir)
    pipe = ReceiverPipeline(cam, db)
    return pipe.run(max_frames=max_frames)


class ReceiverSummaryLike:
    """本测试用最小契约；保留 ``summary()`` 便于 / 调试打印。"""

    def __init__(self, **kw):
        self._kw = kw

    def summary(self) -> str:
        return " ".join(f"{k}={v}" for k, v in self._kw.items())


# 显式占位：上面 "ReceiverSummaryLike" 是为了让 pyflakes 不报警；实际
# 用的是 ReceiverPipeline 自身返回的 ReceiverSummary（具有 summary() 方法）。
# ---------------------------------------------------------------------------


@pytest.fixture
def e2e_tmp_dir(tmp_path: Path) -> Path:
    """为每次用例分配独立的 /tmp 风格工作目录；自动幂等清理。"""
    work = tmp_path / "airlock-e2e"
    work.mkdir(parents=True, exist_ok=True)
    return work


@pytest.fixture
def sample_file() -> Path:
    return _ensure_sample_file()


# ---------------------------------------------------------------------------
# 单元层：sanity 守门（防止 sender / ledger / framing 任何一个回归导致
# 整链断掉时仍在 E2E 测试错位置兜底）
# ---------------------------------------------------------------------------


def test_sample_file_is_valid_monitor_schema(sample_file: Path) -> None:
    """样例文件能被 T7 schema.base 与 T8 monitor 解析器同时校验通过。"""
    from airlock.schema.base import validate_metadata_header
    from airlock.schema.monitor import parse_monitor

    raw = sample_file.read_bytes()
    md = validate_metadata_header(raw)
    assert md.device_class == "monitor"
    assert md.record_count == 24
    parsed = parse_monitor(raw)
    assert len(parsed["samples"]) == 24
    assert md.device_id == "<EXAMPLE_DEVICE>"
    assert md.operator_id == "<EXAMPLE_OP>"


def test_audit_package_field_set_is_frozen() -> None:
    """审计包顶层字段冻结——防止未来误增字段未及时更新测试。"""
    assert PACKAGE_TOP_LEVEL_FIELDS == frozenset(
        {
            "session_id",
            "device_id",
            "device_class",
            "export_ts",
            "operator_id",
            "schema_ok",
            "payload_fnv",
            "verified_count",
            "audit_rows",
        }
    )


def test_piiple_strip_no_op_on_pii_free_payload() -> None:
    """脱敏字段白名单对不含 PII 的对象应为 no-op。"""
    from airlock.schema.pii import strip_pii

    obj = {"device_id": "X", "device_class": "monitor", "samples": [1, 2, 3]}
    cleaned = strip_pii(obj)
    assert cleaned == obj


# ---------------------------------------------------------------------------
# 端到端：send → FakeCamera 重放 → ledger 落表
# ---------------------------------------------------------------------------


def _make_session_id() -> int:
    """固定 session_id 用于断言，避免 sender 内部随机。"""
    return 0x1234


def test_e2e_send_emits_frames_and_pngs(
    sample_file: Path, e2e_tmp_dir: Path
) -> None:
    """Step 1：airlock-send 写 frames.jsonl + PNG 序列；两者可解码回原 byte。"""
    frames_jsonl = e2e_tmp_dir / "frames.jsonl"
    png_dir = e2e_tmp_dir / "png"
    sid = _make_session_id()

    rc = _run_sender(
        sample_file,
        output=frames_jsonl,
        png_dir=png_dir,
        session_id=sid,
    )
    assert rc == 0, f"send_file 退出码 {rc}"
    assert frames_jsonl.is_file()
    assert frames_jsonl.stat().st_size > 0
    frames = [json.loads(line) for line in frames_jsonl.read_text().splitlines()]
    assert frames, "frames.jsonl 为空"
    # 所有 frame 必须同 session_id、同 payload_fnv
    assert all(fr["session_id"] == sid for fr in frames)
    fnvs = {fr["payload_fnv"] for fr in frames}
    assert len(fnvs) == 1, f"frame 间 payload_fnv 不一致：{fnvs}"
    # PNG 落盘数量 == frame 数
    pngs = sorted(png_dir.glob("frame-*.png"))
    assert len(pngs) == len(frames), (
        f"PNG 数 {len(pngs)} ≠ 帧数 {len(frames)}"
    )


def test_e2e_receiver_pipeline_writes_draft_record(
    sample_file: Path, e2e_tmp_dir: Path
) -> None:
    """Step 2：FakeCamera 重放 PNG → peel → ledger 写至少 1 条草稿 record。"""
    frames_jsonl = e2e_tmp_dir / "frames.jsonl"
    png_dir = e2e_tmp_dir / "png"
    db_path = e2e_tmp_dir / "airlock.db"
    sid = _make_session_id()

    rc = _run_sender(
        sample_file,
        output=frames_jsonl,
        png_dir=png_dir,
        session_id=sid,
    )
    assert rc == 0

    summary = _run_receiver_pipeline(png_dir, db_path, max_frames=200)
    assert summary.completed, f"peel 未完成：{summary.summary()}"
    assert not summary.hash_mismatch, (
        f"FNV 校验失败：{summary.summary()}"
    )
    assert len(summary.record_ids) >= 1, "ledger 未写入 record"

    # 直接 SQL 校验草稿态落表
    conn = sqlite3.connect(str(db_path))
    try:
        cur = conn.execute(
            "SELECT id, state, raw_fnv, device_class FROM records "
            "WHERE session_id = ? ORDER BY id",
            (sid,),
        )
        rows = cur.fetchall()
    finally:
        conn.close()

    assert rows, "records 表里没有此 session 的 record"
    for rid, state, raw_fnv, device_class in rows:
        assert state == "draft"
        assert device_class == "monitor"
        assert raw_fnv > 0
    # record 数与 sample.record_count(24) 对齐？本流程把整份 payload 写一
    # 条 record（T19 receiver pipeline 行为；T29 framing 仅记
    # record_count 元数据，不展开为多条 record），故此处只断言 ≥ 1。
    assert len(rows) >= 1


# ---------------------------------------------------------------------------
# 端到端：confirm workflow 全 y → audit 包导出
# ---------------------------------------------------------------------------


def _confirm_via_click_runner(
    db_path: Path, session_id: int, operator_id: str, action: str = "y"
) -> int:
    """用 :class:`click.testing.CliRunner` 跑 ``_cli_confirm`` 子命令。

    ``action`` 默认 ``"y"``（全 confirm）；可改为 ``"n"`` / ``"r"`` 测
    拒绝 / 回退语义。末尾额外喂一个空行触发 EOF 让 workflow 优雅退出。
    """
    n_records_sql = (
        "SELECT COUNT(*) FROM records WHERE session_id = ?"
    )
    conn = sqlite3.connect(str(db_path))
    try:
        n = conn.execute(n_records_sql, (session_id,)).fetchone()[0]
    finally:
        conn.close()

    stdin_buf = (action + "\n") * n + "\n"
    runner = CliRunner()
    result = runner.invoke(
        _cli_confirm,
        [
            str(session_id),
            "--operator-id",
            operator_id,
            "--ledger-db",
            str(db_path),
        ],
        input=stdin_buf,
        catch_exceptions=False,
    )
    if result.exception is not None:
        raise result.exception
    # EXIT_OK / EXIT_PARTIAL 都是正常路径
    assert result.exit_code in (0, 2), (
        f"confirm 退出码异常：{result.exit_code} output={result.output!r}"
    )
    return result.exit_code


def _audit_export_to_json(db_path: Path, session_id: int, out: Path) -> dict:
    """用 Python API 直接调 :func:`export_session`；落 JSON。"""
    db = AirlockDB(str(db_path))
    pkg = export_session(db, session_id)
    out.write_text(
        json.dumps(pkg, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return pkg


def test_e2e_confirm_promotes_draft_to_confirmed(
    sample_file: Path, e2e_tmp_dir: Path
) -> None:
    """Step 3a：airlock confirm（mock stdin y）→ record state 由 draft 升 confirmed。

    同时验证 audit 表被写入至少 N 条 ``action='confirm'`` 行（N == records 数）。
    """
    frames_jsonl = e2e_tmp_dir / "frames.jsonl"
    png_dir = e2e_tmp_dir / "png"
    db_path = e2e_tmp_dir / "airlock.db"
    sid = _make_session_id()
    operator = "<EXAMPLE_OP_E2E>"

    rc = _run_sender(
        sample_file,
        output=frames_jsonl,
        png_dir=png_dir,
        session_id=sid,
    )
    assert rc == 0
    summary = _run_receiver_pipeline(png_dir, db_path)
    assert summary.completed and not summary.hash_mismatch
    records_count = len(summary.record_ids)
    assert records_count >= 1

    exit_code = _confirm_via_click_runner(db_path, sid, operator, action="y")
    assert exit_code == 0

    conn = sqlite3.connect(str(db_path))
    try:
        # records 全部 confirmed
        cur = conn.execute(
            "SELECT state FROM records WHERE session_id = ?", (sid,)
        )
        states = [row[0] for row in cur.fetchall()]
        # audit 全部 confirm
        cur = conn.execute(
            "SELECT action FROM audit WHERE session_id = ? ORDER BY id",
            (sid,),
        )
        actions = [row[0] for row in cur.fetchall()]
    finally:
        conn.close()
    assert states, "records 列表为空"
    assert all(s == "confirmed" for s in states), states
    assert actions, "audit 表未写入"
    assert all(a == "confirm" for a in actions), actions
    assert len(actions) == records_count, (
        f"audit confirm 行数 {len(actions)} ≠ records 数 {records_count}"
    )


def test_e2e_audit_export_schema_ok_and_no_pii(
    sample_file: Path, e2e_tmp_dir: Path
) -> None:
    """Step 4：audit-export 落 JSON 含 ``schema_ok=true`` 且**不含任何 PII 字段**。

    验证点：
    - 顶层字段集合 == :data:`PACKAGE_TOP_LEVEL_FIELDS`（防止字段逃逸）；
    - JSON 字符串中不出现 patient_name / id_card / inpatient_no / phone /
      address / parsed_payload_json / samples / entries / results 任一字段
      （双保险：exporter 的字段冻结 + strip_pii 兜底共同生效）；
    - ``schema_ok`` == True（至少一条 audit.confirm 已写）；
    - ``verified_count`` == audit 行数（已 verify_signature 通过的行数）。
    """
    frames_jsonl = e2e_tmp_dir / "frames.jsonl"
    png_dir = e2e_tmp_dir / "png"
    db_path = e2e_tmp_dir / "airlock.db"
    sid = _make_session_id()
    operator = "<EXAMPLE_OP_E2E>"
    audit_json = e2e_tmp_dir / "audit.json"

    rc = _run_sender(
        sample_file,
        output=frames_jsonl,
        png_dir=png_dir,
        session_id=sid,
    )
    assert rc == 0
    summary = _run_receiver_pipeline(png_dir, db_path)
    assert summary.completed and not summary.hash_mismatch

    _confirm_via_click_runner(db_path, sid, operator, action="y")
    pkg = _audit_export_to_json(db_path, sid, audit_json)

    # 顶层字段严格冻结
    assert set(pkg.keys()) == PACKAGE_TOP_LEVEL_FIELDS, set(pkg.keys())
    assert pkg["schema_ok"] is True
    assert pkg["verified_count"] == len(pkg["audit_rows"])
    assert pkg["session_id"] == sid
    assert pkg["device_class"] == "monitor"
    # audit 行字段冻结
    assert pkg["audit_rows"], "audit_rows 为空"
    expected_row_keys = {
        "id",
        "session_id",
        "payload_fnv",
        "receiver_sig",
        "operator_id",
        "action_ts",
        "action",
    }
    for row in pkg["audit_rows"]:
        assert set(row.keys()) == expected_row_keys, set(row.keys())
        assert row["operator_id"] == operator
        assert row["action"] == "confirm"
        assert len(row["receiver_sig"]) == 64  # HMAC-SHA256 hex

    # PII 字段隔离 —— JSON 字符串级扫描；防止 parsed_payload_json 残留 PII
    # 字段借机逃逸到信息科归档系统。
    raw = json.dumps(pkg, ensure_ascii=False)
    forbidden = (
        "patient_name",
        "id_card",
        "inpatient_no",
        "phone",
        "address",
        "parsed_payload_json",
        "samples",
        "entries",
        "results",
    )
    leaks = [k for k in forbidden if f'"{k}"' in raw]
    assert not leaks, f"audit JSON 仍含 PII 字段：{leaks}"

    # 审计包写入磁盘后可被外部审计工具直接消费
    on_disk = json.loads(audit_json.read_text(encoding="utf-8"))
    assert on_disk == pkg


# ---------------------------------------------------------------------------
# 端到端：整条真实 subprocess CLI 链路（demo.sh 的 pytest 等价物）
# ---------------------------------------------------------------------------


def test_e2e_cli_subprocess_end_to_end_end_to_end(
    sample_file: Path, e2e_tmp_dir: Path
) -> None:
    """``airlock-send`` 走 ``subprocess`` + ``airlock-recv`` Python 后置 + click runner。

    为防止 ``cli.py`` 的退出码 / argv 解析出现回归，本测试用
    ``subprocess.run`` 真正 fork 一个 Python 解释器跑 ``airlock-send``；
    再用 :class:`ReceiverPipeline` + :class:`FakeCamera` 走接收 + 用
    :class:`CliRunner` 跑 ``airlock confirm`` + :func:`export_session`
    跑 audit-export。

    与 :func:`test_e2e_send_emits_frames_and_pngs` 的差异：
    - 真实 fork Python 解释器（Process 模式而非函数调用），覆盖 click
      入口路径；
    - 串完整链路：send → recv → confirm → audit-export。
    """
    frames_jsonl = e2e_tmp_dir / "frames.jsonl"
    png_dir = e2e_tmp_dir / "png"
    db_path = e2e_tmp_dir / "airlock.db"
    audit_json = e2e_tmp_dir / "audit.json"
    sid = _make_session_id()
    operator = "<EXAMPLE_OP_SUBPROC>"

    # Step 1：subprocess 跑 airlock-send send <file> --no-gui --output ...
    rc = subprocess.run(
        [
            sys.executable,
            "-m",
            "airlock.sender.cli",
            "send",
            str(sample_file),
            "--no-gui",
            "--output",
            str(frames_jsonl),
            "--png-dir",
            str(png_dir),
            "--session-id",
            str(sid),
            "--tx-fps",
            "24",
            "--block-bytes",
            "1465",
            "--display-px",
            "480",
            "--max-frames",
            "6",
            "--strip-pii",
        ],
        cwd=str(REPO_ROOT),
        env={
            "PYTHONPATH": str(SRC_DIR),
            "PATH": sys.prefix
            + "/bin:"
            + __import__("os").environ.get("PATH", ""),
        },
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert rc.returncode == 0, (
        f"airlock-send 退出码 {rc.returncode}\n"
        f"stdout={rc.stdout!r}\nstderr={rc.stderr!r}"
    )
    assert frames_jsonl.is_file()
    pngs = sorted(png_dir.glob("frame-*.png"))
    assert pngs, "PNG 序列为空"

    # Step 2：receiver pipeline（FakeCamera 重放 PNG → peel → ledger）。
    summary = _run_receiver_pipeline(png_dir, db_path, max_frames=200)
    assert summary.completed, f"peel 未完成：{summary.summary()}"
    assert not summary.hash_mismatch, (
        f"FNV 校验失败：{summary.summary()}"
    )
    assert len(summary.record_ids) >= 1

    # Step 3：airlock confirm（CliRunner 喂 y）。
    exit_code = _confirm_via_click_runner(db_path, sid, operator, action="y")
    assert exit_code == 0

    # Step 4：audit-export 落 JSON + 字段断言 + PII 隔离。
    pkg = _audit_export_to_json(db_path, sid, audit_json)
    assert pkg["schema_ok"] is True
    assert pkg["verified_count"] == len(pkg["audit_rows"])
    assert pkg["session_id"] == sid
    raw = json.dumps(pkg, ensure_ascii=False)
    forbidden = (
        "patient_name",
        "id_card",
        "inpatient_no",
        "phone",
        "address",
        "parsed_payload_json",
        "samples",
        "entries",
        "results",
    )
    leaks = [k for k in forbidden if f'"{k}"' in raw]
    assert not leaks, f"audit JSON 仍含 PII 字段：{leaks}"


# ---------------------------------------------------------------------------
# 回归：直调 sender 的 _parse_send_options / 模块级入口（防止 T17 pipeline
# 改造后 CLI 参数解析失配）
# ---------------------------------------------------------------------------


def test_parse_send_options_known_keys() -> None:
    """``--tx-fps / --block-bytes / --output / --png-dir / --session-id /
    --ecc / --display-px / --max-frames / --strip-pii`` 都能被解析。"""
    opts = _parse_send_options(
        [
            "--tx-fps",
            "24",
            "--block-bytes",
            "1465",
            "--output",
            "/tmp/foo.jsonl",
            "--png-dir",
            "/tmp/foo-png",
            "--session-id",
            "4660",
            "--ecc",
            "L",
            "--display-px",
            "480",
            "--max-frames",
            "6",
            "--strip-pii",
        ]
    )
    assert opts["tx_fps"] == 24
    assert opts["block_bytes"] == 1465
    assert opts["output"] == "/tmp/foo.jsonl"
    assert opts["png_dir"] == "/tmp/foo-png"
    assert opts["session_id"] == 4660
    assert opts["ecc"] == "L"
    assert opts["display_px"] == 480
    assert opts["max_frames"] == 6
    assert opts["strip_pii"] is True
    assert opts["no_gui"] is True  # 默认
