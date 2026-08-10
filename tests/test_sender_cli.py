"""sender.cli 单元 + 集成测试 —— 配置加载 / schema 分派 / 帧生成 / CLI smoke。

测试覆盖：
- load_sender_config：默认值 / .env 覆盖 / 非法值拒绝
- _parse_by_device_class：monitor / infusion / lab_analyzer / 未知 device_class
- encode_file_to_frames：返回 FrameRecord 列表；与 LTEncoder + pack_frame
  字节级一致；sessionId 范围校验
- send_file：文件不存在 / schema 校验失败 / --no-gui JSONL 输出
- CLI 子命令：version / stop / send 烟雾
"""

from __future__ import annotations

import io
import json
import os
from pathlib import Path

import click.testing
import pytest

from airlock.protocol import fnv1a, parse_frame
from airlock.sender.cli import (
    AIRLOCK_VERSION,
    click_main,
    encode_file_to_frames,
    load_sender_config,
    main,
    send_file,
    _new_session_id,
)
from airlock.sender.cli import _parse_by_device_class


# ---------------------------------------------------------------------------
# load_sender_config
# ---------------------------------------------------------------------------


def test_load_sender_config_defaults_when_no_env(monkeypatch, tmp_path):
    """无 .env / .env.example 时退回默认值。"""
    monkeypatch.chdir(tmp_path)  # CWD 不存在 .env / .env.example
    for k in (
        "AIRLOCK_TX_FPS",
        "AIRLOCK_BLOCK_BYTES",
        "AIRLOCK_LOG_DIR",
    ):
        monkeypatch.delenv(k, raising=False)
    cfg = load_sender_config()
    assert cfg.tx_fps == 24
    assert cfg.block_bytes == 1465
    assert cfg.log_dir == "./logs"


def test_load_sender_config_env_overrides(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AIRLOCK_TX_FPS", "30")
    monkeypatch.setenv("AIRLOCK_BLOCK_BYTES", "2953")
    monkeypatch.setenv("AIRLOCK_LOG_DIR", "/var/log/airlock")
    cfg = load_sender_config()
    assert cfg.tx_fps == 30
    assert cfg.block_bytes == 2953
    assert cfg.log_dir == "/var/log/airlock"


def test_load_sender_config_rejects_zero_tx_fps(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AIRLOCK_TX_FPS", "0")
    with pytest.raises(ValueError):
        load_sender_config()


def test_load_sender_config_rejects_negative_block_bytes(monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AIRLOCK_BLOCK_BYTES", "-1")
    with pytest.raises(ValueError):
        load_sender_config()


def test_load_sender_config_reads_dotenv_file(monkeypatch, tmp_path):
    """显式 .env 文件应被加载（python-dotenv override=False）。"""
    monkeypatch.chdir(tmp_path)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "AIRLOCK_TX_FPS=18\nAIRLOCK_BLOCK_BYTES=2000\n",
        encoding="utf-8",
    )
    cfg = load_sender_config(env_path=env_file)
    assert cfg.tx_fps == 18
    assert cfg.block_bytes == 2000


# ---------------------------------------------------------------------------
# _parse_by_device_class
# ---------------------------------------------------------------------------


def test_parse_by_device_class_monitor():
    payload = json.dumps(
        {
            "device_id": "<EXAMPLE_DEVICE>",
            "device_class": "monitor",
            "export_ts": "2026-08-10T00:00:00Z",
            "operator_id": "<EXAMPLE_OP>",
            "record_count": 1,
            "samples": [
                {
                    "ts": "2026-08-10T00:00:00Z",
                    "heart_rate": 80,
                    "spo2": 98,
                    "systolic_mmhg": 120,
                    "diastolic_mmhg": 80,
                }
            ],
        }
    ).encode("utf-8")
    parsed = _parse_by_device_class(payload)
    assert parsed["metadata"].device_class == "monitor"
    assert len(parsed["samples"]) == 1


def test_parse_by_device_class_rejects_ventilator_not_implemented():
    payload = json.dumps(
        {
            "device_id": "<EXAMPLE_DEVICE>",
            "device_class": "ventilator",
            "export_ts": "2026-08-10T00:00:00Z",
            "operator_id": "<EXAMPLE_OP>",
            "record_count": 0,
        }
    ).encode("utf-8")
    with pytest.raises(ValueError):
        _parse_by_device_class(payload)


def test_parse_by_device_class_rejects_unknown_device_class():
    payload = json.dumps(
        {
            "device_id": "<EXAMPLE_DEVICE>",
            "device_class": "ct_scanner",
            "export_ts": "2026-08-10T00:00:00Z",
            "operator_id": "<EXAMPLE_OP>",
            "record_count": 0,
        }
    ).encode("utf-8")
    with pytest.raises(Exception):
        _parse_by_device_class(payload)


# ---------------------------------------------------------------------------
# _new_session_id 范围
# ---------------------------------------------------------------------------


def test_new_session_id_in_valid_range():
    for _ in range(100):
        sid = _new_session_id()
        assert 1 <= sid <= 0xFFFF


# ---------------------------------------------------------------------------
# encode_file_to_frames
# ---------------------------------------------------------------------------


def _make_monitor_payload(samples: int = 24) -> bytes:
    payload = {
        "device_id": "<EXAMPLE_DEVICE>",
        "device_class": "monitor",
        "export_ts": "2026-08-10T00:00:00Z",
        "operator_id": "<EXAMPLE_OP>",
        "record_count": samples,
        "samples": [],
    }
    for i in range(samples):
        payload["samples"].append(
            {
                "ts": f"2026-08-10T00:{i:02d}:00Z",
                "heart_rate": 80,
                "spo2": 98,
                "systolic_mmhg": 120,
                "diastolic_mmhg": 80,
            }
        )
    return json.dumps(payload).encode("utf-8")


def test_encode_file_to_frames_returns_expected_count():
    payload = _make_monitor_payload(24)
    # 24 条样本 ≈ 2.7 KB；block_len=1465 → K = ceil(2705/1465) = 2
    frames = encode_file_to_frames(
        payload, block_bytes=1465, session_id=0xBEEF
    )
    assert len(frames) == 6  # K * 3 == 2 * 3
    assert all(fr.k == 2 for fr in frames)


def test_encode_file_to_frames_block_bytes_validation():
    payload = _make_monitor_payload(1)
    with pytest.raises(ValueError):
        encode_file_to_frames(payload, block_bytes=0)
    with pytest.raises(ValueError):
        encode_file_to_frames(payload, block_bytes=-1)


def test_encode_file_to_frames_session_id_range():
    payload = _make_monitor_payload(1)
    with pytest.raises(ValueError):
        encode_file_to_frames(payload, block_bytes=1465, session_id=0)
    with pytest.raises(ValueError):
        encode_file_to_frames(payload, block_bytes=1465, session_id=0x10000)


def test_encode_file_to_frames_header_bytes_parseable():
    """FrameRecord.frame_hex 解码后 parse_frame 必须成功；header 与
    FrameRecord 字段一致；payload_fnv 与 fnv1a(payload) 一致。"""
    payload = _make_monitor_payload(24)
    payload_fnv = fnv1a(payload)
    frames = encode_file_to_frames(
        payload, block_bytes=1465, session_id=0xCAFE
    )
    assert frames
    first = frames[0]
    assert first.session_id == 0xCAFE
    assert first.k == 2
    assert first.block_len == 1465
    assert first.total_len == len(payload)
    assert first.payload_fnv == payload_fnv
    frame_bytes = bytes.fromhex(first.frame_hex)
    parsed = parse_frame(frame_bytes)
    assert parsed is not None
    header, block = parsed
    assert header.sessionId == 0xCAFE
    assert header.seq == first.seq
    assert header.k == first.k
    assert header.blockLen == first.block_len
    assert header.totalLen == first.total_len
    assert header.payloadFnv == first.payload_fnv
    assert block == bytes.fromhex(first.block_hex)


def test_encode_file_to_frames_seq_increments():
    payload = _make_monitor_payload(24)
    frames = encode_file_to_frames(
        payload, block_bytes=1465, session_id=0xCAFE
    )
    seqs = [fr.seq for fr in frames]
    assert seqs == list(range(len(frames)))


def test_encode_file_to_frames_to_jsonl_is_valid_json():
    payload = _make_monitor_payload(1)
    frames = encode_file_to_frames(
        payload, block_bytes=1465, session_id=1
    )
    line = frames[0].to_jsonl()
    decoded = json.loads(line)
    assert decoded["seq"] == 0
    assert decoded["session_id"] == 1
    assert "frame_hex" in decoded
    assert "block_hex" in decoded


def test_encode_file_to_frames_max_frames_truncates():
    payload = _make_monitor_payload(24)
    frames = encode_file_to_frames(
        payload, block_bytes=1465, session_id=1, max_frames=2
    )
    assert len(frames) == 2


# ---------------------------------------------------------------------------
# send_file：CLI 主逻辑（不通过 click，直接调函数）
# ---------------------------------------------------------------------------


def _write_sample(path: Path, samples: int = 24) -> None:
    path.write_bytes(_make_monitor_payload(samples))


def test_send_file_missing_file_returns_2(tmp_path):
    rc = send_file(
        str(tmp_path / "nope.json"),
        tx_fps=24,
        block_bytes=1465,
        strip_pii=False,
        session_id=None,
        no_gui=True,
        output=None,
    )
    assert rc == 2


def test_send_file_schema_validation_failure_returns_3(tmp_path):
    """非 JSON / schema 字段缺失应返回 3。"""
    bad = tmp_path / "bad.json"
    bad.write_bytes(b"not json at all")
    rc = send_file(
        str(bad),
        tx_fps=24,
        block_bytes=1465,
        strip_pii=False,
        session_id=None,
        no_gui=True,
        output=None,
    )
    assert rc == 3


def test_send_file_no_gui_writes_jsonl_output(tmp_path):
    """--no-gui + --output 应写 JSONL 到指定文件。"""
    src = tmp_path / "monitor.json"
    _write_sample(src, samples=24)
    out = tmp_path / "frames.jsonl"
    rc = send_file(
        str(src),
        tx_fps=24,
        block_bytes=1465,
        strip_pii=False,
        session_id=0xBEEF,
        no_gui=True,
        output=str(out),
    )
    assert rc == 0
    lines = out.read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 6  # K=2 → 6 帧
    decoded = [json.loads(line) for line in lines]
    assert all(d["session_id"] == 0xBEEF for d in decoded)
    assert all(d["block_len"] == 1465 for d in decoded)


def test_send_file_no_gui_stdout_when_no_output(tmp_path, capsys):
    """--no-gui 无 --output 时写帧到 stdout。"""
    src = tmp_path / "monitor.json"
    _write_sample(src, samples=24)
    rc = send_file(
        str(src),
        tx_fps=24,
        block_bytes=1465,
        strip_pii=False,
        session_id=1,
        no_gui=True,
        output=None,
    )
    assert rc == 0
    captured = capsys.readouterr()
    lines = captured.out.strip().splitlines()
    assert len(lines) == 6
    assert all(json.loads(line)["session_id"] == 1 for line in lines)


def test_send_file_gui_mode_reports_unavailable_when_headless(tmp_path):
    """GUI 模式在无 tkinter 的环境（CI / headless）返回 5，而不是崩溃。

    T17 起 GUI 渲染已实装（airlock.sender.pipeline.run_gui_loop）；退出码
    5 的语义从"尚未实现"改为"当前解释器没有 Tk，请走 --no-gui"。
    """
    from airlock.sender.renderer import gui_available

    if gui_available():
        pytest.skip("本环境有 tkinter，headless 降级路径不适用")
    src = tmp_path / "monitor.json"
    _write_sample(src, samples=1)
    rc = send_file(
        str(src),
        tx_fps=24,
        block_bytes=1465,
        strip_pii=False,
        session_id=None,
        no_gui=False,
        output=None,
    )
    assert rc == 5


# ---------------------------------------------------------------------------
# click 子命令烟雾
# ---------------------------------------------------------------------------


def test_cli_version_command_prints_version():
    runner = click.testing.CliRunner()
    result = runner.invoke(click_main, ["version"])
    assert result.exit_code == 0
    assert AIRLOCK_VERSION in result.output


def test_cli_stop_command_bumps_generation():
    runner = click.testing.CliRunner()
    result = runner.invoke(click_main, ["stop"])
    assert result.exit_code == 0
    assert "bumped" in result.output


def test_cli_send_no_gui_with_explicit_session_id(tmp_path):
    src = tmp_path / "monitor.json"
    _write_sample(src, samples=24)
    runner = click.testing.CliRunner()
    result = runner.invoke(
        click_main,
        [
            "send",
            str(src),
            "--no-gui",
            "--block-bytes",
            "1465",
            "--session-id",
            "42",
        ],
    )
    assert result.exit_code == 0, result.output
    # 默认写 stdout；output 应有 JSONL
    lines = [line for line in result.output.splitlines() if line.startswith("{")]
    assert len(lines) == 6
    decoded = [json.loads(line) for line in lines]
    assert all(d["session_id"] == 42 for d in decoded)


def test_cli_send_writes_to_output_file(tmp_path):
    src = tmp_path / "monitor.json"
    _write_sample(src, samples=24)
    out = tmp_path / "frames.jsonl"
    runner = click.testing.CliRunner()
    result = runner.invoke(
        click_main,
        [
            "send",
            str(src),
            "--no-gui",
            "--block-bytes",
            "1465",
            "--session-id",
            "7",
            "--output",
            str(out),
        ],
    )
    assert result.exit_code == 0, result.output
    assert out.exists()
    assert len(out.read_text().strip().splitlines()) == 6


def test_cli_send_bad_file_returns_nonzero(tmp_path):
    runner = click.testing.CliRunner()
    result = runner.invoke(
        click_main,
        ["send", str(tmp_path / "nope.json"), "--no-gui"],
    )
    assert result.exit_code != 0


# ---------------------------------------------------------------------------
# 自定义 main() 入口（直调形态 + click 子命令形态）
# ---------------------------------------------------------------------------


def test_main_returns_zero_for_version(capsys):
    rc = main(["version"])
    assert rc == 0
    captured = capsys.readouterr()
    assert AIRLOCK_VERSION in captured.out


def test_main_direct_form_returns_zero(tmp_path):
    src = tmp_path / "monitor.json"
    _write_sample(src, samples=24)
    rc = main([str(src), "--no-gui", "--block-bytes", "1465", "--session-id", "9"])
    assert rc == 0


def test_main_direct_form_missing_file_returns_two(tmp_path):
    rc = main([str(tmp_path / "nope.json"), "--no-gui"])
    assert rc == 2


def test_main_no_args_prints_help():
    rc = main([])
    assert rc == 0


def test_main_unknown_subcommand_prints_help():
    """第一个位置参数既不是子命令也不是文件路径 → 打印帮助返回 0。"""
    rc = main(["completely_unknown_token"])
    assert rc == 0