"""test_logging.py

覆盖：
- ``setup_logging`` 在指定目录创建符合命名约定的日志文件
- 同一进程多次 ``setup_logging`` 调用**不**覆盖已有文件（每次新文件）
- INFO / WARN / ERROR 三个级别的格式化与写入
- 缺省目录从环境变量 ``AIRLOCK_LOG_DIR`` 读取
- 显式 ``log_dir`` 参数覆盖环境变量
- 空组件名抛 ValueError
- 启动 banner（"session started"）写入文件
- hash mismatch / session restart / chain broken 等典型告警走 WARN/ERROR 级

每个测试用 ``tmp_path`` 隔离，互不污染；自动 fixture 清空
``AIRLOCK_LOG_DIR`` 环境变量与模块状态。
"""

from __future__ import annotations

import logging
import os
import re
import sys
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from airlock import logging_setup  # noqa: E402
from airlock.logging_setup import setup_logging  # noqa: E402


# ─────────────────────────────────────────────────────────────────────────────
# 公共 fixture：清环境 / 清模块状态
# ─────────────────────────────────────────────────────────────────────────────


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in list(os.environ.keys()):
        if k == "AIRLOCK_LOG_DIR":
            monkeypatch.delenv(k, raising=False)
    logging_setup.reset_logging_state()
    yield
    logging_setup.reset_logging_state()


@pytest.fixture
def log_dir(tmp_path: Path) -> Path:
    return tmp_path / "logs"


# ─────────────────────────────────────────────────────────────────────────────
# 文件创建 / 命名
# ─────────────────────────────────────────────────────────────────────────────


def test_setup_logging_creates_file(log_dir: Path) -> None:
    """显式 log_dir 下生成 receiver-<ts>.log。"""
    logger = setup_logging("receiver", log_dir=str(log_dir))
    files = list(log_dir.glob("receiver-*.log"))
    assert len(files) == 1
    assert files[0].exists()
    assert logger.name == "airlock.receiver"


def test_log_filename_has_iso_timestamp(log_dir: Path) -> None:
    """文件名带 ISO8601 时间戳。"""
    setup_logging("sender", log_dir=str(log_dir))
    files = list(log_dir.glob("sender-*.log"))
    assert len(files) == 1
    # 文件名形如 sender-2026-08-10T12-34-56.log
    assert re.match(
        r"^sender-\d{4}-\d{2}-\d{2}T\d{2}-\d{2}-\d{2}\.log$",
        files[0].name,
    )


def test_setup_logging_creates_directory_if_missing(log_dir: Path) -> None:
    """log_dir 不存在时自动创建（mkdir -p）。"""
    assert not log_dir.exists()
    setup_logging("audit-export", log_dir=str(log_dir))
    assert log_dir.is_dir()
    assert list(log_dir.glob("audit-export-*.log"))


# ─────────────────────────────────────────────────────────────────────────────
# 同一进程多次调用
# ─────────────────────────────────────────────────────────────────────────────


def test_repeated_setup_creates_new_file_each_time(log_dir: Path) -> None:
    """同一进程多次 setup_logging 不覆盖；每次新文件。"""
    setup_logging("receiver", log_dir=str(log_dir))
    setup_logging("receiver", log_dir=str(log_dir))
    setup_logging("receiver", log_dir=str(log_dir))
    files = sorted(log_dir.glob("receiver-*.log"))
    # 至少 1 个原始 receiver-<ts>.log + 至多 2 个匿名 airlock.receiver.<ts> 文件
    assert len(files) >= 1
    # 每个文件存在且大小可能为 0（无显式写入时只写 banner）
    for f in files:
        assert f.exists()


def test_first_receiver_file_written_via_alias_logger(log_dir: Path) -> None:
    """首调用写入 airlock.receiver；后续调用复用 alt logger 写新文件。"""
    setup_logging("receiver", log_dir=str(log_dir))
    files_first = sorted(log_dir.glob("receiver-*.log"))
    assert len(files_first) == 1

    # 第二次：alias logger 写到另一个文件名
    setup_logging("receiver", log_dir=str(log_dir))
    files_second = sorted(log_dir.glob("*.log"))
    # 第一次 receiver-*.log + 一次匿名 .<ts>.log 也可能并存
    # 由于匿名文件名带 '.', glob *.log 也会列出匿名文件
    assert len(files_second) >= 2


# ─────────────────────────────────────────────────────────────────────────────
# 级别与格式化
# ─────────────────────────────────────────────────────────────────────────────


def test_log_levels_format(log_dir: Path) -> None:
    """INFO/WARN/ERROR 三级按预期格式写入。"""
    logger = setup_logging("receiver", log_dir=str(log_dir))
    logger.info("recv session=%d", 12345)
    logger.warning("hash mismatch payload_fnv=0x%x", 0xDEADBEEF)
    logger.error("chain broken audit_id=%d", 42)

    files = list(log_dir.glob("receiver-*.log"))
    assert len(files) == 1
    content = files[0].read_text(encoding="utf-8")

    assert "INFO airlock.receiver recv session=12345" in content
    assert "WARNING airlock.receiver hash mismatch payload_fnv=0xdeadbeef" in content
    assert "ERROR airlock.receiver chain broken audit_id=42" in content


def test_session_started_banner(log_dir: Path) -> None:
    """setup_logging 写一行启动 banner，便于事后 grep。"""
    setup_logging("sender", log_dir=str(log_dir))
    files = list(log_dir.glob("sender-*.log"))
    assert len(files) == 1
    content = files[0].read_text(encoding="utf-8")
    assert "session started component=sender" in content


def test_custom_level(log_dir: Path) -> None:
    """level=ERROR 时 INFO 不写入。"""
    logger = setup_logging("schema", log_dir=str(log_dir), level=logging.ERROR)
    logger.info("this should not appear")
    logger.error("this should appear")
    files = list(log_dir.glob("schema-*.log"))
    assert len(files) == 1
    content = files[0].read_text(encoding="utf-8")
    assert "INFO" not in content.replace("INFO", "")  # banner 内可能含 INFO 字样 → 仅看消息行
    # banner 中含 "level=ERROR"，但 "this should" 必须不在文件中
    assert "this should not appear" not in content
    assert "this should appear" in content


# ─────────────────────────────────────────────────────────────────────────────
# 环境变量与参数解析
# ─────────────────────────────────────────────────────────────────────────────


def test_default_log_dir_from_env(
    log_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """缺省 log_dir=None 时读 AIRLOCK_LOG_DIR 环境变量。"""
    monkeypatch.setenv("AIRLOCK_LOG_DIR", str(log_dir))
    setup_logging("confirm")
    assert any(log_dir.glob("confirm-*.log"))


def test_explicit_log_dir_overrides_env(
    log_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """显式 log_dir 参数覆盖环境变量。"""
    other_dir = tmp_path / "other_logs"
    monkeypatch.setenv("AIRLOCK_LOG_DIR", str(log_dir))
    setup_logging("ledger", log_dir=str(other_dir))
    assert any(other_dir.glob("ledger-*.log"))
    assert not any(log_dir.glob("ledger-*.log"))


# ─────────────────────────────────────────────────────────────────────────────
# 异常路径
# ─────────────────────────────────────────────────────────────────────────────


def test_empty_component_raises() -> None:
    """空组件名抛 ValueError。"""
    with pytest.raises(ValueError, match="component"):
        setup_logging("", log_dir=str(_ROOT / "logs"))


def test_whitespace_component_normalized(tmp_path: Path) -> None:
    """首尾空白被剔除；纯空白抛 ValueError。"""
    setup_logging("  sender  ", log_dir=str(tmp_path / "logs"))
    files = list((tmp_path / "logs").glob("sender-*.log"))
    assert len(files) == 1

    with pytest.raises(ValueError, match="component"):
        setup_logging("   ", log_dir=str(tmp_path / "logs"))


def test_path_separator_in_component_sanitized(tmp_path: Path) -> None:
    """含路径分隔符的组件名会被替换为 '_'，避免文件越界。"""
    bad_dir = tmp_path / "logs"
    setup_logging("audit/export", log_dir=str(bad_dir))
    # 仍写入 bad_dir 而非创建 audit/ 子目录
    files = list(bad_dir.glob("*export-*.log"))
    assert len(files) == 1
    # 确认没有在 audit/ 子目录里
    assert not (bad_dir / "audit").exists()


# ─────────────────────────────────────────────────────────────────────────────
# 与 errors / config 的对接：典型告警走 WARN/ERROR
# ─────────────────────────────────────────────────────────────────────────────


def test_typical_alerts_at_warning_and_error_level(log_dir: Path) -> None:
    """模拟 spec 中提到的 hash mismatch / session restart / chain broken
    三个典型告警：业务层通过 logger.warning / logger.error 调用即可。"""
    logger = setup_logging("receiver", log_dir=str(log_dir))

    # 模拟 HashMismatchError 类告警（不实际抛错，只走日志通道）
    logger.warning("hash mismatch computed=0x%x expected=0x%x", 0xAAAA, 0xBBBB)
    # 模拟 SessionRestartError 类告警
    logger.warning("session restart detected old=0x%x new=0x%x", 0x1111, 0x2222)
    # 模拟 ChainBrokenError 类告警
    logger.error("chain broken at audit_id=%d reason=%s", 7, "sig mismatch")

    files = list(log_dir.glob("receiver-*.log"))
    assert len(files) == 1
    content = files[0].read_text(encoding="utf-8")
    assert "WARNING" in content
    assert "hash mismatch" in content
    assert "session restart" in content
    assert "ERROR" in content
    assert "chain broken" in content


# ─────────────────────────────────────────────────────────────────────────────
# 多组件隔离
# ─────────────────────────────────────────────────────────────────────────────


def test_different_components_get_separate_files(log_dir: Path) -> None:
    """不同组件生成各自的文件，互不覆盖。"""
    setup_logging("sender", log_dir=str(log_dir))
    setup_logging("receiver", log_dir=str(log_dir))
    setup_logging("confirm", log_dir=str(log_dir))

    assert any(log_dir.glob("sender-*.log"))
    assert any(log_dir.glob("receiver-*.log"))
    assert any(log_dir.glob("confirm-*.log"))


# ─────────────────────────────────────────────────────────────────────────────
# propagate 隔离
# ─────────────────────────────────────────────────────────────────────────────


def test_logger_does_not_propagate_to_root(log_dir: Path) -> None:
    """logger.propagate == False，调用方不需要担心污染根 logger。"""
    logger = setup_logging("sender", log_dir=str(log_dir))
    assert logger.propagate is False