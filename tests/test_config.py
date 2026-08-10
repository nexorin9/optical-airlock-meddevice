"""test_config.py

覆盖：
- 默认值来自 .env.example 模板
- .env 覆盖默认值
- 进程环境变量覆盖 .env
- 缺 .env / 缺 .env.example 都不报错（用硬编码默认兜底）
- 非法值抛 ValueError（类型错 / 范围越界 / 字符串为空）
- AIRLOCKConfig 不可变（frozen）
- dataclass equality
- 不显式依赖任何外部文件：每个测试用 tmp_path 构造独立 base_dir
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

# 保证 src/ 可 import（pytest 可用 PYTHONPATH=src 跑通）
_ROOT = Path(__file__).resolve().parent.parent
_SRC = _ROOT / "src"
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from airlock.config import (  # noqa: E402
    DEFAULT_BLOCK_BYTES,
    DEFAULT_CAMERA_ID,
    DEFAULT_LEDGER_DB,
    DEFAULT_LOG_DIR,
    DEFAULT_RECEIVER_SECRET,
    DEFAULT_TX_FPS,
    load_config,
)


# ─────────────────────────────────────────────────────────────────────────────
# 公共 fixture
# ─────────────────────────────────────────────────────────────────────────────


_REAL_EXAMPLE_PATH = _ROOT / ".env.example"


def _write_example(base: Path) -> None:
    """把真实 .env.example 内容（或最小模板）写入 base_dir/.env.example。"""
    if _REAL_EXAMPLE_PATH.exists():
        base.joinpath(".env.example").write_text(
            _REAL_EXAMPLE_PATH.read_text(encoding="utf-8"),
            encoding="utf-8",
        )
    else:
        # 兜底：写一份最小模板（不应触发，因为仓库里有真实 .env.example）
        base.joinpath(".env.example").write_text(
            "AIRLOCK_TX_FPS=24\n"
            "AIRLOCK_BLOCK_BYTES=1465\n"
            "AIRLOCK_CAMERA_ID=0\n"
            "AIRLOCK_LEDGER_DB=./data/airlock.db\n"
            "AIRLOCK_LOG_DIR=./logs\n"
            "AIRLOCK_RECEIVER_SECRET=change-me-in-deployment\n",
            encoding="utf-8",
        )


@pytest.fixture
def base_dir(tmp_path: Path) -> Path:
    """每个测试独立 tmp_path；附一份 .env.example 模板。"""
    _write_example(tmp_path)
    return tmp_path


# 进程环境变量清理器：避免其他测试注入的 AIRLOCK_* 污染
@pytest.fixture(autouse=True)
def _clean_airlock_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in list(os.environ.keys()):
        if k.startswith("AIRLOCK_"):
            monkeypatch.delenv(k, raising=False)


# ─────────────────────────────────────────────────────────────────────────────
# 默认值 / 模板加载
# ─────────────────────────────────────────────────────────────────────────────


def test_default_from_env_example(base_dir: Path) -> None:
    """缺 .env 时从 .env.example 读默认。"""
    cfg = load_config(base_dir=base_dir)
    assert cfg.tx_fps == 24
    assert cfg.block_bytes == 1465
    assert cfg.camera_id == 0
    assert cfg.ledger_db == "./data/airlock.db"
    assert cfg.log_dir == "./logs"
    assert cfg.receiver_secret == "change-me-in-deployment"


def test_missing_env_files_does_not_raise(tmp_path: Path) -> None:
    """缺 .env.example 也不报错，使用硬编码默认。"""
    cfg = load_config(base_dir=tmp_path)
    assert cfg.tx_fps == DEFAULT_TX_FPS
    assert cfg.block_bytes == DEFAULT_BLOCK_BYTES
    assert cfg.camera_id == DEFAULT_CAMERA_ID
    assert cfg.ledger_db == DEFAULT_LEDGER_DB
    assert cfg.log_dir == DEFAULT_LOG_DIR
    assert cfg.receiver_secret == DEFAULT_RECEIVER_SECRET


def test_env_example_only_no_env(base_dir: Path) -> None:
    """只有 .env.example，无 .env：从 .env.example 读。"""
    assert not (base_dir / ".env").exists()
    cfg = load_config(base_dir=base_dir)
    assert cfg.tx_fps == 24


# ─────────────────────────────────────────────────────────────────────────────
# .env 覆盖
# ─────────────────────────────────────────────────────────────────────────────


def test_env_file_overrides_defaults(base_dir: Path) -> None:
    """.env 覆盖 .env.example 默认值。"""
    (base_dir / ".env").write_text(
        "AIRLOCK_TX_FPS=12\n"
        "AIRLOCK_BLOCK_BYTES=2048\n"
        "AIRLOCK_CAMERA_ID=1\n"
        "AIRLOCK_LEDGER_DB=/tmp/airlock-test.db\n"
        "AIRLOCK_LOG_DIR=/tmp/airlock-logs\n"
        "AIRLOCK_RECEIVER_SECRET=override-secret\n",
        encoding="utf-8",
    )
    cfg = load_config(base_dir=base_dir)
    assert cfg.tx_fps == 12
    assert cfg.block_bytes == 2048
    assert cfg.camera_id == 1
    assert cfg.ledger_db == "/tmp/airlock-test.db"
    assert cfg.log_dir == "/tmp/airlock-logs"
    assert cfg.receiver_secret == "override-secret"


def test_env_file_partial_override(base_dir: Path) -> None:
    """.env 只覆盖部分字段，其余从 .env.example 读。"""
    (base_dir / ".env").write_text("AIRLOCK_TX_FPS=8\n", encoding="utf-8")
    cfg = load_config(base_dir=base_dir)
    assert cfg.tx_fps == 8
    assert cfg.block_bytes == 1465  # 来自 .env.example
    assert cfg.receiver_secret == "change-me-in-deployment"


# ─────────────────────────────────────────────────────────────────────────────
# 进程环境变量覆盖
# ─────────────────────────────────────────────────────────────────────────────


def test_env_var_overrides_env_file(
    base_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """进程环境变量优先级 > .env。"""
    (base_dir / ".env").write_text("AIRLOCK_TX_FPS=12\n", encoding="utf-8")
    monkeypatch.setenv("AIRLOCK_TX_FPS", "48")
    cfg = load_config(base_dir=base_dir)
    assert cfg.tx_fps == 48


def test_env_var_overrides_env_example(
    base_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """进程环境变量优先级 > .env.example（无 .env）。"""
    monkeypatch.setenv("AIRLOCK_TX_FPS", "36")
    cfg = load_config(base_dir=base_dir)
    assert cfg.tx_fps == 36


# ─────────────────────────────────────────────────────────────────────────────
# 非法值
# ─────────────────────────────────────────────────────────────────────────────


def test_invalid_tx_fps_raises(base_dir: Path) -> None:
    """非整数 tx_fps 抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_TX_FPS=abc\n", encoding="utf-8")
    with pytest.raises(ValueError, match="AIRLOCK_TX_FPS"):
        load_config(base_dir=base_dir)


def test_tx_fps_out_of_range_low(base_dir: Path) -> None:
    """tx_fps < MIN 抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_TX_FPS=0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="out of range"):
        load_config(base_dir=base_dir)


def test_tx_fps_out_of_range_high(base_dir: Path) -> None:
    """tx_fps > MAX 抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_TX_FPS=120\n", encoding="utf-8")
    with pytest.raises(ValueError, match="out of range"):
        load_config(base_dir=base_dir)


def test_block_bytes_out_of_range(base_dir: Path) -> None:
    """block_bytes 越界抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_BLOCK_BYTES=99999\n", encoding="utf-8")
    with pytest.raises(ValueError, match="out of range"):
        load_config(base_dir=base_dir)


def test_block_bytes_non_int_raises(base_dir: Path) -> None:
    """block_bytes 非整数抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_BLOCK_BYTES=foo\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must be int"):
        load_config(base_dir=base_dir)


def test_camera_id_negative_raises(base_dir: Path) -> None:
    """camera_id < 0 抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_CAMERA_ID=-1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="AIRLOCK_CAMERA_ID"):
        load_config(base_dir=base_dir)


def test_camera_id_non_int_raises(base_dir: Path) -> None:
    """camera_id 非整数抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_CAMERA_ID=camera\n", encoding="utf-8")
    with pytest.raises(ValueError, match="must be int"):
        load_config(base_dir=base_dir)


def test_empty_secret_raises(base_dir: Path) -> None:
    """空 receiver_secret 抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_RECEIVER_SECRET=\n", encoding="utf-8")
    with pytest.raises(ValueError, match="AIRLOCK_RECEIVER_SECRET"):
        load_config(base_dir=base_dir)


def test_empty_ledger_raises(base_dir: Path) -> None:
    """空 ledger_db 抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_LEDGER_DB=\n", encoding="utf-8")
    with pytest.raises(ValueError, match="AIRLOCK_LEDGER_DB"):
        load_config(base_dir=base_dir)


def test_empty_log_dir_raises(base_dir: Path) -> None:
    """空 log_dir 抛 ValueError。"""
    (base_dir / ".env").write_text("AIRLOCK_LOG_DIR=\n", encoding="utf-8")
    with pytest.raises(ValueError, match="AIRLOCK_LOG_DIR"):
        load_config(base_dir=base_dir)


def test_invalid_value_via_env_var_raises(
    base_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """进程环境变量的非法值也应被校验。"""
    monkeypatch.setenv("AIRLOCK_BLOCK_BYTES", "not-a-number")
    with pytest.raises(ValueError, match="must be int"):
        load_config(base_dir=base_dir)


# ─────────────────────────────────────────────────────────────────────────────
# 不可变 / equality
# ─────────────────────────────────────────────────────────────────────────────


def test_config_is_frozen(base_dir: Path) -> None:
    cfg = load_config(base_dir=base_dir)
    with pytest.raises((AttributeError, Exception)):
        cfg.tx_fps = 100  # type: ignore[misc]


def test_config_equality(base_dir: Path) -> None:
    cfg1 = load_config(base_dir=base_dir)
    cfg2 = load_config(base_dir=base_dir)
    assert cfg1 == cfg2


def test_config_hashable(base_dir: Path) -> None:
    """frozen dataclass 默认可 hash；可放入 set / 作为 dict key。"""
    cfg1 = load_config(base_dir=base_dir)
    cfg2 = load_config(base_dir=base_dir)
    assert {cfg1, cfg2} == {cfg1}


# ─────────────────────────────────────────────────────────────────────────────
# 显式路径覆盖
# ─────────────────────────────────────────────────────────────────────────────


def test_explicit_env_file_overrides_default_search(tmp_path: Path) -> None:
    """env_file 参数显式指定覆盖 base_dir/.env。"""
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    (other_dir / "custom.env").write_text("AIRLOCK_TX_FPS=7\n", encoding="utf-8")
    cfg = load_config(env_file=other_dir / "custom.env")
    assert cfg.tx_fps == 7


def test_explicit_example_file_overrides_default_search(tmp_path: Path) -> None:
    """example_file 参数显式指定覆盖 base_dir/.env.example。"""
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    (other_dir / "custom.example").write_text(
        "AIRLOCK_TX_FPS=33\n"
        "AIRLOCK_BLOCK_BYTES=512\n"
        "AIRLOCK_CAMERA_ID=2\n"
        "AIRLOCK_LEDGER_DB=/tmp/x.db\n"
        "AIRLOCK_LOG_DIR=/tmp/xlogs\n"
        "AIRLOCK_RECEIVER_SECRET=x-secret\n",
        encoding="utf-8",
    )
    cfg = load_config(example_file=other_dir / "custom.example")
    assert cfg.tx_fps == 33
    assert cfg.block_bytes == 512
    assert cfg.camera_id == 2
    assert cfg.ledger_db == "/tmp/x.db"
    assert cfg.receiver_secret == "x-secret"
