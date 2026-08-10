"""光码回流台统一配置加载。

所有模块通过 ``load_config()`` 读取配置，**禁止**在源码内硬编码密钥/路径。

加载优先级（后者覆盖前者）：

1. **硬编码默认**（``DEFAULT_*`` 常量）—— 仅在 ``.env.example`` 与 ``.env`` 都缺时兜底
2. **``.env.example``** —— 项目自带的开发/演示模板
3. **进程环境变量**（``AIRLOCK_*``）—— CI / 部署平台注入
4. **``.env``**（若存在）—— 本地覆盖，**不进** git（见 ``.gitignore``）

任何字段类型错 / 范围越界 / 字符串为空均抛 ``ValueError``；调用方应在启动时
捕获并提示操作员修正部署配置，**禁止** swallow。

本模块**只**做配置加载与校验；不读数据库 / 不创建目录 / 不写日志——这些副作用
留给调用方（``airlock.sender.cli`` / ``airlock.receiver.cli`` 等）。
"""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from dotenv import dotenv_values


# ─────────────────────────────────────────────────────────────────────────────
# 常量：硬编码兜底（缺 .env.example / .env 时使用）
# ─────────────────────────────────────────────────────────────────────────────

DEFAULT_TX_FPS = 24
DEFAULT_BLOCK_BYTES = 1465
DEFAULT_CAMERA_ID = 0
DEFAULT_LEDGER_DB = "./data/airlock.db"
DEFAULT_LOG_DIR = "./logs"
DEFAULT_RECEIVER_SECRET = "change-me-in-deployment"

# 范围约束
MIN_TX_FPS = 1
MAX_TX_FPS = 60
MIN_BLOCK_BYTES = 64
MAX_BLOCK_BYTES = 4096
MIN_CAMERA_ID = 0


# ─────────────────────────────────────────────────────────────────────────────
# 配置 dataclass（不可变）
# ─────────────────────────────────────────────────────────────────────────────


@dataclass(frozen=True)
class AIRLOCKConfig:
    """光码回流台配置（不可变）。

    字段：
        tx_fps: 发送端每秒 QR 帧数（1–60）
        block_bytes: 喷泉码块字节数（64–4096；与参考实现 blockLen 自适应）
        camera_id: OpenCV 摄像头 ID（≥ 0）
        ledger_db: SQLite ledger 文件路径
        log_dir: 日志输出目录
        receiver_secret: 接收端 HMAC 派生 secret（生产部署必须改）
    """

    tx_fps: int
    block_bytes: int
    camera_id: int
    ledger_db: str
    log_dir: str
    receiver_secret: str


# ─────────────────────────────────────────────────────────────────────────────
# 内部辅助
# ─────────────────────────────────────────────────────────────────────────────


def _load_env_file(path: Path) -> dict:
    """读 dotenv 格式的 key=value 文件，返回 ``dict[str, str]``。

    使用 ``python-dotenv`` 的 ``dotenv_values``：自动处理空行 / 注释 / 引号；
    缺文件返回空 dict。
    """
    if not path.exists():
        return {}
    return dict(dotenv_values(path) or {})


def _parse_int(name: str, raw: str) -> int:
    """把字符串解析为 int；失败抛 ``ValueError`` 并标注字段名。"""
    try:
        return int(raw)
    except (TypeError, ValueError) as e:
        raise ValueError(f"config {name!r} must be int, got {raw!r}") from e


def _require_nonempty(name: str, raw: Optional[str]) -> str:
    if raw is None or raw == "":
        raise ValueError(f"config {name!r} must not be empty")
    return raw


# ─────────────────────────────────────────────────────────────────────────────
# 公开 API
# ─────────────────────────────────────────────────────────────────────────────


def load_config(
    base_dir: Optional[Path] = None,
    env_file: Optional[Path] = None,
    example_file: Optional[Path] = None,
) -> AIRLOCKConfig:
    """加载 ``AIRLOCKConfig``。

    Args:
        base_dir: 配置根目录（``None`` 时使用调用方 cwd）；``.env`` 与 ``.env.example`` 的搜索起点
        env_file: 显式指定 ``.env`` 路径（覆盖 ``base_dir/.env``）
        example_file: 显式指定 ``.env.example`` 路径（覆盖 ``base_dir/.env.example``）

    Returns:
        不可变的 ``AIRLOCKConfig`` 实例。

    Raises:
        ValueError: 字段类型错 / 范围越界 / 字符串为空。
    """
    if base_dir is None:
        base_dir = Path.cwd()
    if env_file is None:
        env_file = base_dir / ".env"
    if example_file is None:
        example_file = base_dir / ".env.example"

    # 1) .env.example 模板（开发默认值）
    example_values = _load_env_file(example_file)

    # 2) .env（本地覆盖；不进 git）
    env_file_values = _load_env_file(env_file)

    # 3) 进程环境变量（仅 AIRLOCK_* 前缀）—— 部署/CI 注入，最高优先级
    env_overlay = {
        k: v for k, v in os.environ.items() if k.startswith("AIRLOCK_")
    }

    # merge：env_overlay > env_file > example_values > 硬编码默认
    merged: dict = {}
    merged.update(example_values)
    merged.update(env_file_values)
    merged.update(env_overlay)

    # 解析 + 校验
    tx_fps = _parse_int("AIRLOCK_TX_FPS", merged.get("AIRLOCK_TX_FPS", str(DEFAULT_TX_FPS)))
    if not (MIN_TX_FPS <= tx_fps <= MAX_TX_FPS):
        raise ValueError(
            f"config AIRLOCK_TX_FPS={tx_fps} out of range "
            f"[{MIN_TX_FPS}, {MAX_TX_FPS}]"
        )

    block_bytes = _parse_int(
        "AIRLOCK_BLOCK_BYTES", merged.get("AIRLOCK_BLOCK_BYTES", str(DEFAULT_BLOCK_BYTES))
    )
    if not (MIN_BLOCK_BYTES <= block_bytes <= MAX_BLOCK_BYTES):
        raise ValueError(
            f"config AIRLOCK_BLOCK_BYTES={block_bytes} out of range "
            f"[{MIN_BLOCK_BYTES}, {MAX_BLOCK_BYTES}]"
        )

    camera_id = _parse_int(
        "AIRLOCK_CAMERA_ID", merged.get("AIRLOCK_CAMERA_ID", str(DEFAULT_CAMERA_ID))
    )
    if camera_id < MIN_CAMERA_ID:
        raise ValueError(
            f"config AIRLOCK_CAMERA_ID={camera_id} < {MIN_CAMERA_ID}"
        )

    ledger_db = _require_nonempty(
        "AIRLOCK_LEDGER_DB", merged.get("AIRLOCK_LEDGER_DB", DEFAULT_LEDGER_DB)
    )
    log_dir = _require_nonempty(
        "AIRLOCK_LOG_DIR", merged.get("AIRLOCK_LOG_DIR", DEFAULT_LOG_DIR)
    )
    receiver_secret = _require_nonempty(
        "AIRLOCK_RECEIVER_SECRET",
        merged.get("AIRLOCK_RECEIVER_SECRET", DEFAULT_RECEIVER_SECRET),
    )

    return AIRLOCKConfig(
        tx_fps=tx_fps,
        block_bytes=block_bytes,
        camera_id=camera_id,
        ledger_db=ledger_db,
        log_dir=log_dir,
        receiver_secret=receiver_secret,
    )


__all__ = [
    "AIRLOCKConfig",
    "DEFAULT_BLOCK_BYTES",
    "DEFAULT_CAMERA_ID",
    "DEFAULT_LEDGER_DB",
    "DEFAULT_LOG_DIR",
    "DEFAULT_RECEIVER_SECRET",
    "DEFAULT_TX_FPS",
    "MAX_BLOCK_BYTES",
    "MAX_TX_FPS",
    "MIN_BLOCK_BYTES",
    "MIN_CAMERA_ID",
    "MIN_TX_FPS",
    "load_config",
]
