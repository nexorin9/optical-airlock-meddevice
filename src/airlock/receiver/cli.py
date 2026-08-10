"""``airlock-recv`` CLI —— 摄像头 QR 流采集 + capture generation 控制。

源码参考：github_ref/decimen-optical-transfer/receive/main.ts （lines 1–80）

本 CLI 把"光码单向接收"封装成可在终端调度的子命令：

- ``airlock-recv recv [--camera-id N] [--no-camera]
                       [--camera-fake-frames <dir>]
                       [--ledger-db <path>] [--max-frames N]
                       [--frames-out <dir>]``
  采集摄像头帧：默认 ``--camera-id 0`` 走真实 cv2 摄像头；
  ``--no-camera`` 强制走伪摄像头；伪摄像头必填 ``--camera-fake-frames``
  目录（按字典序遍历 ``*.png``）。每帧打印 ``[gen=N] idx=M bytes=K``；
  退出时打印汇总。当前 task 仅交付采集循环，T19 ``pipeline`` 接入
  pyzbar → parseFrame → LTDecoder → ledger.insert_record。
- ``airlock-recv version``：打印 ``AIRLOCK_VERSION``。

未实现项：
- T19 ``pipeline``：camera → qr_decode → peel → ledger；当前 CLI 把每
  帧原始 PNG 字节写到 stdout / ``--frames-out`` 便于人工 / T19 测试
  复用
- T21 ``config.py`` 统一 dotenv 加载：当前 CLI 仍走自带的
  :func:`load_receiver_config`

环境变量（``python-dotenv`` 自动加载 ``.env``，不存在则退回
``.env.example``）：

- ``AIRLOCK_CAMERA_ID``（默认 0）
- ``AIRLOCK_LEDGER_DB``（默认 ``./data/airlock.db``）

烟雾测试（伪摄像头路径）：

    cd optical-airlock-meddevice && python -m airlock.receiver.cli recv \\
        --no-camera --camera-fake-frames tests/fixtures/sender_pngs \\
        --max-frames 5
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Union

import click

from airlock.receiver.camera import Camera, FakeCamera

AIRLOCK_VERSION = "0.1.0"
DEFAULT_CAMERA_ID = 0
DEFAULT_LEDGER_DB = "./data/airlock.db"
DEFAULT_FPS = 24


@dataclass(frozen=True)
class ReceiverConfig:
    """从环境变量读出的接收端配置（与 ``.env.example`` 对齐）。"""

    camera_id: int
    ledger_db: str


def load_receiver_config(env_path: Optional[Path] = None) -> ReceiverConfig:
    """读取 ``AIRLOCK_*`` 环境变量；缺省值与 ``.env.example`` 一致。

    用 python-dotenv 把 ``.env`` / ``.env.example`` 加载进 os.environ
    （不覆盖已显式设置的环境变量）。缺字段时退回默认值。

    :param env_path: 可选显式 .env 路径；默认查找 CWD 的 ``.env``，
        未找到则尝试 ``.env.example``。
    """
    try:
        from dotenv import load_dotenv
    except ImportError as exc:  # pragma: no cover - python-dotenv 必装
        raise RuntimeError(
            "缺少 python-dotenv 依赖；请安装 requirements.txt"
        ) from exc

    cwd = Path.cwd()
    for candidate in (
        env_path,
        cwd / ".env",
        cwd / ".env.example",
    ):
        if candidate is not None and candidate.exists():
            load_dotenv(candidate, override=False)

    camera_id = int(os.environ.get("AIRLOCK_CAMERA_ID", DEFAULT_CAMERA_ID))
    ledger_db = os.environ.get("AIRLOCK_LEDGER_DB", DEFAULT_LEDGER_DB)
    if camera_id < 0:
        raise ValueError(f"AIRLOCK_CAMERA_ID 必须 ≥ 0；got {camera_id}")
    return ReceiverConfig(camera_id=camera_id, ledger_db=ledger_db)


# ---------------------------------------------------------------------------
# 摄像头选择
# ---------------------------------------------------------------------------


def open_camera(
    *,
    no_camera: bool,
    camera_id: int,
    fake_frames: Optional[Union[str, Path]],
) -> Union[Camera, FakeCamera]:
    """根据 CLI 选项选择 :class:`Camera` 或 :class:`FakeCamera`。

    规则：

    - ``--no-camera`` 必须配合 ``--camera-fake-frames <dir>``；
      缺一抛 :class:`click.UsageError`
    - 不给 ``--no-camera`` 时走真 :class:`Camera`；硬件不可用仍返回对象
      （``cam.available == False``），CLI 主循环按帧打印 None 并友好退出
    """
    if no_camera or fake_frames is not None:
        if fake_frames is None:
            raise click.UsageError(
                "--no-camera 必须配合 --camera-fake-frames <dir> 使用"
            )
        return FakeCamera(Path(fake_frames))
    return Camera(camera_id=camera_id)


# ---------------------------------------------------------------------------
# 主循环
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ReceiverSummary:
    """``airlock-recv recv`` 退出汇总。"""

    generation: int
    captured: int
    stale_skipped: int
    settings: dict
    frames_out: Optional[str] = None

    def to_line(self) -> str:
        """单行可打印（便于 CLI / log 复用）。"""
        parts = [
            f"gen={self.generation}",
            f"captured={self.captured}",
            f"stale_skipped={self.stale_skipped}",
            f"settings={json.dumps(self.settings, ensure_ascii=False, sort_keys=True)}",
        ]
        if self.frames_out is not None:
            parts.append(f"frames_out={self.frames_out}")
        return " ".join(parts)


def recv_main(
    cam: Union[Camera, FakeCamera],
    *,
    max_frames: Optional[int] = None,
    frames_out: Optional[Union[str, Path]] = None,
    echo=None,
) -> ReceiverSummary:
    """``airlock-recv recv`` 主循环（供 click 与测试复用）。

    行为：

    - ``bump_generation()`` 启动新一轮接收
    - 循环读帧：``Frame.bytes`` 写入 ``--frames-out/<NNNN>.png``（若有）
      或丢弃；每帧按 ``cam.is_current(frame.generation)`` 校验捕获是否
      仍属当前 generation（stale → 计入 ``stale_skipped``）
    - ``max_frames`` 达上限 / ``read_frame`` 返回 None / ``cam.stopped``
      退出
    - 退出前 ``cam.stop()`` 释放 cv2 / 标记伪摄像头终止

    :returns: :class:`ReceiverSummary`；CLI 据此打印汇总并返回退出码 0
    """
    if echo is None:
        echo = click.echo

    gen = cam.bump_generation()
    settings = cam.get_settings()
    echo(f"✓ 接收端 generation={gen} settings={settings}", err=True)

    out_dir: Optional[Path] = None
    if frames_out is not None:
        out_dir = Path(frames_out)
        out_dir.mkdir(parents=True, exist_ok=True)

    captured = 0
    stale_skipped = 0
    while True:
        if max_frames is not None and captured >= max_frames:
            break
        result = cam.read_frame()
        if result is None:
            break
        png_bytes, frame_gen, frame_idx = result.bytes, result.generation, result.index
        if not cam.is_current(frame_gen):
            stale_skipped += 1
            continue
        captured += 1
        if out_dir is not None:
            fname = f"frame-{captured:04d}.png"
            (out_dir / fname).write_bytes(png_bytes)
        echo(
            f"[gen={frame_gen}] idx={frame_idx} bytes={len(png_bytes)} "
            f"captured={captured}"
        )

    cam.stop()
    summary = ReceiverSummary(
        generation=gen,
        captured=captured,
        stale_skipped=stale_skipped,
        settings=settings,
        frames_out=str(out_dir) if out_dir is not None else None,
    )
    echo(f"✓ 采集结束：{summary.to_line()}", err=True)
    return summary


# ---------------------------------------------------------------------------
# click 子命令
# ---------------------------------------------------------------------------


@click.group()
def click_main() -> None:
    """``airlock-recv`` —— 光码 QR 流 接收端 CLI。"""


@click_main.command("recv")
@click.option(
    "--camera-id",
    type=int,
    default=None,
    help="OpenCV 摄像头 ID（默认从 .env 读 AIRLOCK_CAMERA_ID=0）",
)
@click.option(
    "--no-camera",
    is_flag=True,
    default=False,
    help="不打开真实摄像头；必须配合 --camera-fake-frames <dir>",
)
@click.option(
    "--camera-fake-frames",
    "camera_fake_frames",
    type=click.Path(exists=True, file_okay=False, dir_okay=True),
    default=None,
    help="合成摄像头的 PNG 目录（按字典序遍历 *.png）",
)
@click.option(
    "--ledger-db",
    type=click.Path(),
    default=None,
    help="Ledger DB 路径（默认从 .env 读 AIRLOCK_LEDGER_DB）",
)
@click.option(
    "--max-frames",
    type=int,
    default=None,
    help="最多采集多少帧后退出（默认无限，伪摄像头耗尽自动退）",
)
@click.option(
    "--frames-out",
    type=click.Path(),
    default=None,
    help="把每帧 PNG 字节流落盘到该目录（按 frame-NNNN.png 序号）",
)
def cmd_recv(
    camera_id: Optional[int],
    no_camera: bool,
    camera_fake_frames: Optional[str],
    ledger_db: Optional[str],
    max_frames: Optional[int],
    frames_out: Optional[str],
) -> None:
    """采集摄像头 QR 流（当前仅采集，不 peel；T19 接入 peel + ledger）。"""
    cfg = load_receiver_config()
    eff_camera_id = camera_id if camera_id is not None else cfg.camera_id
    # ledger_db 在 T19 pipeline 才会真用；当前 CLI 仅 echo 给运维看
    eff_ledger_db = ledger_db if ledger_db is not None else cfg.ledger_db
    click.echo(f"✓ ledger_db={eff_ledger_db}", err=True)

    cam = open_camera(
        no_camera=no_camera,
        camera_id=eff_camera_id,
        fake_frames=camera_fake_frames,
    )
    if isinstance(cam, Camera) and not cam.available:
        click.echo(
            "✗ 摄像头不可用（camera_id={}）；请检查硬件 / "
            "用 --no-camera --camera-fake-frames 走伪摄像头".format(eff_camera_id),
            err=True,
        )
        cam.stop()
        sys.exit(2)

    recv_main(
        cam,
        max_frames=max_frames,
        frames_out=frames_out,
    )


@click_main.command("version")
def cmd_version() -> None:
    """打印 AIRLOCK 版本号。"""
    click.echo(AIRLOCK_VERSION)


# ---------------------------------------------------------------------------
# 脚本入口
# ---------------------------------------------------------------------------


def main(argv: Optional[list[str]] = None) -> int:
    """``airlock-recv`` 自定义入口（直调 + 子命令均走 click_main）。"""
    if argv is None:
        argv = sys.argv[1:]
    sys.argv = [sys.argv[0], *argv]
    try:
        click_main(obj={}, standalone_mode=False)
    except click.exceptions.Exit as exc:
        return int(getattr(exc, "exit_code", 0) or 0)
    return 0


if __name__ == "__main__":
    sys.exit(main())