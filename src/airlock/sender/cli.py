"""``airlock-send`` CLI —— 设备导出 → 喷泉码 QR 流。

源码参考：github_ref/decimen-optical-transfer/send/main.ts （lines 56–165）

本 CLI 把"光码单向发送"封装成可在终端调度的子命令：

- ``airlock-send send <file> [--tx-fps N] [--block-bytes N] [--strip-pii]
  [--session-id N] [--no-gui] [--output <frames.jsonl>]``
  离线 / 在线编码：先做 schema 校验，再走 LTEncoder + packFrame，把帧
  写到 ``--output`` JSONL 文件（默认 stdout；T17 渲染模式不写文件）。
- ``airlock-send stop``：发"上一轮 session 终止"信号给所有持有旧
  generation 的发送循环（通过全局 :class:`SenderScheduler` 单例；当前
  CLI 进程退出后失效，仅供同进程多循环使用）。
- ``airlock-send version``：打印 ``AIRLOCK_VERSION`` 常量。

未实现项：
- ``--no-gui`` 模式只生成 JSONL 帧列表，不渲染 QR；T17 ``pipeline`` 与
  ``renderer`` 负责 GUI 路径（tkinter Canvas → ``qrcode.make_image`` →
  Pillow → PhotoImage）。
- T30 ``--strip-pii`` 当前实现保留 PII 字段由 audit exporter 兜底剥离；
  本 CLI 把开关透传到 schema 解析器（未来 task 替换为 ``pii.strip_pii``
  调用）。

环境变量（``python-dotenv`` 自动加载 ``.env``，不存在则退回
``.env.example`` 的默认值）：

- ``AIRLOCK_TX_FPS``（默认 24）
- ``AIRLOCK_BLOCK_BYTES``（默认 1465）
- ``AIRLOCK_LOG_DIR``（默认 ``./logs``）

烟雾测试（无 GUI 路径）：

    cd optical-airlock-meddevice && python -m airlock.sender.cli \\
        data/sample_monitor_24h.json --no-gui | wc -l
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import click

from airlock.fountain.encoder import LTEncoder
from airlock.protocol import fnv1a, pack_frame, FrameHeader
from airlock.schema.base import validate_metadata_header
from airlock.schema.monitor import parse_monitor
from airlock.schema.infusion import parse_infusion
from airlock.schema.lab_analyzer import parse_lab_analyzer
from airlock.sender.scheduler import LOOKAHEAD, SenderScheduler, StaleGeneration

AIRLOCK_VERSION = "0.1.0"
DEFAULT_TX_FPS = 24
DEFAULT_BLOCK_BYTES = 1465
DEFAULT_LOG_DIR = "./logs"

# 单进程内所有 airlock-send CLI 共享的调度器实例；``stop`` 子命令通过
# bump_generation 让同进程所有旧发送循环失效。
_GLOBAL_SCHEDULER = SenderScheduler(lookahead=LOOKAHEAD)


# ---------------------------------------------------------------------------
# 配置加载
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SenderConfig:
    """从环境变量读出的发送端配置。

    与 ``.env.example`` 完全对齐；缺省值与开源参考 send/main.ts
    一致（24 fps / 1465 字节块 ≈ V27 QR）。
    """

    tx_fps: int
    block_bytes: int
    log_dir: str


def load_sender_config(env_path: Optional[Path] = None) -> SenderConfig:
    """读取 ``AIRLOCK_*`` 环境变量；缺省值与 ``.env.example`` 一致。

    用 python-dotenv 把 ``.env`` / ``.env.example`` 加载进 os.environ
    （不覆盖已显式设置的环境变量）。不抛错：缺字段时退回默认值。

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

    tx_fps = int(os.environ.get("AIRLOCK_TX_FPS", DEFAULT_TX_FPS))
    block_bytes = int(os.environ.get("AIRLOCK_BLOCK_BYTES", DEFAULT_BLOCK_BYTES))
    log_dir = os.environ.get("AIRLOCK_LOG_DIR", DEFAULT_LOG_DIR)
    if tx_fps <= 0:
        raise ValueError(f"AIRLOCK_TX_FPS 必须 > 0；got {tx_fps}")
    if block_bytes <= 0:
        raise ValueError(f"AIRLOCK_BLOCK_BYTES 必须 > 0；got {block_bytes}")
    return SenderConfig(tx_fps=tx_fps, block_bytes=block_bytes, log_dir=log_dir)


# ---------------------------------------------------------------------------
# schema 分派
# ---------------------------------------------------------------------------


_PARSERS = {
    "monitor": parse_monitor,
    "infusion": parse_infusion,
    "lab_analyzer": parse_lab_analyzer,
}


def _parse_by_device_class(file_bytes: bytes) -> dict:
    """按 ``device_class`` 分派到对应解析器。

    优先走 ``validate_metadata_header`` 拿 device_class，再走对应解析器；
    若 device_class 已在白名单但解析器尚未实现（首版 ventilator 留空），
    抛 :class:`ValueError` 由 CLI 捕获并打印。
    """
    header = validate_metadata_header(file_bytes)
    parser = _PARSERS.get(header.device_class)
    if parser is None:
        raise ValueError(
            f"device_class={header.device_class!r} 解析器尚未实现"
        )
    return parser(file_bytes)


# ---------------------------------------------------------------------------
# 帧生成
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FrameRecord:
    """一帧 QR 的可序列化记录（用于 JSONL 输出）。

    字段：
        seq: LT 编码的块序号（与协议头 seq 一致）
        session_id: 会话 ID
        k: 源块数
        block_len: 块字节长度
        total_len: payload 字节长度
        payload_fnv: payload FNV-1a
        frame_hex: 完整帧（20 字节头 + block）的 hex 字符串
        block_hex: 仅负载 block 的 hex 字符串（供 receiver 单测复用）
    """

    seq: int
    session_id: int
    k: int
    block_len: int
    total_len: int
    payload_fnv: int
    frame_hex: str
    block_hex: str

    def to_jsonl(self) -> str:
        return json.dumps(
            {
                "seq": self.seq,
                "session_id": self.session_id,
                "k": self.k,
                "block_len": self.block_len,
                "total_len": self.total_len,
                "payload_fnv": self.payload_fnv,
                "frame_hex": self.frame_hex,
                "block_hex": self.block_hex,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )


def _new_session_id() -> int:
    """生成 1..0xFFFF 的随机 sessionId；与 TS
    ``(Math.floor(Math.random()*0xffff)+1) & 0xffff`` 同分布。"""
    import secrets

    # secrets.randbelow(0xFFFF) 给出 0..0xFFFE；+1 保证 1..0xFFFF
    return (secrets.randbelow(0xFFFF) + 1) & 0xFFFF


def encode_file_to_frames(
    file_bytes: bytes,
    *,
    block_bytes: int,
    session_id: Optional[int] = None,
    start_seq: int = 0,
    max_frames: Optional[int] = None,
) -> list[FrameRecord]:
    """把 payload 编码为 ``FrameRecord`` 列表。

    不渲染 QR，只生成 ``LTEncoder.encode(seq) + packFrame`` 结果。
    T25 demo.sh / T17 pipeline 共用此函数。

    :param file_bytes: 已 schema 校验通过的原始字节流
    :param block_bytes: 每帧负载字节数（与 ``LTEncoder.block_len`` 一致）
    :param session_id: 显式指定；缺省随机 1..0xFFFF
    :param start_seq: seq 起始编号；默认 0
    :param max_frames: 最大帧数；None 表示无限（让 receiver peel 自截断）
    :returns: ``FrameRecord`` 列表；通常 ``len(frames) == K``（源块数）
    """
    if block_bytes <= 0:
        raise ValueError("block_bytes 必须 > 0")
    sid = session_id if session_id is not None else _new_session_id()
    if not (1 <= sid <= 0xFFFF):
        raise ValueError(f"session_id 必须在 1..0xFFFF；got {sid}")

    encoder = LTEncoder(file_bytes, block_len=block_bytes, session_id=sid)
    payload_fnv = fnv1a(file_bytes)

    frames: list[FrameRecord] = []
    end_seq = encoder.k * 3  # 与 TS ``for (let i = 0; i < K * 3; i++)`` 同量级
    if max_frames is not None:
        end_seq = min(end_seq, start_seq + max_frames)
    for seq in range(start_seq, end_seq):
        block = encoder.encode(seq)
        header = FrameHeader(
            sessionId=sid,
            seq=seq,
            k=encoder.k,
            blockLen=block_bytes,
            totalLen=len(file_bytes),
            payloadFnv=payload_fnv,
        )
        frame_bytes = pack_frame(header, block)
        frames.append(
            FrameRecord(
                seq=seq,
                session_id=sid,
                k=encoder.k,
                block_len=block_bytes,
                total_len=len(file_bytes),
                payload_fnv=payload_fnv,
                frame_hex=frame_bytes.hex(),
                block_hex=block.hex(),
            )
        )
    return frames


# ---------------------------------------------------------------------------
# CLI 入口
# ---------------------------------------------------------------------------


def send_file(
    file_path: str,
    *,
    tx_fps: int,
    block_bytes: int,
    strip_pii: bool,
    session_id: Optional[int],
    no_gui: bool,
    output: Optional[str],
    png_dir: Optional[str] = None,
    ecc: str = "L",
    display_px: int = 900,
    max_frames: Optional[int] = None,
) -> int:
    """``airlock-send send`` 主逻辑（供 click 子命令与测试复用）。

    薄封装：真正的流程在 :func:`airlock.sender.pipeline.run_sender`
    （schema 校验 → 喷泉编码 → 打包 → JSONL / PNG / 全屏 QR）。本函数只
    负责把 :class:`~airlock.sender.pipeline.SenderError` 翻译成退出码与
    中文提示。

    :returns: 退出码（0=成功 / 2=文件不可读 / 3=schema 不合格 /
        4=无帧产出 / 5=GUI 不可用）
    """
    # 延迟导入：pipeline 在模块级 import 本模块的 encode_file_to_frames。
    from airlock.sender import pipeline as _pipeline

    try:
        result = _pipeline.run_sender(
            file_path,
            tx_fps=tx_fps,
            block_bytes=block_bytes,
            strip_pii=strip_pii,
            session_id=session_id,
            gui=not no_gui,
            # --no-gui 且没给 --output 时由本函数把帧打到 stdout
            output=output if no_gui else None,
            png_dir=png_dir if no_gui else None,
            max_frames=max_frames,
            ecc=ecc,
            display_px=display_px,
            echo=lambda msg: click.echo(f"✓ {msg}", err=True),
        )
    except _pipeline.SenderError as exc:
        click.echo(f"✗ {exc}", err=True)
        return exc.exit_code
    except ValueError as exc:  # 帧率 / 参数自检
        click.echo(f"✗ 参数不合法：{exc}", err=True)
        return 2

    click.echo(
        f"✓ schema 校验通过：device_class={result.device_class} "
        f"record_count={result.record_count}",
        err=True,
    )

    if not no_gui:
        if result.specs_line:
            click.echo(f"✓ {result.specs_line}", err=True)
        click.echo(f"✓ 发送结束：{result.summary()}", err=True)
        return 0

    if output is None and png_dir is None:
        # 无落盘目标 → 帧列表打到 stdout（供管道消费）
        for fr in result.frames:
            click.echo(fr.to_jsonl())
    return 0


# ---------- click 子命令 ----------


# Subcommands: send / stop / version —— 仅供 ``airlock-send <subcmd>`` 形态
# 走 click 解析。直调形态（``python -m airlock.sender.cli <file>``）走
# :func:`main` 自定义入口。

_SUBCOMMANDS = frozenset({"send", "stop", "version", "--help", "-h"})


def main(argv: Optional[list[str]] = None) -> int:
    """``airlock-send`` 自定义入口。

    - ``airlock-send send <file> [--opts ...]`` 走 :func:`cmd_send`
    - ``airlock-send stop`` / ``airlock-send version`` 走各自子命令
    - ``airlock-send <file> [--opts ...]`` 直调形态：第一个位置参数是
      FILE（必须是文件系统路径或以 ``/`` / ``.`` / ``~`` 开头的串），
      其余按 send 子命令选项解析
    - 无参数：打印帮助
    """
    if argv is None:
        argv = sys.argv[1:]
    if not argv or argv[0] in ("--help", "-h"):
        click.echo(_HELP_TEXT)
        return 0
    if argv[0] in _SUBCOMMANDS:
        # click 子命令形态：把 argv 透传给 click 主入口
        sys.argv = [sys.argv[0], *argv]
        try:
            click_main(obj={}, standalone_mode=False)
        except click.exceptions.Exit as exc:
            return int(getattr(exc, "exit_code", 0) or 0)
        return 0
    # 直调形态：第一个位置参数是 FILE
    if _looks_like_file(argv[0]):
        return _dispatch_direct(argv)
    click.echo(_HELP_TEXT)
    return 0


def _looks_like_file(token: str) -> bool:
    """判断 token 是否像文件路径（绝对路径 / 相对路径 / 含路径分隔符）。

    click 子命令名是裸标识符（字母/数字/下划线/连字符），不含
    ``/`` / ``.`` / ``~``。文件路径必含其中至少一个。
    """
    return any(c in token for c in ("/", "\\", ".")) or token.startswith("~")


def _dispatch_direct(argv: list[str]) -> int:
    """直调形态 ``python -m airlock.sender.cli <file> [--opts ...]`` 派发。"""
    file = argv[0]
    extra = argv[1:]
    opts = _parse_send_options(extra)
    cfg = load_sender_config()
    tx_fps = opts["tx_fps"] if opts["tx_fps"] is not None else cfg.tx_fps
    block_bytes = (
        opts["block_bytes"] if opts["block_bytes"] is not None else cfg.block_bytes
    )
    rc = send_file(
        file,
        tx_fps=tx_fps,
        block_bytes=block_bytes,
        strip_pii=opts["strip_pii"],
        session_id=opts["session_id"],
        no_gui=opts["no_gui"],
        output=opts["output"],
        png_dir=opts["png_dir"],
        ecc=opts["ecc"] or "L",
        display_px=opts["display_px"] or 900,
        max_frames=opts["max_frames"],
    )
    return rc


_HELP_TEXT = """\
Usage: airlock-send [COMMAND] [ARGS]...

Commands:
  send <file> [--no-gui | --gui] [--tx-fps N] [--block-bytes N]
              [--session-id N] [--strip-pii] [--output <frames.jsonl>]
              [--png-dir <dir>] [--ecc L|M|Q|H] [--display-px N]
              [--max-frames N]
    把设备导出 FILE 编码为喷泉码 QR 流
    --no-gui（默认）输出 JSONL 帧列表；--gui 全屏播放 QR 动画

  stop    触发 generation counter 自增，让同进程旧发送循环失效
  version 打印 AIRLOCK 版本号

Direct form:
  airlock-send <file> [--no-gui] [...]    等同于 ``airlock-send send <file>``
"""


def _parse_send_options(argv: list[str]) -> dict:
    """直调形态下手动解析 ``--key value`` 选项；返回 dict 字段与
    :func:`send_file` 参数对齐。未识别的 key 抛 SystemExit(2)。
    """
    allowed_with_value = {
        "--tx-fps": "tx_fps",
        "--block-bytes": "block_bytes",
        "--session-id": "session_id",
        "--output": "output",
        "-o": "output",
        "--png-dir": "png_dir",
        "--ecc": "ecc",
        "--display-px": "display_px",
        "--max-frames": "max_frames",
    }
    flags = {"--strip-pii", "--no-strip-pii", "--no-gui", "--gui"}
    parsed = {
        "tx_fps": None,
        "block_bytes": None,
        "strip_pii": False,
        "session_id": None,
        "no_gui": True,
        "output": None,
        "png_dir": None,
        "ecc": None,
        "display_px": None,
        "max_frames": None,
    }
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in flags:
            if a == "--strip-pii":
                parsed["strip_pii"] = True
            elif a == "--no-gui":
                parsed["no_gui"] = True
            elif a == "--gui":
                parsed["no_gui"] = False
            elif a == "--no-strip-pii":
                parsed["strip_pii"] = False
            i += 1
            continue
        if a in allowed_with_value:
            key = allowed_with_value[a]
            if i + 1 >= len(argv):
                click.echo(f"✗ 选项 {a} 需要一个值", err=True)
                raise SystemExit(2)
            raw = argv[i + 1]
            try:
                if key in (
                    "tx_fps",
                    "block_bytes",
                    "session_id",
                    "display_px",
                    "max_frames",
                ):
                    parsed[key] = int(raw)
                else:
                    parsed[key] = raw
            except ValueError:
                click.echo(f"✗ 选项 {a} 值非法：{raw}", err=True)
                raise SystemExit(2)
            i += 2
            continue
        click.echo(f"✗ 未知选项：{a}", err=True)
        raise SystemExit(2)
    return parsed


# ---------------------------------------------------------------------------
# click 子命令（仅供 ``airlock-send <subcmd>`` 形态）
# ---------------------------------------------------------------------------


@click.group()
def click_main() -> None:
    """``airlock-send`` —— 设备导出 → 喷泉码 QR 流 发送端 CLI。"""


@click_main.command("send", context_settings={"ignore_unknown_options": True})
@click.argument("file", metavar="FILE")
@click.option(
    "--tx-fps",
    type=int,
    default=None,
    help="发送帧率（默认从 .env 读 AIRLOCK_TX_FPS=24）",
)
@click.option(
    "--block-bytes",
    type=int,
    default=None,
    help="每帧负载字节数（默认从 .env 读 AIRLOCK_BLOCK_BYTES=1465）",
)
@click.option(
    "--strip-pii/--no-strip-pii",
    default=False,
    help="发送端剥离 PII 字段（占位；T30 实装）",
)
@click.option(
    "--session-id",
    type=int,
    default=None,
    help="显式指定 sessionId（1..0xFFFF）；默认随机生成",
)
@click.option(
    "--no-gui/--gui",
    default=True,
    help="离线模式只生成 JSONL 帧列表，不渲染 QR（默认 --no-gui）",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(),
    default=None,
    help="帧列表输出文件（默认 stdout）",
)
@click.option(
    "--png-dir",
    type=click.Path(),
    default=None,
    help="把每帧渲染成 QR PNG 序列写入该目录（供合成摄像头 / 截图使用）",
)
@click.option(
    "--ecc",
    type=click.Choice(["L", "M", "Q", "H"], case_sensitive=False),
    default="L",
    help="QR 纠错等级（默认 L：喷泉码层已处理擦除）",
)
@click.option(
    "--display-px",
    type=int,
    default=900,
    help="GUI / PNG 画面边长像素（默认 900）",
)
@click.option(
    "--max-frames",
    type=int,
    default=None,
    help="最多产出 / 渲染多少帧（默认离线 K×3、GUI 无限）",
)
def cmd_send(
    file: str,
    tx_fps: Optional[int],
    block_bytes: Optional[int],
    strip_pii: bool,
    session_id: Optional[int],
    no_gui: bool,
    output: Optional[str],
    png_dir: Optional[str],
    ecc: str,
    display_px: int,
    max_frames: Optional[int],
) -> None:
    """把设备导出 FILE 编码为喷泉码 QR 流。

    默认 --no-gui 模式输出 JSONL 到 stdout / --output；
    --gui 模式在桌面上全屏播放 QR 流（需要 tkinter）。
    """
    cfg = load_sender_config()
    eff_fps = tx_fps if tx_fps is not None else cfg.tx_fps
    eff_block = block_bytes if block_bytes is not None else cfg.block_bytes
    rc = send_file(
        file,
        tx_fps=eff_fps,
        block_bytes=eff_block,
        strip_pii=strip_pii,
        session_id=session_id,
        no_gui=no_gui,
        output=output,
        png_dir=png_dir,
        ecc=ecc.upper(),
        display_px=display_px,
        max_frames=max_frames,
    )
    if rc != 0:
        sys.exit(rc)


@click_main.command("stop")
def cmd_stop() -> None:
    """触发 generation counter 自增，让同进程旧发送循环失效。"""
    new_gen = _GLOBAL_SCHEDULER.bump_generation()
    click.echo(f"✓ sender generation bumped → {new_gen}")


@click_main.command("version")
def cmd_version() -> None:
    """打印 AIRLOCK 版本号。"""
    click.echo(AIRLOCK_VERSION)


# ---------------------------------------------------------------------------
# 脚本入口
# ---------------------------------------------------------------------------


if __name__ == "__main__":
    sys.exit(main())