#!/usr/bin/env python3
"""合成 README 「输出样例」配套截图。

生成两类图：

1) sender QR 流帧：从 ``frames.jsonl`` 抽取 5 条帧，按 ``seq`` 顺序取对应
   QR PNG（左上角叠加 frame_no / seq / session_id / payload_fnv 文本带），
   落到 ``docs/screenshots/sender-frame-{idx}.png``。
2) receiver 完成截图：合成一张「脱敏」终端截图，标注
   ``hash verified ✓`` + ``records 落表条数`` + session_id +
   audit_export_path。落到 ``docs/screenshots/receiver-done.png``。

设计为可重复运行（脚本启动时清空输出目录）。

约束：

- 占位文本：device_id / operator_id / 批次号等使用 ``<EXAMPLE_*>`` 形式，
  不写真实姓名 / 身份证 / 住院号。
- 截图不嵌入源 repo 名（README / 文档也禁止出现）。
- 不调用真实摄像头 / GUI；纯本地合成。

运行：

    python scripts/capture_screenshots.py
    python scripts/capture_screenshots.py --frames-jsonl /tmp/airlock-demo/frames.jsonl \\
        --png-dir /tmp/airlock-demo/png --output-dir docs/screenshots
"""
from __future__ import annotations

import argparse
import json
import shutil
import sys
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FRAMES_JSONL = Path("/tmp/airlock-demo/frames.jsonl")
DEFAULT_PNG_DIR = Path("/tmp/airlock-demo/png")
DEFAULT_OUTPUT_DIR = REPO_ROOT / "docs" / "screenshots"
DEFAULT_SAMPLE = REPO_ROOT / "data" / "sample_monitor_24h.json"

# 截图宽度下限：低于此则做描边 + 加白边，确保 README 渲染不糊
TARGET_MIN_WIDTH = 480

# 顶部信息条高度（叠加在 QR PNG 上的小带）
OVERLAY_BAND_HEIGHT = 56

# receiver 截图尺寸（终端风格）
RECEIVER_W, RECEIVER_H = 720, 360

FONT_PATH_CANDIDATES = (
    "/System/Library/Fonts/Hiragino Sans GB.ttc",
    "/System/Library/Fonts/PingFang.ttc",
    "/System/Library/Fonts/STHeiti Light.ttc",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "C:/Windows/Fonts/msyh.ttc",
)


def pick_font(size: int) -> ImageFont.ImageFont:
    for cand in FONT_PATH_CANDIDATES:
        if Path(cand).exists():
            try:
                return ImageFont.truetype(cand, size=size)
            except OSError:
                continue
    return ImageFont.load_default()


# ---------------------------------------------------------------------------
# 数据加载
# ---------------------------------------------------------------------------


def load_frames(frames_jsonl: Path) -> list[dict]:
    """读取 frames.jsonl；空 / 不存在抛 FileNotFoundError。"""
    frames: list[dict] = []
    with frames_jsonl.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            frames.append(json.loads(line))
    return frames


# ---------------------------------------------------------------------------
# sender QR 帧截图合成
# ---------------------------------------------------------------------------


def annotate_qr_png(
    src_png: Path,
    out_png: Path,
    *,
    frame_no: int,
    seq: int,
    session_id: int,
    payload_fnv: int,
) -> None:
    """给一张 sender QR PNG 加边框 + 顶部信息带，输出到 out_png。"""
    img = Image.open(src_png).convert("RGB")
    w, h = img.size
    new_w = max(w, TARGET_MIN_WIDTH)
    new_h = h + OVERLAY_BAND_HEIGHT

    canvas = Image.new("RGB", (new_w, new_h), color=(245, 245, 248))
    canvas.paste(img, ((new_w - w) // 2, OVERLAY_BAND_HEIGHT))
    draw = ImageDraw.Draw(canvas)

    # 顶部信息带：浅灰背景 + 黑色等宽字体
    draw.rectangle(
        [(0, 0), (new_w, OVERLAY_BAND_HEIGHT)],
        fill=(232, 232, 240),
        outline=(180, 180, 188),
        width=1,
    )

    font_lg = pick_font(16)
    font_sm = pick_font(13)

    draw.text(
        (12, 6),
        f"frame_no={frame_no:02d}",
        fill=(40, 40, 50),
        font=font_lg,
    )
    draw.text(
        (12, 28),
        f"seq={seq}  session_id={session_id}",
        fill=(70, 70, 80),
        font=font_sm,
    )
    draw.text(
        (new_w - 230, 6),
        "payload_fnv",
        fill=(70, 70, 80),
        font=font_sm,
    )
    draw.text(
        (new_w - 230, 24),
        f"0x{payload_fnv:08x}",
        fill=(40, 40, 50),
        font=font_lg,
    )

    # 底部边框
    draw.rectangle(
        [(0, 0), (new_w - 1, new_h - 1)],
        outline=(160, 160, 168),
        width=1,
    )

    out_png.parent.mkdir(parents=True, exist_ok=True)
    canvas.save(out_png, format="PNG")


def render_sender_frames(
    *,
    frames: list[dict],
    png_dir: Path,
    output_dir: Path,
    count: int = 5,
) -> list[Path]:
    """渲染前 N 张 sender 截图，返回输出路径列表。"""
    png_dir = Path(png_dir)
    output_dir = Path(output_dir)
    if not png_dir.exists():
        raise FileNotFoundError(f"PNG 目录不存在：{png_dir}")
    if not frames:
        raise ValueError("frames.jsonl 为空，无法生成 sender 截图")

    # 取前 count 帧（按 frames.jsonl 顺序即 encoder 顺序）
    selected = frames[:count]
    out_paths: list[Path] = []
    for idx, frame in enumerate(selected):
        src = png_dir / f"frame-{idx:04d}.png"
        if not src.exists():
            print(
                f"WARN 缺 PNG：{src}（仅合成 {idx} 张而非 {count} 张）",
                file=sys.stderr,
            )
            break
        out = output_dir / f"sender-frame-{idx:02d}.png"
        annotate_qr_png(
            src,
            out,
            frame_no=idx,
            seq=frame["seq"],
            session_id=frame["session_id"],
            payload_fnv=frame["payload_fnv"],
        )
        out_paths.append(out)
    return out_paths


# ---------------------------------------------------------------------------
# receiver 完成截图合成（终端风格）
# ---------------------------------------------------------------------------


def render_receiver_done(
    out_png: Path,
    *,
    session_id: int,
    verified_count: int,
    draft_count: int,
    audit_export_path: str,
    device_id: str,
    operator_id: str,
) -> None:
    """合成一张「脱敏终端截图」，标注 receiver 完成状态。"""
    img = Image.new("RGB", (RECEIVER_W, RECEIVER_H), color=(24, 26, 32))
    draw = ImageDraw.Draw(img)

    # 顶部窗口栏
    draw.rectangle([(0, 0), (RECEIVER_W, 28)], fill=(40, 44, 52))
    draw.ellipse([(12, 10), (24, 22)], fill=(255, 95, 86))   # 红
    draw.ellipse([(32, 10), (44, 22)], fill=(255, 189, 46))  # 黄
    draw.ellipse([(52, 10), (64, 22)], fill=(39, 201, 63))   # 绿
    font_title = pick_font(13)
    draw.text(
        (RECEIVER_W // 2 - 80, 8),
        "airlock-recv · terminal",
        fill=(220, 220, 224),
        font=font_title,
    )

    font_body = pick_font(14)
    font_check = pick_font(16)

    lines: list[tuple[str, tuple[int, int, int]]] = [
        (f"[recv] session_id        = {session_id}", (200, 200, 208)),
        (f"[recv] device_id         = {device_id}", (200, 200, 208)),
        (f"[recv] operator_id       = {operator_id}", (200, 200, 208)),
        (f"[recv] frames received   = {verified_count + draft_count}", (200, 200, 208)),
        (f"[recv] payload hash      = verified ✓", (90, 220, 130)),
        (f"[recv] records inserted  = {verified_count}  (state=draft)", (200, 200, 208)),
        (f"[recv] chain verify      = append-only ✓", (90, 220, 130)),
        (f"[recv] pii strip         = exporter-side ✓", (90, 220, 130)),
        ("", (200, 200, 208)),
        (f"[recv] DONE  →  {audit_export_path}", (180, 200, 255)),
    ]

    y = 44
    for text, color in lines:
        draw.text((16, y), text, fill=color, font=font_body if "DONE" not in text else font_check)
        y += 22

    # 边框
    draw.rectangle(
        [(0, 0), (RECEIVER_W - 1, RECEIVER_H - 1)],
        outline=(96, 100, 110),
        width=1,
    )

    out_png.parent.mkdir(parents=True, exist_ok=True)
    img.save(out_png, format="PNG")


# ---------------------------------------------------------------------------
# 主流程
# ---------------------------------------------------------------------------


def reset_output_dir(output_dir: Path) -> None:
    if output_dir.exists():
        shutil.rmtree(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)


def ensure_demo_frames(
    *,
    frames_jsonl: Path,
    png_dir: Path,
    sample: Path,
) -> tuple[Path, Path]:
    """若 frames.jsonl / png_dir 不存在，则跑一次 demo.sh 风格的 sender 离线流程。

    返回 (frames_jsonl, png_dir)。两者均确保存在；frames.jsonl 非空。
    """
    if frames_jsonl.exists() and png_dir.exists() and png_dir.glob("frame-*.png"):
        return frames_jsonl, png_dir

    # 缺一则跑一次离线发送补齐（仿 demo.sh 第 1 段）
    print(
        f"[capture] 缺 frames / png，使用 sender CLI 离线补齐："
        f"sample={sample} → frames_jsonl={frames_jsonl} png_dir={png_dir}"
    )
    frames_jsonl.parent.mkdir(parents=True, exist_ok=True)
    png_dir.mkdir(parents=True, exist_ok=True)

    import subprocess

    repo_root = sample.resolve().parents[1]
    env = {
        "PYTHONPATH": str(repo_root / "src"),
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
    }
    cmd = [
        sys.executable,
        "-m",
        "airlock.sender.cli",
        "send",
        str(sample),
        "--no-gui",
        "--output",
        str(frames_jsonl),
        "--png-dir",
        str(png_dir),
        "--session-id",
        "4660",
        "--tx-fps",
        "24",
        "--block-bytes",
        "1465",
        "--display-px",
        "480",
        "--max-frames",
        "6",
    ]
    proc = subprocess.run(cmd, cwd=str(repo_root), env=env, check=False)
    if proc.returncode != 0:
        raise RuntimeError(
            f"sender CLI 离线补齐失败（exit={proc.returncode}）；"
            f"请先确认 venv 已安装依赖或先跑 bash scripts/demo.sh"
        )
    return frames_jsonl, png_dir


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument(
        "--frames-jsonl",
        type=Path,
        default=DEFAULT_FRAMES_JSONL,
        help=f"frames.jsonl 路径（默认 {DEFAULT_FRAMES_JSONL}）",
    )
    p.add_argument(
        "--png-dir",
        type=Path,
        default=DEFAULT_PNG_DIR,
        help=f"sender QR PNG 目录（默认 {DEFAULT_PNG_DIR}）",
    )
    p.add_argument(
        "--output-dir",
        type=Path,
        default=DEFAULT_OUTPUT_DIR,
        help=f"输出目录（默认 {DEFAULT_OUTPUT_DIR}）",
    )
    p.add_argument(
        "--sample",
        type=Path,
        default=DEFAULT_SAMPLE,
        help=f"补齐时使用的脱敏样例（默认 {DEFAULT_SAMPLE}）",
    )
    p.add_argument(
        "--sender-count",
        type=int,
        default=5,
        help="合成 sender 截图数（默认 5）",
    )
    p.add_argument(
        "--verified-count",
        type=int,
        default=3,
        help="receiver 截图标注 records 数（默认 3）",
    )
    p.add_argument(
        "--session-id",
        type=int,
        default=4660,
        help="receiver 截图标注 session_id（默认 4660）",
    )
    args = p.parse_args(argv)

    # 0) 幂等：清空输出目录
    reset_output_dir(args.output_dir)
    print(f"[capture] reset output dir → {args.output_dir}")

    # 1) 确保 frames + png 存在
    frames_jsonl, png_dir = ensure_demo_frames(
        frames_jsonl=args.frames_jsonl,
        png_dir=args.png_dir,
        sample=args.sample,
    )

    # 2) 读 frames
    frames = load_frames(frames_jsonl)
    print(f"[capture] loaded {len(frames)} frames from {frames_jsonl}")

    # 3) 渲染 sender 帧截图
    sender_paths = render_sender_frames(
        frames=frames,
        png_dir=png_dir,
        output_dir=args.output_dir,
        count=args.sender_count,
    )
    print(f"[capture] sender screenshots → {len(sender_paths)} files")
    for p in sender_paths:
        print(f"  · {p.relative_to(REPO_ROOT)}")

    # 4) 渲染 receiver 完成截图
    receiver_png = args.output_dir / "receiver-done.png"
    render_receiver_done(
        receiver_png,
        session_id=args.session_id,
        verified_count=args.verified_count,
        draft_count=len(frames),
        audit_export_path=f"/tmp/airlock-demo/audit-{args.session_id}.json",
        device_id="<EXAMPLE_DEVICE>",
        operator_id="<EXAMPLE_OP>",
    )
    print(f"[capture] receiver screenshot → {receiver_png.relative_to(REPO_ROOT)}")

    # 5) 终验：6 张 PNG（5 sender + 1 receiver）
    produced = sorted(args.output_dir.glob("*.png"))
    expected_n = max(len(sender_paths), args.sender_count) + 1
    if len(produced) < expected_n:
        print(
            f"FAIL 期望 ≥ {expected_n} 张 PNG，实际 {len(produced)} 张",
            file=sys.stderr,
        )
        return 1
    print(f"[capture] PASS 共 {len(produced)} 张 PNG 落到 {args.output_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())