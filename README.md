# 光码回流台

> 把医疗设备的导出文件，用屏幕 QR 流搬进隔离网内的脱网笔记本：上传一份 JSON → 在屏幕前坐等 → 内网本子自动接收并写入草稿台账 → 操作员逐条确认 → 一键导出审计包。

光码回流台是一套脱网物理单向传输方案：发送端把监护仪、输注泵、检验分析仪等设备导出文件经校验后编成屏幕上的二维码流，接收端用摄像头对准屏幕即可解码还原，全程不连医院主网。设备原始数据进入内网后先落入草稿态台账，由操作员人工逐条确认后才进入已生效台账，所有动作写入 append-only 审计链，可一键导出 JSON 审计包。

## 适用场景 / 目标岗位

| 岗位 | 触发时刻 | 本工具给出 |
|------|----------|------------|
| 设备科工程师 | 需要把外网/隔离设备的导出文件搬运到内网办公网时 | 屏幕 QR 流发送 + 自动编解码；不需 U 盘、不需跨网 |
| 设备数据操作员 | 收到内网本子上的草稿态记录时 | 逐条 y/n/r 交互式确认；每条动作落入审计链 |
| 信息科 / 审计员 | 需要复核一次光闸会话是否合规时 | 一键 JSON 审计包，含 schema 校验、签名、时间戳 |
| 医务科 / 质控 | 需要按设备类型回灌某次会话的结构化数据时 | SQLite 台账按设备类别分页；含原始导出哈希 |

## 能力要点

- **脱网物理单向传输**：发送端屏幕 QR 流 → 接收端摄像头，全程不依赖网络连接，物理可达 = 访问控制。
- **喷泉码抗丢帧**：QR 错帧、摄像头抖动丢帧率 30% 仍能完整还原原始导出。
- **草稿态台账**：设备数据先入 `records.state='draft'`，人工确认后才晋升 `confirmed`，禁止跳过。
- **append-only 审计链**：每次 confirm / reject / rollback 都写入不可改写的审计行；篡改后导出抛 ChainBrokenError。
- **设备 schema 自动分派**：根据导出头部 `device_class` 自动分派 monitor / infusion / lab_analyzer 解析器。
- **PII 二次过滤**：发送端 `--strip-pii` 与审计导出阶段都对姓名 / 身份证 / 住院号做白名单剥离。

## 快速开始

```bash
# 1. 安装依赖（要求 Python 3.10+）
pip install -r requirements.txt

# 2. 复制配置
cp .env.example .env

# 3. （可选）离线体验：直接生成帧列表不渲染 QR
python -m airlock.sender.cli data/sample_monitor_24h.json --no-gui --output frames.jsonl

# 4. 启动接收端（无摄像头 / 无 GUI 环境用 --no-camera 重放帧列表）
python -m airlock.receiver.cli --no-camera --frames-dir ./frames.jsonl --ledger ./data/airlock.db

# 5. 操作员交互式确认
python -m airlock.confirm.workflow <session_id>

# 6. 一键审计导出
python -m airlock.audit.exporter <session_id> > /tmp/audit.json
```

完整端到端可重复演示见 `scripts/demo.sh`。

## 命令 / API / 配置说明

四条子命令，CLI 形态：

| 子命令 | 作用 | 关键参数 |
|--------|------|----------|
| `python -m airlock.sender.cli <file>` | 编码并发送（屏幕 QR 或离线帧列表） | `--tx-fps` `--block-bytes` `--strip-pii` `--no-gui` `--output` `--png-dir` `--ecc` `--display-px` `--max-frames` |
| `python -m airlock.receiver.cli recv` | 摄像头采集 → 解码 → 落草稿态 | `--camera-id` `--no-camera` `--camera-fake-frames` `--ledger-db` `--max-frames` `--frames-out` |
| `python -m airlock.confirm.workflow <session_id>` | 交互式逐条 y/n/r 确认 | 仅交互式 stdin |
| `python -m airlock.audit.exporter <session_id>` | 导出 JSON 审计包到 stdout | `--ledger` |

**发送端选项**

- `--tx-fps N`：QR 帧率（默认 `AIRLOCK_TX_FPS=24`）。
- `--block-bytes N`：每帧 payload 字节数（默认 `AIRLOCK_BLOCK_BYTES=1465`，对应 QR V27）。
- `--strip-pii`：发送端剥离患者姓名 / 身份证 / 住院号等白名单字段；审计导出阶段再二次过滤兜底。
- `--session-id N`：显式指定 sessionId（1..0xFFFF）；默认随机生成。
- `--no-gui`（默认） / `--gui`：离线模式仅生成 JSONL 帧列表；GUI 模式 tkinter 全屏播放 QR。
- `--output <frames.jsonl>` / `--png-dir <dir>`：帧落盘位置。
- `--ecc L|M|Q|H`：QR 纠错等级，默认 L（喷泉码层已处理擦除）。
- `--display-px N`：GUI / PNG 画面边长像素，默认 900。

**接收端选项**

- `--camera-id N`：OpenCV 摄像头设备号（默认 `AIRLOCK_CAMERA_ID=0`）。
- `--no-camera`：强制走合成摄像头；必须配合 `--camera-fake-frames <dir>`。
- `--camera-fake-frames <dir>`：合成摄像头 PNG 目录（按字典序遍历）。
- `--ledger-db <path>`：SQLite 台账路径（默认 `AIRLOCK_LEDGER_DB=./data/airlock.db`）。
- `--max-frames N`：最多采集多少帧后退出。
- `--frames-out <dir>`：把每帧 PNG 字节流落盘到该目录（按 `frame-NNNN.png` 序号）。

**confirm / audit-export**

- `airlock confirm <session_id>`：从 stdin 逐条读取 `y`（confirm）/ `n`（reject）/ `r`（rollback）；非法状态转换抛 `IllegalTransition`，由 CLI 捕获并提示人工复核。
- `airlock audit-export <session_id>`：stdout 输出 JSON 审计包；顶层字段集合冻结（`session_id` / `device_id` / `device_class` / `export_ts` / `operator_id` / `schema_ok` / `payload_fnv` / `verified_count` / `audit_rows`），不出现 PII；任何 audit 行被篡改抛 `ChainBrokenError`。

配置项（`.env` 或 `.env.example`）：

| 键 | 含义 | 默认值 |
|----|------|--------|
| `AIRLOCK_TX_FPS` | 发送端 QR 帧率 | 24 |
| `AIRLOCK_BLOCK_BYTES` | 每帧 payload 字节数 | 1465 |
| `AIRLOCK_CAMERA_ID` | OpenCV 摄像头设备号 | 0 |
| `AIRLOCK_LEDGER_DB` | SQLite 台账路径 | `./data/airlock.db` |
| `AIRLOCK_LOG_DIR` | 日志目录 | `./logs` |
| `AIRLOCK_RECEIVER_SECRET` | 接收端签名密钥 | `change-me-in-deployment` |

## 典型场景

### 场景一：设备科工程师脱网搬运 24h 监护数据

1. 在外网隔离工作站上，准备一份 `monitor_24h.json`（来自监护仪的脱敏导出，< 100 KB）。
2. 启动发送端：`python -m airlock.sender.cli monitor_24h.json --strip-pii`，全屏 QR 自动滚动。
3. 把内网笔记本摄像头对准屏幕；接收端进度条按"已收帧"计数，约 30 秒完成。
4. 接收端落草稿态 records；UI 显示"待确认 N 条"。
5. 操作员运行 `python -m airlock.confirm.workflow <session_id>`，逐条 y/n/r 完成确认。

预期产出：内网 `data/airlock.db` 中多出一组 `state='confirmed'` 的 records + 一组 audit 行；时间从原"人工搬运 U 盘 + 找接收机 + 复制粘贴"的 20 分钟缩短到约 2 分钟。

### 场景二：操作员收到一条与已知批次不符的草稿

1. 操作员运行 confirm workflow，列表中显示一条 `device_class=infusion / lot_no=<EXAMPLE_LOT>` 的草稿。
2. 输入 `n`，进入 `state='rolled_back'`，audit 行写入 `action='reject'`。
3. 信息科后续可用 audit 导出定位该会话，便于追溯"为什么拒绝"。

预期产出：拒绝动作不可被静默覆盖；审计链记录 operator_id 与时间戳。

### 场景三：信息科 / 审计员一键复核

1. 收到一笔可疑的设备数据回灌请求。
2. 调 `python -m airlock.audit.exporter <session_id> > /tmp/audit.json`。
3. 检查 `schema_ok=true`、审计行完整、receiver_sig 一致；任何一项缺失抛 ChainBrokenError。

预期产出：审计员可在一份 JSON 内完整核对一次光闸会话的所有动作、设备类别、操作员与时间戳。

## 输出样例

发送端帧（每帧 20 字节自描述头 + payload；JSONL 一行一帧）：

```
{"seq":0,"session_id":18988,"k":32,"block_len":1465,"total_len":50000,"payload_fnv":2318697967,"frame_hex":"d10c4a4c0000000020003d9b8b50f0000c350008a3e23ef...","block_hex":"9f2c..."}
{"seq":1,"session_id":18988,"k":32,"block_len":1465,"total_len":50000,"payload_fnv":2318697967,"frame_hex":"d10c4a4c0100000020003d9b8b50f0000c350008a3e23ef...","block_hex":"5a1d..."}
...
```

接收端采集（`--no-camera --camera-fake-frames tests/fixtures/sender_pngs`）：

```
✓ 接收端 generation=1 settings={"fps":24.0,"width":900,"height":900}
[gen=1] idx=0 bytes=8421 captured=1
[gen=1] idx=1 bytes=8388 captured=2
[gen=1] idx=2 bytes=8395 captured=3
✓ 采集结束：gen=1 captured=3 stale_skipped=0 settings={"fps":24.0,"width":900,"height":900}
```

接收端 peel + 落草稿态（`run_receiver` 输出）：

```
[airlock-recv] session=0x4A2C  frames=412 / 1100 (37%)  decoder.queue=18  elapsed=00:00:18
[airlock-recv] session=0x4A2C  frames=1100 / 1100 (100%) decode done  draft_records=1
[airlock-recv] hash verified ✓  records table: state='draft' rows=1
```

confirm workflow（操作员交互）：

```
[draft 1/3] record_id=1 device_class=monitor record_count=24  y/n/r? y
✓ confirm record=1 session=0x4A2C action_ts=2026-08-10T11:00:01Z
[draft 2/3] record_id=2 device_class=monitor record_count=24  y/n/r? n
✓ reject record=2 session=0x4A2C action_ts=2026-08-10T11:00:03Z
[draft 3/3] record_id=3 device_class=monitor record_count=24  y/n/r? y
✓ confirm record=3 session=0x4A2C action_ts=2026-08-10T11:00:05Z
```

审计包片段（脱敏；顶层字段集合完全冻结）：

```json
{
  "session_id": "0x4A2C",
  "device_id": "<EXAMPLE_DEVICE>",
  "device_class": "monitor",
  "export_ts": "2026-08-10T08:00:00Z",
  "operator_id": "<EXAMPLE_OP>",
  "schema_ok": true,
  "payload_fnv": "0x89ABCDEF",
  "verified_count": 2,
  "audit_rows": [
    {"id": 1, "session_id": "0x4A2C", "payload_fnv": "0x89ABCDEF", "receiver_sig": "5f2c...d9", "operator_id": "<EXAMPLE_OP>", "action_ts": "2026-08-10T11:00:01Z", "action": "confirm"},
    {"id": 3, "session_id": "0x4A2C", "payload_fnv": "0x89ABCDEF", "receiver_sig": "1a8b...c4", "operator_id": "<EXAMPLE_OP>", "action_ts": "2026-08-10T11:00:05Z", "action": "confirm"}
  ]
}
```

发送端 PNG 序列（`--png-dir <dir>`）见 `tests/fixtures/sender_pngs/`。

## 架构与数据流

```
┌─────────────── 隔离工作站（发送端）───────────────┐         ┌──────── 内网笔记本（接收端）──────────┐
│  monitor_24h.json  ── schema 校验 ── fountain    │         │  pyzbar 摄像头解码                     │
│         │              PII 剥离     encode        │  屏幕    │         │                            │
│         ▼                            │           │  QR 流   │         ▼                            │
│  packPayload  ── packFrame  ── QR   │ ─────────► │ ───────► │  parseFrame  ── LTDecoder            │
│   (device_class                    │           │  摄像头   │         │                            │
│    + record_count)                 │           │           │         ▼                            │
│                                    │           │           │  parsePayload  ── schema 分派        │
│                                    │           │           │         │                            │
│                                    │           │           │         ▼                            │
│                                    │           │           │  ledger.insert_record(state='draft') │
│                                    │           │           │         │                            │
│                                    │           │           │         ▼                            │
│                                    │           │           │  confirm workflow  ── audit append   │
└────────────────────────────────────┴───────────┘           └─────────────────────────────────────┘
```

模块分层：fountain（编解码）→ protocol（帧头）→ schema（设备元数据）→ ledger / audit（落账与审计）→ confirm（人工状态机）→ sender / receiver（CLI 入口）。

## 安全与合规边界

- **不识别诊疗字段**：本工具不解析、不显示、不解读心率 / SpO2 / 血压 / 检验项目数值等任何临床含义；仅做"结构搬运 + 字段校验"。
- **不自动签名 / 代签**：confirm workflow 必须由操作员在终端逐条 y/n/r；不存在"一键通过全部"。
- **脱敏双保险**：发送端 `--strip-pii` 与审计导出阶段都对患者姓名 / 身份证 / 住院号 / 电话 / 地址做白名单剥离。
- **物理可达 = 访问控制**：屏幕 QR 流需接收端摄像头对准；不能跨网络触达。
- **审计链 append-only**：audit 表写入后不可 UPDATE / DELETE；篡改后导出抛 ChainBrokenError。
- **不接 HIS 主网**：本工具全程不与 HIS / EMR / LIS 等生产系统通信；审计包落内网本地 SQLite。

## 项目结构

```
optical-airlock-meddevice/
├── README.md
├── requirements.txt
├── .env.example
├── .gitignore
├── qrcode.jpg
├── src/
│   └── airlock/
│       ├── __init__.py
│       ├── fountain/         # dlog / splitmix32 / soliton / encoder / decoder
│       │   ├── dlog.py       # IEEE-754 自然对数（与跨实现参考一致）
│       │   ├── prng.py       # splitmix32 PRNG
│       │   ├── soliton.py    # robust-soliton CDF + frameIndices
│       │   ├── encoder.py    # LTEncoder.encode(seq)
│       │   └── decoder.py    # LTDecoder.addFrame + peel cascade
│       ├── protocol.py       # 20 字节小端自描述帧头 + fnv1a
│       ├── schema/           # device_class 白名单 + 解析器
│       │   ├── base.py       # validate_metadata_header + RequiredFields
│       │   ├── monitor.py    # parse_monitor（24h 时序）
│       │   ├── infusion.py   # parse_infusion（输注批次）
│       │   └── lab_analyzer.py  # parse_lab_analyzer（检验导出）
│       ├── ledger/           # SQLite 台账 + 状态机
│       │   ├── db.py         # AirlockDB + 迁移
│       │   ├── models.py     # Record / AuditRow + UNIQUE(session_id, id)
│       │   └── state_machine.py  # DRAFT/CONFIRMED/ROLLED_BACK 合法迁移
│       ├── audit/            # append-only 审计链 + JSON 审计包导出
│       │   ├── chain.py      # append_audit + verify_signature (HMAC-SHA256)
│       │   └── exporter.py   # export_session（顶层字段冻结）
│       ├── confirm/          # 交互式确认工作流
│       │   └── workflow.py   # run_confirm click 子命令
│       ├── sender/           # 发送端 CLI + tkinter 全屏 QR + pipeline
│       │   ├── cli.py        # airlock-send send/stop/version
│       │   ├── scheduler.py  # SenderScheduler + generation counter
│       │   ├── renderer.py   # tkinter 全屏 QR Canvas
│       │   └── pipeline.py   # schema → fountain → pack → render
│       ├── receiver/         # 接收端 CLI + OpenCV + pyzbar + pipeline
│       │   ├── cli.py        # airlock-recv recv/version
│       │   ├── camera.py     # Camera (cv2) + FakeCamera (PNG 序列)
│       │   ├── qr_decode.py  # pyzbar 解码 + parseFrame
│       │   └── pipeline.py   # camera → qr_decode → LTDecoder → ledger
│       ├── errors.py         # HashMismatchError / SessionRestartError / ChainBrokenError 等
│       ├── config.py         # AIRLOCKConfig + python-dotenv 加载
│       └── logging_setup.py  # setup_logging(component) → logs/<comp>-<ts>.log
├── tests/                    # pytest 测试套件（21 个文件覆盖全部模块）
│   ├── fixtures/             # 200KB 合成 JSON + ts_soliton_reference + sender_pngs
│   ├── test_dlog.py / test_prng.py      # 跨实现 golden
│   ├── test_protocol.py                 # 帧头 round-trip
│   ├── test_fountain_encode.py / test_fountain_decode.py / test_fountain_roundtrip.py
│   ├── test_schema_base.py / test_schema_monitor.py / test_schema_infusion.py / test_schema_lab_analyzer.py
│   ├── test_ledger.py / test_state_machine.py
│   ├── test_audit_chain.py / test_audit_exporter.py
│   ├── test_confirm_workflow.py
│   ├── test_camera.py / test_receiver_pipeline.py
│   ├── test_sender_cli.py / test_sender_pipeline.py / test_sender_renderer.py / test_sender_scheduler.py
│   ├── test_config.py / test_logging.py
├── data/
│   └── sample_monitor_24h.json          # 脱敏样例（24 条样本，< 100 KB）
├── docs/
│   ├── architecture.md                  # 系统分层 + 模块依赖
│   └── session_flow.md                  # 端到端会话生命周期
├── scripts/
│   ├── demo.sh                          # 端到端 bash 演示
│   ├── gen_smoke_monitor.py             # smoke 用样例生成器
│   └── gen_synthetic_monitor_fixture.py # 200 KB 合成样例生成器
└── logs/                                # 运行时日志（不入版本控制；运行时按 component + ISO ts 生成）
```

## License

MIT

---

## 关注我们

欢迎扫码关注公众号，获取项目更新与交流加群：

![关注我们](qrcode.jpg)