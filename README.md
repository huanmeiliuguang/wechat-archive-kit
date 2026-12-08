# wechat-archive-kit

> 面向本人自有微信历史数据的本地优先、不可变、可校验归档与 Agent 上下文检索底座。  
> A local-first, immutable, verifiable archive and Agent context query engine for user-owned WeChat history (official mobile backups + Windows PC local databases).

---

## 为什么写这个仓库

社区里现有的微信相关工具大多只聚焦在**当前活跃 PC 数据库**的读取上，很少覆盖躺在硬盘里的**手机历史官方全量备份**（`BackupFiles`），也普遍缺少不可变冷备校验、跨端双源对账、内容哈希媒体池和面向 AI Agent 的结构化只读接口。

`wechat-archive-kit` 的核心目标，是把 **手机官方历史全量备份** 与 **Windows PC 本地数据库** 这两套来源完整拆包、去重、合并、校验，沉淀成一个可随时重放、可原子回滚、既能本机网页浏览又能给 AI Agent 按人／按群／按时间窗精准检索的个人数据资产底座。

---

## 适用版本与重要说明

- **实测通过环境**：Windows 11 x64 + Python 3.11+ + Windows 微信 **`4.1.11.54` / `4.1.11.55`**（PC 本地库与 legacy 手机官方全量备份 `BackupFiles`）。
- **新版本适配提示**：微信客户端升级后，内部目录布局、数据库分片结构或密钥派生路径可能发生变化；**如果你运行的是更新的微信版本，部分采集或拆包适配代码需要自行微调尝试**。
- **使用边界**：本项目仅用于整理、校验和本机只读检索**你自己账号合法拥有的本地历史备份数据**，请勿用于未经授权的第三方数据读取；请勿将任何个人数据库、备份文件、密钥或 `.env.local` 提交到 Git。

---

## 整理出来的数据能不能直接读？

这是最常被问到的问题，分两层说清：

1. **媒体文件不能在文件夹里直接双击看**：
   - 官方备份解包出的媒体默认写入 **`Packed CAS`（追加型 4 GB 大包 + `packed-cas.sqlite` 偏移索引）**，避免数十万个零碎小文件拖垮 NTFS 与 fsync；PC 本地媒体同样按内容哈希／关联映射按需解码。
   - 原始停写快照与手机官方备份包全程保持只读冷封，绝不原地修改。
2. **消息库、本机网页 UI 和 Agent CLI 可以直接读**：
   - 产出的 **`query.sqlite`** 是标准可读 SQLite，包含统一后的消息、会话、身份映射和 FTS5 全文索引；
   - 通过内置的 **`local-ui`**（仅绑定 `127.0.0.1` 的只读网页界面）可以直接搜索、浏览聊天记录，并实时从 Packed CAS / 媒体映射中渲染图片、语音与视频；
   - 通过 **`agent-context` / `query` / `semantic-query`** CLI 可以把指定联系人、群聊与时间窗的上下文直接喂给本地 AI Agent。

---

## 核心架构（四步流水线）

```text
[Step 1 · 冻结双源]                 [Step 2 · 双源拆包 + CAS]           [Step 3 · 对账与体检]                [Step 4 · 原子发布]
PC 停写快照 (零进程冷拷 + SHA-256) ─┐                                    ┌─ 双源去重对账 & 来源溯源             ┌─ query.sqlite (统一主查询库)
                                    ├─► 双适配器解包 ─► Packed CAS 媒体池 ─┼─ XML 断链捞回 & 身份投影 ──► 校验全绿 ─┼─ local-ui (127.0.0.1 只读浏览)
手机官方全量备份 (BackupFiles)     ─┘   (统一消息 Schema)  (SHA-256 单份) └─ 媒体完整性与可用性体检              └─ agent-context (Agent 检索 CLI)
```

### 核心工程原则

- **冷原件绝对不可变**：任何 SQLite/SQLCipher 读取一律先拷贝独立私有 `DB / WAL / SHM` 临时视图，不赌 `mode=ro`（WAL 模式下只读连接仍可能改写 `-shm` 文件导致整包哈希校验失败）。
- **每条消息可溯源**：PC 本地库与手机官方备份保留各自来源标记，重叠时间段双向对账去重，不覆盖原始证据。
- **单指针原子切换**：每次构建独立版本化目录，校验器全部通过后单指针切换线上视图，异常可一键回滚。
- **凭据不落代码仓**：运行时密钥走 Windows DPAPI CurrentUser 保护的本机 keyring，仅存仓库外工作目录。

---

## 目录结构

```text
wechat-archive-kit/
├── src/wechat_archive/
│   ├── capture/          # 停写快照、冷拷贝、增量同步与忽略策略
│   ├── sources/          # 官方手机备份读取与索引解析
│   ├── experiments/      # 官方备份拆包、Packed CAS、双源合库与 PC 本地适配
│   ├── storage/          # 权威归档库、Schema 迁移与内容寻址存储 (CAS)
│   ├── query/            # 统一查询、身份/媒体投影、agent-context 与 local-ui
│   ├── memory/           # Layer-4 个人记忆层：清洗、附件抽取/OCR、三层分档、双时态卡片、混合检索与评测
│   ├── analysis/         # 媒体盘点、拓扑统计与只读验证合同
│   ├── security/         # 本机 DPAPI keyring 封装
│   ├── cli.py            # 统一 CLI 入口
│   └── verification.py   # 快照与物化 Fail-Closed 校验器
├── config/               # 零个人数据模板：本地模型路由白名单、多节点 OCR 拓扑、附件分档规则、25 题评测模板
├── scripts/              # Windows PowerShell 封装脚本、本地多模态图片 OCR 筛选与多节点并发脚本
├── tests/                # 合成数据单元测试（不依赖任何真实个人数据）
├── .env.example          # 本机环境变量模板（复制为 .env.local 使用）
├── pyproject.toml
├── requirements-poc.lock # 锁定依赖与 wheel 哈希
└── LICENSE
```

---

## Layer-4 个人记忆层（`src/wechat_archive/memory/`）

在 `query.sqlite` 归档底座之上，`wechat-archive-kit` 新增了一套**全本地可运行的个人记忆提纯与检索管线**（产出独立热库 `archive-clean.sqlite`，不回写原始冷归档）：

- **会话分档与隐私隔离（`session_picker.py`、`allowlist.py`、`receipt.py`）**：按隐私等级（`L1/L2/L3`）与业务域做隔离；L3 严禁外发云端模型，所有审计回执强制走零 PII 脱敏校验。
- **消息降噪、中文图片补录与片段切分（`cleaner.py`、`image_zh_enricher.py`）**：剥离群聊 `wxid` 前缀、折叠寒暄与表情噪音，按时间断层切分为语义片段（`episodes`），并自动融合同时间窗的图片 OCR 与语音转写文本；`image_zh_enricher.py` 支持多节点纯本地视觉并发，将英文图片描述批量补录为中文场景说明 + 中文 OCR 并重建受影响片段。
- **沉睡附件解析与三层分档（`doc_extractor.py`、`doc_ocr.py`、`doc_triage.py`）**：对 PDF / Office / 扫描件做抽取与本地 OCR 补齐，并通过「确定性规则 + 本地模型」分入三层（`M1` 本人核心、`M2` 主业工作、`M3` 外部书刊/大表冷书架，默认退出主检索，支持 `--include-reference` 显式召回；业务与门店规则通过 `--rules-config` 加载本地 JSON，模板见 `config/triage_rules.example.json`）。
- **双时态记忆卡片与混合检索（`distiller.py`、`card_sync.py`、`hybrid_index.py`）**：提炼带 `valid_from / valid_to` 的结构化记忆卡片，结合 `FTS5 + sqlite-vec` 混合检索与 RRF 融合，提供离线 CLI（`ask_cli.py`）与本机只读问答页（`web_portal.py`，仅绑定 `127.0.0.1`）。
- **端到端评测框架（`eval_runner.py`、`eval_drafter.py`）**：提供 25 题三组对照评测模板（`config/eval_template_25.example.json`），支持在自己本机闭环对比「原始归档 vs 清洗混合检索 vs 记忆卡片」的召回质量与零越界泄露率。
- **本地多模态图片 OCR 补录脚本（`scripts/archive-image-ocr-windows.ps1`、`scripts/archive_media_ocr.py`、`scripts/archive_qwen_ocr.py`）**：先用 Windows 本地 WinRT 中文 OCR 粗筛发票/中文长图/文档图，再通过纯本地 OpenAI 兼容网关或 loopback SSH 隧道多节点（节点拓扑见 `config/ocr_nodes.example.json`）做长图切片、去重拼接与版本化入库，默认 fail-closed 拦截任何公网端点。

```bash
# 运行 Layer-4 记忆层合成数据单测（零个人数据依赖）
PYTHONPATH=src python3 -m pytest -q tests/test_memory_*.py

# 示例：使用本地自定义分档规则执行附件三层分档
PYTHONPATH=src python3 -m wechat_archive.memory.doc_triage \
  --db ./work/memory/archive-clean.sqlite \
  --rules-config ./work/memory/triage_rules.local.json \
  --rule-only

# 示例：本机离线检索（纯关键词兜底，零推理依赖）
PYTHONPATH=src python3 -m wechat_archive.memory.ask_cli \
  --db ./work/memory/archive-clean.sqlite \
  --query "你的检索问题" \
  --retrieval-only
```

---

## 快速开始（Windows 11 + Python 3.11+）

### 1. 克隆仓库、准备虚拟环境与配置

```powershell
git clone https://github.com/huanmeiliuguang/wechat-archive-kit.git
cd wechat-archive-kit
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-poc.lock
Copy-Item .env.example .env.local
```

编辑 `.env.local`（已被 `.gitignore` 忽略），填入你本机的工作目录与微信路径：

```ini
WECHAT_ARCHIVE_WORKSPACE=D:\wechat-archive-kit-data
WECHAT_CLIENT_VERSION=4.1.11.54
WECHAT_EXE_PATH=C:\Program Files\Tencent\Weixin\Weixin.exe
WECHAT_DLL_PATH=C:\Program Files\Tencent\Weixin\4.1.11.54\Weixin.dll
WECHAT_KEYRING_PATH=D:\wechat-archive-kit-data\secrets\keyring.json.dpapi
# 可选：排除在公众号自动识别之外的本人账号 ID（逗号分隔）
WECHAT_ARCHIVE_SELF_ACCOUNTS=
# 可选：仅在解码微信 4.x V4 .dat 图片容器时需要，由用户自行配置
WECHAT_ARCHIVE_IMAGE_AES_KEY=
WECHAT_ARCHIVE_IMAGE_XOR_KEY=
```

### 2. 运行合成数据单测（零个人数据依赖）

```powershell
$env:PYTHONPATH = (Resolve-Path src).Path
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

### 3. 常用 CLI 入口

```powershell
# 查看全部子命令
.\scripts\wechat-archive.ps1 --help

# PC 本地停写快照与校验（执行前请先完全退出微信客户端）
.\scripts\wechat-archive.ps1 snapshot --background
.\scripts\wechat-archive.ps1 status <snapshot_id>
.\scripts\wechat-archive.ps1 verify snapshot <snapshot_id>

# 手机官方历史备份快照、拆包与双源合库
.\scripts\wechat-archive.ps1 official-backup-snapshot --help
.\scripts\wechat-archive.ps1 official-backup-full-materialization --help
.\scripts\wechat-archive.ps1 official-backup-authority-composite --help
.\scripts\wechat-archive.ps1 official-backup-query-projection --help

# 启动仅本机可访问的只读浏览界面（127.0.0.1）
.\scripts\wechat-archive.ps1 local-ui --help

# 面向 AI Agent 的结构化上下文检索
.\scripts\wechat-archive.ps1 agent-context --help
```

---

## 参考与致谢

本项目在设计格式解析、分片校验与 Agent 消费层时，参考并学习了以下公开项目与上游实现：

- **上游数据库标准**：`SQLCipher`、`Tencent/wcdb`
- **分片状态、增量协议与 Agent 消费思路**：`wx-cli`、`baoyu-wechat-summary`
- **PC 本地库与官方历史备份格式参考**：`LifeArchiveProject/WeChatDataAnalysis`、`Miigon/wechat-pcbackup-mediatrimmer`、`anonymous5l/wcdb`

---

## 安全与反馈

详见 [SECURITY.md](SECURITY.md)。提交 Issue 时请附操作系统、Python 与微信客户端版本，并对路径与账号信息脱敏。

## License

[MIT](LICENSE)
