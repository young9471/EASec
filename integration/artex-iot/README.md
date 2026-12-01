# ARTEX-IOT + EASec 集成

EASec 不修改 ARTEX-IOT 的 Go 核心，而是作为**评估面**通过 MCP 与技能包接入：

```
ARTEX-IOT (Go + Next.js + PostgreSQL)
   │  MCP client (Streamable HTTP / SSE)
   ▼
EASec (Python: CLI + FastAPI + MCP server)
   ├── APP 静态逆向 (APK/AXML/JS/DEX)
   ├── 协议适配器 (HTTP/MQTT/DDS/Modbus/gRPC/BLE/MAVLink/CAN/ADB)
   ├── 知识库 (10 packs / 34 checks)
   ├── 证据库 (SHA-256)
   ├── PoC 生成 + 进程隔离验证
   └── 报告 (MD/HTML/CSV/manifest)
```

## 启动

```bash
cd EASec
python -m pip install -r requirements.txt
python -m easec serve --host 127.0.0.1 --port 8099
# 或只启用 stdio MCP（供本地 Agent）：
python -m easec mcp serve
```

在 ARTEX-IOT 系统设置 → MCP 添加：

| 字段 | 值 |
| --- | --- |
| 名称 | `easec` |
| 传输 | `http`（Streamable HTTP） |
| URL | `http://127.0.0.1:8099/mcp` |
| 请求头 | 可选 `Authorization: Bearer <EASEC_API_TOKEN>` |

ARTEX 会把工具注册为 `mcp__easec__doctor`、`mcp__easec__analyze_apk` 等。

## 安装技能

```bash
python integration/artex-iot/install_skill.py
# 或手工复制：
cp -r integration/artex-iot/skills/embodied-security third_party/ARTEX-IOT/skills/
```

安装后，ARTEX Agent 在涉及机器人/狗/车/APP/DDS/MQTT/OTA 的任务中会自动加载该 skill。

## 数据导出

```bash
python -m easec artex export --campaign runs/demo_apk2 --out runs/demo_apk2/artex
```

产物：

- `artex_findings.json` — 对齐 ARTEX `FindingDTO`（id/vulnclass/name/severity/status/summary/evidence/report/components/ts）
- `artex_components.json` — 对齐 ARTEX `components` 表（设备、APP、服务）
- `artex_findings.csv` — 表格审阅
- `ARTEX_IMPORT.md` — 接入步骤
- `SKILL.md` — 技能副本（若存在）

> ARTEX-IOT 公开代码没有外部 findings 批量导入 REST 接口；推荐通过 MCP 让 Agent 在任务内创建/合并发现，或把 JSON 作为人工归档/二期导入格式。

## 许可

ARTEX-IOT 为 AGPL-3.0。EASec 通过独立进程 + MCP 协议集成；若把 EASec 代码与 ARTEX-IOT 合并分发，请遵循 AGPL-3.0 的开源义务。EASec 自身以 AGPL-3.0-or-later 发布，便于与上游保持一致。