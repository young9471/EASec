# 06 · ARTEX-IOT 二次开发与集成

> **已实施**：除本文的 MCP + Skill 接入外，EASec Platform 侧已加入 Go 反向代理、APP 逆向 / 实机验证入口与评估工作台，并用真机验证。见 [13-ARTEX-IOT二开与真机验证](13-ARTEX-IOT二开与真机验证.md)。

## 1. 上游与许可

- 上游：`https://github.com/buobo/ARTEX-IOT`（AGPL-3.0）
- 本仓库：`third_party/ARTEX-IOT`，浅克隆 main，commit `a81c55a`（2026-11-18）
- ARTEX-IOT 本身基于 ARTEX-God 二开，重心是 **IoT 固件审计**：固件解包、IDA 反编译、组件库、PoC、复测。
- EASec 以 AGPL-3.0-or-later 发布，与上游一致。

## 2. 为什么采用“控制面 + 评估面”

ARTEX-IOT 的强项：

- Go + Next.js + PostgreSQL 的任务/探索图/组件库/报告/UI；
- 固件解包、组件覆盖、IDA 无头反编译、PoC 保存、复测录屏；
- MCP 客户端（Streamable HTTP / SSE）与 Skill 系统。

EASec 的强项：

- APK 逆向、设备协议适配、实机安全门控、PoC 生成/oracle、设备报告。

因此**不 fork Go 核心**，而是：

```
ARTEX-IOT (控制面) ──MCP──► EASec (评估面)
       ▲                        │
       └──── findings/components 导出/回写 ────┘
```

好处：

- 上游可独立升级；
- EASec 可用 CLI/API 单独运行；
- 许可边界清晰（两个 AGPL 组件通过协议集成）；
- 不需要在当前环境安装 Go/PostgreSQL 就能验证评估能力。

## 3. 接入方式 A：MCP（推荐）

### 3.1 启动 EASec

```bash
cd EASec
python -m easec serve --host 127.0.0.1 --port 8099
```

### 3.2 在 ARTEX-IOT 配置

系统设置 → MCP → 新增：

| 字段 | 值 |
| --- | --- |
| 名称 | `easec` |
| 传输 | `http`（Streamable HTTP） |
| URL | `http://127.0.0.1:8099/mcp` |
| Headers | 可选 `Authorization: Bearer <EASEC_API_TOKEN>` |

ARTEX 会把工具注册为：

- `mcp__easec__doctor`
- `mcp__easec__list_packs`
- `mcp__easec__analyze_apk`
- `mcp__easec__run_assessment`
- `mcp__easec__list_findings`
- `mcp__easec__verify_poc`
- `mcp__easec__build_report`
- `mcp__easec__export_artex`

### 3.3 协议验证

```bash
curl -s http://127.0.0.1:8099/mcp \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}'
```

返回 `protocolVersion: 2025-06-18`、`serverInfo.name: easec`。stdio 方式：

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' | python -m easec mcp serve
```

## 4. 接入方式 B：Skill

```bash
python integration/artex-iot/install_skill.py
# 或
cp -r integration/artex-iot/skills/embodied-security third_party/ARTEX-IOT/skills/
```

Skill 内容（`SKILL.md`）告诉 ARTEX Agent：

1. 何时加载（机器人/狗/车/APP/DDS/MQTT/OTA）；
2. 标准工作流（doctor → analyze_apk → mock → live read-only → findings → verify_poc → report）；
3. 安全红线（不运动/不急停/不刷写）；
4. 与 ARTEX 组件/发现的回写方式。

## 5. 接入方式 C：Findings/Components 导出

```bash
python -m easec artex export --campaign runsinal_demo_apk --out runsinal_demo_apk\artex
```

### 5.1 Finding 字段映射

| EASec | ARTEX `FindingDTO` |
| --- | --- |
| `finding.id` | `id` / `finding_id` |
| `finding.title` | `name` |
| `finding.tags[0]` | `vulnclass` |
| `finding.severity`（info→low） | `severity` |
| `verified → confirmed`，其他 → `pending` | `status` |
| `finding.summary` | `summary` |
| evidence IDs + PoC + oracle | `evidence` |
| 单条 Markdown | `report` |
| `profile` / component | `components` |
| `finding.created_at` | `ts` |

### 5.2 组件映射

| EASec | ARTEX `components` |
| --- | --- |
| 设备 profile | `type=robot_dog/ugv/vehicle/...`，`component_name=vendor model` |
| 设备端口 | `type=service`，`port`，`technologies=[protocol]` |
| APP | `type=android-app`，`version`，`notes=APK SHA-256` |

导出目录还包含 `ARTEX_IMPORT.md` 与 `SKILL.md`。

> ARTEX-IOT 公开代码没有“外部 findings 批量导入”REST 接口。因此：
> - 首选 MCP 让 Agent 在任务内创建/合并发现；
> - 离线场景把 `artex_findings.json` 作为中间格式或人工归档；
> - 若二次开发要加导入接口，可在 ARTEX-IOT `server/` 增加 `POST /api/import/findings`，复用 `db/findings.go` 的写入逻辑。

## 6. 示例：Agent 任务流程

1. 用户在 ARTEX 创建任务：“评估 Dobot ROVER APP 与实机 192.168.8.58”。
2. Agent 加载 `embodied-security` skill。
3. 调用 `mcp__easec__analyze_apk`，把 `profile.yaml`、静态发现挂到任务。
4. 调用 `mcp__easec__run_assessment`（mock=true）验证检测链。
5. 用户批准只读实机：`mock=false, target=192.168.8.58, safety=read_only`。
6. Agent 读取 findings，按 critical/high 排序；对 `RD-RCE-001` 请求 intrusive 批准。
7. 批准后 `verify_poc`（allow_intrusive=true），得到 `confirmed` 与 oracle。
8. `build_report` + `export_artex`，把报告/证据/PoC 路径写回任务。
9. 在 ARTEX 组件库登记设备/APP/服务，便于复测。

## 7. 构建 ARTEX-IOT（可选）

当前环境没有 Go/PostgreSQL，因此仓库只保留源码与技能。实际部署：

```bash
# PostgreSQL + 配置
cp config.example.json config.json
# 修改 database 连接
./install.sh          # Linux/macOS；Windows 用 install.bat / 预编译 release
# 或：cd web && npm ci && npm run build:static
#     cp -r web/out server/webui/dist
#     CGO_ENABLED=0 go build -tags embedui -o artex ./cmd/artex
./start.sh            # http://localhost:8787
```

IDA 反编译需要 IDA 9.0+ 与仓库根目录的 `INP.py` 插件（ARTEX-IOT 上游要求）。

## 8. 更深度的二次开发建议

| 需求 | 做法 |
| --- | --- |
| Findings 批量导入 | 在 ARTEX-IOT 增加 REST/CLI 导入，映射见 §5 |
| 设备组件自动登记 | MCP 调用后由 Agent 调 `component` 工具，或扩展 `export_artex` 直接写库 |
| 固件→设备关联 | 用 ARTEX 组件 `firmware_sha256` 关联 EASec profile 的 APP SHA-256 |
| UI 中展示设备评估 | 新增 Next.js 页面调用 EASec `/api/campaigns` |
| 复测联动 | EASec `poc verify` 结果写回 ARTEX `finding_retests` |
| 多设备批量 | EASec 增加 fleet 编排；ARTEX 任务按设备拆分 |

## 9. 许可与分发

- ARTEX-IOT、ARTEX-IOT 衍生代码均为 AGPL-3.0。
- EASec 独立进程 + MCP 集成不改变上游许可；若把两者打包为单一分发物，需按 AGPL 提供源代码与许可声明。
- 报告/技能中的第三方引用保留出处；Dodot 资料属于用户授权测试资产，不随平台对外分发。