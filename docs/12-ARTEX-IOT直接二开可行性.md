# 12 · 直接在 ARTEX-IOT 上二次开发是否可行

> **实施状态（2026-11-30）**：第一阶段“薄集成层”已落地并在 WSL 中运行，真实越疆 ROVER X1 只读 Campaign 已通过 EASec Platform 页面/代理验收。改动、构建、真机结果与遗留项见 [13-ARTEX-IOT二开与真机验证](13-ARTEX-IOT二开与真机验证.md)。

## 1. 结论

**可行，而且推荐做，但建议采用“薄集成层 + 独立评估服务”的混合二开，而不是把 EASec 全量移植进 ARTEX-IOT 的 Go/Next.js 单体。**

一句话架构：

```
ARTEX-IOT（控制面：任务/探索图/固件/组件/审批/UI）
        │  原生页面 + Go 代理 + MCP + Skill
        ▼
EASec（评估面：APK 逆向/协议适配/Campaign/PoC oracle/报告）
```

理由：

1. ARTEX-IOT 已经提供了足够的扩展点：`net/http` 路由、Next.js 页面、PostgreSQL schema、`AddStandaloneFinding`/`RecordFinding`、MCP 客户端、`skills/` 目录。
2. EASec 的核心能力高度依赖 Python 生态：`androguard`/自研 AXML、`bleak`、`paho`/自研 MQTT、`grpcio`、`cyclonedds`、`scapy` 类协议处理。全量移植到 Go 的收益低、风险高。
3. 两套运行时可以通过 **Go 反向代理** 隐藏 EASec 的 Token 和端口，浏览器只访问 ARTEX，认证/权限仍由 ARTEX 负责。
4. 我们已经在当前仓库验证了最关键的集成面：Skill 已安装到 `third_party/ARTEX-IOT/skills/embodied-security`，MCP `initialize/tools/list/tools/call` 可用，findings/components 导出字段已对齐 ARTEX `FindingDTO`/`components`。

## 2. 三种二开深度

| 方案 | 做法 | 工作量 | 风险 | 建议 |
| --- | --- | --- | --- | --- |
| A. 轻集成（已完成） | EASec 独立 UI + MCP + Skill + 导出 | 1–2 天 | 低 | 保留为兜底 |
| B. 薄二开（推荐） | ARTEX 新增“设备评估”页面/任务标签 + Go 代理 + findings 导入 | 1–2 周 | 中 | **主方案** |
| C. 全量移植 | 把 APK/协议/PoC/报告全部改写成 Go/React | 2–3 个月 | 高 | 不建议 |

“薄二开”不 fork ARTEX 的 Agent/LLM/固件核心，只增加：

- 一个 Go 文件：`server/device_assess.go`（代理 EASec API）
- 一个 Next.js 页面：`web/src/app/(main)/function/device-assessment/page.tsx`
- 一个任务详情标签：`web/src/app/(main)/function/tasks/detail/_tabs/device-tab.tsx`
- 一个可选的 `device_assessments` 表 / 或 `tasks.external_refs JSONB`
- findings 导入：复用 `db.AddStandaloneFinding` 或 `db.RecordFinding`
- 已在仓库里的 Skill：`skills/embodied-security`

## 3. 具体改动点

### 3.1 Go 代理

新增 `server/device_assess.go`：

```go
type deviceAssessmentProxy struct {
    baseURL *url.URL
    token   string
    client  *http.Client
}

func (s *Server) deviceAssessment(w http.ResponseWriter, r *http.Request) {
    // 只允许登录后的 ARTEX 用户；内部转发到 EASec
    // 注入 Authorization: Bearer <EASEC_API_TOKEN>
    // 透传 /api/health、/api/campaigns、/api/campaigns/{id}、/poc/.../verify
}
```

在 `server/server.go` 注册：

```go
mux.HandleFunc("GET /api/device-assessment/health", s.deviceAssessment)
mux.HandleFunc("GET /api/device-assessment/campaigns", s.deviceAssessment)
mux.HandleFunc("POST /api/device-assessment/campaigns", s.deviceAssessment)
mux.HandleFunc("GET /api/device-assessment/campaigns/{id}", s.deviceAssessment)
mux.HandleFunc("POST /api/device-assessment/campaigns/{id}/poc/{fid}/verify", s.deviceAssessment)
mux.HandleFunc("POST /api/device-assessment/import-findings", s.importDeviceFindings)
```

配置（`config.json` 或环境变量）：

```json
{
  "easec": {
    "base_url": "http://127.0.0.1:8099",
    "api_token": "***"
  }
}
```

这样浏览器永远看不到 EASec Token，也不需要处理 CORS；ARTEX 的 JWT 继续作为唯一前端认证。

### 3.2 前端页面

侧边栏增加一项（`web/src/navigation/sidebar/sidebar-items.ts`）：

```ts
{ id: "device-assessment", title: "设备评估", url: "/function/device-assessment", icon: Smartphone }
```

页面两种实现：

1. **原生 React 页面（推荐）**：列表/详情/表单调用 `/api/device-assessment/*`，复用 ARTEX 的 Card/Table/Badge 组件。
2. **iframe（最快）**：`<iframe src="http://127.0.0.1:8099/?embed=1" />`；需要 EASec 支持 `embed=1` 隐藏侧边栏，并处理 iframe 内 Token（建议仍走代理，不要直连）。

任务详情增加“设备评估”标签：

```tsx
<TabsTrigger value="device">设备评估</TabsTrigger>
```

内容：

- 关联的 Campaign 列表（目标、安全等级、状态、发现数、验证数）
- “启动设备评估”按钮（选择 Profile/target/safety/packs）
- 报告/证据/PoC 链接
- “导入 findings 到当前任务”按钮

### 3.3 Findings 导入

ARTEX 没有公开的 `POST /api/exploration/findings`，但 DB 层已有：

- `db.(*ExplorationStore).AddStandaloneFinding(taskID, nodeID, vulnclass, name, severity, summary, evidence, worker, componentIDs)`
- `db.(*ExplorationStore).RecordFinding(ctx, RecordFindingInput)`

推荐实现：

1. EASec 提供 `GET /api/campaigns/{id}/findings`（已有）。
2. ARTEX `POST /api/device-assessment/import-findings`：
   - 拉取 EASec findings；
   - 映射 severity（info→low 或保留 info 需确认前端白名单）；
   - 调用 `AddStandaloneFinding`；
   - `componentIDs` 关联到任务/设备组件；
   - 记录 `external_refs`（campaign_id/finding_id）避免重复导入。
3. 重复导入用 `(task_id, campaign_id, finding_id)` 去重。

> 注意：`AddStandaloneFinding` 需要 `nodeID`。实现时可以先创建/复用一个“设备评估”探索节点，或使用 `RecordFinding` 的独立记录路径；这一点在写代码时需要用真实 DB 验证，不能假设为 0。

### 3.4 任务/数据关联

最小方案：不新增表，在 `tasks` 上加：

```sql
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS external_refs JSONB NOT NULL DEFAULT '{}';
```

写入：

```json
{"easec": {"campaign_id": "rover-live-20261130", "run_dir": "F:/.../runs/rover-live-20261130"}}
```

推荐方案：新增 `device_assessments` 表，便于按任务/设备/状态查询：

```sql
CREATE TABLE IF NOT EXISTS device_assessments (
  id BIGSERIAL PRIMARY KEY,
  task_id BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
  campaign_id TEXT NOT NULL,
  run_dir TEXT NOT NULL,
  profile_id TEXT,
  target TEXT,
  mode TEXT,
  safety TEXT,
  status TEXT,
  findings_count INT NOT NULL DEFAULT 0,
  verified_count INT NOT NULL DEFAULT 0,
  report_path TEXT,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE(task_id, campaign_id)
);
```

### 3.5 Skill / MCP

已完成：

- `skills/embodied-security/SKILL.md` 已安装到 ARTEX-IOT 克隆；
- EASec MCP 工具：`doctor/list_packs/analyze_apk/run_assessment/list_findings/verify_poc/build_report/export_artex`；
- ARTEX 系统设置 → MCP → `http://127.0.0.1:8099/mcp`。

后续可把“设备评估”的启动也做成 MCP 工具，让 ARTEX Agent 在任务中自动调用，而不需要人手点页面。

## 4. 工作量与风险

### 4.1 工作量

| 阶段 | 内容 | 估计 |
| --- | --- | --- |
| Phase 0 | 安装 Go 1.26.3/Node 依赖，编译 ARTEX；启动 PostgreSQL；确认 MCP/Skill | 1–2 天 |
| Phase 1 | Go 代理 + 侧边栏页面 + 任务标签 + EASec 启动/状态 | 3–5 天 |
| Phase 2 | findings 导入 + 组件关联 + 去重 + 报告链接 | 3–5 天 |
| Phase 3 | 复测历史/证据/审批/组件库（EASec P0） | 5–8 天 |
| Phase 4 | 打包（Windows 一键启动）、CI、AGPL 合规 | 2–4 天 |

### 4.2 风险

| 风险 | 说明 | 缓解 |
| --- | --- | --- |
| 双运行时 | ARTEX Go + EASec Python，部署复杂 | 提供 `start_all.bat`；EASec 作为 Windows 服务/后台进程 |
| 认证 | ARTEX JWT vs EASec Token | 只允许 Go 代理访问 EASec；浏览器不直连 |
| 数据重复 | findings 两边各存一份 | EASec 为设备证据源；ARTEX 导入摘要并保存 `external_refs` |
| 长任务 | Campaign 可能运行数分钟 | EASec Platform 页面轮询；Go 代理设置合理超时 |
| 上游漂移 | ARTEX 更新可能改路由/UI | 集成层保持薄；只改 4–5 个文件；记录 patch 清单 |
| AGPL | ARTEX/衍生代码需 AGPL | 修改后的 ARTEX 源码随分发提供；EASec 已 AGPL-3.0 |
| Windows 路径 | EASec `runs/` 绝对路径 | 统一用 `filepath`/`Path`；DB 存绝对路径 |
| 固件/设备边界 | 不要把固件组件与设备 profile 混表 | 用 `components.type` 区分 `robot_dog`/`android-app`/`service`/`firmware` |

## 5. 推荐落地顺序

1. **先做 Phase 1**：EASec Platform 侧边栏 APP 逆向 / 实机验证 / 评估总览 + Go 代理 + 任务标签。  
   验收：ARTEX 登录后能看到 EASec 的 Campaign 列表和详情，能启动 Mock 评估。
2. **再做 Phase 2**：把 EASec findings 导入当前 ARTEX 任务，组件关联到 `components`。  
   验收：ARTEX 任务“发现”页能看到设备评估的 critical/high，报告可合并。
3. **然后在 EASec 侧补 P0**：复测历史、证据浏览、组件库、审批记录。  
   验收：任务详情有四块新内容，且不依赖 ARTEX 的 LLM/固件功能。
4. **最后考虑**：iframe/原生页面二选一、通知、任务模板、打包。

## 6. 不建议的做法

- **不要**把 EASec 的 Python 适配器逐个重写成 Go；协议/APP 生态变化快，维护成本高。
- **不要**让浏览器直连 EASec 并暴露 Token；统一走 ARTEX Go 代理。
- **不要**把固件组件、设备 APP、服务端口混成一张表；用 `components.type`/`device_assessments` 区分。
- **不要**复制 ARTEX 的 LLM/Agent/对话/探索图；这些由 ARTEX 继续负责。
- **不要**在未跑通 ARTEX 的情况下先大改 UI；先做代理和任务标签，验证数据流。

## 7. 结论

**直接基于 ARTEX-IOT 二开是可行的，而且是最合理的产品化路径。**  
最佳形态不是“把 EASec 塞进 ARTEX 单体”，而是：

> ARTEX-IOT 作为控制面与任务/固件/审批/UI；EASec 作为设备评估微服务；通过 Go 代理 + MCP + Skill + findings/components 导入连接。

这样既能保留 ARTEX 的完整生态，又能把 EASec 的 APK 逆向、协议适配、PoC oracle 和实机验证能力无缝加进去。