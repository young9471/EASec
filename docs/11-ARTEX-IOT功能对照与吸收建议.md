# 11 · ARTEX-IOT 功能对照与吸收建议

> 目的：盘点 ARTEX-IOT 的实际功能，判断哪些应吸收进 EASec、哪些继续交给 ARTEX-IOT、哪些不该重复造。
> 依据：`third_party/ARTEX-IOT` @ `a81c55a` 的前端页面、`server/` 路由、`db/schema.sql`、`agent/` 与 `skills/`。

## 1. ARTEX-IOT 功能地图

### 1.1 任务与编排

| 功能 | 证据 | 说明 |
| --- | --- | --- |
| 任务列表/详情 | `web/src/app/(main)/function/tasks/` | 状态、目标进度、漏洞 严/高/中/低、运行 Worker、Token、运行时长、暂停/恢复/归档/删除 |
| 任务分类/模板/归档 | `task_categories`、`task_templates`、`task_archives` | 批量分类、模板复用、归档 |
| 任务目标/约束/范围 | `goals.go`、`constraints.go`、`task_scope` | 目标、约束、授权范围 |
| 规划器 + Worker | `planner.go`、`worker`、`exploration_*` 表 | 规划器产生意图，Worker 执行并回写事实/发现 |
| 双图模型 | `exploration_nodes/edges/anchors` | 资产图 + 探索图；goal/intent/fact/finding/hint 节点 |
| 探索链路 | 任务详情「探索链路」标签、`graph.png` | 可视化派生/意图链/产出/证明 |
| 播报板 / 会话 / 侧问 | `broadcast`、`chat`、`side_questions` | 任务过程对话、旁路提问 |
| 暂停/恢复/控制 | `task_control_routes` | 单意图/批量控制 |

### 1.2 发现、复测、报告

| 功能 | 证据 | 说明 |
| --- | --- | --- |
| 跨任务发现汇总 | `findings.png` | 总数/待处理/严重/高危/中危/低危统计 |
| 分组与过滤 | `/api/exploration/findings/groups` | 全部 / 按任务 / 按组件；等级/状态/类型/任务过滤 |
| 导出 | `report/findings.go`、`/export` | md-single / md-zip / csv / json / 单条产物 zip / 流量 |
| 单条发现详情 | `findings/detail` | 证据、组件、流量、报告、PoC、谱系 |
| 复测 | `/api/exploration/findings/{id}/retests` | 独立会话复测；结论（复现/修复/不确定）、证据、终端录屏 |
| 复测录屏 | `finding_retest_recordings` | 终端录制、回放 |
| 判重/合并/谱系 | `merge.png`、`lineage.tsx` | 重复发现合并、来源追踪 |
| 深入验证 | `deepen` | 对单条发现继续深挖 |
| 报告 | `report/report.go`、任务「报告」标签 | Markdown 报告，按任务/发现生成 |

### 1.3 组件与固件

| 功能 | 证据 | 说明 |
| --- | --- | --- |
| 组件库 | `component.png`、`components` 表 | 类型/名称/版本/二进制/固件/厂商/状态 |
| 组件 DSL 查询 | `/api/components?dsl=` | 组件检索 |
| 任务-组件关联 | `task_component_links` | 漏洞挂组件，按组件聚合 |
| 组件覆盖图 | 任务「组件覆盖图」 | 组件 × 测试覆盖 |
| 固件解包/身份 | `skills/firmware-extract` | binwalk/unsquashfs/jffs2/ubifs |
| IDA 无头反编译 | `decompile.png`、`decompile_jobs` | 函数列表、伪代码、调用者/被调用者、地址搜索、下载 |
| 组件经验库 | 上游设计 | loader shim、沙箱设置、断言经验 |

### 1.4 证据、流量、工作空间

| 功能 | 证据 | 说明 |
| --- | --- | --- |
| MITM 代理 | `traffic/`、`/api/traffic` | 录制请求/响应，关联发现 |
| 流量绑定 | `finding_traffic_bindings` | 单条发现的流量证据 |
| 证据快照 | `traffic_evidence_snapshots` | 请求/响应快照 |
| 工作空间 | `workspace` 页面、`/api/workspace/*` | 任务文件浏览/上传/删除 |
| 工具执行 | `commands` 页面、`/api/commands` | 命令历史、统计 |
| 日志 | `logs` 页面、`server_logs` | 运行日志与审计 |

### 1.5 安全与人机协同

| 功能 | 证据 | 说明 |
| --- | --- | --- |
| 拦截规则 | `intercept.png`、`intercept_rules` | 按正则/目标/类型拦截命令；优先级、启用、允许/禁止 |
| 待审批 | `intercept_pending` | Agent 操作进入人工审批 |
| 审批记录 | `/api/intercept/history` | 命令、参数、命中规则、放行理由、执行详情 |
| 模型兜底判定 | `/api/intercept/judge` | 未命中规则时由模型判定 |
| 工具范围 | `intercept/tool-config` | 8 类工具拦截范围 |

### 1.6 Agent / LLM / MCP / Skill

| 功能 | 证据 | 说明 |
| --- | --- | --- |
| Agent 管理 | `agents` 表、`system/agents` | Agent、提示词、变量、触发器、可见性 |
| LLM 管理 | `llm_profiles`、`llm_profile_health` | 模型池、健康检查、重试策略 |
| LLM 录制 | `llm-records` | 每次模型调用记录、按模型/任务统计 |
| MCP 服务 | `mcp_servers`、`mcp_tools_cache` | 远程 MCP 服务器、工具缓存 |
| Skill | `skills/`、`skill_usage` | Skill 上传/删除/文件浏览/使用统计/可见性 |
| 自定义工具 | `tools`、`tool_usage` | 工具管理 |
| 对话 | `chat` 页面 | 人与 Agent 对话 |

### 1.7 通知与运维

通知渠道（钉钉/飞书/Telegram/邮件/Webhook）、投递记录/重试、调度器、自更新、审计、设置。

## 2. EASec 已有 vs 建议

| ARTEX-IOT 功能 | EASec 现状 | 建议 |
| --- | --- | --- |
| 任务列表/详情 | 有 Campaign 列表/详情（发现/覆盖率/报告/PoC） | **吸收多标签与进度**：加复测、证据、组件、审批标签 |
| 任务目标/约束/范围 | 有 ScopeGuard + profile | 保持；可加“授权说明”字段 |
| 探索图/播报板 | 无（确定性编排，无 LLM 探索） | **不复制**；需要时由 ARTEX 承载 |
| 发现汇总/过滤 | 有跨 Campaign 发现页 | **吸收分组/导出/单条包** |
| 复测 | 只有最近一次 verification，覆盖写 | **优先吸收复测历史**（每次记录 verdict/oracle/时间） |
| 复测录屏 | 无 | **暂不做**；可后续接 asciinema/录屏 |
| 判重/合并/谱系 | 无 | 暂不做；EASec check_id 已较稳定 |
| 单条发现详情 | 有抽屉（细节/证据/PoC/修复） | 已接近；加“复测历史”即可 |
| 报告 | 有 MD/HTML/CSV/JSON + manifest | 已超过 ARTEX 单任务报告；保持 |
| 组件库 | 无独立页面（profile 内有端点） | **优先吸收**：设备/APP/服务组件聚合页 |
| 组件 DSL/覆盖图 | 无 | P1；先做筛选/统计 |
| 固件解包/IDA 反编译 | 无 | **交给 ARTEX**；EASec 通过 MCP/链接关联 |
| MITM 流量 | 无 | **交给 ARTEX 或独立代理**；EASec 只保存协议证据 |
| 工作空间/证据浏览 | 只有 evidence 单条接口 | **吸收证据列表/浏览/下载** |
| 命令执行/日志 | audit.jsonl + verification transcript | 已有基础；可加 UI 查看 |
| 拦截规则/审批 | 有安全等级 + `--allow-intrusive`，无规则引擎/审批记录 | **优先吸收审批记录**；规则引擎 P1 |
| Agent/LLM/对话 | 无 | **不复制**；ARTEX 强项 |
| MCP/Skill 管理 | 有 MCP server + skill 文件 | **吸收状态页**；上传/可见性交给 ARTEX |
| 通知/调度/自更新 | 无 | P2 或留给 ARTEX |
| 任务模板/分类/归档 | 无 | P1；Campaign 模板化 |

## 3. 建议吸收的优先级

### P0：让 EASec 任务详情接近 ARTEX 的“工作台”体验

1. **复测历史**
   - `PocRunner` 每次验证追加 `poc/<finding>/verification_history.jsonl`；
   - API `GET /api/campaigns/{id}/findings/{fid}/retests`；
   - UI 任务详情新增“复测”标签，展示时间/verdict/oracle/操作者/target；
   - 不覆盖旧记录，支持修复前后对比。
2. **证据浏览**
   - API `GET /api/campaigns/{id}/evidence` 返回 evidence 列表；
   - UI 任务详情新增“证据”标签，支持文本预览、SHA-256、下载；
   - 这是 ARTEX “工作空间 + 证据快照”的轻量版。
3. **组件库**
   - API `GET /api/components` 聚合 campaign/profile：设备、APP、服务、BLE/DDS/MQTT；
   - UI 新增“组件库”页面，按类型/任务/厂商过滤；
   - 与 ARTEX 的 `components` 表字段保持一致，便于导出。
4. **intrusive 审批记录**
   - 在 PoC 验证前记录操作者、理由、target、finding、规则、时间；
   - UI 任务详情新增“审批”标签；
   - 规则引擎可先不做，先用“安全等级 + 显式 allow_intrusive + 审批记录”。

### P1：接近 ARTEX 的发现/报告能力

5. **发现导出增强**：单条 finding 一个 zip（report + poc + evidence + verification）。
6. **发现分组**：按任务/组件/严重等级分组；已有筛选，补分组视图。
7. **Campaign 模板/归档/分类**：把 profile + packs + safety 存为模板。
8. **通知渠道**：Webhook/企微/钉钉/飞书，任务完成/严重发现触发。
9. **证据下载与打包**：按 campaign/finding 打包，复用 manifest。

### P2：按需增强

10. **规则拦截引擎**：把 `ScopeGuard` 扩展为可配置规则（host/port/method/payload/正则），命中拒绝/审批。
11. **复测录屏**：asciinema/终端录制，接入 finding 详情。
12. **组件覆盖图**：组件 × check 的覆盖矩阵。
13. **报告模板**：厂商披露版/内部版/英文摘要。

### 不建议在 EASec 重做

- LLM/Agent 管理、对话、探索图、播报板、侧问 → ARTEX 控制面。
- 固件解包、IDA 反编译、组件经验库 → ARTEX-IOT。
- MITM 流量代理、工作空间文件管理 → ARTEX 或独立代理。
- 通知/调度/自更新/多用户权限 → ARTEX 或平台层。

## 4. 融合方式

```
ARTEX-IOT 任务详情
  ├── 固件 / 组件 / 反编译 / 流量 / 复测录屏   (ARTEX)
  └── 「设备评估」标签
        ├── 打开 EASec Campaign（新窗口/iframe）
        ├── MCP 调用 easec.run_assessment / verify_poc / build_report
        └── 回写 findings / components / evidence 路径
```

推荐落地顺序：

1. **EASec 侧**先加“复测历史/证据/组件/审批”四个标签与 API；
2. **ARTEX 侧**在任务详情加一个“设备评估”入口，读取 EASec `/api/campaigns/{id}`；
3. 用 MCP 让 ARTEX Agent 直接启动 EASec Campaign，不依赖人工切页面；
4. 最后再考虑把 EASec 的组件导出到 ARTEX `components` 表（字段已对齐）。

## 5. 结论

ARTEX-IOT 的功能广度主要来自“LLM 任务编排 + 固件/组件 + 证据/复测 + 审批 + Agent 平台”。
EASec 不需要复制它的 LLM/固件/流量层；最值得吸收的是**任务级工作台体验**：

- 复测历史（而不是覆盖最近一次）
- 证据浏览/下载
- 组件库
- intrusive 审批记录

这四项能显著提升 EASec 的“可审计、可复现、可复测”，且与现有 Campaign/Evidence/PoC 数据模型天然兼容。