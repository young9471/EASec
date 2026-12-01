# 13 · EASec Platform 二开实施记录与真机验证（基于 ARTEX-IOT）

> **品牌边界**：对外产品名为 **EASec**（EASec Platform 控制面 + EASec Engine 评估面）；源码树、Go module、数据目录保留上游 ARTEX-IOT 命名，方便继续合并上游更新。
>
> 本次完成了 EASec Platform 侧 APP 逆向 / 实机验证 / 评估总览的薄二开，并用真实越疆 ROVER（有线 `192.168.5.2`）通过了代理启动评估。

## 1. 改动清单

### 1.1 ARTEX-IOT（Go）

| 文件 | 改动 |
| --- | --- |
| `server/device_assess.go`（新增） | `/api/device-assessment/*` 反向代理到 EASec；服务端注入 `EASEC_API_TOKEN`；本地 health 探针 |
| `server/server.go` | 注册 `GET /api/device-assessment/health`、`/api/device-assessment`、`/api/device-assessment/` 路由；沿用 ARTEX JWT 鉴权 |

环境变量：

```bash
EASEC_BASE_URL=http://172.26.0.1:8098   # EASec 地址
EASEC_API_TOKEN=...                      # 可选；浏览器不接触
```

路径映射：`/api/device-assessment/campaigns` → EASec `/api/campaigns`，`/health` → `/api/health`，`/app/upload` → `/api/app/upload`。

### 1.2 ARTEX-IOT（Next.js）

| 文件 | 改动 |
| --- | --- |
| `web/src/navigation/sidebar/sidebar-items.ts` | 新增侧边栏 APP 逆向 / 实机验证 / 评估总览 |
| `web/src/app/(main)/function/device-assessment/page.tsx` | EASec 原生工作台：总览 / APP 逆向 / 实机评估 / 任务与发现 / 知识库 |
| `web/src/app/(main)/function/device-assessment/_components/` | 五个标签页、Campaign/APP 详情抽屉、共享 UI 与类型 |
| `web/src/app/(main)/function/tasks/detail/_tabs/device-tab.tsx`（新增） | 任务详情“设备评估”标签：Campaign 列表 + 打开工作台 |
| `web/src/app/(main)/function/tasks/detail/page.tsx` | 注册 `device` 标签 |

**ARTEX 现在是主入口**，EASec 自带控制台（`:8099`）保留为调试/无 ARTEX 环境的后备，不再作为日常使用界面。

工作台能力：

- **总览**：EASec 在线状态、任务/发现/已验证/APP 统计、最近评估、Mock 演示入口、安全边界
- **APP 逆向**：拖拽上传 APK、分析列表、设备画像/端点/协议面/静态发现/证据详情，一键带入实机评估
- **实机评估**：设备模板自动填主机、Profile 路径、target、安全等级、检测包多选、PoC 验证、intrusive 门控
- **任务与发现**：搜索/状态/等级过滤；详情抽屉内查看发现、覆盖、PoC 脚本、HTML 报告；支持 PoC 重验、复制/下载、重建报告、导入 EASec 原生发现、导出文件
- **任务关联**：导入时可选择一个 ARTEX 任务；任务详情“设备评估”标签显示已关联 Campaign，并可直接“关联本任务”
- **知识库**：10 个检测包与全部检测项、5 个设备模板、安全边界说明

### 1.3 构建与运行

```bash
# Go 1.26.3 portable
tools/go/bin/go build ./cmd/artex

# Windows 下 package.json 的 NEXT_EXPORT=1 写法不生效，需：
cd web && NEXT_EXPORT=1 npx next build

# 嵌入前端 + 交叉编译 Linux
cp -r web/out/. server/webui/dist/
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  GOPROXY=https://goproxy.cn,direct GOSUMDB=off \
  tools/go/bin/go build -tags embedui -o dist/easec-platform-linux ./cmd/artex
```

运行环境：

- WSL Ubuntu 22.04 + PostgreSQL 14
- DB：`artex` / 用户 `artex`
- ARTEX 监听 `:8787`
- EASec 监听 `0.0.0.0:8098`（WSL 通过 `172.26.0.1:8098` 访问）
- EASec Platform：`http://172.26.1.248:8787/function/device-assessment`（WSL IP 可变，用 `wsl hostname -I` 查）
- 独立入口：`/function/app-reverse`、`/function/live-device`
- EASec 独立控制台（备用）：`http://127.0.0.1:8099/`

## 2. 真机验证

目标：

```
型号: RoverX1
SN: SL62024EXE1011A47005
有线: 192.168.5.2
controller: 1.3.1.0-stable-1aa40763f-202611041836-CN
system: v1.2.3
algs: 1.3.1.0-stable+0bfa00c.202611041828
```

通过 ARTEX 代理启动：

```http
POST /api/device-assessment/campaigns
{
  "mock": false,
  "profile_path": "F:/CC-projects/Dodot/EASec/profiles/dobot_rover.yaml",
  "target": "192.168.5.2",
  "safety": "read_only",
  "verify_pocs": true,
  "allow_intrusive": false,
  "packs": ["robotdog-network", "ros2-dds", "ot-bus", "grpc-robotics"]
}
```

结果：

```
Campaign: campaign-1796030518
findings: 11
verified: 4
coverage: 14（executed 11 / no_finding 2 / skipped 1）
severity: high 7 / medium 4
report: runs/campaign-1796030518/report/report.html
manifest: 36/36 OK
```

同机直连复跑（8 packs，含 android-live/ble/mqtt/mavlink）`runs/dog_live_20261130`：

```
findings: 11   verified: 4
coverage: 19（executed 11 / no_finding 4 / skipped 4）
manifest: 39/39 OK
```

直连与 ARTEX 代理的 findings/verified 一致；直连多出的检测项来自额外 packs 与 BLE/CAN/ADB 跳过记录。

发现：

| ID | 等级 | 状态 | 内容 |
| --- | --- | --- | --- |
| RD-API-001 | high | verified | 未授权读取 SN/UID/版本/连接状态 |
| RD-API-002 | high | verified | 动作列表未授权枚举（含 JUMP/BACK_FLIP 等） |
| RD-GO2RTC-001 | high | verified | 1984 go2rtc `/api/streams` 未授权 |
| ROS2-DDS-001 | high | verified | DDS domain 0 无安全，抓到 10 个 participant |
| RD-DEBUG-001 | high | observed | 65500 直接输出运行日志 |
| RD-NET-002 | high | observed | 22/502/1984/50051/65500 等高价值端口开放 |
| GRPC-001 | high | observed | 50051 HTTP/2 暴露（健康检查 UNIMPLEMENTED） |
| OT-MODBUS-001 | medium | observed | 502 Modbus 可达，返回异常响应但无认证 |
| RD-API-003 | medium | observed | `/settings/emergencyStop` 路由存在（405，未调用） |
| RD-OTA-001 | medium | observed | OTA 升级状态/进度未授权可读 |
| RD-NET-001 | medium | observed | 端口暴露面基线 |

PoC 验证：

```
RD-API-001  http_unauth_read   confirmed  status=200, snCode
RD-API-002  http_unauth_read   confirmed  status=200, actions[]
RD-GO2RTC-001 http_unauth_read confirmed  status=200, camera1
ROS2-DDS-001 dds_passive       confirmed  packets=10, participants=10
```

安全边界：

- 全程 `read_only`；未发送运动、急停、动作 ID、OTA 写入或 intrusive 命令注入。
- `RD-RCE-001`（intrusive）被安全门控跳过。
- BLE/CAN/Android 因本机无蓝牙/CAN/ADB 设备而跳过，coverage 中记录原因。

## 3. ARTEX 代理验收

```bash
# ARTEX 登录后
GET /api/device-assessment/health
→ {"configured":true,"reachable":true,"upstream":{"name":"EASec","version":"0.1.0","packs":10}}

GET /api/device-assessment/campaigns
→ 返回 EASec Campaign 列表

POST /api/device-assessment/campaigns
→ {"job_id":"campaign-1796030518","run_dir":"...","status":"queued"}

GET /api/device-assessment/campaigns/campaign-1796030518/findings
→ 11 条

GET /api/device-assessment/campaigns/campaign-1796030518/report/report.html
→ 200 text/html，55 KB

GET /api/device-assessment/campaigns/campaign-1796030518/poc/RD-GO2RTC-001
→ 脚本 + confirmed
```

EASec Platform 页面 `/function/device-assessment` 静态导出成功（Next.js route list 中包含该页面），并在 IAB 中实测：总览、任务与发现、Campaign 详情（11 findings / 4 verified）、PoC 脚本、APP 详情（真实 ROVER APK）均正常渲染。任务详情“设备评估”标签已编译进前端。

### 3.1 原生 findings 导入与任务关联

新增 EASec Platform 侧接口：

```
POST /api/device-assessment/campaigns/{id}/import-findings
body: {"task_id": 1, "update_status": false}

GET /api/device-assessment/tasks/{task_id}/campaigns
```

行为：

- 读取 EASec `/api/campaigns/{id}/findings`，写入 ARTEX `findings` 表。
- 去重键：
  - Campaign findings：`easec:v2:<task>:<deviceHash>:<firmwareKey>:<check>|c=<campaign>`，同一任务/设备/固件/检测项跨 Campaign 更新同一行。
  - `firmwareKey` 优先取 Profile 固件版本；为空时取 Campaign 摘要里的 `firmware_sha256`（流水线在启动 Campaign 时写入），因此自动导入和界面手动重导使用同一指纹。
  - APP findings：`easec-app:v2:<task>:<analysisHash>:<check>`（不随固件变化）。
  - 固件 findings：`easec-fw:v2:<task>:<firmwareHash>:<check>`。
  - 旧 `easec:<campaign>:<finding>` worker 作为 alias 迁移到稳定键。
- 状态映射：EASec `verified → confirmed`，其余 `pending`；`info → low`。
- 默认保留人工处置状态（fixed/ignored/risk_accepted），只有 `update_status=true` 才覆盖。
- 指定 `task_id` 时同时创建 `exploration_nodes(kind=finding)`，因此会出现在任务详情“发现”标签；不指定则为全局独立发现。
- UI：Campaign 详情“导入 ARTEX 发现”对话框可选任务；任务详情“设备评估”标签可对未关联 Campaign 直接“关联本任务”。

实测（任务 #1，两个 ROVER Campaign）：

```
首次导入: created 11
重复导入: created 0 / updated 11（无重复行）
任务 findings: 22（两个 Campaign 各 11）
状态保护: 人工改 fixed 后，update_status=false 仍为 fixed；true 时恢复 confirmed
页面: 导入对话框、任务关联列、EASec 原生“发现”页均正常
```

跨 Campaign 去重验收（任务 #7，同一分析/设备/固件连续跑两次）：

```
run1: APP 7 + 固件 4 + Campaign 15 → 任务 26 条
run2: APP created 0 / updated 7
      固件 created 0 / updated 4
      Campaign created 0 / updated 15
任务 findings: 26（无重复 vulnclass）
稳定键: easec:v2:<task>:<deviceHash>:<firmwareKey>:<check>|c=<campaign>
```

同一 Campaign 手动重导的一致性验收（任务 #9，修掉“管道导入有固件 SHA、手动导入没有”导致重复建行的问题）：

```
campaign-1796131960 首次导入: created 15
界面手动重导: created 0 / updated 15
任务 findings: 26（APP 7 / 固件 4 / 检测 15）
Campaign 摘要 firmware_sha256: fc32d302…c0a506（p4.bin）
```

### 3.2 一键实机评估流水线

新增：

```
POST /api/app/analyses/{id}/calibrate      # EASec：APK 画像 + 人工基线 → profile.live.yaml
POST /api/device-assessment/pipelines      # EASec Platform：启动整条链
GET  /api/device-assessment/pipelines/{id}
```

流水线阶段：

1. **校准**：加载 APK 画像和人工/固件基线，合并 APP/BLE/云端/缺失端点，按目标地址绑定本机端点。
2. **导入 APP 静态发现**：把本次 APK 分析的 observations 先写入任务，目标不可达时也保留静态结果。
3. **固件静态检查（可选）**：若提供固件路径，调用 EASec `/api/firmware/analyze`，扫描镜像类型、熵、凭据/密钥线索、调试组件、硬编码 URL，并把固件 findings 一并导入任务。
4. **目标预检（仅在线）**：先按校准 Profile 的 TCP 端口探测；TCP 全部失败时被动监听 UDP 14550（MAVLink 帧）和 UDP 7400（DDS/RTPS 多播），观察到目标流量才算可达。全部失败直接 `failed`，不会进入 Campaign。
5. **启动**：用校准后的 `profile.live.yaml` 启动只读/可逆实机 Campaign。
6. **检测 + PoC**：轮询 Campaign，按安全等级执行检测并自动验证 PoC。
7. **导入**：把检测 findings 和固件 findings 写入 EASec 原生发现表；指定 `task_id` 时同时创建任务 finding 节点；已确认的 PoC 脚本和流量证据一并复制到任务 PoC 目录。

UI：APP 逆向列表和详情都有“一键评估”，可选择：

- **验证模式**：在线（真实设备）/ 离线（内置 Mock，不接触设备）
- **固件可选**：不提供也能评估；提供后写入校准 Profile 的 `source.firmware_path` 和 notes
- 设备基线 Profile、关联任务、安全等级、是否自动验证 PoC

实测：

```
真实 ROVER（192.168.5.2）当时离线
→ 流水线完成但 0 findings（检查项全部 no_finding），说明目标不可达不会被误报

离线模式（内置 Mock，不提供真实设备）
→ campaign-1796122035
   findings 15 / verified 7
   coverage 19（executed 15 / skipped 4）
   APP 逆向：7 条静态发现
   固件 p4.bin：4 条静态发现（1 high / 1 medium / 1 low / 1 info）
   导入任务 #4：APP 7 + 固件 4 + 检测 15 = 26 条
   7 个 PoC/exp 脚本同步到任务 PoC 目录并绑定 finding

目标预检失败（真实 ROVER 离线）
→ 192.168.5.2 的 22000/22001/22002/1984/9628/50051/65500/502/8554/22/23 全部连接失败
→ UDP 14550/7400 也未观察到 MAVLink/DDS 流量
→ pipeline failed at preflight（24.1s），未创建 Campaign
→ 已导入的 7 条 APP 静态发现仍保留在任务 #4

UDP 兜底成功（合成 MAVLink 帧到 127.0.0.1:14550）
→ TCP 全部失败，但预检 done: TCP 无响应，但观察到 MAVLink/14550
→ Campaign 正常启动（campaign-1796127745），MAVLink finding 被检出

目标预检成功（WSL 可达 172.26.0.1:8098）
→ 预检 done: 端口 8098 可达
→ campaign-1796125927 completed
```

### 3.3 PCAP 流量证据

PoC 执行时在子进程注入 `sitecustomize`，只记录该 PoC 进程的 socket 行为（connect/connect_ex/send/sendall/sendto/recv/recv_into/recvfrom），落盘 `traffic.jsonl`，结束后转换成标准 pcap（经典 pcap、DLT 101、IPv4/TCP/UDP、校验和正确）和 `traffic.summary.json`。不是全流量镜像，也不抓其他进程或内核流量。

产物：

```
runs/<campaign>/poc/<finding>/capture/traffic.pcap
runs/<campaign>/poc/<finding>/capture/traffic.jsonl
runs/<campaign>/poc/<finding>/capture/traffic.summary.json
tasks/<task>/poc/campaign-<id>_<finding>.py
tasks/<task>/poc/campaign-<id>_<finding>.pcap
tasks/<task>/poc/campaign-<id>_<finding>.jsonl
```

EASec 下载接口：

```
GET /api/campaigns/{campaign}/poc/{finding}/capture/traffic.pcap
GET /api/campaigns/{campaign}/poc/{finding}/capture/traffic.jsonl
GET /api/campaigns/{campaign}/poc/{finding}/capture/traffic.summary.json
```

finding evidence 中会写入：

```
- 流量证据: `traffic.pcap`（2 packets, tcp=2, udp=0, http_req=1）
- 任务流量文件: `campaign-1796131960_RD-API-001.pcap` / `campaign-1796131960_RD-API-001.jsonl`
```

验收（任务 #9，离线 Mock，`verify_pocs=true`）：

```
campaign-1796131960: 15 findings / 7 verified
7 个 PoC 各生成 pcap + jsonl，任务 PoC 目录共 21 个文件（7 py + 7 pcap + 7 jsonl）
RD-API-001: 431 字节 pcap，含 `GET /properties/snCode HTTP/1.1` 与 `EASEC-MOCK-SN-0001`
MQTT-001: 19 个 TCP 包；ROS2-DDS-001: 20 个 UDP 包；OT-MODBUS-001: 3 个 TCP 包
手动重导: created 0 / updated 15，任务仍为 26 条
```

限制：只覆盖 PoC 进程主动建立/使用的 socket；TLS 记录的是密文；不记录 payload 以外的系统调用。流量文件属于本地证据，可能含设备响应中的标识信息，对外分享前仍需脱敏复核。

![任务 PoC 目录中的脚本、PCAP 与 JSONL](screenshots/easec-task-pcap-files.png)

固件扫描是基础静态 triage（镜像类型、熵、字符串线索、URL/调试标记），不替代完整的固件解包、文件系统审计、CVE 匹配和签名校验；当前对 128MB 镜像扫描前 64MB 字符串并记录 `scan_truncated=true`。最终任务 #4 的发现截图见 `docs/screenshots/easec-rover-complete-findings.png`，PoC/exp 脚本截图见 `docs/screenshots/easec-rover-poc-scripts.png`。

任务级报告会汇总 APP / 固件 / 网络三类 findings，并包含 PoC 输出、Oracle、HTTP 请求/响应详情（截图 `docs/screenshots/easec-task-report.png`）；网络 findings 的 summary 会带 `[来源: 离线 Mock / target]` 或 `[来源: 在线实机 / target]`。在线目标 0 findings 时流水线会给出 `warning`，避免把“目标不可达”误判为“无漏洞”。

流水线状态保存在内存中；Campaign 目录、报告、原生 findings 和任务节点是持久产物。

## 4. 已知问题

1. **Windows 原生编译 ARTEX 失败**：上游 `server/decompile.go`、`server/finding_retests.go` 使用 Linux 专用 `syscall.Setpgid/Kill/Statfs`。当前通过 WSL/Linux 运行；后续可加 `proc_unix.go`/`proc_windows.go` 平台抽象后支持 Windows。
2. **WSL 的 localhost 转发未生效**：Windows 浏览器需用 WSL IP（如 `172.26.1.248:8787`），不是 `127.0.0.1:8787`。
3. **ARTEX 首次登录密码**：WSL 测试实例已初始化；部署时请重新初始化并修改密码。
4. **前端构建脚本**：`npm run build:static` 的 `NEXT_EXPORT=1` 是 Unix 写法，Windows 需 `NEXT_EXPORT=1 npx next build`。
5. **固件扫描是启发式**：字符串/熵扫描可能漏报或误报，不能替代完整固件审计；固件输入当前不做刷写。
6. **流水线状态不持久化**：服务重启后 `/pipelines/{id}` 记录丢失；Campaign 和 findings 本身不受影响。
7. **UDP 预检依赖目标主动发流量**：MAVLink/DDS 兜底是被动监听，目标不发送心跳/发现包时仍会判不可达；纯 UDP 且静默的设备需要离线模式或主动探测扩展。
8. **任务关联不是独立外键表**：通过 finding 的稳定 worker（`|c=<campaign>`）反推 Campaign；去重后任务只显示最新 Campaign，历史 Campaign 仍在 EASec 列表里。后续可加 `device_assessments` 表做完整关联历史。
9. **PCAP 只覆盖 PoC 进程 socket**：不抓其他进程/内核流量，TLS 为密文；作为 PoC 证据足够，但不能替代设备侧全流量镜像。
10. **旧 Campaign 没有 `firmware_sha256` 摘要字段**：本次修复前完成的 Campaign 手动重导仍可能按旧键建行；新 Campaign 自动/手动导入一致。

## 5. 下一步

1. 加 `device_assessments` 表，把任务-Campaign 关联从 worker 标记升级为稳定外键。
2. Windows 平台抽象，产出 `artex.exe`。
3. 打包 `start_all.bat`：启动 EASec + WSL Postgres + ARTEX，并打开浏览器。
4. EASec 侧补复测历史、证据浏览、组件库、审批记录（ARTEX 对应体验）。
5. 可选：Campaign 完成后自动导入 findings（按任务或全局策略）。