# EASec · 具身智能设备安全评估平台

面向**具身智能机器人、机器狗、无人车/车机**的安全评估平台。输入设备 APP（APK）与/或实机地址，自动完成：

- APP 逆向与设备画像（Manifest、导出组件、硬编码凭据、BLE UUID、本地端口、云 API）
- 自动化渗透测试（网络/HTTP/OTA/MQTT/DDS/Modbus/gRPC/BLE/MAVLink/CAN/ADB）
- 机器狗/机器人网络安全脆弱性分析（Dodot ROVER 测试方法论产品化）
- 证据化的漏洞报告（Markdown/HTML/CSV + SHA-256 清单）
- PoC/exp 脚本自动生成 + 隔离验证（oracle 判定）
- 实机在线测试（显式授权 + 安全门控）
- **EASec Platform**：基于 **ARTEX-IOT** 二开的控制面（任务/UI/审批/Agent），EASec Engine 作为评估面；已加入 Go 反向代理、APP 逆向与实机验证入口（见 [docs/13](docs/13-ARTEX-IOT二开与真机验证.md)）

> 仅用于**你拥有或获得书面授权**的设备与网络。默认 Mock 模式不会接触真实设备；intrusive 检测/PoC 必须显式授权。详见 [安全与合规](docs/07-安全与合规.md)。

> **产品名**：EASec；控制面 EASec Platform 基于 AGPL-3.0 的 ARTEX-IOT 二开，内部 module/数据目录保留上游命名以便合并更新。

---

## 快速开始

> **打不开？** 不要双击 `index.html`；先启动服务，再访问 `http://127.0.0.1:8099/`。
> Windows 可直接双击根目录的 **`start_easec.bat`**（自动装依赖、启动并打开浏览器）。

```bash
cd EASec
python -m pip install -r requirements.txt        # Python 3.10+
python -m easec doctor                           # 检查依赖/工具/知识库

# 1) 只跑实验室 Mock：完整检测 + PoC 验证 + 报告
python -m easec demo --out runs/demo

# 2) 真实设备 APP 作为输入（同时静态分析 + Mock 在线验证）
python -m easec demo --apk "path\to\ROVER.apk" --out runs/demo_apk

# 2b) 车联网/T-Box Mock 场景
python -m easec demo --vehicle --out runs/demo_vehicle

# 3) 只分析 APP
python -m easec app analyze path\to\device.apk --out runs\device-app

# 4) 实机只读评估（必须显式 target 且在授权范围）
python -m easec assess run --profile runs\device-app\profile.yaml \
  --target 192.168.8.58 --safety read_only --out runs\device-live

# 5) Web 控制台 + API + MCP（ARTEX-IOT 接入点）
python -m easec serve --host 127.0.0.1 --port 8099
# http://127.0.0.1:8099/        控制台
# http://127.0.0.1:8099/api/docs API 文档
# http://127.0.0.1:8099/mcp     MCP Streamable HTTP
```

## 前端入口

### EASec Platform（主入口）

从 2026-11-30 起，日常使用 **EASec Platform 原生工作台**（基于 ARTEX-IOT 二开），不再依赖 EASec 独立控制台：

`http://<WSL-IP>:8787/function/device-assessment`（WSL IP 用 `wsl hostname -I` 查）

![EASec 评估总览](docs/screenshots/easec-overview.png)

![EASec APP 逆向](docs/screenshots/easec-app-reverse.png)

![EASec 一键实机评估](docs/screenshots/easec-pipeline.png)

![任务 PoC 脚本与 PCAP 流量证据](docs/screenshots/easec-task-pcap-files.png)

| 标签 | 能力 |
| --- | --- |
| 总览 | EASec 状态、任务/发现/APP 统计、最近评估、Mock 演示 |
| APP 逆向 | 拖拽上传 APK、设备画像/端点/协议面/静态发现/证据、一键带入实机 |
| 实机评估 | 设备模板、Profile/target、安全等级、检测包多选、PoC 验证、intrusive 门控 |
| 一键评估 | APK 画像自动合并设备基线 → 在线 TCP + UDP MAVLink/DDS 预检 → 可选固件静态检查 → 离线 Mock/在线实机 → PoC 验证 + PCAP 流量抓取 → findings 导入任务 |
| 任务与发现 | 任务过滤、发现/覆盖/PoC/报告详情、PoC 重验/复制/下载、重建报告、导入 EASec 原生发现、跨 Campaign 去重、导出文件 |
| 统一报告 | 任务报告汇总 APP + 固件 + 网络 findings，含 PoC 输出、Oracle、HTTP 请求/响应、PCAP 流量证据 |
| 知识库 | 10 packs / 35 checks、5 个设备模板、安全边界 |

导入原生发现：

- **一键评估**：APP 逆向列表/详情 → “一键评估”，可选在线实机或离线 Mock；固件可选，提供后执行基础静态检查（镜像类型/熵/凭据/调试标记/URL）并把固件 findings 一并导入任务。
- Campaign 详情 → “导入 EASec 发现”，可选择一个 EASec 任务；重复导入按稳定键 `easec:v2:<task>:<device>:<firmware>:<check>|c=<campaign>` 更新，不会重复建行。
- 任务详情 → “设备评估” → “关联本任务”，把该 Campaign 的 findings 导入并绑定当前任务。
- 默认保留人工处置状态；只有勾选“覆盖已有处置状态”才会重置。
- PoC 验证会记录该 PoC 进程的 HTTP/TCP/UDP socket 流量，生成 `traffic.pcap` + `traffic.jsonl`，并随 PoC 脚本复制到任务 PoC 目录。

### EASec 独立控制台（备用/调试）

无需 Node 构建，由 FastAPI 直接托管，视觉与信息架构参考上游 ARTEX-IOT；无 EASec Platform 环境或调试 API 时使用。

![仪表盘](docs/screenshots/dashboard.png)

| 页面 | 能力 |
| --- | --- |
| APP 逆向 | 拖拽上传 APK、画像、网络/协议面、组件权限、静态发现详情 |
| 实机验证 | Profile + target + 安全等级 + 检测包 + 自动 PoC 验证 |
| 任务详情 | 发现、覆盖率、报告导出、PoC 脚本与重新验证 |
| 发现 | 跨任务汇总与过滤 |
| 知识库 / Profile | 10 packs / 35 checks、5 个设备模板 |
| 平台集成 | Clone/Skill/MCP 状态、工具列表、配置示例 |

![APP 画像](docs/screenshots/app-detail.png)
![任务详情](docs/screenshots/campaign.png)

详见 [前端使用说明](docs/10-前端使用说明.md)。

### 真实设备验证（2026-11-30）

已用有线连接的越疆 **ROVER X1**（`192.168.5.2`，SN `SL62024EXE1011A47005`，controller `1.3.1.0-stable`）完成 `read_only` 评估，并从 EASec Platform 的评估页面通过 Go 代理启动同一次 Campaign：

```
Campaign: campaign-1796030518（ARTEX 代理）/ dog_live_20261130（直连）
findings: 11   verified: 4   severity: high 7 / medium 4
确认 PoC: RD-API-001（SN/UID/版本未授权）、RD-API-002（动作枚举）、
          RD-GO2RTC-001（camera1/camera2）、ROS2-DDS-001（10 个 RTPS participant）
证据清单: manifest.sha256 直连 39/39、ARTEX 代理 36/36 通过
```

全程未发送运动、急停、动作 ID、OTA 写入或 intrusive 命令注入；`RD-RCE-001` 被安全门控跳过。报告：`runs/campaign-1796030518/report/report.html`。

### 控制台打不开的排查

1. 必须在 `F:\CC-projects\Dodot\EASec` 目录执行 `python -m easec serve --port 8099`，或双击 `start_easec.bat`。
2. 不要双击 `easec/api/static/index.html`；它需要通过 HTTP 服务加载 `/static/*`。
3. 浏览器优先用 **`http://127.0.0.1:8099/`**；如果 `localhost` 解析到 IPv6 `::1` 而服务只绑 IPv4，会连接失败。
4. 端口占用：换端口 `python -m easec serve --port 8100`，或结束占用进程：

   ```bat
   netstat -ano | findstr :8099
   taskkill /PID <PID> /F
   ```
5. 若设置了 `EASEC_API_TOKEN`，页面会弹窗要求输入 Token；也可访问 `http://127.0.0.1:8099/?token=<token>`，之后会保存在浏览器。
6. 用 `curl http://127.0.0.1:8099/api/health` 确认服务；返回 JSON 说明服务正常，刷新/无痕窗口再看页面。

已验证的 Mock 全链路结果（`runs/final_demo_apk`）：

```
22 findings · 9 PoC verified · critical 1 / high 12 / medium 6 / info 3
report: report/report.md · report.html · findings.csv · manifest.sha256
```

---

## 架构

```
                 ┌──────────────────────────────────────────────┐
                 │              ARTEX-IOT (控制面)               │
                 │  Go + Next.js + PostgreSQL                   │
                 │  任务 / 探索图 / 组件库 / 固件审计 / UI        │
                 └───────────────┬──────────────────────────────┘
                                 │ MCP (Streamable HTTP / stdio)
                 ┌───────────────▼──────────────────────────────┐
                 │                EASec (评估面)                 │
                 │                                              │
  APK ──► APP 静态逆向 ──► DeviceProfile ──► Campaign 编排器      │
                 │        (端口/BLE/DDS/云 API)                  │
                 │                                              │
                 │  协议适配器: HTTP · MQTT · DDS/RTPS · Modbus   │
                 │             gRPC/H2 · BLE · MAVLink · CAN     │
                 │             ADB(Android) · TCP               │
                 │                                              │
                 │  知识库(10 packs/35 checks) ─► Findings      │
                 │  Evidence(SHA-256) ─► PoC 生成 ─► 隔离验证    │
                 │  Report(MD/HTML/CSV) ─► ARTEX 导出            │
                 └──────────────────────────────────────────────┘
```

核心设计：

- **双输入**：APK 自动生成设备 profile；实机目标覆盖 profile 中的本地端点。
- **安全门控**：`read_only → reversible → intrusive`，ScopeGuard 在发包前拒绝未授权目标；破坏性动作永不自动化。
- **证据先行**：每个发现绑定内容寻址证据（SHA-256），报告附完整 manifest。
- **可验证**：PoC 必须输出 `EASEC_ORACLE`，runner 依据 oracle + 退出码判定 `confirmed/not_confirmed/error`。
- **可插拔**：适配器 + YAML 检测包；新增协议/检测项无需改编排器。

---

## 能力映射（对应需求）

| 需求 | EASec 能力 | 位置 |
| --- | --- | --- |
| 输入各设备 APP | APK/ZIP 静态分析，自研 AXML 解析，UniApp/Flutter/RN 识别 | `easec/app/` |
| 自动化渗透测试 | Campaign 编排 + 34 个检测项 + 多协议适配器 | `easec/orchestrator.py`、`easec/adapters/` |
| 逆向 APP | Manifest、权限、导出组件、JS/DEX 字符串、硬编码凭据、BLE UUID、云 API、本地端口 | `easec/app/apk.py` |
| 分析狗的网络脆弱性 | 机器人/狗检测包：未授权 API、动作接口、OTA、调试口、MQTT、DDS、Modbus、gRPC、BLE | `easec/knowledge/packs/` |
| 生成漏洞报告 | 中文 Markdown/HTML + CSV + JSON + SHA-256 清单 | `easec/reporting/` |
| 写 exp 并验证 | 7 类 PoC 模板 + 进程隔离 runner + oracle | `easec/poc/` |
| 连接实体设备在线测试 | `--target` + profile；HTTP/TCP/MQTT/DDS/Modbus/MAVLink/gRPC/BLE/ADB | `easec/adapters/` |
| 借鉴 Dodot 测试思路 | Dodot 阶段/发现映射为检测包与安全等级 | [docs/02](docs/02-Dodot测试思路映射.md) |
| 基于 ARTEX-IOT 二次开发 | MCP server + Skill + findings/components 导出 | `easec/mcp/`、`easec/artex/`、`integration/artex-iot/` |

---

## 知识库

10 个检测包 / 34 个检测项：

| Pack | 覆盖 |
| --- | --- |
| `robotdog-network` | 端口暴露、未授权状态/动作/急停、日志下载、OTA 缺签名、调试口、Web 控制台、命令注入 |
| `mqtt-iot` | 匿名连接、通配符订阅、保留遥测 |
| `ros2-dds` | RTPS/DDS domain 暴露、控制/传感器 topic 线索 |
| `ot-bus` | Modbus 只读识别、CAN 只读监听 |
| `grpc-robotics` | HTTP/2 + gRPC 控制面暴露 |
| `ble-provisioning` | BLE 配网 UUID、未配对读取 |
| `uav-mavlink` | MAVLink 心跳/签名状态被动识别 |
| `app-static` | Manifest 安全标志、导出组件、凭据、TLS 绕过、明文接口、协议面、云 API、权限 |
| `android-live` | debuggable/run-as、logcat 泄露 |
| `vehicle-telematics` | T-Box 端口、MQTT、车辆 API、OTA、CAN |

---

## PoC 模板

| 模板 | 目标 | 判定 |
| --- | --- | --- |
| `http_unauth_read` | 未授权读取 | HTTP 200 + 期望字段 |
| `http_cmd_injection` | 命令注入（时间盲注） | 响应延迟 ≥ 1.5s |
| `mqtt_anon` | MQTT 匿名订阅 | CONNACK=0 + 收到消息 |
| `ota_unsigned` | OTA 缺签名 | 仅 MD5 + HTTP URL + 无签名字段 |
| `modbus_identify` | Modbus 无认证 | 有效设备标识响应 |
| `dds_passive` | DDS/RTPS 被动发现 | 收到 RTPS 包 |
| `ble_read` | BLE 未授权读取 | GATT 读成功（需 bleak） |

intrusive 模板需要 `--allow-intrusive`；runner 使用进程隔离、超时、白名单目标与最小环境变量。

---

## ARTEX-IOT 集成

```bash
# EASec 控制面（含 MCP HTTP）
python -m easec serve --port 8099

# 在 ARTEX-IOT「系统设置 → MCP」添加 http://127.0.0.1:8099/mcp
# 工具：mcp__easec__analyze_apk / run_assessment / verify_poc / build_report ...

# 安装 skill 到本地 ARTEX-IOT checkout
python integration/artex-iot/install_skill.py

# 导出 ARTEX 兼容 findings/components
python -m easec artex export --campaign runs/final_demo_apk --out runs/final_demo_apk/artex
```

### 薄二开（已实施）

EASec Platform 侧新增：

- `server/device_assess.go`：`/api/device-assessment/*` 反向代理到 EASec，服务端注入 `EASEC_API_TOKEN`
- 侧边栏 APP 逆向 / 实机验证 / 评估总览 + 任务详情“设备评估”标签
- 页面可直接启动 Mock/实机评估、上传 APK、查看 findings/报告/PoC

运行方式（WSL）：

```powershell
# 启动 WSL PostgreSQL + EASec Engine(0.0.0.0:8098) + EASec Platform(:8787)
powershell -ExecutionPolicy Bypass -File scripts\start_easec_platform_wsl.ps1

# EASec Platform：http://<WSL-IP>:8787/function/device-assessment
# 代理地址：EASEC_BASE_URL=http://172.26.0.1:8098
```

EASec Platform 基于 ARTEX-IOT（AGPL-3.0）二开，评估能力由 EASec Engine 以独立进程 + 代理/MCP 提供；完整改动、构建、真机结果与已知问题见 [docs/13](docs/13-ARTEX-IOT二开与真机验证.md)，架构取舍见 [docs/06](docs/06-ARTEX-IOT二次开发.md) / [docs/12](docs/12-ARTEX-IOT直接二开可行性.md)。

---

## 目录

```
EASec/
├── easec/
│   ├── app/            # APK/AXML/凭据/Profile
│   ├── adapters/       # 协议适配器
│   ├── knowledge/      # YAML 检测包
│   ├── poc/            # 模板/生成/验证
│   ├── reporting/      # MD/HTML/CSV/manifest
│   ├── mock/           # 实验室 Mock 设备
│   ├── api/            # FastAPI + static 控制台
│   ├── mcp/            # MCP server
│   ├── artex/          # ARTEX 导出
│   ├── orchestrator.py # Campaign
│   ├── safety.py       # ScopeGuard/脱敏
│   └── cli.py
├── profiles/           # Dobot/CyberDog2/Lite3/UGV/T-Box
├── integration/artex-iot/
├── scripts/            # start_easec_platform_wsl.ps1 等
├── docs/
├── tests/              # 32 项测试
└── third_party/ARTEX-IOT/  # 上游源码 + “设备评估”二开（含 Linux 构建产物）
```

---

## 测试

```bash
python -m pytest -q          # 32 passed
```

覆盖：CVSS、AXML（含真实 Dodot APK）、APK 提取、ScopeGuard/脱敏、MQTT、PoC 生成与验证、只读 Campaign + 报告、MCP、Profile、Markdown→HTML。

---

## 已知边界

- 固件刷写、U-Boot 动态启动、物理接口、射频空口抓包不在自动范围内（由 ARTEX-IOT/专用硬件承接）。
- DDS 只做被动发现，不加入域、不发布控制消息。
- Modbus 只读；CAN 只监听；MAVLink 只被动收心跳。
- 云端/第三方接口默认不主动测试，需显式加入范围。
- BLE 实机测试需要蓝牙适配器 + `bleak`；Android 动态分析需要 adb 设备。
- PoC 沙箱为进程级（超时/最小环境/路径约束）；生产建议叠加 Docker/gVisor。
- EASec Platform 的上游 ARTEX-IOT 使用 Linux 专用 syscall，Windows 原生构建受限；当前以 WSL/Linux 二进制运行（`dist/easec-platform-linux`），Windows 平台抽象待补。设备评估 findings 已可导入 EASec 原生发现表并关联任务；任务关联目前通过 finding 的 `worker` 标记反推，尚无独立 `device_assessments` 外键表。详见 [docs/13](docs/13-ARTEX-IOT二开与真机验证.md)。

---

## 许可

EASec 以 **AGPL-3.0-or-later** 发布，与 ARTEX-IOT（AGPL-3.0）保持一致。使用第三方组件/知识库时请保留其许可与署名。