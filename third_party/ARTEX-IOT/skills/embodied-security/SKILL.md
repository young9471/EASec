---
name: embodied-security
description: 具身智能机器人/机器狗/无人车/车机安全评估。当任务涉及设备 APP（APK）逆向、机器人网络脆弱性、ROS 2/DDS、MQTT、Modbus、gRPC、BLE 配网、MAVLink、OTA、PoC 复现时加载。通过 EASec MCP 工具完成 APP→Profile→自动化检测→PoC 验证→报告，并把 findings 回写 ARTEX 任务。
---

# 具身智能设备安全评估（EASec）

本 skill 让 ARTEX-IOT Agent 具备“从设备 APP 到实机验证”的完整评估能力。EASec 作为独立评估面运行，ARTEX-IOT 继续负责任务编排、组件库、固件审计、报告与 UI。

## 适用对象

- 四足机器狗（Dobot ROVER、CyberDog2、Lite3、Go2 等）
- 人形/轮式/机械臂机器人
- 无人车/UGV/T-Box/车机
- 无人机/MAVLink 链路（被动遥测）

## 前置条件

1. 已获得设备与网络的**书面授权**；明确目标 IP、网段、测试时间窗。
2. EASec 控制面已启动：`easec serve --host 127.0.0.1 --port 8099`。
3. 在 ARTEX-IOT「系统设置 → MCP」添加：
   - 名称：`easec`
   - 传输：`http`（Streamable HTTP）
   - URL：`http://127.0.0.1:8099/mcp`
   - 如启用 token：`Authorization: Bearer <EASEC_API_TOKEN>`
4. 工具命名：`mcp__easec__<tool>`，可用工具：
   - `doctor`、`list_packs`
   - `analyze_apk`
   - `run_assessment`
   - `list_findings`、`verify_poc`
   - `build_report`、`export_artex`

## 标准工作流

### 1. 环境与范围确认

调用 `doctor` 查看 Python 依赖、adb、蓝牙、gRPC、CAN 等能力；调用 `list_packs` 查看适用的检测包。把授权范围写入任务描述（目标 IP、允许的测试等级）。

### 2. 输入 APP，生成设备 Profile

调用 `analyze_apk`：

```json
{"apk_path": "D:\\evidence\\ROVER.apk", "out_dir": "D:\\runs\\rover-app"}
```

返回：

- `profile.yaml`：设备本地端口、BLE UUID、DDS/MQTT 线索、云端 API 清单
- `findings.json`：Manifest 安全标志、导出组件、硬编码凭据、TLS 绕过、明文接口等
- `summary.json`：包名/版本/框架/扫描统计

将 `profile.yaml` 与关键发现挂到 ARTEX 任务的组件/证据中。

### 3. 先 Mock 后实机

**Mock 基线**（不接触真实设备，验证检测链与 PoC 模板）：

```json
{"mock": true, "safety": "intrusive", "verify_pocs": true,
 "allow_intrusive": true, "out_dir": "D:\\runs\\rover-mock"}
```

**实机只读评估**（默认，安全）：

```json
{"mock": false, "profile_path": "D:\\runs\\rover-app\\profile.yaml",
 "apk_path": "D:\\evidence\\ROVER.apk", "target": "192.168.8.58",
 "safety": "read_only", "verify_pocs": false,
 "out_dir": "D:\\runs\\rover-live-ro"}
```

只有用户明确批准后，才可把 `safety` 提升为 `reversible` 或 `intrusive`，并传 `allow_intrusive: true`。实机 intrusive 前必须确认：设备已抬升/清场、急停可用、可断电、有回滚方案。

### 4. 读取与分级 findings

调用 `list_findings`（可按 severity 过滤）。按以下优先级处置：

- **critical / verified**：立即上报，给出攻击链与修复建议
- **high**：确认证据与组件版本，排入 P0/P1
- **medium**：结合人工验证，避免误报
- **info**：攻击面记录，不单独作为漏洞

### 5. 生成/验证 PoC

对 high/critical 调用 `verify_poc`。EASec 会：

1. 从 finding 生成独立 exp 脚本（`poc/<finding>/poc_*.py`）
2. 在进程隔离中执行，读取 `EASEC_ORACLE` 判定
3. 把 `confirmed / not_confirmed / error` 与 oracle 写回 finding

intrusive 模板（如命令注入时间盲注）必须传 `allow_intrusive: true`。不要在未授权设备上运行。

### 6. 报告与回写 ARTEX

调用 `build_report` 生成 Markdown/HTML/CSV + SHA-256 清单；调用 `export_artex` 生成：

- `artex_findings.json`（对齐 ARTEX FindingDTO）
- `artex_components.json`（设备/APP/服务组件）
- `ARTEX_IMPORT.md`

把报告路径、证据目录、PoC 路径写入 ARTEX 任务的 finding/evidence 字段。必要时把设备、APP、端口分别登记为 ARTEX components，便于组件库复用与复测。

## 安全红线

| 允许 | 禁止 |
| --- | --- |
| 只读读取状态、日志、OTA 元数据、DDS/MQTT 被动订阅 | 真实运动、急停、电机写入、固件刷写、恢复出厂 |
| 可逆的无效动作探测（`__easec_probe__`） | 向生产设备写 Modbus 线圈/寄存器、CAN 控制帧 |
| 授权网段内的端口/HTTP/协议检测 | 公网扫描、大规模爆破、DoS |
| 在 Mock/隔离环境验证 intrusive PoC | 未批准就在实机运行命令注入/OTA 替换 |

EASec 默认不实现破坏性动作；所有 live 目标必须显式出现在 `--target/scope` 中，否则 ScopeGuard 会在发包前拒绝。

## 与 ARTEX-IOT 的分工

| 层 | ARTEX-IOT | EASec |
| --- | --- | --- |
| 任务/探索图/UI | ✅ | 通过 MCP 被调用 |
| 固件解包/组件/IDA | ✅ | 读取 profile，补充设备/APP 组件 |
| APP 静态逆向 | — | ✅ |
| 设备协议检测 | 技能提示 | ✅ 适配器 + 证据 |
| PoC 生成/验证 | 通用 PoC 保存 | ✅ 模板 + oracle |
| 报告 | 任务报告/合并 | ✅ 设备评估报告 + 证据清单 |

## 常见问题

- **没有 adb 设备**：Android 动态检查会跳过；先连接手机并开启 USB 调试。
- **没有蓝牙适配器**：BLE 检测跳过；`pip install bleak` 并确认 Windows 蓝牙服务。
- **DDS 无流量**：确认设备与测试机同网段、DDS domain 0、组播可达；EASec 只被动监听。
- **gRPC 只识别到 HTTP/2**：安装 `grpcio` 后才会调用健康检查；未认证调用运动方法永远不自动化。
- **报告里看到 `***`**：这是脱敏后的凭据；原始值只在授权证据目录中，且不会外发。