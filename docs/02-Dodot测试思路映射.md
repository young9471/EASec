# 02 · 与 Dodot 测试思路的对齐

本平台直接借鉴了 `F:\CC-projects\Dodot` 下对 DOBOT ROVER X1 的授权测试方法论，但把“人工脚本 + 文档”抽象为可复用的检测包、适配器和报告流程。

## 1. Dodot 阶段 → EASec 阶段

| Dodot 报告/阶段 | 内容 | EASec 对应 |
| --- | --- | --- |
| `01_资产与架构.md` | 资产、端口、协议、信任边界 | `DeviceProfile` + `network` 适配器 + 报告“目标画像” |
| `02_APP逆向报告.md` | APK 解包、UniApp JS、Manifest、云 API、BLE | `app/` 静态分析（自研 AXML、ZIP/JS/DEX、凭据扫描） |
| `03_SDK与设备端分析.md` | gRPC、DDS、SSH/Samba、固件升级 | `grpc`/`dds`/`modbus` 适配器 + ARTEX-IOT 固件组件 |
| `04_实机测试计划.md` | 10 阶段、安全门、命令、验收 | Campaign 安全等级、coverage、审计日志 |
| `05_RCE实测报告.md` | `/project/run`、时区注入、go2rtc、SSH TOTP | `RD-RCE-001`、`RD-API-*`、`RD-OTA-001` 等 |
| `06_固件与攻击面覆盖.md` | 分区、启动链、覆盖矩阵 | ARTEX-IOT 固件/组件；EASec 报告“覆盖矩阵” |
| `07_固件深度审计.md` | 账号、权限、包、密钥 | ARTEX-IOT 侧；EASec 读取组件/版本关联 |
| `vulns/VULN-01..25` | 25 条厂商级漏洞 | 映射为检测项（见下表） |

## 2. Dodot 发现 → EASec 检测项

| Dodot 发现 | EASec 检测项 | 说明 |
| --- | --- | --- |
| VULN-01 `/project/run` 未授权 root RCE | `RD-RCE-001`（类型覆盖） | EASec 用时间盲注/无效动作探测，不执行任意代码 |
| VULN-02 `timeZone` 命令注入 | `RD-RCE-001` | Mock 中模拟延迟；实机需 intrusive 授权 |
| VULN-03 go2rtc 配置写入/`exec:` | `RD-NET-002` + 未来 go2rtc 检测 | 端口/服务暴露先识别，配置写入不自动化 |
| VULN-04 SSH TOTP 绕过 | `RD-NET-002`（banner）+ 人工 | 认证绕过需专用验证，避免账号锁定 |
| VULN-05 本地 HTTP API 无鉴权 | `RD-API-001/002/003/004` | 状态、动作、急停、日志 |
| VULN-06 SSRF/任意 URL | 未自动化 | 需要回调服务器与逐端点验证；列入路线图 |
| VULN-07 gRPC 50051 未授权 | `GRPC-001` | HTTP/2 预检 + 健康检查（可选 grpcio） |
| VULN-08 防火墙失效 | `RD-NET-001/002` | 端口可达性直接体现 |
| VULN-09 调试端口 65500-65515 | `RD-DEBUG-001` | HTTP 日志口；其余端口由网络扫描覆盖 |
| VULN-10 Modbus 502 | `OT-MODBUS-001` | 只读设备标识/寄存器，绝不写 |
| VULN-11 OTA 任意下载 + MD5 | `RD-OTA-001` | 元数据/签名/明文 URL |
| VULN-12 凭据暴露 | `APP-STATIC-005` + 人工 | 静态扫描脱敏；云端凭据轮换需厂商 |
| VULN-13 Recovery 无密码 root | 人工/固件侧 | 需要串口/物理访问 |
| VULN-14 固件加固缺失 | ARTEX-IOT | 组件/内核/配置审计 |
| VULN-15 DDS domain 0 无安全 | `ROS2-DDS-001` | 被动发现 + topic 线索 |
| VULN-16 云 RTM→本地代理 | `APP-STATIC-009` + 人工 | 云端接口清单；主动测试需授权 |
| VULN-17 BLE 配网无认证 | `BLE-001` | 需要蓝牙适配器；只读 |
| VULN-18 APP TLS 绕过 + 硬编码 | `APP-STATIC-005/006` | JS/DEX 标志 + 凭据扫描 |
| VULN-19 高风险动作客户端门控 | `RD-API-002` | 无效动作探测证明服务端未鉴权 |
| VULN-20 Agora 流劫持 | `APP-STATIC-009` + 人工 | 需要云端/媒体链路专用测试 |
| VULN-21 root 导入 world-writable 包 | ARTEX-IOT 固件审计 | 文件权限/包清单 |
| VULN-22 RTC/锁私钥 755 | ARTEX-IOT + 人工 | 文件权限证据 |
| VULN-23 电机 UDP 12345 | 未来 UDP 适配器 | 被动/只读优先 |
| VULN-24 libmodbus 3.1.6 CVE | ARTEX-IOT 组件 + CVE 映射 | 版本识别 + NVD |
| VULN-25 U-Boot 网络启动 | 人工/固件侧 | 需物理/网络启动实验 |

## 3. 方法论继承

EASec 保留了 Dodot 测试中最有价值的约束：

1. **只读优先**：默认 `read_only`，只做状态读取、端口探测、被动订阅。
2. **可逆第二**：`reversible` 只发无效动作/OPTIONS 等不影响设备的请求。
3. **危险最后**：intrusive 需显式授权；命令注入 PoC 只在授权/Mock 环境执行。
4. **证据链**：每个结论绑定请求/响应/哈希；报告写明未测试项。
5. **物理安全**：实机 intrusive 前必须抬升/清场/急停/断电方案。
6. **报告脱敏**：凭据、token、私钥不进入报告正文。

## 4. 已自动化 vs 仍需人工

| 已自动化 | 仍需人工/专用工具 |
| --- | --- |
| APK Manifest/组件/凭据/URL/BLE UUID/端口 | 动态脱壳、Frida Hook、SSL pinning 绕过 |
| 端口/HTTP/OTA/日志/调试口 | SSRF 逐端点验证、云端对象级授权 |
| MQTT/DDS/Modbus/gRPC/MAVLink 被动或只读 | DDS 控制 topic 发布验证（需高安全等级） |
| PoC 生成与 oracle 验证 | 真实运动/急停/固件刷写/物理接口 |
| 报告与证据清单 | 厂商披露、CVE 申请、法律沟通 |

## 5. 复用资产

- `dobot_rover_client` 的协议知识、BLE 帧格式、安全开关思路 → `profiles/dobot_rover.yaml`、`ble-provisioning` 包。
- Dodot 证据命名/脱敏/报告结构 → `evidence.py`、`reporting/markdown.py`。
- Dodot 的“实机测试计划”阶段划分 → Campaign 的 intake/discovery/assessment/verification 与 coverage 账本。
- `security_analysis` 的漏洞分类（DB/APP/DEV/RCE/VULN）→ 本平台的 check_id 前缀与标签体系。