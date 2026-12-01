# 05 · PoC / EXP 生成与验证

## 1. 目标

把每条可复现漏洞变成**独立、可审计、可判定的脚本**：

```
Finding (check + details + target)
  → 生成 poc_<template>.py
  → 进程隔离执行
  → 解析 EASEC_ORACLE
  → confirmed / not_confirmed / error
  → 写回 finding + evidence + report
```

## 2. 模板

| 模板 | 适用 | 是否 intrusive | 判定 |
| --- | --- | --- | --- |
| `http_unauth_read` | 未授权读取/枚举 | 否 | 200 + 期望 JSON 字段 |
| `http_cmd_injection` | 命令注入 | 是 | 响应延迟 ≥ 1.5s |
| `mqtt_anon` | MQTT 匿名 | 否 | CONNACK=0 |
| `ota_unsigned` | OTA 缺签名 | 否 | 仅 MD5 + HTTP URL + 无签名 |
| `modbus_identify` | Modbus 只读 | 否 | 有效设备标识 |
| `dds_passive` | DDS 被动发现 | 否 | 收到 RTPS 包 |
| `ble_read` | BLE 读取 | 否 | GATT 读取成功（需 bleak） |

脚本特性：

- 只依赖 Python 标准库（BLE 模板依赖可选 `bleak`）；
- `--yes` 确认授权；intrusive 模板额外要求 `--i-have-authorization`；
- 输出人类可读日志 + 单行 `EASEC_ORACLE {json}`；
- 目标可通过 `--target` 覆盖。

## 3. Oracle 契约

脚本最后输出：

```
EASEC_ORACLE {"ok": true, ...}
```

runner 规则：

| 条件 | 结论 |
| --- | --- |
| oracle.ok == true 且退出码 0 | `confirmed` |
| oracle.ok == false | `not_confirmed` |
| 超时/无 oracle/异常 | `error` 或 `not_confirmed` |

真实输出示例（Mock）：

```json
{"ok": true, "elapsed": 2.234, "threshold": 1.5}
{"ok": true, "messages": 3, "topics": ["#"]}
{"ok": true, "packets": 19, "participants": 1}
{"ok": true, "objects": {"vendor_name": "EASec", "product_name": "Mock Rover Motor Controller"}}
```

## 4. 生成器

`easec/poc/generator.py`：

- 从 `finding.details.requests` 取命中请求（URL/方法/body/expect）；
- 生成 `poc/<finding>/poc_<template>.py` 与 `poc.json`；
- 计算脚本 SHA-256；
- 不把原始凭据写入脚本（只保留检测所需的非敏感参数）。

## 5. 验证器

`easec/poc/runner.py`：

1. 安全门控：目标必须在 scope；intrusive 需要 allow_intrusive。
2. 路径约束：脚本必须位于 `poc/` 下。
3. 进程隔离：
   - `sys.executable` 执行，`cwd=poc 目录`；
   - 最小环境变量（PATH/SYSTEMROOT/TEMP/NO_PROXY）；
   - 60s 超时；
   - stdout/stderr 截断保存。
4. 解析最后一条 `EASEC_ORACLE`。
5. 写入：
   - `poc/<id>/verification.json`
   - `evidence/poc_<id>_transcript.txt`（原始 stdout/stderr）
   - finding.verification / status。

> 注意：`evidence/` 与 `campaign.json` **保留原始输出**（可能含测试目标的敏感数据）；`report/` 只包含脱敏后的 oracle 与摘要。分享时只分发报告或先做证据脱敏。

## 6. 安全边界

- 破坏性模板（运动/急停/刷写/恢复出厂）**不实现**。
- `http_cmd_injection` 只做时间盲注，不执行任意命令；Mock 中仅 `sleep`。
- Modbus 只读功能码（0x2B/0x0E、0x03），无 05/06/0F/10。
- DDS 只被动监听，不加入域、不发布。
- OTA 模板只读取元数据，不下载/刷写固件。
- 实机 intrusive 前必须完成授权与物理安全检查（见 [07](07-安全与合规.md)）。

## 7. 新增模板

1. 在 `easec/poc/templates.py` 实现 `_my_template(finding, target) -> str`。
2. 脚本必须：拒绝无 `--yes`、intrusive 拒绝无 `--i-have-authorization`、输出 `EASEC_ORACLE`。
3. 在 `BUILDERS` 注册模板 id。
4. 在检测包 check 的 `poc` 字段引用。
5. 增加 pytest：用本地 Mock/HTTP server 验证 `confirmed`。

## 8. 为什么不用“执行任意命令”作为 RCE PoC

- 真实设备上执行任意命令会改变状态、留下文件、可能影响安全；
- 时间盲注/带外标记已足以证明注入；
- 厂商复现时可用同一模板替换 payload；
- 报告只陈述“命令注入可执行”的证据，不展示破坏性命令。

## 9. 复测

```bash
python -m easec poc verify --campaign runs\demo-apk \
  --finding RD-RCE-001 --target 127.0.0.1 --allow-intrusive
```

复测会重新生成脚本并执行，更新 `verification.json`、`campaign.json`、`findings/<id>.json`。修复后复测应得到 `not_confirmed`。