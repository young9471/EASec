# 示例与演示产物

仓库内的 `runs/` 包含已生成的演示 Campaign（不纳入版本控制，凭据类内容仅限本地）：

| 目录 | 内容 | 结果 |
| --- | --- | --- |
| `runs/final_demo_apk` | 真实 Dodot ROVER APK + Mock 在线评估 | 22 findings / 9 PoC verified |
| `runs/vehicle_demo` | 车联网/T-Box Mock（vehicle-telematics） | 4 findings / 3 PoC verified |
| `runs/api_demo` | 通过 FastAPI 启动的 Mock Campaign | 15 findings / 9 PoC verified |
| `runs/cli_demo` | 纯 CLI Mock 演示 | 15 findings / 9 PoC verified |
| `runs/app_cli` | 仅 APK 静态分析 | profile + 静态发现 |

## 快速复现

```bash
# 狗/机器人 Mock
python -m easec demo --out runs/demo

# 真实 APP + Mock
python -m easec demo --apk "F:\CC-projects\Dodot\越疆机器狗_work\ROVER.apk" --out runs/demo-apk

# 车联网/T-Box Mock
python -m easec demo --vehicle --out runs/demo-vehicle
```

## 关键文件

```
runs/final_demo_apk/
├── campaign.json
├── profile.yaml
├── findings/
├── evidence/
├── poc/RD-RCE-001/poc_http_cmd_injection.py
├── poc/RD-RCE-001/verification.json
├── report/report.md
├── report/report.html
├── report/findings.csv
└── report/manifest.sha256
```

> `evidence/`、`campaign.json` 保留原始响应与 PoC stdout，可能包含测试目标的敏感数据；
> 对外分享请只分发 `report/` 或先做证据脱敏。