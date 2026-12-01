"""Markdown report renderer (Chinese-first, evidence-backed)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List

from ..config import utc_now_iso
from ..models import (
    SEVERITY_LABEL,
    SEVERITY_RANK,
    CampaignState,
    Finding,
    FindingStatus,
)
from ..safety import redact, redact_mapping

STATUS_LABEL = {
    "observed": "观察到（未做 PoC）",
    "verified": "已验证（PoC 复现成功）",
    "unverified": "未确认（PoC 未通过）",
    "false_positive": "误报",
    "risk_accepted": "风险接受",
}

OUTCOME_LABEL = {
    "executed": "已执行",
    "no_finding": "已执行（无发现）",
    "skipped": "跳过",
    "error": "执行错误",
}


def _severity_counts(findings: List[Finding]) -> Dict[str, int]:
    counts = {key: 0 for key in ("critical", "high", "medium", "low", "info")}
    for finding in findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return counts


def _sorted(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_RANK.get(f.severity.value, 9), f.check_id, f.id),
    )


def _table(headers: List[str], rows: List[List[Any]]) -> str:
    lines = ["| " + " | ".join(headers) + " |", "| " + " | ".join(["---"] * len(headers)) + " |"]
    for row in rows:
        lines.append("| " + " | ".join(str(cell).replace("|", "\\|") for cell in row) + " |")
    return "\n".join(lines)


def _compact(value: Any, limit: int = 4000) -> str:
    text = json.dumps(redact_mapping(value), ensure_ascii=False, indent=2, default=str)
    if len(text) > limit:
        text = text[:limit] + "\n... (truncated)"
    return text


def render_markdown(state: CampaignState, evidence_records=None) -> str:
    summary = state.summary
    profile = state.profile
    findings = _sorted(state.findings)
    counts = _severity_counts(findings)
    occurred = sum(1 for c in summary.coverage if c.outcome in ("executed", "no_finding"))
    skipped = sum(1 for c in summary.coverage if c.outcome == "skipped")
    errors = sum(1 for c in summary.coverage if c.outcome == "error")

    lines: List[str] = []
    lines.append("# EASec 具身智能设备安全评估报告")
    lines.append("")
    lines.append(f"> **目标**：{profile.name or profile.id} ({profile.vendor or 'unknown'} / {profile.model or 'unknown'})")
    lines.append(f"> **目标地址**：{summary.target or '离线分析'}")
    lines.append(f"> **评估模式**：{summary.mode}（Mock 为实验室仿真，live 为实机）")
    lines.append(f"> **授权范围**：仅限评估方书面授权的设备与网段；报告中的凭据均已脱敏。")
    lines.append(f"> **生成时间**：{utc_now_iso()}")
    lines.append(f"> **Campaign**：`{summary.id}` · 安全等级上限 `{summary.safety.value}`")
    lines.append("")

    lines.append("## 1. 执行摘要")
    lines.append("")
    lines.append(
        f"本次评估共执行 **{occurred}** 个检测项（跳过 {skipped} 个，错误 {errors} 个），"
        f"记录 **{len(findings)}** 个发现，其中 **{summary.verified_count}** 个已通过自动生成 PoC 复现验证。"
    )
    lines.append("")
    lines.append(
        _table(
            ["严重等级", "数量", "说明"],
            [
                ["严重 Critical", counts["critical"], "可直接导致设备控制权/固件供应链失守"],
                ["高危 High", counts["high"], "可读取敏感数据或绕过关键鉴权"],
                ["中危 Medium", counts["medium"], "需要特定条件或组合利用"],
                ["低危 Low", counts["low"], "纵深防御缺口"],
                ["信息 Info", counts["info"], "攻击面记录，需结合人工判断"],
            ],
        )
    )
    lines.append("")

    top = [f for f in findings if f.severity.value in ("critical", "high")][:5]
    if top:
        lines.append("**优先关注：**")
        lines.append("")
        for finding in top:
            lines.append(
                f"- **[{SEVERITY_LABEL[finding.severity.value]}] {finding.title}** "
                f"({finding.id}) — {finding.component}；{STATUS_LABEL.get(finding.status.value, finding.status.value)}"
            )
        lines.append("")

    lines.append("## 2. 目标画像")
    lines.append("")
    lines.append(
        _table(
            ["属性", "值"],
            [
                ["Profile ID", profile.id],
                ["名称", profile.name],
                ["厂商/型号", f"{profile.vendor or '-'} / {profile.model or '-'}"],
                ["类别", profile.category],
                ["主机", ", ".join(profile.hosts) or "-"],
                ["APP 包名", profile.app.package if profile.app else "-"],
                ["APP 版本", f"{profile.app.version_name} ({profile.app.version_code})" if profile.app else "-"],
                ["APP SHA-256", profile.app.sha256 if profile.app else "-"],
                ["BLE 服务 UUID", profile.ble.service_uuid or "-"],
                ["DDS", f"domain {profile.dds.domain}, ports {profile.dds.ports}" if profile.dds.enabled else "未声明"],
                ["MQTT", f"{profile.mqtt.host}:{profile.mqtt.port}" if profile.mqtt.enabled else "未声明"],
            ],
        )
    )
    lines.append("")
    if profile.endpoints:
        lines.append("**本地服务端点：**")
        lines.append("")
        lines.append(
            _table(
                ["协议", "主机", "端口", "路径", "备注"],
                [
                    [ep.protocol, ep.host or summary.target or "-", ep.port, ep.path or "-", ep.note or "-"]
                    for ep in profile.endpoints
                ],
            )
        )
        lines.append("")
    if profile.cloud:
        lines.append(f"**云端/第三方端点（前 15 个，共 {len(profile.cloud)} 个）：**")
        lines.append("")
        lines.append(
            _table(
                ["主机", "端口", "协议", "分类"],
                [[ep.host, ep.port, ep.protocol, ep.note] for ep in profile.cloud[:15]],
            )
        )
        lines.append("")

    lines.append("## 3. 测试方法与覆盖")
    lines.append("")
    lines.append(
        "EASec 将 Dodot ROVER 的实机测试思路产品化为以下阶段：APP 静态逆向 → 网络/协议发现 → "
        "未授权 API/控制面 → OTA/固件供应链 → 协议专项（MQTT/DDS/Modbus/BLE/gRPC/MAVLink）→ "
        "PoC 自动生成与沙箱复现 → 报告与证据清单。"
    )
    lines.append("")
    lines.append(
        _table(
            ["Dodot 测试阶段", "EASec 对应能力", "本报告状态"],
            [
                ["01 资产与架构", "Profile 生成 + 端口/服务发现", "已覆盖"],
                ["02 APP 逆向", "自研 AXML/APK/JS/DEX 静态分析", "已覆盖" if profile.app else "未提供 APK"],
                ["03 SDK 与设备端", "HTTP/gRPC/DDS/Modbus 适配器", "已覆盖"],
                ["04 实机测试计划", "安全等级门控 + 覆盖率账本", "已覆盖"],
                ["05 RCE 实测", "intrusive 检测 + PoC 时间盲注验证", "已覆盖（授权时）"],
                ["06/07 固件深度审计", "ARTEX-IOT 组件/固件能力衔接", "由 ARTEX-IOT 侧执行"],
            ],
        )
    )
    lines.append("")
    lines.append(
        _table(
            ["检测项", "适配器", "安全等级", "结果", "发现数", "耗时(ms)", "说明"],
            [
                [
                    c.check_id,
                    c.adapter,
                    c.safety.value,
                    OUTCOME_LABEL.get(c.outcome, c.outcome),
                    c.findings,
                    c.duration_ms,
                    (c.reason or "-")[:80],
                ]
                for c in summary.coverage
            ],
        )
    )
    lines.append("")

    lines.append("## 4. 风险总览")
    lines.append("")
    if findings:
        lines.append(
            _table(
                ["ID", "等级", "标题", "组件", "置信度", "状态"],
                [
                    [
                        f.id,
                        SEVERITY_LABEL[f.severity.value],
                        f.title,
                        f.component or "-",
                        f.confidence.value,
                        STATUS_LABEL.get(f.status.value, f.status.value),
                    ]
                    for f in findings
                ],
            )
        )
    else:
        lines.append("_本次评估未记录发现。_")
    lines.append("")

    lines.append("## 5. 漏洞详情")
    lines.append("")
    for index, finding in enumerate(findings, start=1):
        lines.append(f"### 5.{index} {finding.id} · {finding.title}")
        lines.append("")
        score = f"{finding.cvss_score:.1f}" if finding.cvss_score is not None else "-"
        lines.append(
            _table(
                ["字段", "值"],
                [
                    ["严重等级", f"{SEVERITY_LABEL[finding.severity.value]} ({finding.severity.value})"],
                    ["CVSS", f"{finding.cvss or '-'} / base {score}"],
                    ["置信度", finding.confidence.value],
                    ["状态", STATUS_LABEL.get(finding.status.value, finding.status.value)],
                    ["组件", finding.component or "-"],
                    ["目标", finding.target or "-"],
                    ["检测项", finding.check_id],
                    ["安全等级", finding.safety.value],
                ],
            )
        )
        lines.append("")
        lines.append("**概述**")
        lines.append("")
        lines.append(finding.summary or finding.title)
        lines.append("")
        if finding.details:
            lines.append("**技术细节（已脱敏）**")
            lines.append("")
            lines.append("```json")
            lines.append(_compact(finding.details))
            lines.append("```")
            lines.append("")
        if finding.evidence_ids:
            lines.append("**证据**")
            lines.append("")
            lines.append(", ".join(f"`{eid}`" for eid in finding.evidence_ids))
            lines.append("")
        if finding.poc_files:
            lines.append("**PoC / 复现**")
            lines.append("")
            for poc in finding.poc_files:
                lines.append(f"- 脚本：`{poc}`")
            if finding.verification:
                verification = finding.verification
                lines.append(
                    f"- 验证结论：**{verification.verdict}**；退出码 {verification.exit_code}；"
                    f"耗时 {verification.duration_ms} ms"
                )
                lines.append(f"- Oracle：`{json.dumps(redact_mapping(verification.oracle), ensure_ascii=False)}`")
            lines.append("")
        if finding.remediation:
            lines.append("**修复建议**")
            lines.append("")
            lines.append(finding.remediation)
            lines.append("")
        if finding.references:
            lines.append("**参考**")
            lines.append("")
            for ref in finding.references:
                lines.append(f"- {ref}")
            lines.append("")

    lines.append("## 6. PoC 验证汇总")
    lines.append("")
    verified = [f for f in findings if f.verification]
    if verified:
        lines.append(
            _table(
                ["Finding", "模板", "结论", "退出码", "耗时(ms)", "Oracle"],
                [
                    [
                        f.id,
                        f.poc_template or "-",
                        f.verification.verdict,
                        f.verification.exit_code,
                        f.verification.duration_ms,
                        json.dumps(redact_mapping(f.verification.oracle), ensure_ascii=False)[:120],
                    ]
                    for f in verified
                ],
            )
        )
    else:
        lines.append("_本次未生成/验证 PoC。_")
    lines.append("")

    lines.append("## 7. 证据与可复现性")
    lines.append("")
    lines.append(
        "所有发现都绑定内容寻址证据（SHA-256）。Campaign 目录结构："
        "`evidence/` 原始证据、`findings/` 单条发现 JSON、`poc/` 生成的 exp 脚本与验证记录、"
        "`report/` 报告与清单、`logs/audit.jsonl` 执行审计。"
    )
    lines.append("")
    if evidence_records:
        rows = [
            [record.id, Path(record.path).name, record.media_type, record.size, record.sha256[:20] + "…"]
            for record in evidence_records[:40]
        ]
        lines.append(_table(["证据 ID", "文件", "类型", "大小", "SHA-256"], rows))
        if len(evidence_records) > 40:
            lines.append("")
            lines.append(f"_其余 {len(evidence_records) - 40} 条证据见 `evidence/index.json`。_")
    else:
        lines.append("_证据索引见 `evidence/index.json` 与 `report/manifest.sha256`。_")
    lines.append("")
    lines.append("> 完整证据索引与哈希见 `report/manifest.sha256` 与 `evidence/index.json`。")
    lines.append("")

    lines.append("## 8. 修复优先级")
    lines.append("")
    for label, predicate in (
        ("P0（立即）", lambda f: f.severity.value == "critical" or (f.severity.value == "high" and f.status == FindingStatus.VERIFIED)),
        ("P1（尽快）", lambda f: f.severity.value == "high" and f.status != FindingStatus.VERIFIED),
        ("P2（计划）", lambda f: f.severity.value == "medium"),
        ("P3（加固）", lambda f: f.severity.value in ("low", "info")),
    ):
        items = [f for f in findings if predicate(f)]
        if not items:
            continue
        lines.append(f"**{label}**")
        lines.append("")
        for finding in items:
            lines.append(f"- {finding.id} · {finding.title} — {finding.remediation.splitlines()[0] if finding.remediation else '见详情'}")
        lines.append("")

    lines.append("## 9. 边界与限制")
    lines.append("")
    lines.append("- 本报告只覆盖授权范围内的目标；未对公网云端、第三方支付/地图服务做主动测试。")
    lines.append("- 固件刷写、物理调试口、射频（BLE/UWB/4G）空口抓包、U-Boot 动态启动不在本次自动化范围内。")
    lines.append("- 漏洞结论依赖目标固件/APP 版本与网络配置；升级后需复测。")
    lines.append("- PoC 在隔离的 Mock/实验环境验证；对实机执行 intrusive PoC 前必须再次确认物理安全与回滚方案。")
    lines.append("- 报告中的凭据、token、SN 等敏感值已脱敏；原始证据仅保存在本地 Campaign 目录。")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("_EASec · Embodied AI Security Assessment Platform · 与 ARTEX-IOT 协同使用_")
    lines.append("")
    return "\n".join(lines)