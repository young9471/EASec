"""Export EASec findings/components in an ARTEX-IOT-compatible shape."""

from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from typing import Any, Dict, List

from ..config import ensure_dir, utc_now_iso
from ..models import CampaignState, Finding, SEVERITY_LABEL
from ..orchestrator import load_campaign
from ..safety import redact

ARTEX_SEVERITY = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "low",
}


def _finding_markdown(finding: Finding) -> str:
    lines = [
        f"# [{SEVERITY_LABEL[finding.severity.value]}] {finding.title}",
        "",
        f"- ID: `{finding.id}`",
        f"- Check: `{finding.check_id}`",
        f"- Component: {finding.component or '-'}",
        f"- Target: {finding.target or '-'}",
        f"- CVSS: {finding.cvss or '-'} (base {finding.cvss_score if finding.cvss_score is not None else '-'})",
        f"- Status: {finding.status.value}",
        "",
        "## 概述",
        "",
        finding.summary or finding.title,
        "",
        "## 复现/PoC",
        "",
    ]
    if finding.poc_files:
        for poc in finding.poc_files:
            lines.append(f"- `{poc}`")
        if finding.verification:
            lines.append(f"- 验证结论: {finding.verification.verdict}")
            lines.append(f"- Oracle: `{json.dumps(finding.verification.oracle, ensure_ascii=False)}`")
    else:
        lines.append("- 未生成 PoC（只读检测或模板未覆盖）")
    lines += ["", "## 修复建议", "", finding.remediation or "-", ""]
    if finding.references:
        lines += ["## 参考", ""] + [f"- {ref}" for ref in finding.references] + [""]
    return "\n".join(lines)


def to_artex_finding(finding: Finding, profile) -> Dict[str, Any]:
    evidence = "\n".join(
        [
            f"- evidence: `{eid}`" for eid in finding.evidence_ids
        ]
        + (
            [
                f"- poc: `{poc}`" for poc in finding.poc_files
            ]
            if finding.poc_files
            else []
        )
        + (
            [
                f"- verification: {finding.verification.verdict} "
                f"oracle={json.dumps(finding.verification.oracle, ensure_ascii=False)}"
            ]
            if finding.verification
            else []
        )
    )
    return {
        "traffic_count": 0,
        "evidence_version": 0,
        "report_evidence_version": 0,
        "report_stale": False,
        "id": finding.id,
        "finding_id": finding.id,
        "vulnclass": (finding.tags[0] if finding.tags else "embodied-ai"),
        "name": finding.title,
        "severity": ARTEX_SEVERITY.get(finding.severity.value, "low"),
        "status": "confirmed" if finding.status.value == "verified" else "pending",
        "summary": redact(finding.summary or finding.title),
        "evidence": redact(evidence),
        "report": redact(_finding_markdown(finding)),
        "components": [
            {
                "id": f"easec-{profile.id}",
                "type": profile.category,
                "label": f"{profile.vendor} {profile.model} ({profile.id})".strip(),
            }
        ],
        "ts": finding.created_at,
        "poc_files": list(finding.poc_files),
        "cvss": finding.cvss,
        "cvss_score": finding.cvss_score,
        "confidence": finding.confidence.value,
        "safety": finding.safety.value,
        "source": "easec",
    }


def to_artex_components(state: CampaignState) -> List[Dict[str, Any]]:
    profile = state.profile
    components = [
        {
            "type": profile.category,
            "component_name": f"{profile.vendor} {profile.model}".strip() or profile.id,
            "port": None,
            "technologies": sorted(
                {endpoint.protocol for endpoint in profile.endpoints}
                | ({"android"} if profile.app else set())
                | ({"ble"} if profile.ble.service_uuid else set())
                | ({"dds"} if profile.dds.enabled else set())
                | ({"mqtt"} if profile.mqtt.enabled else set())
            ),
            "version": profile.app.version_name if profile.app else profile.firmware,
            "vendor": profile.vendor,
            "notes": f"EASec profile {profile.id}; target {state.summary.target}; mode {state.summary.mode}",
            "status": "done",
        }
    ]
    if profile.app:
        components.append(
            {
                "type": "android-app",
                "component_name": profile.app.package,
                "port": None,
                "technologies": profile.app.frameworks,
                "version": profile.app.version_name,
                "vendor": profile.vendor,
                "notes": f"APK SHA-256 {profile.app.sha256}",
                "status": "done",
            }
        )
    for endpoint in profile.endpoints:
        components.append(
            {
                "type": "service",
                "component_name": endpoint.name or endpoint.protocol,
                "port": endpoint.port,
                "technologies": [endpoint.protocol],
                "version": "",
                "vendor": profile.vendor,
                "notes": endpoint.note,
                "status": "done",
            }
        )
    return components


def _csv(findings: List[Dict[str, Any]]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        ["vulnclass", "name", "severity", "status", "summary", "evidence", "report", "poc_files", "ts"]
    )
    for finding in findings:
        writer.writerow(
            [
                finding["vulnclass"],
                finding["name"],
                finding["severity"],
                finding["status"],
                finding["summary"],
                finding["evidence"],
                finding["report"],
                ";".join(finding.get("poc_files") or []),
                finding["ts"],
            ]
        )
    return buffer.getvalue()


def export_artex_bundle(campaign_dir: str | Path, out_dir: str | Path) -> Dict[str, Any]:
    state = load_campaign(campaign_dir)
    out = ensure_dir(Path(out_dir))
    findings = [to_artex_finding(finding, state.profile) for finding in state.findings]
    components = to_artex_components(state)
    (out / "artex_findings.json").write_text(
        json.dumps(findings, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (out / "artex_components.json").write_text(
        json.dumps(components, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (out / "artex_findings.csv").write_text("\ufeff" + _csv(findings), encoding="utf-8")

    skill_candidates = [
        Path(__file__).resolve().parent.parent.parent
        / "integration"
        / "artex-iot"
        / "skills"
        / "embodied-security"
        / "SKILL.md",
    ]
    skill_text = ""
    for candidate in skill_candidates:
        if candidate.exists():
            skill_text = candidate.read_text(encoding="utf-8")
            break

    readme = f"""# ARTEX-IOT 接入说明（EASec 导出）

生成时间：{utc_now_iso()}

## 1. 推荐：把 EASec 作为远程 MCP 工具接入 ARTEX-IOT

1. 启动 EASec 控制面：

   ```bash
   easec serve --host 127.0.0.1 --port 8099
   ```

2. 在 ARTEX-IOT「系统设置 → MCP」新增服务器：
   - 名称：`easec`
   - 传输：`http`（Streamable HTTP）
   - URL：`http://127.0.0.1:8099/mcp`
   - 如需鉴权：请求头 `Authorization: Bearer <EASEC_API_TOKEN>`

3. Agent 将获得以下工具（ARTEX 命名：`mcp__easec__<tool>`）：
   - `analyze_apk`：输入设备 APP，产出 profile 与静态发现
   - `run_assessment`：对 Mock/实机运行自动化评估（可生成并验证 PoC）
   - `list_findings` / `verify_poc` / `build_report` / `export_artex`
   - `doctor` / `list_packs`

4. 将本目录下的 `SKILL.md` 放入 ARTEX-IOT 的 `skills/embodied-security/`，
   或在 UI 的 Skill 上传入口上传，让 Agent 在机器人/狗/车任务中自动加载。

## 2. Findings / Components 数据

- `artex_findings.json`：字段对齐 ARTEX `FindingDTO`（id/vulnclass/name/severity/status/
  summary/evidence/report/components/ts），可直接用于报告合并或对照。
- `artex_components.json`：组件清单（设备、APP、服务），字段对齐 ARTEX `components` 表。
- `artex_findings.csv`：便于人工审阅/导入表格。
- 每条 finding 的 `status`：PoC 验证成功为 `confirmed`，否则为 `pending`。

> 说明：ARTEX-IOT 当前公开代码中没有“外部 findings 批量导入”REST 接口。
> 因此首选 MCP 让 Agent 在任务内创建/合并发现；离线场景使用上述 JSON 作为
> 导入中间格式或人工归档。

## 3. 组件映射

| EASec 对象 | ARTEX-IOT 组件 |
| --- | --- |
| 机器人/狗/车 profile | `components.type=robot_dog/ugv/vehicle/...` |
| 设备服务端口 | `components.type=service`（port/technologies） |
| 设备 APP | `components.type=android-app`（version/vendor/notes） |

## 4. 安全边界

- EASec 的实机测试必须显式传入授权 target；默认 Mock 模式不会接触真实设备。
- intrusive 检测/PoC 需要 `--allow-intrusive`，且不会自动执行破坏性动作。
- 导出的报告与证据中包含的凭据均已脱敏；原始证据保留在 Campaign 目录。
"""
    (out / "ARTEX_IMPORT.md").write_text(readme, encoding="utf-8")
    if skill_text:
        (out / "SKILL.md").write_text(skill_text, encoding="utf-8")

    return {
        "out": str(out),
        "findings": len(findings),
        "components": len(components),
        "files": [
            str(out / "artex_findings.json"),
            str(out / "artex_components.json"),
            str(out / "artex_findings.csv"),
            str(out / "ARTEX_IMPORT.md"),
            *([str(out / "SKILL.md")] if skill_text else []),
        ],
    }