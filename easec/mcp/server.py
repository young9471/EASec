"""MCP server exposing EASec capabilities to ARTEX-IOT agents.

Implements MCP 2025-06-18 over stdio (newline-delimited JSON-RPC) and the same
``handle_rpc`` is reused by the FastAPI ``POST /mcp`` endpoint (Streamable HTTP).
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from .. import __version__
from ..config import default_runs_dir, ensure_dir, safe_slug, utc_now_iso
from ..kb import load_packs, select_packs
from ..models import CampaignState, FindingStatus, SafetyLevel, Scope
from ..orchestrator import CampaignRunner, load_campaign
from ..profiles import load_profile, save_profile

PROTOCOL_VERSION = "2025-06-18"

TOOLS: List[Dict[str, Any]] = [
    {
        "name": "doctor",
        "description": "检查 EASec 运行环境、可选依赖、检测包与设备 profile。",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "list_packs",
        "description": "列出具身智能检测包与检测项（机器人/机器狗/车/无人机）。",
        "inputSchema": {
            "type": "object",
            "properties": {"category": {"type": "string"}},
            "additionalProperties": False,
        },
    },
    {
        "name": "analyze_apk",
        "description": "静态分析设备 APP（APK）：Manifest 安全标志、导出组件、硬编码凭据、URL、BLE UUID、本地端口、云 API，并生成 DeviceProfile。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "apk_path": {"type": "string", "description": "APK 绝对路径"},
                "out_dir": {"type": "string", "description": "输出目录（可选）"},
            },
            "required": ["apk_path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "run_assessment",
        "description": "运行一次自动化安全评估：网络/HTTP/OTA/MQTT/DDS/Modbus/gRPC/BLE/MAVLink/ADB 检测，生成 findings，可选生成并验证 PoC，最后生成报告。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "profile_path": {"type": "string"},
                "apk_path": {"type": "string"},
                "target": {"type": "string", "description": "实机 IP/主机名；mock=true 时忽略"},
                "mock": {"type": "boolean", "default": True, "description": "使用实验室 Mock 设备"},
                "packs": {"type": "array", "items": {"type": "string"}},
                "safety": {"type": "string", "enum": ["read_only", "reversible", "intrusive"], "default": "read_only"},
                "verify_pocs": {"type": "boolean", "default": False},
                "allow_intrusive": {"type": "boolean", "default": False},
                "out_dir": {"type": "string"},
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "list_findings",
        "description": "读取 campaign 的 findings（可按严重等级过滤）。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "campaign_dir": {"type": "string"},
                "severity": {"type": "string", "enum": ["critical", "high", "medium", "low", "info"]},
            },
            "required": ["campaign_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "verify_poc",
        "description": "为指定 finding 生成/重新生成 exp 脚本并执行验证，返回 oracle 结论。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "campaign_dir": {"type": "string"},
                "finding_id": {"type": "string"},
                "target": {"type": "string"},
                "allow_intrusive": {"type": "boolean", "default": False},
            },
            "required": ["campaign_dir", "finding_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "build_report",
        "description": "从 campaign 生成 Markdown/HTML/CSV 报告与 SHA-256 证据清单。",
        "inputSchema": {
            "type": "object",
            "properties": {"campaign_dir": {"type": "string"}},
            "required": ["campaign_dir"],
            "additionalProperties": False,
        },
    },
    {
        "name": "export_artex",
        "description": "导出 ARTEX-IOT 兼容的 findings/components 与导入说明。",
        "inputSchema": {
            "type": "object",
            "properties": {
                "campaign_dir": {"type": "string"},
                "out_dir": {"type": "string"},
            },
            "required": ["campaign_dir", "out_dir"],
            "additionalProperties": False,
        },
    },
]


def _text(value: Any) -> Dict[str, Any]:
    return {
        "content": [
            {
                "type": "text",
                "text": json.dumps(value, ensure_ascii=False, indent=2, default=str),
            }
        ],
        "isError": False,
    }


def _error(message: str) -> Dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps({"error": message}, ensure_ascii=False)}],
        "isError": True,
    }


def _merge_analysis(profile, analysis):
    merged = profile.model_copy(deep=True)
    if analysis.profile.name:
        merged.name = f"{analysis.profile.name}（Mock/在线验证目标）"
    merged.vendor = analysis.profile.vendor or merged.vendor
    merged.model = analysis.profile.model or merged.model
    merged.category = analysis.profile.category or merged.category
    merged.app = analysis.app
    merged.ble = analysis.profile.ble
    merged.cloud = analysis.profile.cloud
    merged.notes = list(dict.fromkeys([*merged.notes, *analysis.profile.notes]))
    existing = {(endpoint.protocol, endpoint.port) for endpoint in merged.endpoints}
    for endpoint in analysis.profile.endpoints:
        if (endpoint.protocol, endpoint.port) not in existing:
            merged.endpoints.append(endpoint)
            existing.add((endpoint.protocol, endpoint.port))
    return merged


def _tool_doctor(arguments: Dict[str, Any]) -> Dict[str, Any]:
    from ..cli import _capabilities

    return _text(_capabilities())


def _tool_list_packs(arguments: Dict[str, Any]) -> Dict[str, Any]:
    category = arguments.get("category")
    packs = load_packs()
    if category:
        packs = select_packs(packs, category=category, safety=SafetyLevel.INTRUSIVE)
    return _text(
        [
            {
                "id": pack.id,
                "name": pack.name,
                "applies_to": pack.applies_to,
                "checks": [
                    {
                        "id": check.id,
                        "title": check.title,
                        "severity": check.severity.value,
                        "safety": check.safety.value,
                        "adapter": check.adapter,
                    }
                    for check in pack.checks
                ],
            }
            for pack in packs
        ]
    )


def _tool_analyze_apk(arguments: Dict[str, Any]) -> Dict[str, Any]:
    from ..app.apk import analyze_apk

    apk = arguments.get("apk_path")
    if not apk:
        return _error("apk_path is required")
    out = Path(arguments.get("out_dir") or default_runs_dir() / f"app-{int(time.time())}")
    ensure_dir(out)
    analysis = analyze_apk(apk, work_dir=out)
    profile_path = save_profile(analysis.profile, out / "profile.yaml")
    (out / "findings.json").write_text(
        json.dumps(
            [observation.model_dump(mode="json") for observation in analysis.observations],
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    (out / "summary.json").write_text(
        json.dumps(analysis.summary(), ensure_ascii=False, indent=2), encoding="utf-8"
    )
    return _text(
        {
            "out": str(out),
            "profile": str(profile_path),
            "summary": analysis.summary(),
            "observations": [
                {
                    "id": observation.check_id,
                    "severity": observation.severity.value,
                    "title": observation.title,
                    "summary": observation.summary,
                }
                for observation in analysis.observations
            ],
        }
    )


def _tool_run_assessment(arguments: Dict[str, Any]) -> Dict[str, Any]:
    from ..cli import _run_assessment
    from ..mock import MockDevice

    safety = SafetyLevel(arguments.get("safety", "read_only"))
    mock_enabled = bool(arguments.get("mock", True))
    out = Path(arguments.get("out_dir") or default_runs_dir() / f"campaign-{int(time.time())}")
    analysis = None
    if arguments.get("apk_path"):
        from ..app.apk import analyze_apk
        from ..evidence import EvidenceStore

        analysis = analyze_apk(
            arguments["apk_path"],
            evidence=EvidenceStore(out / "evidence"),
            work_dir=out / "app",
        )

    if mock_enabled:
        mock = MockDevice().start()
        try:
            profile = mock.profile()
            if analysis:
                profile = _merge_analysis(profile, analysis)
            packs = select_packs(
                load_packs(),
                pack_ids=arguments.get("packs") or None,
                category=profile.category,
                safety=safety,
            )
            if not arguments.get("packs") and not analysis:
                packs = [pack for pack in packs if pack.id != "app-static"]
            result = _run_assessment(
                profile=profile,
                target="127.0.0.1",
                packs=packs,
                run_dir=out,
                safety=safety,
                mode="mock",
                verify_pocs=bool(arguments.get("verify_pocs")),
                allow_intrusive=bool(arguments.get("allow_intrusive")),
                static_analysis=analysis,
            )
        finally:
            mock.stop()
        return _text(result)

    if not arguments.get("profile_path"):
        return _error("live assessment requires profile_path")
    profile = load_profile(arguments["profile_path"])
    if analysis:
        profile = _merge_analysis(profile, analysis)
    target = arguments.get("target")
    if not target:
        return _error("live assessment requires target")
    packs = select_packs(
        load_packs(),
        pack_ids=arguments.get("packs") or None,
        category=profile.category,
        safety=safety,
    )
    result = _run_assessment(
        profile=profile,
        target=target,
        packs=packs,
        run_dir=out,
        safety=safety,
        mode="live",
        verify_pocs=bool(arguments.get("verify_pocs")),
        allow_intrusive=bool(arguments.get("allow_intrusive")),
        static_analysis=analysis,
    )
    return _text(result)


def _tool_list_findings(arguments: Dict[str, Any]) -> Dict[str, Any]:
    campaign_dir = arguments.get("campaign_dir")
    if not campaign_dir:
        return _error("campaign_dir is required")
    state = load_campaign(campaign_dir)
    severity = arguments.get("severity")
    findings = state.findings
    if severity:
        findings = [finding for finding in findings if finding.severity.value == severity]
    return _text(
        {
            "campaign": state.summary.id,
            "target": state.summary.target,
            "count": len(findings),
            "findings": [
                {
                    "id": finding.id,
                    "title": finding.title,
                    "severity": finding.severity.value,
                    "status": finding.status.value,
                    "component": finding.component,
                    "verified": finding.verification.verdict if finding.verification else "",
                    "poc": finding.poc_files,
                    "summary": finding.summary,
                }
                for finding in findings
            ],
        }
    )


def _tool_verify_poc(arguments: Dict[str, Any]) -> Dict[str, Any]:
    from ..evidence import EvidenceStore
    from ..poc.generator import generate_poc
    from ..poc.runner import PocRunner
    from ..safety import ScopeGuard

    campaign_dir = arguments.get("campaign_dir")
    finding_id = arguments.get("finding_id")
    if not campaign_dir or not finding_id:
        return _error("campaign_dir and finding_id are required")
    state = load_campaign(campaign_dir)
    finding = next((item for item in state.findings if item.id == finding_id), None)
    if finding is None:
        return _error(f"finding not found: {finding_id}")
    target = arguments.get("target") or state.summary.target
    if not target:
        return _error("target is required")
    allow_intrusive = bool(arguments.get("allow_intrusive"))
    guard = ScopeGuard(
        Scope(allowed_hosts=[target], allow_intrusive=allow_intrusive, note="MCP PoC verification")
    )
    run_dir = Path(campaign_dir)
    evidence = EvidenceStore(run_dir / "evidence")
    artifact = generate_poc(finding, run_dir=run_dir, profile=state.profile, target=target)
    runner = PocRunner(
        scope_guard=guard,
        evidence=evidence,
        allow_intrusive=allow_intrusive,
        run_dir=run_dir,
    )
    verification = runner.verify(finding, artifact, target=target)
    finding.verification = verification
    finding.poc_files = [artifact.path]
    finding.status = (
        FindingStatus.VERIFIED if verification.verdict == "confirmed" else FindingStatus.UNVERIFIED
    )
    state.summary.verified_count = sum(
        1 for item in state.findings if item.status == FindingStatus.VERIFIED
    )
    state.summary.findings_count = len(state.findings)
    (run_dir / "findings" / f"{finding.id}.json").write_text(
        finding.model_dump_json(indent=2), encoding="utf-8"
    )
    (run_dir / "campaign.json").write_text(state.model_dump_json(indent=2), encoding="utf-8")
    return _text(
        {
            "finding": finding.id,
            "template": artifact.template,
            "script": artifact.path,
            "verdict": verification.verdict,
            "oracle": verification.oracle,
        }
    )


def _tool_build_report(arguments: Dict[str, Any]) -> Dict[str, Any]:
    from ..reporting.bundle import build_report_bundle

    campaign_dir = arguments.get("campaign_dir")
    if not campaign_dir:
        return _error("campaign_dir is required")
    return _text(build_report_bundle(campaign_dir))


def _tool_export_artex(arguments: Dict[str, Any]) -> Dict[str, Any]:
    from ..artex.mapping import export_artex_bundle

    campaign_dir = arguments.get("campaign_dir")
    out_dir = arguments.get("out_dir")
    if not campaign_dir or not out_dir:
        return _error("campaign_dir and out_dir are required")
    return _text(export_artex_bundle(campaign_dir, out_dir))


HANDLERS = {
    "doctor": _tool_doctor,
    "list_packs": _tool_list_packs,
    "analyze_apk": _tool_analyze_apk,
    "run_assessment": _tool_run_assessment,
    "list_findings": _tool_list_findings,
    "verify_poc": _tool_verify_poc,
    "build_report": _tool_build_report,
    "export_artex": _tool_export_artex,
}


def handle_rpc(request: Any) -> Optional[Any]:
    if isinstance(request, list):
        responses = [handle_rpc(item) for item in request]
        return [item for item in responses if item is not None]

    if not isinstance(request, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "invalid request"},
        }

    request_id = request.get("id")
    method = request.get("method", "")
    params = request.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": {"name": "easec", "version": __version__},
            },
        }
    if method in ("notifications/initialized", "initialized", "notifications/cancelled"):
        return None
    if method == "ping":
        return {"jsonrpc": "2.0", "id": request_id, "result": {}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        handler = HANDLERS.get(name or "")
        if not handler:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "error": {"code": -32602, "message": f"unknown tool: {name}"},
            }
        try:
            result = handler(arguments)
            return {"jsonrpc": "2.0", "id": request_id, "result": result}
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": request_id,
                "result": _error(f"{type(exc).__name__}: {exc}"),
            }

    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {"code": -32601, "message": f"method not found: {method}"},
    }


def serve_stdio() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            request = json.loads(line)
        except json.JSONDecodeError:
            response = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "parse error"},
            }
        else:
            response = handle_rpc(request)
        if response is None:
            continue
        sys.stdout.write(json.dumps(response, ensure_ascii=False, default=str) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    serve_stdio()