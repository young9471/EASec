"""EASec command line interface."""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .app.apk import analyze_apk
from .config import default_runs_dir, ensure_dir, safe_slug, utc_now_iso
from .kb import load_packs, select_packs
from .models import CampaignState, SafetyLevel
from .orchestrator import CampaignRunner, load_campaign
from .profiles import apply_target, load_profile, save_profile
from .reporting.bundle import build_report_bundle


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, indent=2, default=str)


def _timestamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def _run_dir(base: Optional[str], prefix: str) -> Path:
    if base:
        return Path(base)
    return default_runs_dir() / f"{prefix}-{_timestamp()}"


def _capabilities() -> Dict[str, Any]:
    import importlib.util
    import platform
    import shutil

    def has(module: str) -> bool:
        try:
            return importlib.util.find_spec(module) is not None
        except (ImportError, ModuleNotFoundError):
            return False

    tools = {}
    for name in ("adb", "docker", "go", "java", "7z", "ghidra", "git"):
        tools[name] = shutil.which(name) or ""
    packs = load_packs()
    profiles_dir = Path(__file__).resolve().parent.parent / "profiles"
    return {
        "version": __version__,
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "modules": {
            "fastapi": has("fastapi"),
            "uvicorn": has("uvicorn"),
            "pydantic": has("pydantic"),
            "yaml": has("yaml"),
            "requests": has("requests"),
            "bleak": has("bleak"),
            "grpc": has("grpc"),
            "androguard": has("androguard"),
            "can": has("can"),
        },
        "tools": tools,
        "packs": [{"id": p.id, "checks": len(p.checks), "name": p.name} for p in packs],
        "profiles": sorted(path.stem for path in profiles_dir.glob("*.yaml")) if profiles_dir.exists() else [],
        "artex_iot": str(Path(__file__).resolve().parent.parent / "third_party" / "ARTEX-IOT"),
    }


def cmd_doctor(args: argparse.Namespace) -> int:
    info = _capabilities()
    print(_json(info))
    return 0


def cmd_packs(args: argparse.Namespace) -> int:
    packs = load_packs()
    if args.json:
        print(_json([pack.model_dump(mode="json") for pack in packs]))
        return 0
    for pack in packs:
        print(f"{pack.id:24s} {pack.name}  ({len(pack.checks)} checks)")
        for check in pack.checks:
            print(f"  - {check.id:16s} {check.severity.value:8s} {check.safety.value:11s} {check.adapter:8s} {check.title}")
    return 0


def cmd_profiles(args: argparse.Namespace) -> int:
    profiles_dir = Path(__file__).resolve().parent.parent / "profiles"
    items = []
    for path in sorted(profiles_dir.glob("*.yaml")):
        try:
            profile = load_profile(path)
            items.append(
                {
                    "path": str(path),
                    "id": profile.id,
                    "name": profile.name,
                    "category": profile.category,
                    "vendor": profile.vendor,
                    "endpoints": len(profile.endpoints),
                }
            )
        except Exception as exc:
            items.append({"path": str(path), "error": str(exc)})
    if args.json:
        print(_json(items))
    else:
        for item in items:
            print(f"{item.get('id','?'):24s} {item.get('category','?'):10s} {item.get('name','?')}  {item['path']}")
    return 0


def cmd_app_analyze(args: argparse.Namespace) -> int:
    out = Path(args.out) if args.out else _run_dir(None, "app")
    ensure_dir(out)
    analysis = analyze_apk(args.apk, work_dir=out)
    profile_path = save_profile(analysis.profile, out / "profile.yaml")
    (out / "findings.json").write_text(
        _json([observation.model_dump(mode="json") for observation in analysis.observations]),
        encoding="utf-8",
    )
    (out / "summary.json").write_text(_json(analysis.summary()), encoding="utf-8")
    payload = {
        "out": str(out),
        "profile": str(profile_path),
        "summary": analysis.summary(),
        "observations": [
            {
                "id": obs.check_id,
                "severity": obs.severity.value,
                "title": obs.title,
                "summary": obs.summary,
                "evidence": [record.id for record in obs.evidence],
            }
            for obs in analysis.observations
        ],
    }
    print(_json(payload))
    return 0


def _analyze_apk_for_campaign(apk: str, out: Path):
    """Analyze an APK with the campaign evidence store so static evidence is
    included in the campaign manifest and report."""
    from .evidence import EvidenceStore

    store = EvidenceStore(out / "evidence")
    return analyze_apk(apk, evidence=store, work_dir=out / "app")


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


def _run_assessment(
    *,
    profile,
    target: str,
    packs,
    run_dir: Path,
    safety: SafetyLevel,
    mode: str,
    verify_pocs: bool,
    allow_intrusive: bool,
    static_analysis=None,
    mock_device=None,
    firmware_sha256: str = "",
) -> Dict[str, Any]:
    runner = CampaignRunner(
        profile=profile,
        target=target,
        packs=packs,
        run_dir=run_dir,
        safety=safety,
        mode=mode,
        static_analysis=static_analysis,
        verify_pocs=verify_pocs,
        allow_intrusive=allow_intrusive,
        firmware_sha256=firmware_sha256,
    )
    state = runner.run()
    report: Dict[str, Any] = {}
    if state.findings or state.summary.coverage:
        try:
            report = build_report_bundle(run_dir)
        except Exception as exc:
            report = {"error": f"{type(exc).__name__}: {exc}"}
    return {
        "campaign": str(run_dir),
        "status": state.summary.status,
        "target": state.summary.target,
        "mode": state.summary.mode,
        "findings": len(state.findings),
        "verified": state.summary.verified_count,
        "severity": _severity_counts(state),
        "report": report,
        "error": state.summary.error,
    }


def _severity_counts(state: CampaignState) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for finding in state.findings:
        counts[finding.severity.value] = counts.get(finding.severity.value, 0) + 1
    return counts


def _prepare_packs(pack_ids: Optional[str], category: str, safety: SafetyLevel, has_apk: bool):
    packs = load_packs()
    selected_ids = [item.strip() for item in (pack_ids or "").split(",") if item.strip()]
    selected = select_packs(packs, pack_ids=selected_ids or None, category=category, safety=safety)
    if not selected_ids:
        if not has_apk:
            selected = [pack for pack in selected if pack.id != "app-static"]
        if safety.value == "read_only":
            # Keep packs but checks will be filtered by safety; nothing extra to do.
            pass
    return selected


def cmd_assess_run(args: argparse.Namespace) -> int:
    from .mock import MockDevice

    safety = SafetyLevel(args.safety)
    allow_intrusive = bool(args.allow_intrusive)
    mock = None
    analysis = None
    out = _run_dir(args.out, "campaign")

    if args.apk:
        analysis = _analyze_apk_for_campaign(args.apk, out)
        profile = analysis.profile
    elif args.profile:
        profile = load_profile(args.profile)
    elif args.mock:
        profile = None
    else:
        print("需要 --profile、--apk 或 --mock 之一", file=sys.stderr)
        return 2

    if args.mock:
        mock = MockDevice().start()
        base = mock.profile()
        profile = _merge_analysis(base, analysis) if analysis else base
        target = "127.0.0.1"
        mode = "mock"
    else:
        target = args.target or ""
        if not target:
            print("实机评估必须提供 --target", file=sys.stderr)
            if mock:
                mock.stop()
            return 2
        mode = "live"

    try:
        packs = _prepare_packs(args.packs, profile.category, safety, analysis is not None)
        result = _run_assessment(
            profile=profile,
            target=target,
            packs=packs,
            run_dir=out,
            safety=safety,
            mode=mode,
            verify_pocs=bool(args.verify_pocs),
            allow_intrusive=allow_intrusive,
            static_analysis=analysis,
            mock_device=mock,
        )
        print(_json(result))
        return 0 if result.get("status") == "completed" else 1
    finally:
        if mock:
            mock.stop()


def cmd_demo(args: argparse.Namespace) -> int:
    from .mock import MockDevice

    out = _run_dir(args.out, "demo")
    analysis = _analyze_apk_for_campaign(args.apk, out) if args.apk else None
    if getattr(args, "vehicle", False):
        mock = MockDevice(
            http_ports={"main": 8080, "media": 8081, "alg": 8082, "debug": 8083},
            mqtt_port=1884,
            modbus_port=1502,
            grpc_port=50051,
        ).start()
    else:
        mock = MockDevice().start()
    try:
        profile = mock.vehicle_profile() if getattr(args, "vehicle", False) else mock.profile()
        if analysis:
            profile = _merge_analysis(profile, analysis)
        pack_ids = args.packs or ("vehicle-telematics" if getattr(args, "vehicle", False) else "")
        packs = _prepare_packs(pack_ids, profile.category, SafetyLevel.INTRUSIVE, analysis is not None)
        result = _run_assessment(
            profile=profile,
            target="127.0.0.1",
            packs=packs,
            run_dir=out,
            safety=SafetyLevel.INTRUSIVE,
            mode="mock",
            verify_pocs=True,
            allow_intrusive=True,
            static_analysis=analysis,
            mock_device=mock,
        )
        result["demo"] = True
        result["mock_profile"] = profile.id
        print(_json(result))
        return 0 if result.get("status") == "completed" else 1
    finally:
        mock.stop()


def cmd_report_build(args: argparse.Namespace) -> int:
    info = build_report_bundle(args.campaign)
    print(_json(info))
    return 0


def cmd_findings(args: argparse.Namespace) -> int:
    state = load_campaign(args.campaign)
    if args.json:
        print(_json([finding.model_dump(mode="json") for finding in state.findings]))
        return 0
    for finding in sorted(
        state.findings, key=lambda item: (item.severity_rank, item.check_id)
    ):
        verification = finding.verification.verdict if finding.verification else "-"
        print(
            f"{finding.id:22s} {finding.severity.value:8s} {verification:13s} "
            f"{finding.title}  [{finding.component}]"
        )
    return 0


def cmd_poc_verify(args: argparse.Namespace) -> int:
    from .poc.generator import generate_poc
    from .poc.runner import PocRunner
    from .safety import ScopeGuard
    from .models import Scope

    state = load_campaign(args.campaign)
    finding = next((item for item in state.findings if item.id == args.finding), None)
    if finding is None:
        print(f"未找到 finding: {args.finding}", file=sys.stderr)
        return 2
    root = Path(args.campaign)
    scope = Scope(
        allowed_hosts=[args.target],
        allow_intrusive=bool(args.allow_intrusive),
        note="manual PoC re-verification",
    )
    guard = ScopeGuard(scope)
    from .evidence import EvidenceStore

    evidence = EvidenceStore(root / "evidence")
    artifact = generate_poc(finding, run_dir=root, profile=state.profile, target=args.target)
    runner = PocRunner(
        scope_guard=guard,
        evidence=evidence,
        allow_intrusive=bool(args.allow_intrusive),
        run_dir=root,
    )
    verification = runner.verify(finding, artifact, target=args.target)
    finding.verification = verification
    finding.poc_files = [artifact.path]
    from .models import FindingStatus

    finding.status = FindingStatus.VERIFIED if verification.verdict == "confirmed" else FindingStatus.UNVERIFIED
    state.summary.verified_count = sum(1 for item in state.findings if item.status == FindingStatus.VERIFIED)
    state.summary.findings_count = len(state.findings)
    (root / "campaign.json").write_text(
        CampaignState(
            summary=state.summary, profile=state.profile, findings=state.findings
        ).model_dump_json(indent=2),
        encoding="utf-8",
    )
    (root / "findings" / f"{finding.id}.json").write_text(
        finding.model_dump_json(indent=2), encoding="utf-8"
    )
    print(_json({"finding": finding.id, "verdict": verification.verdict, "oracle": verification.oracle}))
    return 0 if verification.verdict == "confirmed" else 1


def cmd_mock_serve(args: argparse.Namespace) -> int:
    from .mock import MockDevice

    mock = MockDevice(host=args.host).start()
    profile = mock.profile()
    print(_json({"host": args.host, "endpoints": [ep.model_dump() for ep in profile.endpoints], "mqtt": profile.mqtt.model_dump(), "dds": profile.dds.model_dump()}))
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("stopping mock")
    finally:
        mock.stop()
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    import socket
    import threading
    import webbrowser

    import uvicorn

    from .api.app import create_app

    host = args.host
    port = args.port
    url = f"http://{host}:{port}/"
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        probe.bind((host, port))
    except OSError as exc:
        print(f"端口 {port} 已被占用或无法绑定: {exc}", file=sys.stderr)
        print("请换一个端口，例如: python -m easec serve --port 8100", file=sys.stderr)
        return 1
    finally:
        probe.close()

    print(f"EASec 控制台: {url}", flush=True)
    print(f"API 文档:    {url}api/docs", flush=True)
    print(f"MCP 端点:    {url}mcp", flush=True)
    print("按 Ctrl+C 停止服务", flush=True)
    if getattr(args, "open", False):
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    uvicorn.run(create_app(), host=host, port=port, log_level="info")
    return 0


def cmd_mcp_serve(args: argparse.Namespace) -> int:
    from .mcp.server import serve_stdio

    serve_stdio()
    return 0


def cmd_artex_export(args: argparse.Namespace) -> int:
    from .artex.mapping import export_artex_bundle

    info = export_artex_bundle(args.campaign, args.out)
    print(_json(info))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="easec",
        description="EASec - 具身智能机器人/机器狗/车安全评估平台",
    )
    parser.add_argument("--version", action="version", version=f"EASec {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    doctor = sub.add_parser("doctor", help="检查运行环境与可选依赖")
    doctor.set_defaults(func=cmd_doctor)

    packs = sub.add_parser("packs", help="列出知识库检测包")
    packs.add_argument("--json", action="store_true")
    packs.set_defaults(func=cmd_packs)

    profiles = sub.add_parser("profiles", help="列出设备 profile")
    profiles.add_argument("--json", action="store_true")
    profiles.set_defaults(func=cmd_profiles)

    app = sub.add_parser("app", help="APP 静态分析")
    app_sub = app.add_subparsers(dest="app_command", required=True)
    app_analyze = app_sub.add_parser("analyze", help="分析 APK 并生成 profile")
    app_analyze.add_argument("apk")
    app_analyze.add_argument("--out", default="")
    app_analyze.set_defaults(func=cmd_app_analyze)

    assess = sub.add_parser("assess", help="执行安全评估")
    assess_sub = assess.add_subparsers(dest="assess_command", required=True)
    assess_run = assess_sub.add_parser("run", help="运行 campaign")
    assess_run.add_argument("--profile", default="")
    assess_run.add_argument("--apk", default="")
    assess_run.add_argument("--target", default="")
    assess_run.add_argument("--mock", action="store_true", help="启动实验室 Mock 设备")
    assess_run.add_argument("--packs", default="", help="逗号分隔的 pack id")
    assess_run.add_argument(
        "--safety",
        choices=["read_only", "reversible", "intrusive"],
        default="read_only",
    )
    assess_run.add_argument("--allow-intrusive", action="store_true")
    assess_run.add_argument("--verify-pocs", action="store_true")
    assess_run.add_argument("--out", default="")
    assess_run.set_defaults(func=cmd_assess_run)

    demo = sub.add_parser("demo", help="Mock 端到端演示（含 PoC 验证与报告）")
    demo.add_argument("--apk", default="", help="可选：同时分析真实设备 APP")
    demo.add_argument("--packs", default="")
    demo.add_argument("--vehicle", action="store_true", help="使用车联网/T-Box Mock 场景")
    demo.add_argument("--out", default="")
    demo.set_defaults(func=cmd_demo)

    report = sub.add_parser("report", help="报告生成")
    report_sub = report.add_subparsers(dest="report_command", required=True)
    report_build = report_sub.add_parser("build", help="从 campaign 生成 Markdown/HTML/CSV")
    report_build.add_argument("--campaign", required=True)
    report_build.set_defaults(func=cmd_report_build)

    findings = sub.add_parser("findings", help="查看 campaign 发现")
    findings.add_argument("--campaign", required=True)
    findings.add_argument("--json", action="store_true")
    findings.set_defaults(func=cmd_findings)

    poc = sub.add_parser("poc", help="PoC 管理")
    poc_sub = poc.add_subparsers(dest="poc_command", required=True)
    poc_verify = poc_sub.add_parser("verify", help="重新验证单条 finding 的 PoC")
    poc_verify.add_argument("--campaign", required=True)
    poc_verify.add_argument("--finding", required=True)
    poc_verify.add_argument("--target", required=True)
    poc_verify.add_argument("--allow-intrusive", action="store_true")
    poc_verify.set_defaults(func=cmd_poc_verify)

    mock = sub.add_parser("mock", help="实验室 Mock 设备")
    mock_sub = mock.add_subparsers(dest="mock_command", required=True)
    mock_serve = mock_sub.add_parser("serve", help="启动 Mock 并等待")
    mock_serve.add_argument("--host", default="127.0.0.1")
    mock_serve.set_defaults(func=cmd_mock_serve)

    serve = sub.add_parser("serve", help="启动 Web 控制台 / API / MCP HTTP")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8099)
    serve.add_argument("--open", action="store_true", help="启动后自动打开浏览器")
    serve.set_defaults(func=cmd_serve)

    mcp = sub.add_parser("mcp", help="MCP 服务")
    mcp_sub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_serve = mcp_sub.add_parser("serve", help="stdio MCP server")
    mcp_serve.set_defaults(func=cmd_mcp_serve)

    artex = sub.add_parser("artex", help="ARTEX-IOT 集成")
    artex_sub = artex.add_subparsers(dest="artex_command", required=True)
    artex_export = artex_sub.add_parser("export", help="导出 ARTEX 兼容的 findings/components")
    artex_export.add_argument("--campaign", required=True)
    artex_export.add_argument("--out", required=True)
    artex_export.set_defaults(func=cmd_artex_export)

    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args) or 0)


if __name__ == "__main__":
    raise SystemExit(main())