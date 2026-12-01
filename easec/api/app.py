"""FastAPI control plane + dashboard + MCP-over-HTTP endpoint."""

from __future__ import annotations

import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

import yaml
from fastapi import FastAPI, File, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from .. import __version__
from ..app.apk import analyze_apk
from ..app.firmware import analyze_firmware
from ..config import default_runs_dir, ensure_dir, safe_slug, utc_now_iso
from ..evidence import EvidenceStore
from ..kb import load_packs, select_packs
from ..models import SafetyLevel
from ..orchestrator import CampaignRunner, load_campaign
from ..profiles import apply_target, load_profile, save_profile
from ..reporting.bundle import build_report_bundle
STATIC_DIR = Path(__file__).resolve().parent / "static"


class AnalyzeRequest(BaseModel):
    apk_path: str
    out_dir: Optional[str] = None


class CampaignRequest(BaseModel):
    profile_path: Optional[str] = None
    apk_path: Optional[str] = None
    target: Optional[str] = None
    firmware_sha256: Optional[str] = None
    mock: bool = True
    packs: Optional[List[str]] = None
    safety: str = "read_only"
    verify_pocs: bool = False
    allow_intrusive: bool = False
    out_dir: Optional[str] = None


class FirmwareAnalyzeRequest(BaseModel):
    firmware_path: str
    out_dir: Optional[str] = None


class CalibrateRequest(BaseModel):
    base_profile_path: Optional[str] = None
    target: Optional[str] = None
    firmware_path: Optional[str] = None


class PocVerifyRequest(BaseModel):
    target: Optional[str] = None
    allow_intrusive: bool = False


_JOBS: Dict[str, Dict[str, Any]] = {}
_JOBS_LOCK = threading.Lock()
_MOCK_LOCK = threading.Lock()


def _runs_root() -> Path:
    return default_runs_dir()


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


def _merge_for_live(base, source):
    """Merge an APK-derived profile into an authored/base profile for live testing.

    The base profile remains authoritative for hosts, firmware-aligned paths and
    protocol settings; APK-derived data fills app metadata, BLE/cloud inventory
    and any endpoints the base does not already know about.
    """
    merged = base.model_copy(deep=True)
    merged.name = f"{merged.name}（APK 校准）" if merged.name else source.name
    merged.vendor = source.vendor or merged.vendor
    merged.model = source.model or merged.model
    if source.category and source.category != "other":
        merged.category = source.category
    merged.app = source.app
    merged.ble = source.ble
    merged.cloud = source.cloud
    if source.dds.enabled:
        merged.dds = source.dds
    if source.mqtt.enabled:
        merged.mqtt = source.mqtt
    existing = {(endpoint.protocol, endpoint.port) for endpoint in merged.endpoints}
    for endpoint in source.endpoints:
        if (endpoint.protocol, endpoint.port) not in existing:
            merged.endpoints.append(endpoint)
            existing.add((endpoint.protocol, endpoint.port))
    notes = list(merged.notes)
    if source.app and source.app.package:
        notes.append(f"APK 校准: {source.app.package}")
    notes.extend(source.notes)
    merged.notes = list(dict.fromkeys(notes))
    return merged


def _select_packs(pack_ids: Optional[List[str]], category: str, safety: SafetyLevel, has_apk: bool):
    packs = load_packs()
    selected = select_packs(packs, pack_ids=pack_ids or None, category=category, safety=safety)
    if not pack_ids and not has_apk:
        selected = [pack for pack in selected if pack.id != "app-static"]
    return selected


def _campaign_summary(run_dir: Path) -> Optional[Dict[str, Any]]:
    path = run_dir / "campaign.json"
    if not path.exists():
        return None
    try:
        state = load_campaign(run_dir)
    except Exception:
        return None
    severity: Dict[str, int] = {}
    for finding in state.findings:
        severity[finding.severity.value] = severity.get(finding.severity.value, 0) + 1
    coverage_done = sum(1 for entry in state.summary.coverage if entry.outcome in ("executed", "no_finding", "error"))
    report_ready = (run_dir / "report" / "report.html").exists()
    return {
        "id": state.summary.id,
        "run_dir": str(run_dir),
        "profile": state.summary.profile_name or state.summary.profile_id,
        "profile_id": state.summary.profile_id,
        "firmware": state.profile.firmware if state.profile else "",
        "firmware_sha256": state.summary.firmware_sha256,
        "target": state.summary.target,
        "mode": state.summary.mode,
        "status": state.summary.status,
        "safety": state.summary.safety.value if hasattr(state.summary.safety, "value") else str(state.summary.safety),
        "findings": len(state.findings),
        "verified": state.summary.verified_count,
        "severity": severity,
        "coverage_total": len(state.summary.coverage),
        "coverage_done": coverage_done,
        "started_at": state.summary.started_at,
        "finished_at": state.summary.finished_at,
        "error": state.summary.error,
        "report_ready": report_ready,
        "report_html": str(run_dir / "report" / "report.html") if report_ready else "",
    }


def _merge_profile_into(base, source):
    """Merge an APP/authored profile into the mock profile for UI-driven mock runs."""
    merged = base.model_copy(deep=True)
    if source.name:
        merged.name = f"{source.name}（Mock 验证）"
    merged.vendor = source.vendor or merged.vendor
    merged.model = source.model or merged.model
    if source.category and source.category != "other":
        merged.category = source.category
    merged.app = source.app
    merged.ble = source.ble
    merged.cloud = source.cloud
    if source.dds.enabled:
        merged.dds = source.dds
    if source.mqtt.enabled:
        merged.mqtt = source.mqtt
    merged.notes = list(dict.fromkeys([*merged.notes, *source.notes]))
    existing = {(endpoint.protocol, endpoint.port) for endpoint in merged.endpoints}
    for endpoint in source.endpoints:
        if (endpoint.protocol, endpoint.port) not in existing:
            merged.endpoints.append(endpoint)
            existing.add((endpoint.protocol, endpoint.port))
    return merged


def _list_app_analyses() -> List[Dict[str, Any]]:
    root = _runs_root()
    items: List[Dict[str, Any]] = []
    if not root.exists():
        return items
    for directory in sorted(root.iterdir(), reverse=True):
        if not directory.is_dir() or directory.name == "apps":
            continue
        summary_path = directory / "summary.json"
        if not summary_path.exists() or not (directory / "profile.yaml").exists():
            continue
        try:
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        findings_path = directory / "findings.json"
        observation_count = 0
        if findings_path.exists():
            try:
                observation_count = len(json.loads(findings_path.read_text(encoding="utf-8")))
            except (json.JSONDecodeError, OSError):
                observation_count = 0
        profile_path = directory / "profile.yaml"
        profile_id = ""
        if profile_path.exists():
            try:
                raw = yaml.safe_load(profile_path.read_text(encoding="utf-8")) or {}
                profile_id = (raw.get("profile") or {}).get("id", "")
            except yaml.YAMLError:
                profile_id = ""
        items.append(
            {
                "id": directory.name,
                "dir": str(directory),
                "profile_path": str(profile_path) if profile_path.exists() else "",
                "profile_id": profile_id,
                "package": summary.get("package", ""),
                "version": summary.get("version", ""),
                "vendor": (summary.get("vendor") or ""),
                "category": (summary.get("category") or ""),
                "frameworks": summary.get("frameworks", []),
                "endpoints": summary.get("endpoints", 0),
                "cloud_endpoints": summary.get("cloud_endpoints", 0),
                "urls": summary.get("urls", 0),
                "secrets": summary.get("secrets", 0),
                "ble_uuids": summary.get("ble_uuids", 0),
                "observations": observation_count,
                "apk": summary.get("apk", ""),
                "created_at": time.strftime(
                    "%Y-%m-%dT%H:%M:%S", time.localtime(directory.stat().st_mtime)
                ),
            }
        )
    return items


def _analysis_payload(analysis_id: str, directory: Path) -> Dict[str, Any]:
    summary: Dict[str, Any] = {}
    observations: List[Dict[str, Any]] = []
    profile: Dict[str, Any] = {}
    summary_path = directory / "summary.json"
    if summary_path.exists():
        summary = json.loads(summary_path.read_text(encoding="utf-8"))
    findings_path = directory / "findings.json"
    if findings_path.exists():
        observations = json.loads(findings_path.read_text(encoding="utf-8"))
    profile_path = directory / "profile.yaml"
    if profile_path.exists():
        raw = yaml.safe_load(profile_path.read_text(encoding="utf-8")) or {}
        profile = raw.get("profile", raw)
    evidence = EvidenceStore(directory / "evidence")
    return {
        "id": analysis_id,
        "dir": str(directory),
        "profile_path": str(profile_path) if profile_path.exists() else "",
        "summary": summary,
        "profile": profile,
        "observations": observations,
        "evidence_count": len(evidence.records),
    }


def _run_job(job_id: str, request: CampaignRequest) -> None:
    from ..cli import _run_assessment
    from ..mock import MockDevice

    job = _JOBS[job_id]
    job["status"] = "running"
    job["started_at"] = utc_now_iso()
    run_dir = Path(job["run_dir"])
    mock: Optional[MockDevice] = None
    try:
        safety = SafetyLevel(request.safety)
        analysis = None
        if request.apk_path:
            from ..evidence import EvidenceStore

            analysis = analyze_apk(
                request.apk_path,
                evidence=EvidenceStore(run_dir / "evidence"),
                work_dir=run_dir / "app",
            )
        if request.mock:
            with _MOCK_LOCK:
                mock = MockDevice().start()
                try:
                    profile = mock.profile()
                    if analysis:
                        profile = _merge_analysis(profile, analysis)
                    elif request.profile_path:
                        profile = _merge_profile_into(profile, load_profile(request.profile_path))
                    packs = _select_packs(request.packs, profile.category, safety, analysis is not None)
                    result = _run_assessment(
                        profile=profile,
                        target="127.0.0.1",
                        packs=packs,
                        run_dir=run_dir,
                        safety=safety,
                        mode="mock",
                        verify_pocs=request.verify_pocs,
                        allow_intrusive=request.allow_intrusive,
                        static_analysis=analysis,
                        mock_device=mock,
                        firmware_sha256=request.firmware_sha256 or "",
                    )
                finally:
                    mock.stop()
        else:
            if not request.profile_path:
                raise ValueError("实机评估需要 profile_path")
            profile = load_profile(request.profile_path)
            if analysis:
                profile = _merge_analysis(profile, analysis)
            if not request.target:
                raise ValueError("实机评估需要 target")
            packs = _select_packs(request.packs, profile.category, safety, analysis is not None)
            result = _run_assessment(
                profile=profile,
                target=request.target,
                packs=packs,
                run_dir=run_dir,
                safety=safety,
                mode="live",
                verify_pocs=request.verify_pocs,
                allow_intrusive=request.allow_intrusive,
                static_analysis=analysis,
                firmware_sha256=request.firmware_sha256 or "",
            )
        job["status"] = result.get("status", "completed")
        job["result"] = result
    except Exception as exc:
        job["status"] = "failed"
        job["error"] = f"{type(exc).__name__}: {exc}"
    finally:
        job["finished_at"] = utc_now_iso()
        job.pop("mock", None)


def create_app() -> FastAPI:
    app = FastAPI(title="EASec", version=__version__, docs_url="/api/docs", redoc_url=None)

    @app.middleware("http")
    async def token_guard(request: Request, call_next):
        token = os.environ.get("EASEC_API_TOKEN", "").strip()
        if token and (request.url.path.startswith("/api") or request.url.path.startswith("/mcp")):
            header = request.headers.get("authorization", "")
            if header != f"Bearer {token}":
                return JSONResponse({"error": "unauthorized"}, status_code=401)
        return await call_next(request)

    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def dashboard() -> FileResponse:
        index = STATIC_DIR / "index.html"
        if not index.exists():
            raise HTTPException(status_code=404, detail="frontend not built")
        return FileResponse(index)

    @app.get("/api/health")
    def health() -> Dict[str, Any]:
        return {
            "name": "EASec",
            "version": __version__,
            "time": utc_now_iso(),
            "packs": len(load_packs()),
            "runs_root": str(_runs_root()),
        }

    @app.get("/api/overview")
    def overview() -> Dict[str, Any]:
        campaigns = []
        root = _runs_root()
        if root.exists():
            for run_dir in sorted(root.iterdir(), reverse=True):
                if not run_dir.is_dir():
                    continue
                summary = _campaign_summary(run_dir)
                if summary:
                    campaigns.append(summary)
        apps = _list_app_analyses()
        severity: Dict[str, int] = {}
        for campaign in campaigns:
            for key, value in (campaign.get("severity") or {}).items():
                severity[key] = severity.get(key, 0) + value
        return {
            "campaigns": len(campaigns),
            "findings": sum(item.get("findings", 0) for item in campaigns),
            "verified": sum(item.get("verified", 0) for item in campaigns),
            "apps": len(apps),
            "packs": len(load_packs()),
            "severity": severity,
            "recent": campaigns[:8],
            "analyses": apps[:6],
            "runs_root": str(root),
        }

    @app.get("/api/doctor")
    def doctor() -> Dict[str, Any]:
        from ..cli import _capabilities

        return _capabilities()

    @app.get("/api/packs")
    def packs() -> List[Dict[str, Any]]:
        return [pack.model_dump(mode="json") for pack in load_packs()]

    @app.get("/api/profiles")
    def profiles() -> List[Dict[str, Any]]:
        profiles_dir = Path(__file__).resolve().parent.parent.parent / "profiles"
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
        return items

    @app.post("/api/app/analyze")
    def app_analyze(request: AnalyzeRequest) -> Dict[str, Any]:
        out = (
            Path(request.out_dir).resolve()
            if request.out_dir
            else (_runs_root() / f"app-{int(time.time())}").resolve()
        )
        ensure_dir(out)
        analysis = analyze_apk(request.apk_path, work_dir=out)
        profile_path = save_profile(analysis.profile, out / "profile.yaml")
        (out / "summary.json").write_text(
            json.dumps(analysis.summary(), ensure_ascii=False, indent=2), encoding="utf-8"
        )
        (out / "findings.json").write_text(
            json.dumps(
                [observation.model_dump(mode="json") for observation in analysis.observations],
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        return {
            "id": out.name,
            "out": str(out),
            "profile": str(profile_path),
            "summary": analysis.summary(),
            "observations": [
                {
                    "id": observation.check_id,
                    "severity": observation.severity.value,
                    "title": observation.title,
                }
                for observation in analysis.observations
            ],
        }

    @app.post("/api/firmware/analyze")
    def firmware_analyze(request: FirmwareAnalyzeRequest) -> Dict[str, Any]:
        out = (
            Path(request.out_dir).resolve()
            if request.out_dir
            else (_runs_root() / f"fw-{int(time.time())}").resolve()
        )
        ensure_dir(out)
        try:
            result = analyze_firmware(request.firmware_path, out)
        except Exception as exc:
            raise HTTPException(status_code=400, detail=f"固件分析失败: {exc}") from exc
        return {
            "id": out.name,
            "out": str(out),
            "summary": result["summary"],
            "observations": [
                observation.model_dump(mode="json")
                for observation in result["observations"]
            ],
        }

    @app.get("/api/app/analyses")
    def app_analyses() -> List[Dict[str, Any]]:
        return _list_app_analyses()

    @app.get("/api/app/analyses/{analysis_id}")
    def app_analysis(analysis_id: str) -> Dict[str, Any]:
        if not analysis_id or "/" in analysis_id or "\\" in analysis_id or ".." in analysis_id:
            raise HTTPException(status_code=400, detail="invalid analysis id")
        directory = _runs_root() / analysis_id
        if not directory.is_dir():
            raise HTTPException(status_code=404, detail="analysis not found")
        return _analysis_payload(analysis_id, directory)

    @app.post("/api/app/analyses/{analysis_id}/calibrate")
    def calibrate_analysis(analysis_id: str, request: CalibrateRequest) -> Dict[str, Any]:
        if not analysis_id or "/" in analysis_id or "\\" in analysis_id or ".." in analysis_id:
            raise HTTPException(status_code=400, detail="invalid analysis id")
        directory = _runs_root() / analysis_id
        source_path = directory / "profile.yaml"
        if not source_path.exists():
            raise HTTPException(status_code=404, detail="analysis profile not found")
        source = load_profile(source_path)
        base = None
        if request.base_profile_path:
            base_path = Path(request.base_profile_path)
            if not base_path.exists():
                raise HTTPException(status_code=400, detail=f"base profile not found: {base_path}")
            base = load_profile(base_path)
        if base is None:
            merged = source.model_copy(deep=True)
            merged.notes = list(dict.fromkeys([*merged.notes, "仅使用 APK 静态画像，未合并人工基线"]))
        else:
            merged = _merge_for_live(base, source)
        if request.target:
            merged = apply_target(merged, request.target.strip())
        if request.firmware_path:
            firmware = request.firmware_path.strip()
            merged.notes = list(dict.fromkeys([*merged.notes, f"固件输入: {firmware}"]))
            merged.source = dict(merged.source or {})
            merged.source["firmware_path"] = firmware
            if not merged.firmware:
                merged.firmware = Path(firmware).name
        out_path = directory / "profile.live.yaml"
        save_profile(merged, out_path)
        return {
            "analysis_id": analysis_id,
            "base_profile_path": request.base_profile_path,
            "target": request.target,
            "firmware_path": request.firmware_path,
            "profile_path": str(out_path),
            "profile": merged.model_dump(mode="json"),
        }

    @app.post("/api/app/upload")
    async def upload_app(file: UploadFile = File(...)) -> Dict[str, Any]:
        filename = (file.filename or "upload.apk").strip()
        if not filename.lower().endswith((".apk", ".zip")):
            raise HTTPException(status_code=400, detail="仅支持 .apk/.zip")
        apps_dir = ensure_dir(_runs_root() / "apps")
        temp_path = apps_dir / f"upload-{int(time.time() * 1000)}.part"
        digest = hashlib.sha256()
        total = 0
        try:
            with temp_path.open("wb") as handle:
                while True:
                    chunk = await file.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 300 * 1024 * 1024:
                        raise HTTPException(status_code=413, detail="APK 超过 300MB 限制")
                    digest.update(chunk)
                    handle.write(chunk)
            sha256 = digest.hexdigest()
            final_path = apps_dir / f"{sha256}.apk"
            temp_path.replace(final_path)
        except HTTPException:
            temp_path.unlink(missing_ok=True)
            raise
        except Exception as exc:
            temp_path.unlink(missing_ok=True)
            raise HTTPException(status_code=400, detail=f"上传失败: {exc}") from exc
        finally:
            await file.close()

        analysis_id = f"app-{sha256[:12]}"
        out = _runs_root() / analysis_id
        if not (out / "summary.json").exists():
            ensure_dir(out)
            try:
                analysis = analyze_apk(
                    final_path,
                    evidence=EvidenceStore(out / "evidence"),
                    work_dir=out,
                )
            except Exception as exc:
                raise HTTPException(status_code=400, detail=f"APK 分析失败: {exc}") from exc
            save_profile(analysis.profile, out / "profile.yaml")
            (out / "summary.json").write_text(
                json.dumps(analysis.summary(), ensure_ascii=False, indent=2, default=str),
                encoding="utf-8",
            )
            (out / "findings.json").write_text(
                json.dumps(
                    [observation.model_dump(mode="json") for observation in analysis.observations],
                    ensure_ascii=False,
                    indent=2,
                    default=str,
                ),
                encoding="utf-8",
            )
        return _analysis_payload(analysis_id, out)

    @app.get("/api/findings")
    def all_findings(
        request: Request,
        severity: str = "",
        status: str = "",
        campaign: str = "",
        q: str = "",
    ) -> List[Dict[str, Any]]:
        from ..models import SEVERITY_RANK

        items: List[Dict[str, Any]] = []
        root = _runs_root()
        if root.exists():
            for run_dir in root.iterdir():
                if not run_dir.is_dir() or not (run_dir / "campaign.json").exists():
                    continue
                if campaign and run_dir.name != campaign:
                    continue
                try:
                    state = load_campaign(run_dir)
                except Exception:
                    continue
                for finding in state.findings:
                    if severity and finding.severity.value != severity:
                        continue
                    if status and finding.status.value != status:
                        continue
                    needle = q.strip().lower()
                    if needle:
                        haystack = " ".join(
                            [finding.id, finding.title, finding.summary, finding.component]
                        ).lower()
                        if needle not in haystack:
                            continue
                    item = finding.model_dump(mode="json")
                    item["campaign_id"] = run_dir.name
                    item["campaign_name"] = state.profile.name or state.summary.profile_id
                    item["target"] = state.summary.target
                    items.append(item)
        items.sort(
            key=lambda item: (
                SEVERITY_RANK.get(item.get("severity", "info"), 9),
                item.get("campaign_id", ""),
                item.get("id", ""),
            )
        )
        return items

    @app.get("/api/profiles/{profile_id}")
    def profile_detail(profile_id: str) -> Dict[str, Any]:
        profiles_dir = Path(__file__).resolve().parent.parent.parent / "profiles"
        for path in sorted(profiles_dir.glob("*.yaml")):
            try:
                profile = load_profile(path)
            except Exception:
                continue
            if profile.id == profile_id or path.stem == profile_id:
                return {"path": str(path), "profile": profile.model_dump(mode="json")}
        raise HTTPException(status_code=404, detail="profile not found")

    @app.get("/api/artex/status")
    def artex_status(request: Request) -> Dict[str, Any]:
        from ..mcp.server import TOOLS

        root = Path(__file__).resolve().parent.parent.parent
        artex_root = root / "third_party" / "ARTEX-IOT"
        skill = artex_root / "skills" / "embodied-security" / "SKILL.md"
        commit = ""
        head = artex_root / ".git" / "HEAD"
        if head.exists():
            try:
                value = head.read_text(encoding="utf-8").strip()
                if value.startswith("ref:"):
                    ref_path = artex_root / ".git" / value.split("ref:", 1)[1].strip()
                    if ref_path.exists():
                        commit = ref_path.read_text(encoding="utf-8").strip()[:12]
                else:
                    commit = value[:12]
            except OSError:
                commit = ""
        return {
            "artex_root": str(artex_root),
            "exists": artex_root.exists(),
            "commit": commit,
            "skill_installed": skill.exists(),
            "skill_path": str(skill),
            "mcp_url": str(request.base_url).rstrip("/") + "/mcp",
            "tools": [tool["name"] for tool in TOOLS],
            "export_hint": "python -m easec artex export --campaign <campaign> --out <dir>",
        }

    @app.post("/api/campaigns")
    def create_campaign(request: CampaignRequest) -> Dict[str, Any]:
        run_dir = (
            Path(request.out_dir).resolve()
            if request.out_dir
            else (_runs_root() / f"campaign-{int(time.time())}").resolve()
        )
        ensure_dir(run_dir)
        job_id = safe_slug(run_dir.name, f"job-{int(time.time())}")
        with _JOBS_LOCK:
            _JOBS[job_id] = {
                "id": job_id,
                "status": "queued",
                "run_dir": str(run_dir),
                "created_at": utc_now_iso(),
                "request": request.model_dump(mode="json"),
            }
        thread = threading.Thread(target=_run_job, args=(job_id, request), daemon=True)
        thread.start()
        return {"job_id": job_id, "run_dir": str(run_dir), "status": "queued"}

    @app.get("/api/campaigns")
    def list_campaigns() -> List[Dict[str, Any]]:
        root = _runs_root()
        items = []
        if root.exists():
            for run_dir in sorted(root.iterdir(), reverse=True):
                if not run_dir.is_dir():
                    continue
                summary = _campaign_summary(run_dir)
                if summary:
                    items.append(summary)
        known_ids = {item.get("id") for item in items}
        with _JOBS_LOCK:
            for job in _JOBS.values():
                if job["status"] in ("queued", "running") and job["id"] not in known_ids:
                    items.insert(
                        0,
                        {
                            "id": job["id"],
                            "run_dir": job["run_dir"],
                            "status": job["status"],
                            "target": job.get("request", {}).get("target", "127.0.0.1"),
                            "mode": "mock" if job.get("request", {}).get("mock") else "live",
                            "findings": 0,
                            "verified": 0,
                            "severity": {},
                            "coverage_total": 0,
                            "coverage_done": 0,
                            "report_ready": False,
                        },
                    )
        return items

    @app.get("/api/campaigns/{campaign_id}")
    def get_campaign(campaign_id: str) -> Dict[str, Any]:
        with _JOBS_LOCK:
            job = _JOBS.get(campaign_id)
        if job:
            run_dir = Path(job["run_dir"])
            state = _campaign_summary(run_dir)
            return {"job": job, "campaign": state}
        run_dir = _runs_root() / campaign_id
        if not run_dir.exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        state = _campaign_summary(run_dir)
        if not state:
            raise HTTPException(status_code=404, detail="campaign.json not found")
        return {"campaign": state}

    @app.get("/api/campaigns/{campaign_id}/findings")
    def get_findings(campaign_id: str) -> List[Dict[str, Any]]:
        run_dir = _runs_root() / campaign_id
        if not (run_dir / "campaign.json").exists():
            with _JOBS_LOCK:
                job = _JOBS.get(campaign_id)
            if job:
                run_dir = Path(job["run_dir"])
        if not (run_dir / "campaign.json").exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        state = load_campaign(run_dir)
        return [finding.model_dump(mode="json") for finding in state.findings]

    @app.post("/api/campaigns/{campaign_id}/report/build")
    def rebuild_report(campaign_id: str) -> Dict[str, Any]:
        from ..reporting.bundle import build_report_bundle

        run_dir = _runs_root() / campaign_id
        if not (run_dir / "campaign.json").exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        return build_report_bundle(run_dir)

    @app.post("/api/campaigns/{campaign_id}/export-artex")
    def export_artex(campaign_id: str) -> Dict[str, Any]:
        from ..artex.mapping import export_artex_bundle

        run_dir = _runs_root() / campaign_id
        if not (run_dir / "campaign.json").exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        return export_artex_bundle(run_dir, run_dir / "artex")

    @app.get("/api/campaigns/{campaign_id}/coverage")
    def campaign_coverage(campaign_id: str) -> List[Dict[str, Any]]:
        run_dir = _runs_root() / campaign_id
        if not (run_dir / "campaign.json").exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        state = load_campaign(run_dir)
        return [entry.model_dump(mode="json") for entry in state.summary.coverage]

    @app.get("/api/campaigns/{campaign_id}/report/{filename}")
    def get_report(campaign_id: str, filename: str) -> FileResponse:
        allowed = {"report.md", "report.html", "findings.csv", "findings.json", "summary.json", "manifest.sha256"}
        if filename not in allowed:
            raise HTTPException(status_code=400, detail="unsupported report file")
        with _JOBS_LOCK:
            job = _JOBS.get(campaign_id)
        run_dir = Path(job["run_dir"]) if job else _runs_root() / campaign_id
        path = run_dir / "report" / filename
        if not path.exists():
            raise HTTPException(status_code=404, detail="report not generated")
        return FileResponse(path)

    @app.post("/api/campaigns/{campaign_id}/poc/{finding_id}/verify")
    def verify_poc(campaign_id: str, finding_id: str, request: PocVerifyRequest) -> Dict[str, Any]:
        from ..evidence import EvidenceStore
        from ..models import FindingStatus, Scope
        from ..poc.generator import generate_poc
        from ..poc.runner import PocRunner
        from ..safety import ScopeGuard

        run_dir = _runs_root() / campaign_id
        if not (run_dir / "campaign.json").exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        state = load_campaign(run_dir)
        finding = next((item for item in state.findings if item.id == finding_id), None)
        if finding is None:
            raise HTTPException(status_code=404, detail="finding not found")
        target = request.target or state.summary.target
        if not target:
            raise HTTPException(status_code=400, detail="target required")
        scope = Scope(
            allowed_hosts=[target],
            allow_intrusive=request.allow_intrusive,
            note="API PoC verification",
        )
        guard = ScopeGuard(scope)
        evidence = EvidenceStore(run_dir / "evidence")
        artifact = generate_poc(finding, run_dir=run_dir, profile=state.profile, target=target)
        runner = PocRunner(
            scope_guard=guard,
            evidence=evidence,
            allow_intrusive=request.allow_intrusive,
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
        (run_dir / "campaign.json").write_text(
            state.model_dump_json(indent=2), encoding="utf-8"
        )
        return {"finding": finding.id, "verdict": verification.verdict, "oracle": verification.oracle}

    @app.get("/api/campaigns/{campaign_id}/poc/{finding_id}")
    def get_poc(campaign_id: str, finding_id: str) -> Dict[str, Any]:
        run_dir = (_runs_root() / campaign_id).resolve()
        if not (run_dir / "campaign.json").exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        state = load_campaign(run_dir)
        finding = next((item for item in state.findings if item.id == finding_id), None)
        if finding is None:
            raise HTTPException(status_code=404, detail="finding not found")
        if not finding.poc_files:
            raise HTTPException(status_code=404, detail="该 finding 没有生成 PoC")
        script_path = (run_dir / finding.poc_files[0]).resolve()
        if run_dir not in script_path.parents:
            raise HTTPException(status_code=400, detail="invalid poc path")
        if not script_path.exists():
            raise HTTPException(status_code=404, detail="poc file missing")
        return {
            "finding_id": finding.id,
            "template": finding.poc_template,
            "path": finding.poc_files[0],
            "script": script_path.read_text(encoding="utf-8", errors="replace")[:200_000],
            "verification": finding.verification.model_dump(mode="json") if finding.verification else None,
        }

    @app.get("/api/campaigns/{campaign_id}/poc/{finding_id}/capture/{filename}")
    def get_poc_capture(campaign_id: str, finding_id: str, filename: str) -> FileResponse:
        allowed = {"traffic.pcap", "traffic.jsonl", "traffic.summary.json"}
        if filename not in allowed:
            raise HTTPException(status_code=400, detail="invalid capture filename")
        run_dir = (_runs_root() / campaign_id).resolve()
        if not (run_dir / "campaign.json").exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        state = load_campaign(run_dir)
        if not any(item.id == finding_id for item in state.findings):
            raise HTTPException(status_code=404, detail="finding not found")
        path = (run_dir / "poc" / finding_id / "capture" / filename).resolve()
        if (run_dir / "poc") not in path.parents:
            raise HTTPException(status_code=400, detail="invalid capture path")
        if not path.exists():
            raise HTTPException(status_code=404, detail="capture file not found")
        media = {
            "traffic.pcap": "application/vnd.tcpdump.pcap",
            "traffic.jsonl": "application/x-ndjson",
            "traffic.summary.json": "application/json",
        }[filename]
        return FileResponse(path, media_type=media, filename=filename)

    @app.get("/api/campaigns/{campaign_id}/evidence/{evidence_id}")
    def get_evidence(campaign_id: str, evidence_id: str) -> Dict[str, Any]:
        import base64

        run_dir = (_runs_root() / campaign_id).resolve()
        if not (run_dir / "campaign.json").exists():
            raise HTTPException(status_code=404, detail="campaign not found")
        store = EvidenceStore(run_dir / "evidence")
        record = store.get(evidence_id)
        if record is None:
            raise HTTPException(status_code=404, detail="evidence not found")
        path = Path(record.path).resolve()
        if run_dir not in path.parents:
            raise HTTPException(status_code=400, detail="invalid evidence path")
        data = path.read_bytes()[:1_000_000]
        text_media = record.media_type.startswith("text") or "json" in record.media_type
        return {
            "id": record.id,
            "name": record.name,
            "media_type": record.media_type,
            "size": record.size,
            "sha256": record.sha256,
            "text": data.decode("utf-8", errors="replace") if text_media else "",
            "base64": "" if text_media else base64.b64encode(data).decode("ascii"),
            "is_text": text_media,
        }

    @app.post("/mcp")
    async def mcp_http(request: Request) -> Response:
        from ..mcp.server import handle_rpc

        payload = await request.json()
        response = handle_rpc(payload)
        if response is None:
            return Response(status_code=202)
        return JSONResponse(response, headers={"Mcp-Session-Id": "easec-session"})

    return app