"""Campaign orchestration: intake -> checks -> findings -> PoC verification."""

from __future__ import annotations

import json
import time
import traceback
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .adapters import AdapterContext, AdapterResult
from .adapters import android as android_adapter
from .adapters import ble as ble_adapter
from .adapters import can as can_adapter
from .adapters import dds as dds_adapter
from .adapters import grpc_h2 as grpc_adapter
from .adapters import httpapi as http_adapter
from .adapters import mavlink as mavlink_adapter
from .adapters import modbus as modbus_adapter
from .adapters import mqtt as mqtt_adapter
from .adapters import network as network_adapter
from .adapters import tcp_log as tcp_log_adapter
from .app.apk import APKAnalysis
from .config import ensure_dir, safe_slug, utc_now_iso
from .evidence import EvidenceStore
from .kb import iter_checks
from .models import (
    CampaignState,
    CampaignSummary,
    CheckSpec,
    Confidence,
    CoverageEntry,
    DeviceProfile,
    Finding,
    FindingStatus,
    Pack,
    SafetyLevel,
    SEVERITY_RANK,
    VerificationResult,
)
from .profiles import apply_target
from .safety import ScopeGuard, SafetyViolation

ADAPTERS = {
    "network": network_adapter.run,
    "http": http_adapter.run,
    "mqtt": mqtt_adapter.run,
    "dds": dds_adapter.run,
    "modbus": modbus_adapter.run,
    "mavlink": mavlink_adapter.run,
    "grpc": grpc_adapter.run,
    "ble": ble_adapter.run,
    "android": android_adapter.run,
    "can": can_adapter.run,
    "tcp_log": tcp_log_adapter.run,
}


def _unique_finding_id(base: str, used: set[str]) -> str:
    if base not in used:
        used.add(base)
        return base
    index = 2
    while f"{base}-{index}" in used:
        index += 1
    value = f"{base}-{index}"
    used.add(value)
    return value


class CampaignRunner:
    def __init__(
        self,
        *,
        profile: DeviceProfile,
        target: str,
        packs: List[Pack],
        run_dir: Path,
        safety: SafetyLevel = SafetyLevel.READ_ONLY,
        mode: str = "live",
        scope_guard: Optional[ScopeGuard] = None,
        static_analysis: Optional[APKAnalysis] = None,
        verify_pocs: bool = False,
        allow_intrusive: bool = False,
        adapter_timeout: float = 60.0,
        firmware_sha256: str = "",
    ):
        self.profile = apply_target(profile, target) if target else profile
        self.target = target
        self.packs = packs
        self.run_dir = ensure_dir(Path(run_dir))
        self.safety = safety
        self.mode = mode
        self.static_analysis = static_analysis
        self.verify_pocs = verify_pocs
        self.allow_intrusive = allow_intrusive
        self.adapter_timeout = adapter_timeout

        from .models import Scope

        scope = Scope(
            allowed_hosts=[target] if target else [],
            allow_intrusive=allow_intrusive,
            allow_destructive=False,
            note="EASec campaign authorization scope",
        )
        self.scope_guard = scope_guard or ScopeGuard(scope)
        self.evidence = EvidenceStore(self.run_dir / "evidence")
        for sub in ("findings", "poc", "report", "logs"):
            ensure_dir(self.run_dir / sub)

        self.summary = CampaignSummary(
            id=safe_slug(self.run_dir.name or "campaign", "campaign"),
            profile_id=self.profile.id,
            profile_name=self.profile.name or self.profile.id,
            mode=mode,
            target=target,
            firmware_sha256=firmware_sha256,
            packs=[pack.id for pack in packs],
            safety=safety,
            status="created",
            run_dir=str(self.run_dir),
        )
        self.findings: List[Finding] = []
        self._used_ids: set[str] = set()

    # ------------------------------------------------------------------ log
    def audit(self, phase: str, action: str, **fields: Any) -> None:
        record = {
            "ts": utc_now_iso(),
            "phase": phase,
            "action": action,
            "target": self.target,
            **fields,
        }
        with (self.run_dir / "logs" / "audit.jsonl").open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False, default=str) + "\n")

    def _persist(self) -> None:
        state = CampaignState(
            summary=self.summary, profile=self.profile, findings=self.findings
        )
        (self.run_dir / "campaign.json").write_text(
            state.model_dump_json(indent=2), encoding="utf-8"
        )
        for finding in self.findings:
            (self.run_dir / "findings" / f"{finding.id}.json").write_text(
                finding.model_dump_json(indent=2), encoding="utf-8"
            )

    # ------------------------------------------------------------------ run
    def run(self) -> CampaignState:
        self.summary.status = "running"
        self.summary.started_at = utc_now_iso()
        (self.run_dir / "profile.json").write_text(
            self.profile.model_dump_json(indent=2), encoding="utf-8"
        )
        try:
            import yaml

            (self.run_dir / "profile.yaml").write_text(
                yaml.safe_dump(
                    {"profile": self.profile.model_dump(mode="json")},
                    allow_unicode=True,
                    sort_keys=False,
                ),
                encoding="utf-8",
            )
        except Exception:
            pass
        self.audit("intake", "campaign_started", mode=self.mode, packs=self.summary.packs)
        self._persist()

        try:
            if self.target:
                # Fail closed before any network activity.
                self.scope_guard.require_host(self.target, purpose="campaign intake")
                if self.mode != "mock":
                    self.scope_guard.require_live(self.target)

            if self.static_analysis is not None:
                self._ingest_static(self.static_analysis)

            for pack in self.packs:
                for check in pack.checks:
                    self._run_check(pack, check)

            if self.verify_pocs:
                self._verify_all_pocs()

            self.summary.status = "completed"
        except SafetyViolation as exc:
            self.summary.status = "failed"
            self.summary.error = f"SafetyViolation: {exc}"
            self.audit("intake", "safety_violation", error=str(exc))
        except Exception as exc:  # keep partial results
            self.summary.status = "failed"
            self.summary.error = f"{type(exc).__name__}: {exc}"
            self.audit("orchestrator", "campaign_error", error=self.summary.error, trace=traceback.format_exc()[:4000])
        finally:
            self.summary.finished_at = utc_now_iso()
            self.summary.findings_count = len(self.findings)
            self.summary.verified_count = sum(
                1 for finding in self.findings if finding.status == FindingStatus.VERIFIED
            )
            self._persist()
            self.audit("reporting", "campaign_finished", status=self.summary.status)

        return CampaignState(summary=self.summary, profile=self.profile, findings=self.findings)

    # --------------------------------------------------------------- static
    def _ingest_static(self, analysis: APKAnalysis) -> None:
        started = time.time()
        self.audit(
            "static_analysis",
            "apk_analyzed",
            apk=analysis.path,
            sha256=analysis.sha256,
            observations=len(analysis.observations),
        )
        for observation in analysis.observations:
            self._ingest_observation(observation, phase="static_analysis")
        for pack in self.packs:
            for check in pack.checks:
                if check.adapter == "static":
                    self.summary.coverage.append(
                        CoverageEntry(
                            check_id=check.id,
                            title=check.title,
                            adapter=check.adapter,
                            safety=check.safety,
                            outcome="executed",
                            reason="APK 静态分析阶段完成",
                            findings=sum(
                                1 for f in self.findings if f.check_id == check.id
                            ),
                            duration_ms=int((time.time() - started) * 1000),
                        )
                    )

    # ---------------------------------------------------------------- check
    def _run_check(self, pack: Pack, check: CheckSpec) -> None:
        if check.adapter == "static":
            if self.static_analysis is None:
                self.summary.coverage.append(
                    CoverageEntry(
                        check_id=check.id,
                        title=check.title,
                        adapter=check.adapter,
                        safety=check.safety,
                        outcome="skipped",
                        reason="未提供 APK，静态检测跳过",
                    )
                )
            return

        if check.safety.value == "destructive":
            self.summary.coverage.append(
                CoverageEntry(
                    check_id=check.id,
                    title=check.title,
                    adapter=check.adapter,
                    safety=check.safety,
                    outcome="skipped",
                    reason="EASec 不自动执行破坏性操作",
                )
            )
            return

        runner = ADAPTERS.get(check.adapter)
        if runner is None:
            self.summary.coverage.append(
                CoverageEntry(
                    check_id=check.id,
                    title=check.title,
                    adapter=check.adapter,
                    safety=check.safety,
                    outcome="error",
                    reason=f"未知适配器: {check.adapter}",
                )
            )
            return

        try:
            self.scope_guard.require_check(check, self.safety)
        except SafetyViolation as exc:
            self.summary.coverage.append(
                CoverageEntry(
                    check_id=check.id,
                    title=check.title,
                    adapter=check.adapter,
                    safety=check.safety,
                    outcome="skipped",
                    reason=str(exc),
                )
            )
            self.audit("assessment", "check_skipped_safety", check=check.id, reason=str(exc))
            return

        context = AdapterContext(
            profile=self.profile,
            target=self.target,
            scope_guard=self.scope_guard,
            evidence=self.evidence,
            safety=self.safety,
            mode=self.mode,
        )
        started = time.time()
        self.audit("assessment", "check_started", check=check.id, adapter=check.adapter)
        try:
            result: AdapterResult = runner(check, context)
            duration_ms = int((time.time() - started) * 1000)
            for observation in result.observations:
                self._ingest_observation(observation, phase=check.phases[0] if check.phases else "assessment")
            outcome = "executed" if result.executed else "skipped"
            reason = result.reason
            if result.executed and not result.observations:
                outcome = "no_finding"
            coverage = CoverageEntry(
                check_id=check.id,
                title=check.title,
                adapter=check.adapter,
                safety=check.safety,
                outcome=outcome,
                reason=reason,
                findings=len(result.observations),
                duration_ms=duration_ms,
            )
            self.summary.coverage.append(coverage)
            self.audit(
                "assessment",
                "check_finished",
                check=check.id,
                outcome=outcome,
                findings=len(result.observations),
                reason=reason,
            )
        except SafetyViolation as exc:
            self.summary.coverage.append(
                CoverageEntry(
                    check_id=check.id,
                    title=check.title,
                    adapter=check.adapter,
                    safety=check.safety,
                    outcome="skipped",
                    reason=str(exc),
                )
            )
            self.audit("assessment", "check_safety_blocked", check=check.id, reason=str(exc))
        except Exception as exc:
            self.summary.coverage.append(
                CoverageEntry(
                    check_id=check.id,
                    title=check.title,
                    adapter=check.adapter,
                    safety=check.safety,
                    outcome="error",
                    reason=f"{type(exc).__name__}: {exc}",
                )
            )
            self.audit(
                "assessment",
                "check_error",
                check=check.id,
                error=f"{type(exc).__name__}: {exc}",
                trace=traceback.format_exc()[:3000],
            )
        finally:
            self._persist()

    # ------------------------------------------------------------- findings
    def _ingest_observation(self, observation, *, phase: str) -> Finding:
        from .cvss import score_vector

        base_id = observation.check_id
        finding_id = _unique_finding_id(base_id, self._used_ids)
        score = score_vector(observation.cvss) if observation.cvss else None
        finding = Finding(
            id=finding_id,
            check_id=observation.check_id,
            title=observation.title,
            severity=observation.severity,
            cvss=observation.cvss,
            cvss_score=score,
            confidence=observation.confidence,
            status=FindingStatus.OBSERVED,
            component=observation.component,
            target=observation.target,
            summary=observation.summary,
            details=observation.details,
            evidence_ids=[record.id for record in observation.evidence],
            remediation=observation.remediation,
            references=observation.references,
            techniques=observation.techniques,
            safety=observation.safety,
            poc_template=observation.poc_template,
            tags=observation.tags,
        )
        self.findings.append(finding)
        self.audit(
            phase,
            "finding_recorded",
            finding=finding.id,
            severity=finding.severity.value,
            title=finding.title,
        )
        return finding

    # ------------------------------------------------------------------ poc
    def _verify_all_pocs(self) -> None:
        from .poc.generator import generate_poc
        from .poc.runner import PocRunner

        runner = PocRunner(
            scope_guard=self.scope_guard,
            evidence=self.evidence,
            allow_intrusive=self.allow_intrusive,
            run_dir=self.run_dir,
        )
        for finding in list(self.findings):
            if not finding.poc_template:
                continue
            if finding.safety in (SafetyLevel.INTRUSIVE, SafetyLevel.DESTRUCTIVE) and not self.allow_intrusive:
                self.audit(
                    "verification",
                    "poc_skipped_not_authorized",
                    finding=finding.id,
                    safety=finding.safety.value,
                )
                continue
            try:
                artifact = generate_poc(
                    finding,
                    run_dir=self.run_dir,
                    profile=self.profile,
                    target=self.target,
                )
                finding.poc_files = [artifact.path]
                verification = runner.verify(finding, artifact, target=self.target)
                finding.verification = verification
                artifact.verification = verification
                finding.status = (
                    FindingStatus.VERIFIED
                    if verification.verdict == "confirmed"
                    else FindingStatus.UNVERIFIED
                )
                self.audit(
                    "verification",
                    "poc_verified",
                    finding=finding.id,
                    verdict=verification.verdict,
                    oracle=verification.oracle,
                )
            except SafetyViolation as exc:
                self.audit("verification", "poc_blocked", finding=finding.id, reason=str(exc))
            except Exception as exc:
                self.audit(
                    "verification",
                    "poc_error",
                    finding=finding.id,
                    error=f"{type(exc).__name__}: {exc}",
                )
        self._persist()


def load_campaign(run_dir: str | Path) -> CampaignState:
    path = Path(run_dir) / "campaign.json"
    if not path.exists():
        raise FileNotFoundError(f"Campaign 不存在: {path}")
    return CampaignState.model_validate_json(path.read_text(encoding="utf-8"))


def sort_findings(findings: List[Finding]) -> List[Finding]:
    return sorted(
        findings,
        key=lambda f: (SEVERITY_RANK.get(f.severity.value, 9), f.check_id, f.id),
    )