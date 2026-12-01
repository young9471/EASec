"""PoC verification runner with process isolation and oracle parsing."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, Optional

from ..evidence import EvidenceStore
from ..models import Finding, PocArtifact, SafetyLevel, VerificationResult
from ..safety import ScopeGuard
from .capture import finalize as finalize_capture
from .capture import prepare as prepare_capture

ORACLE_PREFIX = "EASEC_ORACLE"
MAX_OUTPUT = 200_000


class PocRunner:
    def __init__(
        self,
        *,
        scope_guard: ScopeGuard,
        evidence: EvidenceStore,
        allow_intrusive: bool,
        run_dir: Path,
        timeout: float = 60.0,
    ):
        self.scope_guard = scope_guard
        self.evidence = evidence
        self.allow_intrusive = allow_intrusive
        self.run_dir = Path(run_dir)
        self.timeout = timeout

    def _parse_oracle(self, stdout: str) -> Optional[Dict[str, Any]]:
        oracle = None
        for line in stdout.splitlines():
            if line.startswith(ORACLE_PREFIX):
                payload = line[len(ORACLE_PREFIX) :].strip()
                try:
                    oracle = json.loads(payload)
                except json.JSONDecodeError:
                    continue
        return oracle

    def verify(self, finding: Finding, artifact: PocArtifact, *, target: str) -> VerificationResult:
        if finding.safety in (SafetyLevel.INTRUSIVE, SafetyLevel.DESTRUCTIVE) and not self.allow_intrusive:
            from ..safety import SafetyViolation

            raise SafetyViolation(
                f"{finding.id} 的 PoC 属于 {finding.safety.value}，需要 --allow-intrusive 与人工授权确认"
            )
        self.scope_guard.require_host(target, purpose=f"PoC 验证 {finding.id}")

        script_path = (self.run_dir / artifact.path).resolve()
        poc_root = (self.run_dir / "poc").resolve()
        if poc_root not in script_path.parents and script_path.parent != poc_root:
            raise RuntimeError(f"PoC 脚本路径越界: {script_path}")

        command = [sys.executable, str(script_path), "--target", target, "--yes"]
        if finding.safety in (SafetyLevel.INTRUSIVE, SafetyLevel.DESTRUCTIVE):
            command.append("--i-have-authorization")

        capture_dir = script_path.parent / "capture"
        capture_paths = prepare_capture(capture_dir)
        env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "TEMP": os.environ.get("TEMP", ""),
            "TMP": os.environ.get("TMP", ""),
            "PYTHONIOENCODING": "utf-8",
            "NO_PROXY": "*",
            "no_proxy": "*",
            "PYTHONPATH": capture_paths["dir"]
            + (os.pathsep + os.environ.get("PYTHONPATH", "") if os.environ.get("PYTHONPATH") else ""),
            "EASEC_CAPTURE_JSONL": capture_paths["jsonl"],
        }
        started = time.time()
        exit_code: Optional[int] = None
        stdout = ""
        stderr = ""
        timed_out = False
        try:
            completed = subprocess.run(
                command,
                cwd=str(script_path.parent),
                capture_output=True,
                text=True,
                errors="replace",
                timeout=self.timeout,
                env=env,
                check=False,
            )
            exit_code = completed.returncode
            stdout = (completed.stdout or "")[:MAX_OUTPUT]
            stderr = (completed.stderr or "")[:MAX_OUTPUT]
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = (exc.stdout or "")[:MAX_OUTPUT] if isinstance(exc.stdout, str) else ""
            stderr = (exc.stderr or "")[:MAX_OUTPUT] if isinstance(exc.stderr, str) else ""
        except OSError as exc:
            stderr = str(exc)
        duration_ms = int((time.time() - started) * 1000)
        capture_summary = finalize_capture(capture_dir)
        capture_evidence = []
        pcap_path = Path(capture_paths["pcap"])
        if capture_summary.get("packet_count", 0) > 0 and pcap_path.exists():
            capture_evidence.append(
                self.evidence.add_bytes(
                    f"poc_{finding.id}_traffic.pcap",
                    pcap_path.read_bytes(),
                    media_type="application/vnd.tcpdump.pcap",
                    description=f"{finding.id} PoC 执行流量（socket 级抓包）",
                )
            )
            capture_evidence.append(
                self.evidence.add_json(
                    f"poc_{finding.id}_traffic.json",
                    capture_summary,
                    description=f"{finding.id} PoC 流量摘要",
                )
            )

        oracle = self._parse_oracle(stdout)
        if timed_out:
            verdict = "error"
        elif oracle is None:
            verdict = "not_confirmed"
        elif oracle.get("ok") is True and exit_code == 0:
            verdict = "confirmed"
        elif oracle.get("ok") is True and exit_code not in (0, None):
            verdict = "confirmed"
        else:
            verdict = "not_confirmed"

        transcript = (
            f"COMMAND: {' '.join(command)}\n"
            f"EXIT_CODE: {exit_code}\n"
            f"TIMED_OUT: {timed_out}\n"
            f"DURATION_MS: {duration_ms}\n"
            f"ORACLE: {json.dumps(oracle, ensure_ascii=False) if oracle else 'missing'}\n"
            f"--- STDOUT ---\n{stdout}\n--- STDERR ---\n{stderr}\n"
        )
        self.evidence.add_text(
            f"poc_{finding.id}_transcript.txt",
            transcript,
            description=f"{finding.id} PoC 执行记录",
        )
        verification = VerificationResult(
            verdict=verdict,
            oracle=oracle or {},
            exit_code=exit_code,
            stdout=stdout,
            stderr=stderr,
            duration_ms=duration_ms,
            command=command,
            transcript=transcript,
            capture=capture_summary,
        )
        (script_path.parent / "verification.json").write_text(
            json.dumps(
                {
                    **verification.model_dump(),
                    "finding_id": finding.id,
                    "template": artifact.template,
                    "script_sha256": artifact.sha256,
                    "timed_out": timed_out,
                },
                ensure_ascii=False,
                indent=2,
            ),
            encoding="utf-8",
        )
        return verification