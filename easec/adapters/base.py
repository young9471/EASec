"""Shared adapter context and helpers."""

from __future__ import annotations

import socket
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

from ..evidence import EvidenceStore
from ..models import (
    CheckSpec,
    Confidence,
    DeviceProfile,
    Endpoint,
    EvidenceRecord,
    Observation,
    SafetyLevel,
    Severity,
)
from ..safety import ScopeGuard, redact


@dataclass
class AdapterContext:
    profile: DeviceProfile
    target: str
    scope_guard: ScopeGuard
    evidence: EvidenceStore
    safety: SafetyLevel
    mode: str = "live"  # mock or live
    timeout: float = 5.0
    dry_run: bool = False

    def endpoint(self, protocol: str, port: Optional[int] = None) -> Optional[Endpoint]:
        for endpoint in self.profile.endpoints:
            if endpoint.protocol == protocol and (port is None or endpoint.port == port):
                return endpoint
        return None

    def endpoint_port(self, protocol: str, default: int) -> int:
        endpoint = self.endpoint(protocol)
        return endpoint.port if endpoint else default

    def base_url(self, port: int, scheme: str = "http") -> str:
        return f"{scheme}://{self.target}:{port}"

    def redact(self, text: str) -> str:
        return redact(text)


@dataclass
class AdapterResult:
    observations: List[Observation] = field(default_factory=list)
    executed: bool = True
    reason: str = ""
    details: Dict[str, Any] = field(default_factory=dict)


def observation_from_check(
    check: CheckSpec,
    *,
    summary: str,
    details: Dict[str, Any],
    evidence: List[EvidenceRecord],
    component: str,
    target: str,
    confidence: Confidence = Confidence.HIGH,
    severity: Optional[Severity] = None,
    remediation: str = "",
) -> Observation:
    return Observation(
        check_id=check.id,
        title=check.title,
        severity=severity or check.severity,
        confidence=confidence,
        summary=summary,
        component=component,
        target=target,
        details=details,
        evidence=evidence,
        remediation=remediation or check.remediation,
        references=check.references,
        techniques=check.techniques,
        safety=check.safety,
        poc_template=check.poc,
        cvss=check.cvss,
        tags=check.tags,
    )


def port_open(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def tcp_banner(host: str, port: int, timeout: float = 1.5) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                data = sock.recv(256)
            except socket.timeout:
                return ""
            return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return ""


def elapsed_ms(start: float) -> int:
    return int((time.time() - start) * 1000)


def safe_body_excerpt(raw: bytes, limit: int = 1500) -> str:
    text = raw[:limit].decode("utf-8", errors="replace")
    return redact(text)


def parse_target_host(target: str) -> str:
    if "://" in target:
        return urlparse(target).hostname or target
    return target