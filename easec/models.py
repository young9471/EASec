"""Domain model for EASec campaigns, checks, evidence and findings."""

from __future__ import annotations

from enum import Enum
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, ConfigDict, Field

from .config import utc_now_iso


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_LABEL = {
    "critical": "严重",
    "high": "高危",
    "medium": "中危",
    "low": "低危",
    "info": "信息",
}


class SafetyLevel(str, Enum):
    READ_ONLY = "read_only"
    REVERSIBLE = "reversible"
    INTRUSIVE = "intrusive"
    DESTRUCTIVE = "destructive"


SAFETY_RANK = {"read_only": 0, "reversible": 1, "intrusive": 2, "destructive": 3}


class FindingStatus(str, Enum):
    OBSERVED = "observed"
    VERIFIED = "verified"
    UNVERIFIED = "unverified"
    FALSE_POSITIVE = "false_positive"
    RISK_ACCEPTED = "risk_accepted"


class Confidence(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Phase(str, Enum):
    INTAKE = "intake"
    STATIC_ANALYSIS = "static_analysis"
    DISCOVERY = "discovery"
    ASSESSMENT = "assessment"
    EXPLOITATION = "exploitation"
    VERIFICATION = "verification"
    REPORTING = "reporting"


class Endpoint(BaseModel):
    """A network service/endpoint belonging to the target device or its cloud."""

    model_config = ConfigDict(extra="allow")

    name: str = ""
    protocol: str = "http"  # http, https, mqtt, grpc, rtsp, ssh, modbus, telnet, ...
    host: str = ""
    port: int = 80
    path: str = ""
    tls: bool = False
    note: str = ""
    source: str = "manual"  # manual, apk, scan, profile

    def url(self, host_override: Optional[str] = None) -> str:
        host = host_override or self.host or "127.0.0.1"
        scheme = self.protocol if self.protocol in ("http", "https") else (
            "https" if self.tls else "http"
        )
        scheme = "http" if scheme not in ("http", "https") else scheme
        return f"{scheme}://{host}:{self.port}{self.path}"


class BluetoothInfo(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = ""
    service_uuid: str = ""
    characteristic_uuid: str = ""
    frame_format: str = ""
    pairing: str = ""
    notes: List[str] = Field(default_factory=list)


class DdsInfo(BaseModel):
    enabled: bool = False
    domain: int = 0
    multicast: str = "239.255.0.1"
    ports: List[int] = Field(default_factory=lambda: [7400, 7401])
    interface_ip: str = ""
    observed_topics: List[str] = Field(default_factory=list)
    note: str = ""


class MqttInfo(BaseModel):
    enabled: bool = False
    host: str = ""
    port: int = 1883
    tls: bool = False
    topics: List[str] = Field(default_factory=list)
    note: str = ""


class AppInfo(BaseModel):
    model_config = ConfigDict(extra="allow")

    package: str = ""
    app_name: str = ""
    version_name: str = ""
    version_code: str = ""
    min_sdk: str = ""
    target_sdk: str = ""
    permissions: List[str] = Field(default_factory=list)
    exported_components: List[Dict[str, str]] = Field(default_factory=list)
    activities: List[str] = Field(default_factory=list)
    services: List[str] = Field(default_factory=list)
    receivers: List[str] = Field(default_factory=list)
    providers: List[str] = Field(default_factory=list)
    debuggable: bool = False
    allow_backup: Optional[bool] = None
    cleartext_traffic: Optional[bool] = None
    network_security_config: str = ""
    frameworks: List[str] = Field(default_factory=list)
    sha256: str = ""
    size: int = 0
    signer: str = ""
    urls: List[str] = Field(default_factory=list)
    secrets: List[Dict[str, Any]] = Field(default_factory=list)
    ble_uuids: List[str] = Field(default_factory=list)
    grpc_services: List[str] = Field(default_factory=list)
    native_libs: List[str] = Field(default_factory=list)


class Scope(BaseModel):
    """Explicit authorization boundary. Every live connection is checked."""

    allowed_hosts: List[str] = Field(default_factory=list)
    allowed_cidrs: List[str] = Field(default_factory=list)
    allow_intrusive: bool = False
    allow_destructive: bool = False
    allow_external_cloud: bool = False
    note: str = ""

    def model_copy_with_host(self, host: str) -> "Scope":
        data = self.model_dump()
        data["allowed_hosts"] = list(dict.fromkeys([*self.allowed_hosts, host]))
        return Scope(**data)


class DeviceProfile(BaseModel):
    """Everything the platform knows about a target before live testing."""

    model_config = ConfigDict(extra="allow")

    id: str = "generic-device"
    name: str = ""
    vendor: str = ""
    model: str = ""
    category: str = "other"  # robot_dog, ugv, humanoid, drone, vehicle, arm, other
    firmware: str = ""
    hosts: List[str] = Field(default_factory=list)
    endpoints: List[Endpoint] = Field(default_factory=list)
    ble: BluetoothInfo = Field(default_factory=BluetoothInfo)
    dds: DdsInfo = Field(default_factory=DdsInfo)
    mqtt: MqttInfo = Field(default_factory=MqttInfo)
    app: Optional[AppInfo] = None
    cloud: List[Endpoint] = Field(default_factory=list)
    credentials: List[Dict[str, Any]] = Field(default_factory=list)
    notes: List[str] = Field(default_factory=list)
    source: Dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)

    def endpoint(self, protocol: str, port: Optional[int] = None) -> Optional[Endpoint]:
        for ep in self.endpoints:
            if ep.protocol == protocol and (port is None or ep.port == port):
                return ep
        return None


class CheckSpec(BaseModel):
    """One declarative security check loaded from a knowledge pack."""

    model_config = ConfigDict(extra="allow")

    id: str
    title: str
    severity: Severity = Severity.MEDIUM
    cvss: str = ""
    safety: SafetyLevel = SafetyLevel.READ_ONLY
    adapter: str
    params: Dict[str, Any] = Field(default_factory=dict)
    phases: List[str] = Field(default_factory=lambda: ["assessment"])
    techniques: List[str] = Field(default_factory=list)
    description: str = ""
    remediation: str = ""
    references: List[str] = Field(default_factory=list)
    poc: Optional[str] = None
    tags: List[str] = Field(default_factory=list)
    applies_to: List[str] = Field(default_factory=list)

    @property
    def cvss_score(self) -> Optional[float]:
        from .cvss import score_vector

        return score_vector(self.cvss) if self.cvss else None


class Pack(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    name: str
    version: str = "1.0"
    description: str = ""
    applies_to: List[str] = Field(default_factory=list)
    references: List[str] = Field(default_factory=list)
    checks: List[CheckSpec] = Field(default_factory=list)


class EvidenceRecord(BaseModel):
    id: str
    name: str
    path: str
    sha256: str
    size: int
    media_type: str = "application/octet-stream"
    description: str = ""
    created_at: str = Field(default_factory=utc_now_iso)


class Observation(BaseModel):
    """An adapter's raw outcome before it becomes a persisted finding."""

    check_id: str
    title: str
    severity: Severity
    confidence: Confidence = Confidence.MEDIUM
    summary: str = ""
    component: str = ""
    target: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)
    evidence: List[EvidenceRecord] = Field(default_factory=list)
    remediation: str = ""
    references: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    safety: SafetyLevel = SafetyLevel.READ_ONLY
    poc_template: Optional[str] = None
    cvss: str = ""
    tags: List[str] = Field(default_factory=list)


class VerificationResult(BaseModel):
    verdict: str = "not_run"  # confirmed, not_confirmed, error, not_run
    oracle: Dict[str, Any] = Field(default_factory=dict)
    exit_code: Optional[int] = None
    stdout: str = ""
    stderr: str = ""
    duration_ms: int = 0
    command: List[str] = Field(default_factory=list)
    transcript: str = ""
    capture: Dict[str, Any] = Field(default_factory=dict)
    verified_at: str = Field(default_factory=utc_now_iso)


class PocArtifact(BaseModel):
    finding_id: str
    path: str
    sha256: str
    template: str
    generated_at: str = Field(default_factory=utc_now_iso)
    verification: Optional[VerificationResult] = None


class Finding(BaseModel):
    model_config = ConfigDict(extra="allow")

    id: str
    check_id: str
    title: str
    severity: Severity
    cvss: str = ""
    cvss_score: Optional[float] = None
    confidence: Confidence = Confidence.MEDIUM
    status: FindingStatus = FindingStatus.OBSERVED
    component: str = ""
    target: str = ""
    summary: str = ""
    details: Dict[str, Any] = Field(default_factory=dict)
    evidence_ids: List[str] = Field(default_factory=list)
    remediation: str = ""
    references: List[str] = Field(default_factory=list)
    techniques: List[str] = Field(default_factory=list)
    safety: SafetyLevel = SafetyLevel.READ_ONLY
    poc_template: Optional[str] = None
    poc_files: List[str] = Field(default_factory=list)
    verification: Optional[VerificationResult] = None
    tags: List[str] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)

    @property
    def severity_rank(self) -> int:
        return SEVERITY_RANK.get(self.severity.value, 9)


class CoverageEntry(BaseModel):
    check_id: str
    title: str
    adapter: str
    safety: SafetyLevel
    outcome: str  # executed, skipped, error, no_finding
    reason: str = ""
    findings: int = 0
    duration_ms: int = 0


class CampaignSummary(BaseModel):
    id: str
    profile_id: str
    profile_name: str = ""
    mode: str = "mock"  # mock, live
    target: str = ""
    firmware_sha256: str = ""
    packs: List[str] = Field(default_factory=list)
    safety: SafetyLevel = SafetyLevel.READ_ONLY
    status: str = "created"  # created, running, completed, failed
    started_at: str = Field(default_factory=utc_now_iso)
    finished_at: str = ""
    findings_count: int = 0
    verified_count: int = 0
    coverage: List[CoverageEntry] = Field(default_factory=list)
    error: str = ""
    run_dir: str = ""


class CampaignState(BaseModel):
    summary: CampaignSummary
    profile: DeviceProfile
    findings: List[Finding] = Field(default_factory=list)


AnyModel = Union[
    DeviceProfile, Endpoint, CheckSpec, Pack, Finding, Observation, CampaignState
]