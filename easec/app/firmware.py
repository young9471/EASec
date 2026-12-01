"""Lightweight offline firmware triage.

This is deliberately a first-pass static scan, not a replacement for a full
firmware audit (decompression, filesystem extraction, CVE matching, signature
verification). It gives the pipeline visible firmware findings from a raw image:
magic/type, entropy, embedded credentials, debug markers and network endpoints.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from pathlib import Path
from typing import Any, Dict, List

from ..config import ensure_dir, utc_now_iso
from ..models import Confidence, Observation, SafetyLevel, Severity
from ..safety import mask_secret

MAGIC_TYPES = [
    (b"\xd0\x0d\xfe\xed", "FIT/DTB 固件镜像"),
    (b"hsqs", "SquashFS 文件系统"),
    (b"sqsh", "SquashFS 文件系统"),
    (b"\x1f\x8b", "gzip 压缩数据"),
    (b"\x7fELF", "ELF 可执行文件"),
    (b"ANDROID!", "Android boot 镜像"),
    (b"\x27\x05\x19\x56", "U-Boot uImage"),
]

SECRET_RE = re.compile(
    r'(?i)(password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key)\s*[:=]\s*["\']?([^\s"\']{4,80})'
)
URL_RE = re.compile(r'https?://[^\s"\'<>{}\\]{4,200}')
PRIVATE_KEY_MARKERS = (b"BEGIN RSA PRIVATE KEY", b"BEGIN EC PRIVATE KEY", b"BEGIN OPENSSH PRIVATE KEY", b"BEGIN PRIVATE KEY")
DEBUG_MARKERS = ("debug_bin", "telnetd", "adbd", "dropbear", "gdb", "strace", "/userdata/dobot")


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for byte in data:
        counts[byte] += 1
    length = len(data)
    total = 0.0
    for count in counts:
        if count:
            p = count / length
            total -= p * math.log2(p)
    return total


def _detect_type(head: bytes, path: Path) -> str:
    for magic, label in MAGIC_TYPES:
        if head.startswith(magic):
            return label
    if len(head) >= 1082 and head[1080:1082] == b"\x53\xef":
        return "ext4 文件系统"
    suffix = path.suffix.lower()
    return f"未知/原始镜像 ({suffix or '无扩展名'})"


def _read_strings(path: Path, max_scan_bytes: int = 64 * 1024 * 1024) -> tuple[list[str], bool]:
    strings: list[str] = []
    scanned = 0
    carry = b""
    pattern = re.compile(rb"[\x20-\x7e]{6,}")
    with path.open("rb") as handle:
        while scanned < max_scan_bytes:
            chunk = handle.read(min(8 * 1024 * 1024, max_scan_bytes - scanned))
            if not chunk:
                break
            scanned += len(chunk)
            data = carry + chunk
            for match in pattern.finditer(data):
                if len(strings) >= 200_000:
                    return strings, True
                strings.append(match.group().decode("latin-1", "replace"))
            carry = data[-2048:]
    return strings, scanned < path.stat().st_size


def analyze_firmware(path: str | Path, out_dir: str | Path) -> Dict[str, Any]:
    firmware = Path(path)
    if not firmware.exists():
        raise FileNotFoundError(f"固件不存在: {firmware}")
    output = ensure_dir(Path(out_dir))
    digest = hashlib.sha256()
    size = 0
    head = b""
    sample = bytearray()
    with firmware.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            if not head:
                head = chunk[:4096]
            digest.update(chunk)
            size += len(chunk)
            if len(sample) < 8 * 1024 * 1024:
                sample.extend(chunk[: 8 * 1024 * 1024 - len(sample)])
    sha256 = digest.hexdigest()
    image_type = _detect_type(head, firmware)
    entropy = _entropy(bytes(sample))
    strings, sampled = _read_strings(firmware)

    secret_hits: list[str] = []
    for text in strings:
        for match in SECRET_RE.finditer(text):
            candidate = f"{match.group(1)}={mask_secret(match.group(2))}"
            if candidate not in secret_hits:
                secret_hits.append(candidate)
        for marker in PRIVATE_KEY_MARKERS:
            marker_text = marker.decode()
            if marker_text in text and marker_text not in secret_hits:
                secret_hits.append(marker_text)
        if len(secret_hits) >= 20:
            break

    debug_hits: list[str] = []
    for marker in DEBUG_MARKERS:
        if any(marker in text for text in strings):
            debug_hits.append(marker)

    url_hits: list[str] = []
    for text in strings:
        for match in URL_RE.finditer(text):
            if match.group(0) not in url_hits:
                url_hits.append(match.group(0))
        if len(url_hits) >= 30:
            break

    observations: List[Observation] = []
    observations.append(
        Observation(
            check_id="FW-META-001",
            title="固件镜像基础信息",
            severity=Severity.INFO,
            confidence=Confidence.HIGH,
            summary=f"{image_type}，{size} 字节，样本熵 {entropy:.2f}/8.0；SHA-256 {sha256}。",
            component=firmware.name,
            target=str(firmware),
            details={
                "image_type": image_type,
                "size": size,
                "sha256": sha256,
                "entropy": round(entropy, 4),
                "sampled_strings": len(strings),
                "scan_truncated": sampled,
            },
            remediation="对固件做签名校验与版本基线比对；保留镜像哈希用于供应链追踪。",
            references=["EASec firmware triage"],
            safety=SafetyLevel.READ_ONLY,
            tags=["firmware", "metadata"],
        )
    )
    if secret_hits:
        observations.append(
            Observation(
                check_id="FW-STATIC-001",
                title="固件镜像包含凭据/密钥线索",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                summary=f"字符串扫描命中 {len(secret_hits)} 类凭据/密钥线索；值已脱敏。",
                component=firmware.name,
                target=str(firmware),
                details={"matches": secret_hits[:20], "source": "string scan"},
                remediation="移除固件中的默认凭据与私钥；使用设备唯一密钥与安全存储；轮换已泄露凭据。",
                references=["OWASP IoT Top 10"],
                safety=SafetyLevel.READ_ONLY,
                tags=["firmware", "credential"],
            )
        )
    if debug_hits:
        observations.append(
            Observation(
                check_id="FW-STATIC-002",
                title="固件包含调试/维护组件线索",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                summary=f"命中调试/维护标记: {', '.join(debug_hits)}。",
                component=firmware.name,
                target=str(firmware),
                details={"markers": debug_hits},
                remediation="生产固件移除调试二进制、telnetd/adbd 与可写调试目录；调试能力只在工厂模式开放。",
                references=["EASec firmware triage"],
                safety=SafetyLevel.READ_ONLY,
                tags=["firmware", "debug"],
            )
        )
    if url_hits:
        observations.append(
            Observation(
                check_id="FW-STATIC-003",
                title="固件中硬编码网络端点",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                summary=f"固件字符串包含 {len(url_hits)} 个 URL 样本，可能指向云端/升级/诊断服务。",
                component=firmware.name,
                target=str(firmware),
                details={"urls": url_hits[:30]},
                remediation="核对端点归属与 TLS 配置；移除失效/调试端点；对云端域名做证书固定与最小权限。",
                references=["EASec firmware triage"],
                safety=SafetyLevel.READ_ONLY,
                tags=["firmware", "network"],
            )
        )
    if entropy >= 7.5:
        observations.append(
            Observation(
                check_id="FW-META-002",
                title="固件样本接近高熵/加密分区",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                summary=f"样本熵 {entropy:.2f}/8.0，可能包含压缩、加密或填充数据；静态字符串覆盖有限。",
                component=firmware.name,
                target=str(firmware),
                details={"entropy": round(entropy, 4)},
                remediation="结合分区表、文件系统解包与签名校验做进一步审计，避免只依赖字符串扫描。",
                references=["EASec firmware triage"],
                safety=SafetyLevel.READ_ONLY,
                tags=["firmware", "entropy"],
            )
        )

    summary = {
        "firmware": str(firmware),
        "sha256": sha256,
        "size": size,
        "image_type": image_type,
        "entropy": round(entropy, 4),
        "strings": len(strings),
        "scan_truncated": sampled,
        "observations": len(observations),
        "generated_at": utc_now_iso(),
    }
    (output / "summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    (output / "findings.json").write_text(
        json.dumps(
            [observation.model_dump(mode="json") for observation in observations],
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    return {"summary": summary, "observations": observations, "out": str(output)}