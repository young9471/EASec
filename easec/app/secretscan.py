"""Static secret and indicator scanning for APP assets and DEX strings.

The scanner is deliberately conservative: a false credential in a report costs
more trust than a missed low-confidence string. Every hit is masked before it
leaves this module and is anchored to an APK entry plus offset.
"""

from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from typing import Iterable, List, Optional

from ..safety import mask_secret


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((n / length) * math.log2(n / length) for n in counts.values())


@dataclass
class SecretRule:
    name: str
    pattern: re.Pattern[str]
    severity: str = "high"
    confidence: str = "medium"
    description: str = ""
    require_context: Optional[re.Pattern[str]] = None
    min_entropy: float = 0.0
    group: int = 1


@dataclass
class SecretHit:
    rule: str
    severity: str
    confidence: str
    masked: str
    value_length: int
    value_sha256_8: str
    entry: str
    offset: int
    context: str
    entropy: float
    description: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "confidence": self.confidence,
            "value_masked": self.masked,
            "value_length": self.value_length,
            "value_sha256_8": self.value_sha256_8,
            "entry": self.entry,
            "offset": self.offset,
            "context": self.context,
            "entropy": round(self.entropy, 2),
            "description": self.description,
        }


RULES: List[SecretRule] = [
    SecretRule(
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"(.*?)-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        severity="critical",
        confidence="high",
        description="内置私钥",
    ),
    SecretRule(
        "aws_access_key",
        re.compile(r"\b(AKIA[0-9A-Z]{16})\b"),
        severity="high",
        confidence="high",
        description="AWS Access Key ID",
    ),
    SecretRule(
        "aliyun_access_key",
        re.compile(r"\b(LTAI[A-Za-z0-9]{12,24})\b"),
        severity="high",
        confidence="high",
        description="阿里云 AccessKey ID",
    ),
    SecretRule(
        "google_api_key",
        re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"),
        severity="high",
        confidence="high",
        description="Google API Key",
    ),
    SecretRule(
        "openai_key",
        re.compile(r"\b(sk-[A-Za-z0-9_\-]{20,})\b"),
        severity="high",
        confidence="medium",
        description="OpenAI 风格 API Key",
    ),
    SecretRule(
        "jwt",
        re.compile(
            r"\b(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})\b"
        ),
        severity="medium",
        confidence="high",
        description="硬编码 JWT",
    ),
    SecretRule(
        "agora_app_id",
        re.compile(r"(?i)(?:agora|appId)[^\n]{0,80}?([0-9a-f]{32})"),
        severity="medium",
        confidence="medium",
        description="Agora App ID（可能配合 token 服务被滥用）",
        require_context=re.compile(r"(?i)agora"),
    ),
    SecretRule(
        "totp_seed",
        re.compile(
            r"(?i)\b(?:totp|otp|authenticator|2fa|google_authenticator)\b"
            r"[^\n]{0,60}?[:=]\s*[\"']([A-Z2-7]{16,64})[\"']"
        ),
        severity="high",
        confidence="medium",
        description="TOTP/二次验证种子",
    ),
    SecretRule(
        "wifi_credential",
        re.compile(
            r"(?i)(?:wifi[_-]?password|wifi[_-]?pwd|ap[_-]?password|ssid[_-]?password|"
            r"hotspot[_-]?password)\s*[\"']?\s*[:=]\s*[\"']([^\"'\s]{8,64})[\"']"
        ),
        severity="high",
        confidence="high",
        description="默认 Wi-Fi/AP 口令",
        min_entropy=2.0,
    ),
    SecretRule(
        "default_credential",
        re.compile(
            r"(?i)(?:password|passwd|pwd)\s*[\"']?\s*[:=]\s*[\"']([A-Za-z0-9@#$%^&*._+\-]{4,32})[\"']"
        ),
        severity="medium",
        confidence="low",
        description="疑似默认口令/弱口令",
        require_context=re.compile(r"(?i)(?:default|admin|wifi|ssid|login|密码|ap mode)"),
    ),
    SecretRule(
        "generic_secret",
        re.compile(
            r"(?i)(?:api[_-]?key|app[_-]?secret|appsecret|secret[_-]?key|access[_-]?key|"
            r"access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|"
            r"password|passwd|token)\s*[\"']?\s*[:=]\s*[\"']([A-Za-z0-9+/=_\-.]{8,128})[\"']"
        ),
        severity="high",
        confidence="medium",
        description="疑似硬编码凭据",
        min_entropy=2.6,
    ),
    SecretRule(
        "mqtt_credential_url",
        re.compile(r"(?i)\b(mqtts?://[^/\s\"']+:[^@\s\"']+@[^/\s\"']+)"),
        severity="high",
        confidence="high",
        description="MQTT URL 内嵌凭据",
    ),
]

PLACEHOLDERS = re.compile(
    r"(?i)^(?:null|none|true|false|undefined|your[_-]|example|placeholder|xxx+|\*+|"
    r"changeme|test|demo|123456|com\.|android\.|R\.|@|\[|\{|\$)"
)

_LABEL_PREFIXES = (
    "please",
    "enter",
    "select",
    "input",
    "your",
    "the ",
    "invalid",
    "incorrect",
)
_ASSET_MARKERS = re.compile(r"(?i)(static|images|icons|assets|\.svg|\.png|\.js|\.css|\.json)")


def _clean_value(value: str) -> str:
    return value.strip().strip("\"'").strip()


def _is_label_like(value: str) -> bool:
    lowered = value.lower()
    if lowered.startswith(_LABEL_PREFIXES):
        return True
    if " " in value:
        return True
    return bool(_ASSET_MARKERS.search(value))


def scan_text(
    text: str,
    *,
    entry: str,
    rules: Optional[Iterable[SecretRule]] = None,
    max_hits_per_rule: int = 25,
) -> List[SecretHit]:
    hits: List[SecretHit] = []
    if not text:
        return hits
    counts: dict[str, int] = {}
    for rule in rules or RULES:
        for match in rule.pattern.finditer(text):
            raw = match.group(rule.group) if rule.group else match.group(0)
            value = _clean_value(raw)
            if not value or len(value) < 6:
                continue
            if rule.name != "pem_private_key" and PLACEHOLDERS.match(value):
                continue
            if rule.min_entropy and shannon_entropy(value) < rule.min_entropy:
                continue
            if rule.require_context:
                window = text[max(0, match.start() - 140) : match.end() + 140]
                if not rule.require_context.search(window):
                    continue

            if rule.name in ("wifi_credential", "default_credential"):
                if _is_label_like(value):
                    continue
            if rule.name == "default_credential":
                if value.lower() in {
                    "password",
                    "passwd",
                    "pwd",
                    "admin",
                    "root",
                    "login",
                    "default",
                    "setting",
                    "placeholder",
                }:
                    continue
                if value[:1].isupper() and value.isalpha():
                    continue
            if rule.name == "generic_secret":
                if "/" in value or "\\" in value:
                    continue
                if _ASSET_MARKERS.search(value):
                    continue
                if re.fullmatch(r"[A-Za-z]+", value) and value[0].isupper():
                    continue
                if "." in value and not re.search(r"\d", value):
                    continue
                if not (re.search(r"\d", value) or len(value) >= 20):
                    continue
            if rule.name == "totp_seed" and not re.fullmatch(r"[A-Z2-7]+", value):
                continue

            counts[rule.name] = counts.get(rule.name, 0) + 1
            if counts[rule.name] > max_hits_per_rule:
                continue
            start = max(0, match.start() - 90)
            end = min(len(text), match.end() + 90)
            context = re.sub(r"\s+", " ", text[start:end]).strip()
            context = context.replace(value, mask_secret(value))
            digest = hashlib.sha256(
                value.encode("utf-8", errors="ignore")
            ).hexdigest()[:8]
            hits.append(
                SecretHit(
                    rule=rule.name,
                    severity=rule.severity,
                    confidence=rule.confidence,
                    masked=mask_secret(value),
                    value_length=len(value),
                    value_sha256_8=digest,
                    entry=entry,
                    offset=match.start(),
                    context=context[:400],
                    entropy=shannon_entropy(value),
                    description=rule.description,
                )
            )
    return hits


URL_RE = re.compile(
    r"""(?ix)\b(?:https?|wss?|mqtts?|tcp|udp)://
        [^\s"'<>(){}\[\]\\^`|]+
    """
)

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)


def normalize_url(url: str) -> str:
    return url.rstrip(".,;:!?)]}'\"")


def extract_urls(text: str, limit: int = 2000) -> List[str]:
    seen: List[str] = []
    for match in URL_RE.finditer(text or ""):
        url = normalize_url(match.group(0))
        if url and url not in seen:
            seen.append(url)
            if len(seen) >= limit:
                break
    return seen


def extract_ble_uuids(text: str, limit: int = 100) -> List[str]:
    seen: List[str] = []
    for match in UUID_RE.finditer(text or ""):
        uuid = match.group(0).lower()
        if uuid not in seen:
            seen.append(uuid)
            if len(seen) >= limit:
                break
    return seen


def extract_grpc_services(proto_text: str) -> List[str]:
    services = []
    packages = re.findall(r"(?m)^\s*package\s+([\w.]+)\s*;", proto_text or "")
    pkg = packages[0] if packages else ""
    for match in re.finditer(r"(?m)^\s*service\s+(\w+)\s*\{", proto_text or ""):
        name = match.group(1)
        services.append(f"{pkg}.{name}" if pkg else name)
    return services


def classify_host(host: str) -> str:
    host = (host or "").lower()
    if host in ("localhost", "127.0.0.1", "::1"):
        return "loopback"
    if IP_RE.fullmatch(host):
        return "ip"
    cloud_markers = (
        "aliyun",
        "aliyuncs",
        "amazonaws",
        "azure",
        "googleapis",
        "agora",
        "firebase",
        "tuya",
        "tencent",
        "qcloud",
        "huawei",
        "cloudfront",
        "oss-",
    )
    if any(marker in host for marker in cloud_markers):
        return "cloud"
    return "domain"