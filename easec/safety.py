"""Authorization boundary, safety gates and secret redaction.

Live device testing is only allowed for hosts explicitly present in the scope.
Intrusive checks additionally require ``allow_intrusive``. Destructive actions
are never automated by EASec; the flag exists only to keep the model honest.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Iterable, List, Optional, Tuple

from .models import SAFETY_RANK, CheckSpec, SafetyLevel, Scope


class SafetyViolation(RuntimeError):
    """Raised when an action would leave the authorized scope."""


class ScopeGuard:
    def __init__(self, scope: Scope):
        self.scope = scope
        self._host_cache: dict[str, List[str]] = {}

    # ---- host authorization -------------------------------------------------
    def _resolve(self, host: str) -> List[str]:
        if host in self._host_cache:
            return self._host_cache[host]
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except OSError as exc:
            raise SafetyViolation(f"无法解析目标主机 {host!r}: {exc}") from exc
        ips = sorted({info[4][0] for info in infos})
        self._host_cache[host] = ips
        return ips

    def is_allowed_host(self, host: str) -> bool:
        scoped = {h.lower() for h in self.scope.allowed_hosts}
        if host.lower() in scoped or "0.0.0.0" in scoped or "*" in scoped:
            return True
        cidrs = []
        for raw in self.scope.allowed_cidrs:
            try:
                cidrs.append(ipaddress.ip_network(raw, strict=False))
            except ValueError:
                continue
        if not cidrs:
            return False
        try:
            ips = self._resolve(host)
        except SafetyViolation:
            return False
        for ip in ips:
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if any(addr in net for net in cidrs):
                return True
        return False

    def require_host(self, host: str, *, purpose: str = "") -> str:
        if not host:
            raise SafetyViolation("目标主机为空；在线测试必须显式指定 target。")
        if not self.is_allowed_host(host):
            suffix = f"（{purpose}）" if purpose else ""
            raise SafetyViolation(
                f"目标 {host} 不在授权范围内{suffix}。请在 profile 的 scope.allowed_hosts "
                f"或 --allow-host 中显式加入后再测试。"
            )
        ips = self._resolve(host)
        return ips[0] if ips else host

    # ---- check authorization ------------------------------------------------
    def check_level_allowed(self, level: SafetyLevel) -> bool:
        if level == SafetyLevel.DESTRUCTIVE:
            return bool(self.scope.allow_destructive)
        if level == SafetyLevel.INTRUSIVE:
            return bool(self.scope.allow_intrusive)
        if level == SafetyLevel.REVERSIBLE:
            return True
        return True

    def require_check(self, check: CheckSpec, current: SafetyLevel) -> None:
        need = SAFETY_RANK[check.safety.value]
        have = SAFETY_RANK[current.value]
        if need > have:
            raise SafetyViolation(
                f"检测项 {check.id} 需要 {check.safety.value} 权限，本次评估上限为 "
                f"{current.value}；已跳过。"
            )
        if not self.check_level_allowed(check.safety):
            raise SafetyViolation(
                f"检测项 {check.id} 的安全等级 {check.safety.value} 未被授权 "
                f"(scope.allow_intrusive={self.scope.allow_intrusive}, "
                f"scope.allow_destructive={self.scope.allow_destructive})。"
            )

    def require_live(self, host: str, *, allow_external: bool = False) -> None:
        if allow_external:
            return
        ips = self._resolve(host)
        for ip in ips:
            addr = ipaddress.ip_address(ip)
            if addr.is_loopback or addr.is_private or addr.is_link_local:
                return
        raise SafetyViolation(
            f"目标 {host} 解析到公网地址；默认禁止对公网资产做主动测试。"
            "如确已授权，请显式设置 scope.allow_external_cloud=true。"
        )


# ---------------------------------------------------------------------------
# Secret redaction (reports and logs must not echo credentials)
# ---------------------------------------------------------------------------

_REDACT_PATTERNS: List[Tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1***"),
    (
        re.compile(
            r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|app[_-]?secret|access[_-]?key|"
            r"token|session[_-]?id|private[_-]?key)\s*[\"']?\s*[=:]\s*[\"']?)([^\s\"'&,;]{6,})"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"(?i)(\b(?:sk|ak|tk|ghp|glpat|xox[baprs])[-_][A-Za-z0-9_-]{8,})"
        ),
        r"***",
    ),
    (
        re.compile(
            r"(?i)([?&](?:token|key|sig|signature|secret|password|appid)=)([^&\s]{4,})"
        ),
        r"\1***",
    ),
    (
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----.*?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----",
            re.DOTALL,
        ),
        "[REDACTED PRIVATE KEY]",
    ),
]

_IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def redact(text: str) -> str:
    """Mask credential-looking values while keeping the evidence readable."""
    if not text:
        return text
    out = text
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_mapping(value):
    """Recursively redact strings in dict/list structures."""
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, dict):
        return {k: redact_mapping(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_mapping(v) for v in value]
    return value


def mask_secret(value: str, keep: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= keep * 2:
        return "***"
    return f"{value[:keep]}***{value[-keep:]}"