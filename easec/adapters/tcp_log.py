"""Read-only TCP log stream adapter.

Some robot firmwares expose a raw log/telemetry stream on a TCP port (Dodot
ROVER uses 65500). This adapter connects, reads for a short window and reports
the stream without sending anything. In mock mode only, it falls back to a
benign HTTP GET so the lab emulator can exercise the same path.
"""

from __future__ import annotations

import socket
import time

from ..models import CheckSpec, Confidence, Severity
from .base import AdapterContext, AdapterResult, observation_from_check

LOG_MARKERS = ("[info]", "[debug]", "[error]", "[warn", "http/1.", "connection/state", "time=")


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    host = ctx.target
    ctx.scope_guard.require_host(host, purpose="TCP 日志流探测")
    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    port = int(params.get("port", 65500))
    timeout = float(params.get("timeout", 2.5))
    max_bytes = int(params.get("max_bytes", 16384))
    data = b""
    error = ""
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            try:
                data = sock.recv(max_bytes)
            except socket.timeout:
                data = b""
            if not data and ctx.mode == "mock":
                # Lab-only fallback: the mock debug port speaks HTTP, while a
                # real device streams logs immediately on connect.
                try:
                    sock.sendall(b"GET /logs HTTP/1.0\r\nHost: mock\r\n\r\n")
                    time.sleep(0.2)
                    data = sock.recv(max_bytes)
                except OSError:
                    data = b""
    except OSError as exc:
        error = str(exc)

    text = data[:max_bytes].decode("utf-8", errors="replace")
    lower = text.lower()
    matched = [marker for marker in LOG_MARKERS if marker in lower]
    details = {
        "host": host,
        "port": port,
        "bytes": len(data),
        "matched_markers": matched,
        "excerpt": text[:1200],
        "error": error,
    }
    if not data:
        return AdapterResult(executed=not bool(error), reason=error, details=details)

    evidence = [
        ctx.evidence.add_text(
            f"tcp_log_{port}.txt",
            text[:20000],
            description=f"TCP 日志流证据 {host}:{port}",
        )
    ]
    observation = observation_from_check(
        check,
        summary=f"TCP 端口 {port} 未鉴权输出日志/遥测流（{len(data)} bytes）",
        details=details,
        evidence=evidence,
        component=f"TCP 日志流 ({host}:{port})",
        target=host,
        confidence=Confidence.HIGH if matched else Confidence.MEDIUM,
        severity=check.severity,
    )
    return AdapterResult(observations=[observation], details=details)