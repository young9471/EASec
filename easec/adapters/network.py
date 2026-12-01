"""TCP service discovery adapter."""

from __future__ import annotations

import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List

from ..models import CheckSpec, Confidence
from .base import AdapterContext, AdapterResult, observation_from_check, tcp_banner

SERVICE_NAMES = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    80: "http",
    443: "https",
    502: "modbus",
    1883: "mqtt",
    1984: "go2rtc",
    5000: "board-ota",
    8000: "http-alt",
    8080: "http-alt",
    8554: "rtsp",
    8883: "mqtts",
    9628: "device-proxy",
    14550: "mavlink-udp",
    22000: "robot-http",
    22001: "robot-media-http",
    22002: "robot-alg-http",
    50051: "grpc",
    65500: "debug-log",
}

BANNER_PORTS = {21, 22, 23, 25, 110, 143, 3306, 5432, 6379}

COMMON_ROBOT_PORTS = [
    22,
    23,
    80,
    443,
    502,
    1883,
    1984,
    5000,
    8000,
    8080,
    8554,
    8883,
    9628,
    22000,
    22001,
    22002,
    50051,
    65500,
]


def _scan_port(host: str, port: int, timeout: float) -> Dict[str, Any]:
    start = time.time()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            latency = int((time.time() - start) * 1000)
            service = SERVICE_NAMES.get(port, "")
            banner = ""
            if port in BANNER_PORTS:
                banner = tcp_banner(host, port, timeout=min(timeout, 1.2))
            return {
                "port": port,
                "open": True,
                "service": service,
                "latency_ms": latency,
                "banner": banner[:220],
            }
    except OSError:
        return {"port": port, "open": False}


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    ports = [int(p) for p in params.get("ports", COMMON_ROBOT_PORTS)]
    timeout = float(params.get("timeout", 0.8))
    workers = int(params.get("workers", 48))
    host = ctx.target
    ctx.scope_guard.require_host(host, purpose="TCP 端口扫描")

    results: List[Dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=min(workers, max(1, len(ports)))) as pool:
        futures = {pool.submit(_scan_port, host, port, timeout): port for port in ports}
        for future in as_completed(futures):
            results.append(future.result())
    results.sort(key=lambda item: item["port"])
    open_ports = [item for item in results if item["open"]]

    details = {
        "host": host,
        "scanned_ports": len(ports),
        "open_ports": open_ports,
        "closed_or_filtered": [item["port"] for item in results if not item["open"]],
    }
    evidence = [
        ctx.evidence.add_json(
            f"portscan_{host.replace('.', '_')}.json",
            details,
            description=f"{host} TCP 端口扫描结果",
        )
    ]

    if not open_ports:
        return AdapterResult(executed=True, details=details)

    # Optional filter: only report when selected interesting ports are open.
    highlight = set(int(p) for p in params.get("highlight_ports", []))
    if highlight:
        interesting = [item for item in open_ports if item["port"] in highlight]
        if not interesting:
            return AdapterResult(executed=True, details=details)
        focus = interesting
        summary = "暴露关键管理与调试端口: " + ", ".join(
            f"{item['port']}/{item['service'] or 'unknown'}" for item in focus
        )
    else:
        summary = f"设备开放 {len(open_ports)} 个 TCP 服务端口"

    observation = observation_from_check(
        check,
        summary=summary,
        details=details,
        evidence=evidence,
        component="网络服务",
        target=host,
        confidence=Confidence.HIGH,
    )
    return AdapterResult(observations=[observation], details=details)