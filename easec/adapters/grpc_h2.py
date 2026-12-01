"""HTTP/2 + gRPC surface detection.

Always performs an HTTP/2 preface probe. If ``grpcio`` is installed, also calls
the standard gRPC health service to distinguish a generic HTTP/2 listener from
an unauthenticated gRPC control plane.
"""

from __future__ import annotations

import socket
import struct
from typing import Any, Dict, Optional

from ..models import CheckSpec, Confidence
from .base import AdapterContext, AdapterResult, observation_from_check

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def _frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    return (
        len(payload).to_bytes(3, "big")
        + bytes([frame_type, flags])
        + (stream_id & 0x7FFFFFFF).to_bytes(4, "big")
        + payload
    )


def _read_frame(sock: socket.socket) -> Optional[Dict[str, Any]]:
    header = b""
    while len(header) < 9:
        chunk = sock.recv(9 - len(header))
        if not chunk:
            return None
        header += chunk
    length = int.from_bytes(header[:3], "big")
    frame_type = header[3]
    flags = header[4]
    stream_id = int.from_bytes(header[5:9], "big") & 0x7FFFFFFF
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(min(65535, length - len(payload)))
        if not chunk:
            break
        payload += chunk
    return {"type": frame_type, "flags": flags, "stream_id": stream_id, "payload": payload}


def h2_probe(host: str, port: int, timeout: float = 3.0) -> Dict[str, Any]:
    result: Dict[str, Any] = {"host": host, "port": port, "http2": False, "frames": [], "error": ""}
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(H2_PREFACE + _frame(0x04, 0x00, 0))
            first = _read_frame(sock)
            if not first:
                result["error"] = "no HTTP/2 frame"
                return result
            frames = [first]
            # Empty SETTINGS ack + a simple gRPC health request.
            sock.sendall(_frame(0x04, 0x01, 0))
            headers = (
                b"\x83"  # :method POST
                b"\x86"  # :scheme http
                + b"\x44" + bytes([len(b"/grpc.health.v1.Health/Check")]) + b"/grpc.health.v1.Health/Check"
                + b"\x41" + bytes([len(f"{host}:{port}".encode())]) + f"{host}:{port}".encode()
                + b"\x5f" + bytes([len(b"application/grpc")]) + b"application/grpc"
            )
            sock.sendall(_frame(0x01, 0x04, 1, headers))
            sock.sendall(_frame(0x00, 0x01, 1, b"\x00\x00\x00\x00\x00"))
            for _ in range(6):
                try:
                    frame = _read_frame(sock)
                except socket.timeout:
                    break
                if not frame:
                    break
                frames.append(frame)
                if frame["type"] == 0x07:  # GOAWAY
                    break
            result["http2"] = frames[0]["type"] == 0x04
            result["frames"] = [
                {"type": frame["type"], "flags": frame["flags"], "bytes": len(frame["payload"])}
                for frame in frames
            ]
            result["response_frame_types"] = [frame["type"] for frame in frames]
            # DATA frame presence is a weak signal that the gRPC path answered.
            result["grpc_data"] = any(frame["type"] == 0x00 for frame in frames[1:])
    except (OSError, socket.timeout) as exc:
        result["error"] = str(exc)
    return result


def grpc_health(host: str, port: int, timeout: float = 3.0) -> Dict[str, Any]:
    result: Dict[str, Any] = {"available": False, "serving": None, "error": ""}
    try:
        import grpc  # type: ignore
    except ImportError:
        result["error"] = "grpcio 未安装"
        return result
    result["available"] = True
    try:
        channel = grpc.insecure_channel(f"{host}:{port}")
        grpc.channel_ready_future(channel).result(timeout=timeout)
        call = channel.unary_unary(
            "/grpc.health.v1.Health/Check",
            request_serializer=lambda value: value,
            response_deserializer=lambda value: value,
        )
        response = call(b"", timeout=timeout)
        result["response_hex"] = response.hex()
        # HealthCheckResponse.status == 1 (SERVING) encodes as 08 01.
        result["serving"] = response == b"\x08\x01"
        channel.close()
    except Exception as exc:  # grpc exceptions are broad
        result["error"] = str(exc)
    return result


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    endpoint = ctx.endpoint("grpc")
    if not endpoint and not params.get("force") and not (ctx.profile.app and ctx.profile.app.grpc_services):
        return AdapterResult(
            executed=False,
            reason="Profile 未声明 gRPC 接口；可用 params.force=true 强制探测",
        )
    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    host = ctx.target
    ctx.scope_guard.require_host(host, purpose="gRPC 探测")
    port = int(params.get("port") or (endpoint.port if endpoint else 50051))
    timeout = float(params.get("timeout", 3.0))

    h2 = h2_probe(host, port, timeout=timeout)
    health = grpc_health(host, port, timeout=timeout) if h2.get("http2") else {"available": False, "error": "not h2"}
    details = {"http2_probe": h2, "grpc_health": health, "declared_services": (ctx.profile.app.grpc_services if ctx.profile.app else [])}

    if not h2.get("http2"):
        return AdapterResult(executed=True, details=details)

    evidence = [
        ctx.evidence.add_json(
            f"grpc_{check.id}.json",
            details,
            description=f"HTTP/2 / gRPC 探测证据 ({host}:{port})",
        )
    ]
    serving = health.get("serving")
    summary = f"HTTP/2 服务暴露 ({host}:{port})"
    if serving:
        summary += "，gRPC 健康检查返回 SERVING（未认证即可达）"
    elif health.get("available"):
        summary += "，gRPC 健康检查未确认（可能要求方法/鉴权）"
    observation = observation_from_check(
        check,
        summary=summary,
        details=details,
        evidence=evidence,
        component=f"gRPC ({host}:{port})",
        target=host,
        confidence=Confidence.HIGH if serving else Confidence.MEDIUM,
    )
    return AdapterResult(observations=[observation], details=details)