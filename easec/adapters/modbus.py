"""Read-only Modbus/TCP identification adapter.

Only function 0x2B/0x0E (Read Device Identification) and optional 0x03
(Read Holding Registers) are implemented. Write function codes are intentionally
absent: exposed OT buses are reported, never actuated.
"""

from __future__ import annotations

import socket
import struct
from typing import Any, Dict, List, Optional

from ..models import CheckSpec, Confidence, Severity
from .base import AdapterContext, AdapterResult, observation_from_check

OBJECT_NAMES = {
    0x00: "vendor_name",
    0x01: "product_code",
    0x02: "major_minor_revision",
    0x03: "vendor_url",
    0x04: "product_name",
    0x05: "model_name",
    0x06: "user_application_name",
}


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    buffer = b""
    while len(buffer) < length:
        chunk = sock.recv(length - len(buffer))
        if not chunk:
            raise OSError("connection closed")
        buffer += chunk
    return buffer


def _mbap(transaction: int, unit_id: int, pdu: bytes) -> bytes:
    return struct.pack("!HHHB", transaction, 0, len(pdu) + 1, unit_id) + pdu


def _read_response(sock: socket.socket) -> Dict[str, Any]:
    header = _recv_exact(sock, 7)
    transaction, protocol, length, unit_id = struct.unpack("!HHHB", header)
    body = _recv_exact(sock, length - 1)
    return {
        "transaction": transaction,
        "protocol": protocol,
        "unit_id": unit_id,
        "pdu": body,
    }


def read_device_id(host: str, port: int, unit_id: int = 1, timeout: float = 3.0) -> Dict[str, Any]:
    result: Dict[str, Any] = {"host": host, "port": port, "unit_id": unit_id, "ok": False}
    pdu = bytes([0x2B, 0x0E, 0x01, 0x00])
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_mbap(1, unit_id, pdu))
            response = _read_response(sock)
            body = response["pdu"]
            if len(body) < 7 or body[0] != 0x2B or body[1] != 0x0E:
                result["error"] = "非 Read Device Identification 响应"
                result["raw_hex"] = body.hex()
                return result
            conformity = body[2]
            object_count = body[6] if len(body) > 6 else 0
            offset = 7
            objects: Dict[str, str] = {}
            for _ in range(object_count):
                if offset + 2 > len(body):
                    break
                obj_id = body[offset]
                obj_len = body[offset + 1]
                value = body[offset + 2 : offset + 2 + obj_len].decode("utf-8", errors="replace")
                objects[OBJECT_NAMES.get(obj_id, f"object_{obj_id}")] = value
                offset += 2 + obj_len
            result.update(
                {
                    "ok": True,
                    "conformity_level": conformity,
                    "objects": objects,
                }
            )
    except (OSError, socket.timeout) as exc:
        result["error"] = str(exc)
    return result


def read_holding_registers(
    host: str, port: int, start: int = 0, count: int = 4, unit_id: int = 1, timeout: float = 3.0
) -> Dict[str, Any]:
    result: Dict[str, Any] = {"start": start, "count": count, "ok": False}
    pdu = struct.pack("!BHH", 0x03, start, count)
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(_mbap(2, unit_id, pdu))
            response = _read_response(sock)
            body = response["pdu"]
            if not body or body[0] != 0x03:
                result["error"] = "Modbus 异常响应"
                result["raw_hex"] = body.hex()
                return result
            byte_count = body[1]
            registers = list(struct.unpack("!" + "H" * (byte_count // 2), body[2 : 2 + byte_count]))
            result.update({"ok": True, "registers": registers})
    except (OSError, socket.timeout, struct.error) as exc:
        result["error"] = str(exc)
    return result


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    endpoint = ctx.endpoint("modbus")
    if not endpoint and not params.get("force"):
        return AdapterResult(
            executed=False,
            reason="Profile 未声明 Modbus 端点；可用 params.force=true 并指定 port",
        )
    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    host = ctx.target
    ctx.scope_guard.require_host(host, purpose="Modbus 探测")
    port = int(params.get("port") or (endpoint.port if endpoint else 502))
    unit_id = int(params.get("unit_id", 1))

    device = read_device_id(host, port, unit_id=unit_id, timeout=float(params.get("timeout", 3.0)))
    registers = None
    reg_spec = params.get("read_registers")
    if device.get("ok") and reg_spec:
        registers = read_holding_registers(
            host,
            port,
            start=int(reg_spec.get("start", 0)),
            count=min(int(reg_spec.get("count", 4)), 16),
            unit_id=unit_id,
        )

    details = {"device_identification": device, "holding_registers": registers}
    if not device.get("ok"):
        raw = str(device.get("raw_hex", ""))
        exception_response = raw.startswith("ab") or raw.startswith("83") or "异常" in str(device.get("error", ""))
        if exception_response and params.get("report_exceptions", True):
            evidence = [
                ctx.evidence.add_json(
                    f"modbus_{check.id}.json",
                    details,
                    description=f"Modbus 异常响应证据 ({host}:{port})",
                )
            ]
            observation = observation_from_check(
                check,
                summary=(
                    "Modbus/TCP 服务可达且无认证，但设备拒绝对设备标识/寄存器的读取"
                    f"（异常响应 {raw or 'unknown'}）；仍属于暴露的 OT 攻击面"
                ),
                details=details,
                evidence=evidence,
                component=f"Modbus/TCP ({host}:{port})",
                target=host,
                confidence=Confidence.MEDIUM,
                severity=Severity.MEDIUM,
            )
            observation.poc_template = None
            return AdapterResult(observations=[observation], details=details)
        return AdapterResult(executed=True, details=details)

    evidence = [
        ctx.evidence.add_json(
            f"modbus_{check.id}.json",
            details,
            description=f"Modbus 只读识别证据 ({host}:{port})",
        )
    ]
    objects = device.get("objects", {})
    product = objects.get("product_name") or objects.get("product_code") or "unknown"
    summary = f"Modbus/TCP 无认证可读取设备标识: {product}"
    if registers and registers.get("ok"):
        summary += f"，并可读取 holding registers {registers.get('registers')}"
    observation = observation_from_check(
        check,
        summary=summary,
        details=details,
        evidence=evidence,
        component=f"Modbus/TCP ({host}:{port})",
        target=host,
        confidence=Confidence.HIGH,
    )
    return AdapterResult(observations=[observation], details=details)