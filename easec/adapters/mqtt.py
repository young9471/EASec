"""Minimal MQTT 3.1.1 client and assessment adapter (read-only)."""

from __future__ import annotations

import socket
import struct
import time
from typing import Any, Dict, List, Optional

from ..models import CheckSpec, Confidence
from ..safety import redact
from .base import AdapterContext, AdapterResult, observation_from_check

SENSITIVE_MARKERS = (
    "token",
    "password",
    "passwd",
    "secret",
    "api_key",
    "apikey",
    "sn",
    "imei",
    "iccid",
    "location",
    "gps",
    "cmd",
    "telemetry",
)


def _encode_remaining_length(length: int) -> bytes:
    out = bytearray()
    while True:
        digit = length % 128
        length //= 128
        if length > 0:
            digit |= 0x80
        out.append(digit)
        if length == 0:
            break
    return bytes(out)


def _encode_string(value: str) -> bytes:
    raw = value.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def build_connect(
    client_id: str,
    *,
    username: Optional[str] = None,
    password: Optional[str] = None,
    keepalive: int = 30,
) -> bytes:
    flags = 0x02  # clean session
    payload = _encode_string(client_id)
    if username is not None:
        flags |= 0x80
        payload += _encode_string(username)
    if password is not None:
        flags |= 0x40
        payload += _encode_string(password)
    variable = _encode_string("MQTT") + bytes([4, flags]) + struct.pack("!H", keepalive)
    body = variable + payload
    return bytes([0x10]) + _encode_remaining_length(len(body)) + body


def build_subscribe(packet_id: int, topics: List[str]) -> bytes:
    body = struct.pack("!H", packet_id)
    for topic in topics:
        body += _encode_string(topic) + bytes([0])
    return bytes([0x82]) + _encode_remaining_length(len(body)) + body


def build_disconnect() -> bytes:
    return bytes([0xE0, 0x00])


def build_publish(topic: str, payload: bytes) -> bytes:
    body = _encode_string(topic) + payload
    return bytes([0x30]) + _encode_remaining_length(len(body)) + body


def read_packet(sock: socket.socket) -> Optional[tuple[int, bytes]]:
    header = sock.recv(1)
    if not header:
        return None
    packet_type = header[0]
    multiplier = 1
    remaining = 0
    while True:
        digit_raw = sock.recv(1)
        if not digit_raw:
            return None
        digit = digit_raw[0]
        remaining += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            break
        multiplier *= 128
        if multiplier > 128**3:
            return None
    payload = b""
    while len(payload) < remaining:
        chunk = sock.recv(remaining - len(payload))
        if not chunk:
            break
        payload += chunk
    return packet_type, payload


def decode_publish(payload: bytes) -> Dict[str, Any]:
    if len(payload) < 2:
        return {"topic": "", "payload": b""}
    topic_len = struct.unpack_from("!H", payload, 0)[0]
    topic = payload[2 : 2 + topic_len].decode("utf-8", errors="replace")
    body = payload[2 + topic_len :]
    return {"topic": topic, "payload": body}


def probe(
    host: str,
    port: int,
    *,
    topics: Optional[List[str]] = None,
    duration: float = 2.5,
    timeout: float = 3.0,
    client_id: str = "easec-probe",
    username: Optional[str] = None,
    password: Optional[str] = None,
) -> Dict[str, Any]:
    topics = topics or ["#"]
    result: Dict[str, Any] = {
        "host": host,
        "port": port,
        "connected": False,
        "anonymous": username is None and password is None,
        "connack_code": None,
        "topics": topics,
        "messages": [],
        "errors": [],
    }
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(build_connect(client_id, username=username, password=password))
            packet = read_packet(sock)
            if not packet or packet[0] >> 4 != 2:
                result["errors"].append("未收到 CONNACK")
                return result
            result["connack_code"] = packet[1][1] if len(packet[1]) >= 2 else None
            if result["connack_code"] != 0:
                return result
            result["connected"] = True
            sock.sendall(build_subscribe(1, topics))
            suback = read_packet(sock)
            if not suback or suback[0] >> 4 != 9:
                result["errors"].append("SUBSCRIBE 未确认")
            deadline = time.time() + duration
            sock.settimeout(0.6)
            while time.time() < deadline and len(result["messages"]) < 50:
                try:
                    packet = read_packet(sock)
                except socket.timeout:
                    continue
                if not packet:
                    break
                packet_type = packet[0]
                if packet_type >> 4 == 3:
                    decoded = decode_publish(packet[1])
                    body = decoded["payload"]
                    text = body[:400].decode("utf-8", errors="replace")
                    result["messages"].append(
                        {
                            "topic": decoded["topic"],
                            "bytes": len(body),
                            "retain": bool(packet_type & 0x01),
                            "payload_excerpt": redact(text),
                            "sensitive_markers": [
                                marker
                                for marker in SENSITIVE_MARKERS
                                if marker in text.lower() or marker in decoded["topic"].lower()
                            ],
                        }
                    )
            try:
                sock.sendall(build_disconnect())
            except OSError:
                pass
    except (OSError, socket.timeout) as exc:
        result["errors"].append(str(exc))
    return result


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    if not ctx.profile.mqtt.enabled and not params.get("force"):
        return AdapterResult(
            executed=False,
            reason="Profile 未声明 MQTT 攻击面（APP 中未发现 broker）；可用 params.force=true 强制探测",
        )

    host = ctx.target
    ctx.scope_guard.require_host(host, purpose="MQTT 探测")
    port = int(params.get("port") or ctx.profile.mqtt.port or 1883)
    topics = list(params.get("topics") or ["#"])
    duration = float(params.get("duration", 2.5))
    timeout = float(params.get("timeout", 3.0))

    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    result = probe(host, port, topics=topics, duration=duration, timeout=timeout)
    details = {"probe": result, "mqtt_endpoint": f"{host}:{port}"}
    evidence = [
        ctx.evidence.add_json(
            f"mqtt_{check.id}.json",
            details,
            description=f"MQTT 会话证据 ({host}:{port})",
        )
    ]

    if not result.get("connected"):
        return AdapterResult(executed=True, details=details)

    messages = result.get("messages", [])
    sensitive = any(message.get("sensitive_markers") for message in messages)
    summary = (
        "MQTT broker 允许匿名连接"
        + (f"，并可直接订阅 {len(messages)} 条消息" if messages else "")
        + ("，其中包含设备标识/控制类敏感字段" if sensitive else "")
    )
    details["anonymous_access"] = bool(result.get("anonymous"))
    details["message_count"] = len(messages)
    observation = observation_from_check(
        check,
        summary=summary,
        details=details,
        evidence=evidence,
        component=f"MQTT ({host}:{port})",
        target=host,
        confidence=Confidence.HIGH,
    )
    return AdapterResult(observations=[observation], details=details)