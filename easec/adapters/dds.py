"""Passive RTPS/DDS discovery adapter.

Listens for RTPS discovery traffic (multicast and unicast) and extracts
participant identities plus topic-like strings. It never sends DDS packets and
never joins a domain as a participant, so it cannot affect robot state.
"""

from __future__ import annotations

import socket
import struct
import time
from typing import Any, Dict, List, Optional

from ..models import CheckSpec, Confidence
from .base import AdapterContext, AdapterResult, observation_from_check

VENDOR_IDS = {
    b"\x01\x01": "RTI Connext",
    b"\x01\x03": "ADLINK",
    b"\x01\x0f": "eProsima Fast DDS",
    b"\x01\x10": "Eclipse Cyclone DDS",
    b"\x01\x11": "GurumDDS",
}

TOPIC_HINTS = (
    "rt/",
    "ros/",
    "lower",
    "camera",
    "motor",
    "imu",
    "voice",
    "leds",
    "estop",
    "cmd",
    "state",
    "telemetry",
    "odom",
    "scan",
    "tf",
)


def _topic_strings(data: bytes, limit: int = 40) -> List[str]:
    import re

    found = re.findall(rb"[\x20-\x7e]{4,80}", data)
    topics: List[str] = []
    for raw in found:
        text = raw.decode("ascii", errors="replace")
        lowered = text.lower()
        if any(hint in lowered for hint in TOPIC_HINTS):
            if text not in topics:
                topics.append(text)
                if len(topics) >= limit:
                    break
    return topics


def _parse_rtps(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 20 or data[:4] != b"RTPS":
        return None
    version_major, version_minor = data[4], data[5]
    vendor = data[6:8]
    guid_prefix = data[8:20].hex()
    submessage_types = []
    offset = 20
    while offset + 4 <= len(data):
        sub_id = data[offset]
        flags = data[offset + 1]
        length = struct.unpack_from("<H", data, offset + 2)[0]
        endian = ">" if flags & 0x01 else "<"
        submessage_types.append(f"0x{sub_id:02x}")
        if length == 0:
            break
        offset += 4 + length
    return {
        "version": f"{version_major}.{version_minor}",
        "vendor_id": vendor.hex(),
        "vendor": VENDOR_IDS.get(vendor, "unknown"),
        "guid_prefix": guid_prefix,
        "submessages": submessage_types[:12],
        "topics": _topic_strings(data),
    }


def _listen(port: int, group: str, duration: float, interface_ip: str = "") -> Dict[str, Any]:
    result: Dict[str, Any] = {"port": port, "packets": 0, "participants": [], "topics": [], "errors": []}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("", port))
        except OSError as exc:
            result["errors"].append(f"bind:{exc}")
            return result
        try:
            interface = interface_ip or "0.0.0.0"
            membership = struct.pack("4s4s", socket.inet_aton(group), socket.inet_aton(interface))
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, membership)
            if interface_ip:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(interface_ip))
            result["multicast_joined"] = True
            result["interface_ip"] = interface
        except OSError as exc:
            result["multicast_joined"] = False
            result["errors"].append(f"multicast:{exc}")

        sock.settimeout(0.4)
        deadline = time.time() + duration
        seen_prefixes = set()
        topics: List[str] = []
        raw_samples: List[Dict[str, Any]] = []
        while time.time() < deadline:
            try:
                data, addr = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError as exc:
                result["errors"].append(str(exc))
                break
            parsed = _parse_rtps(data)
            if not parsed:
                continue
            result["packets"] += 1
            if parsed["guid_prefix"] not in seen_prefixes:
                seen_prefixes.add(parsed["guid_prefix"])
                result["participants"].append({**parsed, "from": f"{addr[0]}:{addr[1]}"})
            for topic in parsed["topics"]:
                if topic not in topics:
                    topics.append(topic)
            if len(raw_samples) < 8:
                raw_samples.append(
                    {
                        "from": f"{addr[0]}:{addr[1]}",
                        "bytes": len(data),
                        "hex_prefix": data[:320].hex(),
                    }
                )
        result["topics"] = topics[:60]
        result["raw_samples"] = raw_samples
        result["participant_count"] = len(seen_prefixes)
    finally:
        sock.close()
    return result


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    if not ctx.profile.dds.enabled and not params.get("force"):
        return AdapterResult(
            executed=False,
            reason="Profile 未声明 DDS/RTPS 攻击面；可用 params.force=true 强制被动监听",
        )
    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    ports = [int(p) for p in (params.get("ports") or ctx.profile.dds.ports or [7400])]
    group = str(params.get("multicast") or ctx.profile.dds.multicast or "239.255.0.1")
    duration = float(params.get("duration", 4.0))
    interface_ip = str(params.get("interface_ip") or ctx.profile.dds.interface_ip or "")
    if not interface_ip and ctx.target not in ("127.0.0.1", "localhost"):
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            probe.connect((ctx.target, 9))
            interface_ip = probe.getsockname()[0]
            probe.close()
        except OSError:
            interface_ip = ""

    port_results = [_listen(port, group, duration, interface_ip=interface_ip) for port in ports]
    total_packets = sum(item["packets"] for item in port_results)
    all_topics: List[str] = []
    participants: List[Dict[str, Any]] = []
    for item in port_results:
        participants.extend(item.get("participants", []))
        for topic in item.get("topics", []):
            if topic not in all_topics:
                all_topics.append(topic)

    details = {
        "interfaces": port_results,
        "packet_count": total_packets,
        "participants": participants[:20],
        "topic_like_strings": all_topics,
        "high_value_topics": [
            topic
            for topic in all_topics
            if any(marker in topic.lower() for marker in ("cmd", "motor", "estop", "camera", "voice"))
        ],
    }
    if total_packets == 0:
        return AdapterResult(executed=True, details=details)

    evidence = [
        ctx.evidence.add_json(
            "dds_discovery.json",
            details,
            description="DDS/RTPS 被动发现证据",
        )
    ]
    summary = f"观察到 {len(participants)} 个 DDS participant、{len(all_topics)} 条 topic 线索"
    if details["high_value_topics"]:
        summary += "，包含控制/传感器类 topic"
    observation = observation_from_check(
        check,
        summary=summary,
        details=details,
        evidence=evidence,
        component="ROS2/DDS domain %s" % ctx.profile.dds.domain,
        target=f"udp/{group}",
        confidence=Confidence.MEDIUM,
    )
    return AdapterResult(observations=[observation], details=details)