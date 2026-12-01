"""Prepare/finalize PoC traffic capture (sitecustomize + pcap writer)."""

from __future__ import annotations

import base64
import json
import struct
from pathlib import Path
from typing import Any, Dict, List

RUNTIME_SOURCE = Path(__file__).with_name("capture_runtime.py")
SITECUSTOMIZE = """try:
    import easec_capture_runtime as _capture
    _capture.install()
except Exception:
    pass
"""


def prepare(capture_dir: Path) -> Dict[str, str]:
    capture_dir.mkdir(parents=True, exist_ok=True)
    runtime_path = capture_dir / "easec_capture_runtime.py"
    runtime_path.write_text(RUNTIME_SOURCE.read_text(encoding="utf-8"), encoding="utf-8")
    (capture_dir / "sitecustomize.py").write_text(SITECUSTOMIZE, encoding="utf-8")
    jsonl = capture_dir / "traffic.jsonl"
    jsonl.write_text("", encoding="utf-8")
    return {
        "dir": str(capture_dir),
        "jsonl": str(jsonl),
        "pcap": str(capture_dir / "traffic.pcap"),
    }


def _read_records(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    try:
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line:
                    continue
                try:
                    value = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if isinstance(value, dict):
                    records.append(value)
    except OSError:
        pass
    return records


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ipv4(value: str) -> bytes:
    parts = value.split(".")
    if len(parts) != 4:
        return b"\x7f\x00\x00\x01"
    try:
        return bytes(int(part) & 0xFF for part in parts)
    except ValueError:
        return b"\x7f\x00\x00\x01"


def _packet(record: Dict[str, Any], ident: int) -> bytes:
    payload = base64.b64decode(record.get("payload") or "")
    src = _ipv4(str(record.get("src") or "127.0.0.1"))
    dst = _ipv4(str(record.get("dst") or "127.0.0.1"))
    sport = int(record.get("sport") or 0) & 0xFFFF
    dport = int(record.get("dport") or 0) & 0xFFFF
    proto = str(record.get("proto") or "tcp").lower()
    if proto == "udp":
        udp_len = 8 + len(payload)
        udp = struct.pack("!HHHH", sport, dport, udp_len, 0)
        pseudo = src + dst + struct.pack("!BBH", 0, 17, udp_len)
        check = _checksum(pseudo + udp + payload) or 0xFFFF
        transport = struct.pack("!HHHH", sport, dport, udp_len, check) + payload
        ip_proto = 17
    else:
        tcp_len = 20 + len(payload)
        tcp = struct.pack(
            "!HHIIBBHHH",
            sport,
            dport,
            1,
            1,
            (5 << 4),
            0x18,
            65535,
            0,
            0,
        )
        pseudo = src + dst + struct.pack("!BBH", 0, 6, tcp_len)
        check = _checksum(pseudo + tcp + payload)
        transport = (
            struct.pack(
                "!HHIIBBHHH",
                sport,
                dport,
                1,
                1,
                (5 << 4),
                0x18,
                65535,
                check,
                0,
            )
            + payload
        )
        ip_proto = 6
    total_len = 20 + len(transport)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ident & 0xFFFF,
        0x4000,
        64,
        ip_proto,
        0,
        src,
        dst,
    )
    header = header[:10] + struct.pack("!H", _checksum(header)) + header[12:]
    return header + transport


def finalize(capture_dir: Path) -> Dict[str, Any]:
    capture_dir = Path(capture_dir)
    records = _read_records(capture_dir / "traffic.jsonl")
    pcap_path = capture_dir / "traffic.pcap"
    pcap_path.write_bytes(b"")
    tcp = udp = 0
    requests = responses = 0
    endpoints = set()
    bytes_total = 0
    if records:
        out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))
        for index, record in enumerate(records):
            payload = base64.b64decode(record.get("payload") or "")
            bytes_total += len(payload)
            proto = str(record.get("proto") or "tcp").lower()
            if proto == "udp":
                udp += 1
            else:
                tcp += 1
            if payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"PATCH ", b"HEAD ", b"OPTIONS ")):
                requests += 1
            elif payload.startswith(b"HTTP/"):
                responses += 1
            endpoints.add(f"{record.get('dst')}:{record.get('dport')}")
            packet = _packet(record, index + 1)
            ts = float(record.get("ts") or 0)
            out += struct.pack("<IIII", int(ts), int((ts - int(ts)) * 1_000_000), len(packet), len(packet))
            out += packet
        pcap_path.write_bytes(bytes(out))
    summary = {
        "packet_count": len(records),
        "tcp_packets": tcp,
        "udp_packets": udp,
        "bytes": bytes_total,
        "http_requests": requests,
        "http_responses": responses,
        "endpoints": sorted(endpoints)[:30],
        "pcap": pcap_path.name,
        "jsonl": "traffic.jsonl",
        "pcap_size": pcap_path.stat().st_size,
    }
    (capture_dir / "traffic.summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return summary