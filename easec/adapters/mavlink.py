"""Passive MAVLink telemetry adapter (UAV / vehicle relevance).

Listens for MAVLink v1/v2 frames on a UDP port and identifies heartbeats,
system/component IDs, autopilot type and whether signing is enabled. No
commands are sent.
"""

from __future__ import annotations

import socket
import struct
import time
from typing import Any, Dict, List, Optional

from ..models import CheckSpec, Confidence
from .base import AdapterContext, AdapterResult, observation_from_check

MAV_TYPE = {
    0: "GENERIC",
    1: "FIXED_WING",
    2: "QUADROTOR",
    3: "COAXIAL",
    4: "HELICOPTER",
    5: "ANTENNA_TRACKER",
    6: "GCS",
    10: "GROUND_ROVER",
    11: "SURFACE_BOAT",
    12: "SUBMARINE",
    13: "HEXAROTOR",
    14: "OCTOROTOR",
    15: "TRICOPTER",
    16: "FLAPPING_WING",
    17: "KITE",
    18: "ONBOARD_CONTROLLER",
    19: "VTOL",
    20: "AIRSHIP",
    21: "WHEELED_ROVER",
    22: "SUBMARINE_2",
    23: "TRICOPTER_2",
    24: "QUADROTOR_2",
    25: "HELICOPTER_2",
    26: "GENERIC_MULTIROTOR",
    27: "GENERIC_FIXED_WING",
    28: "GENERIC_GROUND_ROVER",
    29: "GENERIC_SURFACE_BOAT",
    30: "GENERIC_SUBMARINE",
    31: "GENERIC_AIRSHIP",
    32: "GENERIC_FLAPPING_WING",
    33: "GENERIC_KITE",
    34: "GENERIC_ONBOARD_CONTROLLER",
    35: "GENERIC_VTOL",
}

MAV_AUTOPILOT = {
    0: "GENERIC",
    1: "ARDUPILOTMEGA",
    2: "OPENPILOT",
    3: "GENERIC_MISSION_FULL",
    4: "PX4",
    5: "ARM_AUTOPILOT",
    6: "INVALID",
    7: "ARDUPILOTMEGA_2",
    8: "INVALID_2",
    9: "INVALID_3",
    10: "INVALID_4",
    11: "INVALID_5",
    12: "INVALID_6",
    13: "INVALID_7",
    14: "INVALID_8",
    15: "INVALID_9",
    16: "INVALID_10",
    17: "INVALID_11",
    18: "INVALID_12",
    19: "INVALID_13",
    20: "INVALID_14",
    21: "INVALID_15",
    22: "INVALID_16",
    23: "INVALID_17",
    24: "INVALID_18",
    25: "INVALID_19",
    26: "INVALID_20",
    27: "INVALID_21",
    28: "INVALID_22",
    29: "INVALID_23",
    30: "INVALID_24",
    31: "INVALID_25",
    32: "INVALID_26",
    33: "INVALID_27",
    34: "INVALID_28",
    35: "INVALID_29",
    36: "INVALID_30",
}


def parse_frame(data: bytes) -> Optional[Dict[str, Any]]:
    if len(data) < 8:
        return None
    magic = data[0]
    if magic == 0xFD:  # MAVLink 2
        if len(data) < 12:
            return None
        payload_len = data[1]
        incompat = data[2]
        seq = data[4]
        sysid = data[5]
        compid = data[6]
        msgid = data[7] | (data[8] << 8) | (data[9] << 16)
        payload = data[10 : 10 + payload_len]
        signed = bool(incompat & 0x01)
        version = 2
    elif magic == 0xFE:  # MAVLink 1
        if len(data) < 8:
            return None
        payload_len = data[1]
        seq = data[2]
        sysid = data[3]
        compid = data[4]
        msgid = data[5]
        payload = data[6 : 6 + payload_len]
        signed = False
        version = 1
    else:
        return None

    frame = {
        "version": version,
        "msgid": msgid,
        "sysid": sysid,
        "compid": compid,
        "seq": seq,
        "signed": signed,
        "payload_hex": payload[:64].hex(),
    }
    if msgid == 0 and len(payload) >= 9:
        custom_mode, mav_type, autopilot, base_mode, system_status, mavlink_version = struct.unpack_from(
            "<IBBBBB", payload, 0
        )
        frame["heartbeat"] = {
            "type": MAV_TYPE.get(mav_type, f"UNKNOWN_{mav_type}"),
            "autopilot": MAV_AUTOPILOT.get(autopilot, f"UNKNOWN_{autopilot}"),
            "base_mode": base_mode,
            "custom_mode": custom_mode,
            "system_status": system_status,
            "mavlink_version": mavlink_version,
        }
    return frame


def listen(port: int, duration: float, host: str = "0.0.0.0") -> Dict[str, Any]:
    result: Dict[str, Any] = {"port": port, "frames": [], "errors": []}
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.settimeout(0.4)
        deadline = time.time() + duration
        seen = set()
        while time.time() < deadline and len(result["frames"]) < 100:
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                result["errors"].append(str(exc))
                break
            frame = parse_frame(data)
            if not frame:
                continue
            key = (frame["sysid"], frame["compid"], frame["msgid"])
            frame["from"] = f"{addr[0]}:{addr[1]}"
            result["frames"].append(frame)
            seen.add(key)
        result["unique_streams"] = len(seen)
    finally:
        sock.close()
    return result


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    if not params.get("force") and ctx.profile.category not in ("drone", "vehicle", "ugv", "robot_dog"):
        return AdapterResult(executed=False, reason="设备类别不涉及 MAVLink")
    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    port = int(params.get("port") or ctx.endpoint_port("mavlink", 14550))
    duration = float(params.get("duration", 4.0))
    result = listen(port, duration)
    details = {"mavlink": result, "port": port}
    heartbeats = [frame for frame in result["frames"] if "heartbeat" in frame]
    if not heartbeats:
        return AdapterResult(executed=True, details=details)

    evidence = [
        ctx.evidence.add_json(
            "mavlink_heartbeat.json",
            details,
            description="MAVLink 被动遥测证据",
        )
    ]
    systems = {}
    for frame in heartbeats:
        key = f"{frame['sysid']}:{frame['compid']}"
        systems[key] = frame["heartbeat"]
    first = heartbeats[0]
    summary = (
        f"捕获到 MAVLink 心跳（sysid={first['sysid']}, autopilot="
        f"{first['heartbeat']['autopilot']}, type={first['heartbeat']['type']}）"
        + ("，链路未启用签名" if not any(frame["signed"] for frame in heartbeats) else "")
    )
    observation = observation_from_check(
        check,
        summary=summary,
        details={**details, "systems": systems},
        evidence=evidence,
        component=f"MAVLink UDP/{port}",
        target=ctx.target,
        confidence=Confidence.HIGH,
    )
    return AdapterResult(observations=[observation], details=details)