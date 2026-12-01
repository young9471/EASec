"""Read-only CAN bus listener (optional dependency: python-can)."""

from __future__ import annotations

import time
from typing import Any, Dict, List

from ..models import CheckSpec, Confidence
from .base import AdapterContext, AdapterResult, observation_from_check


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    try:
        import can  # type: ignore
    except ImportError:
        return AdapterResult(
            executed=False,
            reason="python-can 未安装或本机无 CAN 适配器；安装可选依赖: pip install python-can",
        )
    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    interface = str(params.get("interface", "socketcan"))
    channel = str(params.get("channel", "can0"))
    bitrate = int(params.get("bitrate", 500000))
    duration = float(params.get("duration", 3.0))

    frames: List[Dict[str, Any]] = []
    counts: Dict[str, int] = {}
    error = ""
    try:
        bus = can.Bus(interface=interface, channel=channel, bitrate=bitrate)
        deadline = time.time() + duration
        while time.time() < deadline and len(frames) < 200:
            message = bus.recv(timeout=0.5)
            if message is None:
                continue
            key = f"0x{message.arbitration_id:03x}"
            counts[key] = counts.get(key, 0) + 1
            if len(frames) < 40:
                frames.append(
                    {
                        "id": key,
                        "is_extended": bool(message.is_extended_id),
                        "dlc": message.dlc,
                        "data": bytes(message.data).hex(),
                        "is_remote": bool(getattr(message, "is_remote_frame", False)),
                    }
                )
        bus.shutdown()
    except Exception as exc:
        error = f"{type(exc).__name__}: {exc}"

    details = {
        "interface": interface,
        "channel": channel,
        "bitrate": bitrate,
        "frames": frames,
        "frame_counts": counts,
        "error": error,
    }
    if not frames:
        return AdapterResult(executed=not bool(error), reason=error, details=details)

    evidence = [
        ctx.evidence.add_json("can_frames.json", details, description="CAN 只读监听证据")
    ]
    observation = observation_from_check(
        check,
        summary=f"CAN 总线可只读监听，观察到 {len(counts)} 个仲裁 ID",
        details=details,
        evidence=evidence,
        component=f"CAN {interface}:{channel}",
        target=ctx.target,
        confidence=Confidence.MEDIUM,
    )
    return AdapterResult(observations=[observation], details=details)