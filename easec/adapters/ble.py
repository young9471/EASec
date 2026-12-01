"""BLE provisioning adapter (optional dependency: bleak)."""

from __future__ import annotations

import asyncio
from typing import Any, Dict, List, Optional

from ..models import CheckSpec, Confidence
from .base import AdapterContext, AdapterResult, observation_from_check


def _bleak_available() -> bool:
    try:
        import bleak  # noqa: F401

        return True
    except ImportError:
        return False


async def _scan(duration: float) -> List[Dict[str, Any]]:
    from bleak import BleakScanner  # type: ignore

    found: List[Dict[str, Any]] = []
    try:
        devices = await BleakScanner.discover(timeout=duration, return_adv=True)
    except TypeError:
        devices = await BleakScanner.discover(timeout=duration)
    if isinstance(devices, dict):
        iterable = devices.values()
    else:
        iterable = devices
    for item in iterable:
        try:
            device, adv = item if isinstance(item, tuple) else (item, None)
            metadata = getattr(device, "metadata", {}) or {}
            uuids = []
            if adv is not None:
                uuids = list(getattr(adv, "service_uuids", []) or [])
            elif metadata.get("uuids"):
                uuids = list(metadata["uuids"])
            found.append(
                {
                    "address": getattr(device, "address", ""),
                    "name": getattr(device, "name", "") or metadata.get("local_name", ""),
                    "rssi": getattr(adv, "rssi", None) if adv else metadata.get("rssi"),
                    "service_uuids": [str(u).lower() for u in uuids],
                }
            )
        except Exception:
            continue
    return found


async def _read_characteristic(address: str, characteristic_uuid: str, timeout: float) -> Dict[str, Any]:
    from bleak import BleakClient  # type: ignore

    result: Dict[str, Any] = {"address": address, "characteristic": characteristic_uuid, "read": False}
    try:
        async with BleakClient(address, timeout=timeout) as client:
            services = []
            for service in client.services:
                services.append(
                    {
                        "uuid": str(service.uuid).lower(),
                        "description": service.description,
                        "characteristics": [
                            {
                                "uuid": str(char.uuid).lower(),
                                "properties": list(char.properties),
                            }
                            for char in service.characteristics
                        ],
                    }
                )
            result["services"] = services
            data = await client.read_gatt_char(characteristic_uuid)
            result["read"] = True
            result["value_hex"] = bytes(data).hex()
            result["value_length"] = len(data)
    except Exception as exc:
        result["error"] = str(exc)
    return result


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    if not _bleak_available():
        return AdapterResult(
            executed=False,
            reason="bleak 未安装或本机无蓝牙适配器；安装可选依赖: pip install bleak",
        )
    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    duration = float(params.get("duration", 6.0))
    target_service = str(params.get("service_uuid") or ctx.profile.ble.service_uuid or "").lower()
    target_char = str(params.get("characteristic_uuid") or ctx.profile.ble.characteristic_uuid or "")
    timeout = float(params.get("timeout", 10.0))

    try:
        devices = asyncio.run(_scan(duration))
    except Exception as exc:
        return AdapterResult(executed=False, reason=f"BLE 扫描失败: {exc}")

    matches = [
        device
        for device in devices
        if (not target_service or target_service in device.get("service_uuids", []))
        and (not params.get("name") or str(params.get("name")).lower() in (device.get("name") or "").lower())
    ]
    details: Dict[str, Any] = {
        "scan_duration": duration,
        "devices": devices[:40],
        "target_service_uuid": target_service,
        "matches": matches,
    }
    if not matches:
        return AdapterResult(executed=True, details=details)

    read_result = None
    if target_char and params.get("read", True):
        try:
            read_result = asyncio.run(_read_characteristic(matches[0]["address"], target_char, timeout))
        except Exception as exc:
            read_result = {"error": str(exc)}
        details["characteristic_read"] = read_result

    evidence = [
        ctx.evidence.add_json(
            f"ble_{check.id}.json",
            details,
            description="BLE 扫描/读取证据",
        )
    ]
    summary = f"发现 {len(matches)} 个匹配 BLE 设备"
    if read_result and read_result.get("read"):
        summary += f"，可未配对读取特征值（{read_result.get('value_length')} bytes）"
    observation = observation_from_check(
        check,
        summary=summary,
        details=details,
        evidence=evidence,
        component=f"BLE {target_service or 'any'}",
        target=matches[0].get("address", ""),
        confidence=Confidence.MEDIUM,
    )
    return AdapterResult(observations=[observation], details=details)