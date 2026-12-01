"""Android live analysis through adb (no root required)."""

from __future__ import annotations

import shutil
import subprocess
from typing import Any, Dict, List, Optional

from ..app.secretscan import scan_text
from ..models import CheckSpec, Confidence
from .base import AdapterContext, AdapterResult, observation_from_check


def _adb(*args: str, serial: str = "", timeout: float = 10.0) -> Dict[str, Any]:
    command = [shutil.which("adb") or "adb"]
    if serial:
        command += ["-s", serial]
    command += list(args)
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            check=False,
        )
        return {
            "command": command,
            "returncode": completed.returncode,
            "stdout": completed.stdout[:20000],
            "stderr": completed.stderr[:4000],
        }
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"command": command, "returncode": -1, "stdout": "", "stderr": str(exc)}


def list_devices() -> List[str]:
    if not shutil.which("adb"):
        return []
    result = _adb("devices")
    serials = []
    for line in result.get("stdout", "").splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2 and parts[1] == "device":
            serials.append(parts[0])
    return serials


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    if not shutil.which("adb"):
        return AdapterResult(executed=False, reason="adb 不可用；安装 Android Platform Tools 后重试")
    if ctx.dry_run:
        return AdapterResult(executed=False, reason="dry-run")

    serials = list_devices()
    if not serials:
        return AdapterResult(
            executed=False,
            reason="未检测到 adb 设备；请连接手机并开启 USB 调试，或用 --serial 指定",
        )
    serial = str(params.get("serial") or serials[0])
    package = str(params.get("package") or (ctx.profile.app.package if ctx.profile.app else ""))
    action = str(params.get("action", "device_info"))
    details: Dict[str, Any] = {"serial": serial, "package": package, "action": action, "devices": serials}

    observations = []
    evidence_records = []

    if action in ("device_info", "all"):
        for prop in ("ro.product.model", "ro.product.manufacturer", "ro.build.version.release", "ro.build.version.sdk", "ro.debuggable", "ro.secure"):
            result = _adb("shell", "getprop", prop, serial=serial)
            details.setdefault("properties", {})[prop] = result.get("stdout", "").strip()
        evidence_records.append(
            ctx.evidence.add_json("adb_device_info.json", details["properties"], description="ADB 设备属性")
        )

    if action in ("package_info", "all") and package:
        result = _adb("shell", "dumpsys", "package", package, serial=serial)
        details["package_dumpsys_head"] = result.get("stdout", "")[:8000]
        evidence_records.append(
            ctx.evidence.add_text("adb_package_dumpsys.txt", details["package_dumpsys_head"], description="dumpsys package")
        )
        if "DEBUGGABLE" in result.get("stdout", ""):
            observations.append(
                observation_from_check(
                    check,
                    summary=f"设备上的 {package} 为 debuggable 构建，可 run-as 读取私有数据",
                    details={"package": package, "marker": "DEBUGGABLE"},
                    evidence=evidence_records[-1:],
                    component=f"Android APP {package}",
                    target=serial,
                    confidence=Confidence.HIGH,
                )
            )

    if action in ("debuggable_check", "all") and package:
        result = _adb("shell", "run-as", package, "id", serial=serial)
        details["run_as"] = result
        if result.get("returncode") == 0 and "uid=" in result.get("stdout", ""):
            evidence_records.append(
                ctx.evidence.add_text("adb_run_as.txt", result.get("stdout", ""), description="run-as 结果")
            )
            observations.append(
                observation_from_check(
                    check,
                    summary=f"run-as {package} 成功，应用私有目录可被 adb 读取",
                    details={"package": package, "run_as_stdout": result.get("stdout", "")[:500]},
                    evidence=evidence_records[-1:],
                    component=f"Android APP {package}",
                    target=serial,
                    confidence=Confidence.HIGH,
                )
            )

    if action in ("logcat_scan", "all"):
        result = _adb("logcat", "-d", "-t", str(int(params.get("lines", 400))), serial=serial, timeout=20)
        logcat = result.get("stdout", "")
        details["logcat_lines"] = len(logcat.splitlines())
        hits = scan_text(logcat, entry="adb:logcat")
        if hits:
            evidence_records.append(
                ctx.evidence.add_json(
                    "adb_logcat_secrets.json",
                    {"hits": [hit.to_dict() for hit in hits]},
                    description="logcat 敏感信息扫描（脱敏）",
                )
            )
            observations.append(
                observation_from_check(
                    check,
                    summary=f"logcat 中发现 {len(hits)} 条敏感信息（token/密码/设备标识等）",
                    details={"hits": [hit.to_dict() for hit in hits[:20]]},
                    evidence=evidence_records[-1:],
                    component=f"Android APP {package or 'system'}",
                    target=serial,
                    confidence=Confidence.MEDIUM,
                )
            )

    return AdapterResult(observations=observations, details=details)