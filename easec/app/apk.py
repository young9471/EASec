"""APK ingestion: manifest, frameworks, strings, secrets, endpoints, profile.

The output of this module is the platform's "APP as input" contract:

    APK file
      -> AppInfo (manifest facts)
      -> DeviceProfile (network/BLE/cloud/DDS surface)
      -> Observations (static findings)
      -> Evidence records (reproducible artifacts)

Everything here is offline and read-only; no APK code is executed.
"""

from __future__ import annotations

import hashlib
import json
import re
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from ..config import safe_slug, utc_now_iso
from ..evidence import EvidenceStore
from ..models import (
    AppInfo,
    BluetoothInfo,
    Confidence,
    DeviceProfile,
    DdsInfo,
    Endpoint,
    EvidenceRecord,
    MqttInfo,
    Observation,
    SafetyLevel,
    Severity,
)
from .axml import manifest_summary, parse_axml
from .secretscan import (
    extract_ble_uuids,
    extract_grpc_services,
    extract_urls,
    scan_text,
    SecretHit,
)

TEXT_EXTENSIONS = {
    ".js",
    ".mjs",
    ".json",
    ".xml",
    ".html",
    ".htm",
    ".txt",
    ".properties",
    ".yaml",
    ".yml",
    ".ini",
    ".conf",
    ".cfg",
    ".proto",
    ".graphql",
    ".map",
    ".csv",
    ".sql",
    ".sh",
    ".pem",
    ".cer",
    ".crt",
    ".key",
}

FRAMEWORK_MARKERS = {
    "uniapp": ("assets/apps/__uni__", "app-service.js", "io.dcloud"),
    "flutter": ("libapp.so", "flutter_assets/", "libflutter.so"),
    "react_native": ("index.android.bundle", "libreactnativejni.so"),
    "cordova": ("assets/www/", "cordova.js"),
    "capacitor": ("capacitor.config.json", "capacitor.js"),
    "weex": ("weex", "wxglobal"),
}

KNOWN_PORTS: Dict[int, Tuple[str, str]] = {
    1883: ("mqtt", "MQTT broker"),
    8883: ("mqtt", "MQTT over TLS"),
    1984: ("go2rtc", "go2rtc 管理/流接口"),
    5000: ("board-ota", "主控板 OTA"),
    50051: ("grpc", "gRPC 控制接口"),
    502: ("modbus", "Modbus/TCP"),
    8554: ("rtsp", "RTSP 视频流"),
    9628: ("proxy", "4G/云端代理口"),
    22000: ("http", "主 HTTP API"),
    22001: ("http", "媒体/日志 HTTP API"),
    22002: ("http", "算法/SLAM HTTP API"),
    65500: ("http", "调试日志口"),
    14550: ("mavlink", "MAVLink UDP"),
    43893: ("udp", "运动控制 UDP"),
    43897: ("udp", "遥测 UDP"),
    43899: ("udp", "APP 指令 UDP"),
}

TLS_BYPASS_MARKERS = [
    "checkServerTrusted",
    "X509TrustManager",
    "ALLOW_ALL_HOSTNAME_VERIFIER",
    "setHostnameVerifier",
    "TrustAllCerts",
    "trustAllCerts",
    "sslSocketFactory",
    "onReceivedSslError",
    "proceed()",
    "NODE_TLS_REJECT_UNAUTHORIZED",
]

DANGEROUS_PERMISSIONS = {
    "android.permission.READ_PHONE_STATE",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.ACCESS_BACKGROUND_LOCATION",
    "android.permission.WRITE_EXTERNAL_STORAGE",
    "android.permission.READ_EXTERNAL_STORAGE",
    "android.permission.CAMERA",
    "android.permission.RECORD_AUDIO",
    "android.permission.READ_CONTACTS",
    "android.permission.READ_SMS",
    "android.permission.SYSTEM_ALERT_WINDOW",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.QUERY_ALL_PACKAGES",
}


@dataclass
class APKAnalysis:
    path: str
    sha256: str
    size: int
    app: AppInfo
    profile: DeviceProfile
    observations: List[Observation] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    secret_hits: List[SecretHit] = field(default_factory=list)
    stats: Dict[str, Any] = field(default_factory=dict)
    evidence: List[EvidenceRecord] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)

    def summary(self) -> Dict[str, Any]:
        return {
            "apk": self.path,
            "sha256": self.sha256,
            "size": self.size,
            "package": self.app.package,
            "version": f"{self.app.version_name} ({self.app.version_code})",
            "vendor": self.profile.vendor,
            "model": self.profile.model,
            "category": self.profile.category,
            "frameworks": self.app.frameworks,
            "endpoints": len(self.profile.endpoints),
            "cloud_endpoints": len(self.profile.cloud),
            "urls": len(self.urls),
            "secrets": len(self.secret_hits),
            "ble_uuids": len(self.app.ble_uuids),
            "observations": len(self.observations),
            "stats": self.stats,
            "warnings": self.warnings,
        }


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _decode_text(data: bytes) -> str:
    if data.startswith(b"\xef\xbb\xbf"):
        data = data[3:]
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("utf-8", errors="replace")


def _ascii_strings(data: bytes, min_len: int = 6, max_strings: int = 250_000) -> List[str]:
    pattern = rb"[\x20-\x7e]{" + str(min_len).encode() + rb",}"
    found = re.findall(pattern, data)
    if len(found) > max_strings:
        found = found[:max_strings]
    return [item.decode("ascii", errors="replace") for item in found]


def _detect_frameworks(entries: List[str], package: str) -> List[str]:
    lowered = [name.lower() for name in entries]
    joined = "\n".join(lowered)
    frameworks: List[str] = []
    for name, markers in FRAMEWORK_MARKERS.items():
        if any(marker in joined for marker in markers):
            frameworks.append(name)
    if package.startswith("io.dcloud") or any("io.dcloud" in e for e in lowered):
        if "uniapp" not in frameworks:
            frameworks.append("uniapp")
    if any(e.startswith("lib/") and e.endswith(".so") for e in lowered):
        frameworks.append("native")
    return sorted(set(frameworks))


def _guess_category(text: str) -> str:
    lowered = text.lower()
    rules = [
        ("robot_dog", ["robot dog", "quadruped", "机器狗", "四足", "gait", "trot"]),
        ("humanoid", ["humanoid", "biped", "人形"]),
        ("drone", ["drone", "uav", "mavlink", "px4", "ardupilot", "无人机"]),
        ("arm", ["robot arm", "manipulator", "机械臂", "dobot magician"]),
        ("vehicle", ["vehicle", "can bus", "adas", "智能车", "车载"]),
        ("ugv", ["ugv", "rover", "chassis", "底盘", "无人车"]),
    ]
    for category, markers in rules:
        if any(marker in lowered for marker in markers):
            return category
    return "other"


def _guess_vendor(package: str, urls: List[str], text: str) -> str:
    first = package.split(".")[1] if package.count(".") >= 1 else ""
    known = {
        "dobot": "DOBOT",
        "unitree": "Unitree",
        "xiaomi": "Xiaomi",
        "deeprobotics": "Deep Robotics",
        "agic": "AgiBot",
    }
    for key, vendor in known.items():
        if key in package.lower() or key in text.lower():
            return vendor
    if first and first.lower() not in ("com", "cn", "org", "net"):
        return first.capitalize()
    for url in urls:
        try:
            host = urlparse(url).hostname or ""
        except ValueError:
            continue
        parts = host.split(".")
        if len(parts) >= 2:
            return parts[-2].capitalize()
    return ""


def _extract_api_paths(js_text: str, limit: int = 200) -> List[Dict[str, Any]]:
    counts: Dict[str, int] = {}
    static_suffixes = (
        ".png", ".jpg", ".jpeg", ".gif", ".svg", ".css", ".woff", ".ttf",
        ".mp3", ".mp4", ".webp", ".ico",
    )
    for match in re.finditer(r"""["'](/[A-Za-z0-9_./?=&%:-]{3,100})["']""", js_text):
        path = match.group(1)
        if path.lower().endswith(static_suffixes):
            continue
        if path.startswith("//"):
            continue
        counts[path] = counts.get(path, 0) + 1
    ordered = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    return [{"path": p, "count": c} for p, c in ordered[:limit]]


PORT_CONTEXT = {
    5000: ("ota", "upgrade", "升级"),
    50051: ("grpc",),
    8554: ("rtsp",),
    9628: ("proxy", "4g", "intercept"),
    14550: ("mavlink", "drone", "uav"),
    65500: ("debug", "log", "日志"),
    1883: ("mqtt", "mosquitto"),
    8883: ("mqtt",),
}


def _local_port_hints(text: str) -> List[Endpoint]:
    endpoints: List[Endpoint] = []
    for port, (protocol, note) in KNOWN_PORTS.items():
        if port < 1000:
            continue
        match = re.search(rf"(?<!\d){port}(?!\d)", text)
        if not match:
            continue
        required = PORT_CONTEXT.get(port)
        if required:
            window = text[max(0, match.start() - 120) : match.end() + 120].lower()
            if not any(keyword in window for keyword in required):
                continue
        endpoints.append(
            Endpoint(
                name=note,
                protocol=protocol if protocol in ("http", "grpc", "mqtt") else "http",
                host="",
                port=port,
                note=note,
                source="apk",
            )
        )
    # SSH/Telnet/Modbus only when the protocol word appears near the port number.
    for port, keyword, label in ((22, "ssh", "SSH"), (23, "telnet", "Telnet"), (502, "modbus", "Modbus/TCP")):
        if re.search(rf"(?i){keyword}[^\n]{{0,40}}{port}|{port}[^\n]{{0,40}}{keyword}", text):
            endpoints.append(
                Endpoint(
                    name=label,
                    protocol=keyword,
                    host="",
                    port=port,
                    note=label,
                    source="apk",
                )
            )
    return endpoints


REFERENCE_HOSTS = (
    "github.com", "githubusercontent.com", "gist.github.com", "gitlab.com",
    "google.com", "googleapis.com", "googlesource.com", "developer.android.com",
    "developer.mozilla.org", "w3.org", "whatwg.org", "ietf.org", "webrtc.org",
    "webkit.org", "chromium.org", "mozilla.org", "dcloud.net.cn", "dcloud.io",
    "vuejs.org", "vue-i18n.intlify.dev", "pinia.vuejs.org", "element-plus.org",
    "stackoverflow.com", "jetbrains.com", "ecma-international.org", "tc39.es",
    "javascript.info", "dev.to", "npmjs.com", "apache.org", "adobe.com",
    "tinyurl.com", "youtube.com", "baidu.com", "github.io", "appspot.com",
    "whatismybrowser.com", "jcgt.org", "warting.se", "docs.python.org",
)
ANALYTICS_HINTS = ("umeng", "analytics", "sentry", "bugly", "crashlytics", "appsflyer")


def _host_is_valid(host: str) -> bool:
    if not host:
        return False
    if host in ("localhost",) or re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host):
        return True
    if "@" in host or host.startswith("$"):
        return False
    return "." in host and bool(re.search(r"[a-zA-Z]{2,}$", host))


def _host_is_reference(host: str) -> bool:
    lowered = (host or "").lower()
    return any(lowered == item or lowered.endswith("." + item) for item in REFERENCE_HOSTS)


def _classify_cloud_host(host: str) -> str:
    lowered = (host or "").lower()
    if any(marker in lowered for marker in ANALYTICS_HINTS):
        return "analytics"
    if re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", lowered):
        return "device-ip"
    if any(marker in lowered for marker in ("api.", "cloud", "iot", "oss", "mqtt", "device", "svc")):
        return "cloud-api"
    if "agora" in lowered or "showmac" in lowered or "eiotclub" in lowered or "qq.com" in lowered:
        return "third-party"
    return "vendor-or-web"


def _make_endpoint(url: str) -> Optional[Endpoint]:
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if not parsed.hostname:
        return None
    port = parsed.port
    tls = parsed.scheme in ("https", "wss", "mqtts")
    if port is None:
        port = {"https": 443, "wss": 443, "mqtts": 8883, "mqtt": 1883}.get(parsed.scheme, 80)
    protocol = parsed.scheme
    if protocol in ("ws", "wss"):
        protocol = "websocket"
    if protocol.startswith("mqtt"):
        protocol = "mqtt"
    return Endpoint(
        name=parsed.hostname,
        protocol=protocol,
        host=parsed.hostname,
        port=port,
        path=parsed.path or "",
        tls=tls,
        note="从 APP 静态字符串提取",
        source="apk",
    )


class _ObservationBuilder:
    def __init__(self, evidence: EvidenceStore):
        self.evidence = evidence

    def make(
        self,
        check_id: str,
        title: str,
        severity: Severity,
        *,
        summary: str,
        details: Dict[str, Any],
        evidence: List[EvidenceRecord],
        remediation: str,
        cvss: str,
        confidence: Confidence = Confidence.HIGH,
        references: Optional[List[str]] = None,
        poc_template: Optional[str] = None,
        tags: Optional[List[str]] = None,
        component: str = "Android APP",
    ) -> Observation:
        from ..cvss import score_vector

        return Observation(
            check_id=check_id,
            title=title,
            severity=severity,
            confidence=confidence,
            summary=summary,
            component=component,
            details=details,
            evidence=evidence,
            remediation=remediation,
            references=references or [],
            techniques=["T1409", "T1516"],
            safety=SafetyLevel.READ_ONLY,
            poc_template=poc_template,
            cvss=cvss,
            tags=tags or ["app", "static"],
        )


def analyze_apk(
    path: str | Path,
    *,
    evidence: Optional[EvidenceStore] = None,
    work_dir: Optional[Path] = None,
    scan_dex: bool = True,
    max_text_entry: int = 8 * 1024 * 1024,
) -> APKAnalysis:
    apk_path = Path(path)
    if not apk_path.exists():
        raise FileNotFoundError(f"APK 不存在: {apk_path}")

    if evidence is None:
        base = Path(work_dir) if work_dir else Path(tempfile.mkdtemp(prefix="easec-apk-"))
        evidence = EvidenceStore(base / "evidence")

    sha256 = _sha256_file(apk_path)
    size = apk_path.stat().st_size
    builder = _ObservationBuilder(evidence)
    warnings: List[str] = []

    try:
        archive = zipfile.ZipFile(apk_path)
    except zipfile.BadZipFile as exc:
        raise ValueError(f"不是有效的 APK/ZIP: {exc}") from exc

    with archive:
        infos = archive.infolist()
        entries = [info.filename for info in infos]
        frameworks = _detect_frameworks(entries, "")

        # ---- manifest ---------------------------------------------------
        manifest = None
        manifest_error = ""
        try:
            manifest = parse_axml(archive.read("AndroidManifest.xml"))
        except (KeyError, ValueError, zipfile.BadZipFile) as exc:
            manifest_error = str(exc)
            warnings.append(f"AndroidManifest.xml 解析失败: {exc}")

        package = manifest.package if manifest else ""
        app_flags = dict(manifest.application) if manifest else {}

        # ---- text collection ---------------------------------------------
        text_by_entry: Dict[str, str] = {}
        dex_strings: List[str] = []
        scanned_bytes = 0
        for info in infos:
            lower = info.filename.lower()
            if info.file_size == 0:
                continue
            suffix = Path(lower).suffix
            is_uniapp_js = "__uni__" in lower and lower.endswith((".js", ".json", ".html"))
            if suffix in TEXT_EXTENSIONS or is_uniapp_js:
                if info.file_size > max_text_entry:
                    continue
                try:
                    data = archive.read(info)
                except (KeyError, zipfile.BadZipFile):
                    continue
                text_by_entry[info.filename] = _decode_text(data)
                scanned_bytes += len(data)
            elif scan_dex and lower.startswith("classes") and lower.endswith(".dex"):
                if info.file_size > 60 * 1024 * 1024:
                    continue
                try:
                    data = archive.read(info)
                except (KeyError, zipfile.BadZipFile):
                    continue
                for value in _ascii_strings(data):
                    dex_strings.append(value)
                scanned_bytes += len(data)

        combined = "\n".join(text_by_entry.values())
        dex_text = "\n".join(dex_strings)
        full_text = combined + "\n" + dex_text

        # ---- URLs / BLE / gRPC ------------------------------------------
        urls = extract_urls(full_text)
        urls = [u for u in urls if not u.lower().startswith(("http://schemas.android.com", "https://schemas.android.com"))]
        unique_urls: List[str] = []
        seen_urls = set()
        for url in urls:
            key = url.split("#", 1)[0]
            if key in seen_urls:
                continue
            seen_urls.add(key)
            unique_urls.append(url)
            if len(unique_urls) >= 500:
                break

        ble_uuids = extract_ble_uuids(full_text)
        grpc_services: List[str] = []
        for entry_name, text in text_by_entry.items():
            if entry_name.lower().endswith(".proto"):
                grpc_services.extend(extract_grpc_services(text))
        grpc_services = sorted(set(grpc_services))

        # ---- secrets -----------------------------------------------------
        secret_hits: List[SecretHit] = []
        for entry_name, text in text_by_entry.items():
            secret_hits.extend(scan_text(text, entry=entry_name))
        if dex_text:
            secret_hits.extend(scan_text(dex_text, entry="classes*.dex"))
        # Deduplicate by rule + fingerprint.
        deduped: List[SecretHit] = []
        seen_hits = set()
        for hit in secret_hits:
            key = (hit.rule, hit.value_sha256_8, hit.entry)
            if key in seen_hits:
                continue
            seen_hits.add(key)
            deduped.append(hit)
        secret_hits = deduped[:80]

        # ---- TLS bypass / API paths -------------------------------------
        tls_hits = [marker for marker in TLS_BYPASS_MARKERS if marker in full_text]
        uniapp_js = "\n".join(
            text for name, text in text_by_entry.items() if "__uni__" in name.lower() and name.endswith(".js")
        )
        api_paths = _extract_api_paths(uniapp_js or combined)

        # ---- protocol hints ---------------------------------------------
        lowered = full_text.lower()
        dds_hint = bool(
            re.search(r"(?:cyclonedds|rtps|rt/(?:lower|camera|voice|leds)|dds)", lowered)
        )
        mqtt_hint = any(marker in lowered for marker in ("mqtt", "mosquitto", "paho"))
        mqtt_urls = [u for u in unique_urls if u.lower().startswith(("mqtt://", "mqtts://"))]

        # ---- evidence artifacts -----------------------------------------
        manifest_evidence = evidence.add_json(
            "android_manifest.json",
            {
                "package": package,
                "manifest_error": manifest_error,
                "summary": manifest_summary(manifest) if manifest else None,
            },
            description="AndroidManifest 解析结果",
        )
        urls_evidence = evidence.add_json(
            "app_urls.json",
            {"count": len(unique_urls), "urls": unique_urls},
            description="APP 内提取的 URL/服务地址",
        )
        secrets_evidence = evidence.add_json(
            "app_secrets_masked.json",
            {
                "count": len(secret_hits),
                "note": "值已脱敏，仅保留长度、指纹与上下文",
                "hits": [hit.to_dict() for hit in secret_hits],
            },
            description="APP 硬编码凭据扫描（脱敏）",
        )
        surface_evidence = evidence.add_json(
            "app_surface.json",
            {
                "frameworks": frameworks,
                "ble_uuids": ble_uuids,
                "grpc_services": grpc_services,
                "local_port_endpoints": [ep.model_dump() for ep in _local_port_hints(combined)],
                "api_paths": api_paths,
                "tls_bypass_markers": tls_hits,
                "dds_hint": dds_hint,
                "mqtt_hint": mqtt_hint,
            },
            description="APP 协议/组件攻击面静态提取",
        )

        # ---- build AppInfo ----------------------------------------------
        exported = []
        if manifest:
            for comp in manifest.components:
                exported_flag = comp.get("exported")
                if exported_flag is True:
                    exported.append(
                        {
                            "type": comp["type"],
                            "name": comp["name"],
                            "actions": ",".join(comp.get("actions", [])),
                        }
                    )
        app = AppInfo(
            package=package,
            app_name=str(app_flags.get("label", "")) if not str(app_flags.get("label", "")).startswith("@") else "",
            version_name=manifest.version_name if manifest else "",
            version_code=manifest.version_code if manifest else "",
            min_sdk=manifest.min_sdk if manifest else "",
            target_sdk=manifest.target_sdk if manifest else "",
            permissions=manifest.permissions if manifest else [],
            exported_components=exported,
            services=[c["name"] for c in (manifest.components if manifest else []) if c["type"] == "service"],
            receivers=[c["name"] for c in (manifest.components if manifest else []) if c["type"] == "receiver"],
            providers=[c["name"] for c in (manifest.components if manifest else []) if c["type"] == "provider"],
            activities=[c["name"] for c in (manifest.components if manifest else []) if c["type"] == "activity"],
            debuggable=bool(app_flags.get("debuggable", False)),
            allow_backup=app_flags.get("allowBackup") if isinstance(app_flags.get("allowBackup"), bool) else None,
            cleartext_traffic=app_flags.get("usesCleartextTraffic") if isinstance(app_flags.get("usesCleartextTraffic"), bool) else None,
            network_security_config=str(app_flags.get("networkSecurityConfig", "")),
            frameworks=frameworks,
            sha256=sha256,
            size=size,
            urls=unique_urls,
            ble_uuids=ble_uuids,
            grpc_services=grpc_services,
            native_libs=sorted({e for e in entries if e.startswith("lib/") and e.endswith(".so")})[:50],
        )

        category = _guess_category(full_text)
        vendor = _guess_vendor(package, unique_urls, full_text)
        profile_id = safe_slug(package or apk_path.stem, "apk-profile")
        display_name = app.app_name or (f"{vendor} {package.split('.')[-1]}" if package else apk_path.stem)

        # ---- profile endpoints ------------------------------------------
        endpoints = _local_port_hints(combined)
        path_hints = {
            9628: "/api/devices/ensure-intercepted",
            22001: "/download/logs/all",
            22002: "/algs",
        }
        for ep in endpoints:
            if ep.port in path_hints and path_hints[ep.port] in combined:
                ep.path = path_hints[ep.port]
        cloud_endpoints: List[Endpoint] = []
        cloud_seen = set()
        for url in unique_urls:
            parsed = _make_endpoint(url)
            if not parsed:
                continue
            if parsed.host in ("localhost", "127.0.0.1"):
                continue
            if not _host_is_valid(parsed.host) or _host_is_reference(parsed.host):
                continue
            if re.fullmatch(r"(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){1,3}", parsed.host):
                continue
            kind = _classify_cloud_host(parsed.host)
            vendor_token = (vendor or "").lower()
            if kind == "vendor-or-web" and not (
                (vendor_token and vendor_token in parsed.host.lower()) or "api" in parsed.host.lower()
            ):
                continue
            if kind == "analytics" and not any(k in parsed.host.lower() for k in ("umeng",)):
                continue
            if parsed.path.startswith("/docs") or parsed.host.startswith("docs."):
                continue
            key = (parsed.host, parsed.port)
            if key in cloud_seen:
                continue
            cloud_seen.add(key)
            parsed.note = f"APP 静态提取（{kind}）"
            cloud_endpoints.append(parsed)
            if len(cloud_endpoints) >= 40:
                break

        ble = BluetoothInfo(
            name="",
            service_uuid=ble_uuids[0] if ble_uuids else "",
            characteristic_uuid=ble_uuids[1] if len(ble_uuids) > 1 else "",
            frame_format="",
            pairing="unknown",
            notes=["来自 APK 静态提取，需实机确认" ] if ble_uuids else [],
        )
        mqtt_url = mqtt_urls[0] if mqtt_urls else ""
        mqtt_host = urlparse(mqtt_url).hostname if mqtt_url else ""
        mqtt = MqttInfo(
            enabled=bool(mqtt_urls) or mqtt_hint,
            host=mqtt_host or "",
            port=(urlparse(mqtt_url).port or (8883 if mqtt_url.startswith("mqtts") else 1883))
            if mqtt_url
            else 1883,
            tls=bool(mqtt_url and mqtt_url.startswith("mqtts")),
            topics=[],
            note=(
                "APP 内发现 MQTT broker 地址，需在授权范围内验证匿名访问"
                if mqtt_url
                else "静态发现 MQTT SDK/字样，broker 与 topic 需实机抓包确认"
            ),
        )

        private_hosts = []
        for url in unique_urls:
            try:
                host = urlparse(url).hostname or ""
            except ValueError:
                continue
            if re.fullmatch(r"(?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01]))(?:\.\d{1,3}){1,3}", host):
                if host not in private_hosts and host not in ("127.0.0.1",):
                    private_hosts.append(host)
        profile = DeviceProfile(
            id=profile_id,
            name=display_name,
            vendor=vendor,
            model=package.split(".")[-1] if package else "",
            category=category,
            hosts=private_hosts[:10],
            endpoints=endpoints,
            ble=ble,
            dds=DdsInfo(enabled=dds_hint),
            mqtt=mqtt,
            app=app,
            cloud=cloud_endpoints,
            notes=[
                f"框架: {', '.join(frameworks) or '未知'}",
                f"静态提取到 {len(unique_urls)} 个 URL、{len(secret_hits)} 条疑似凭据、{len(ble_uuids)} 个 BLE UUID",
                "该 profile 由 APK 静态分析生成；在线测试前请核对目标主机与授权范围",
                *[
                    f"APP 内置局域网地址: {host}（可能是 AP/直连模式默认网关）"
                    for host in private_hosts[:5]
                ],
                *[
                    f"云/第三方 WebSocket: {url}"
                    for url in unique_urls
                    if url.lower().startswith(("ws://", "wss://"))
                ][:5],
            ],
            source={
                "apk_path": str(apk_path),
                "apk_sha256": sha256,
                "analyzed_at": utc_now_iso(),
                "manifest_error": manifest_error,
            },
        )

        # ---- observations -----------------------------------------------
        observations: List[Observation] = []
        if manifest is None:
            observations.append(
                builder.make(
                    "APP-STATIC-000",
                    "AndroidManifest 无法解析",
                    Severity.INFO,
                    summary="目标 APK 的 AndroidManifest.xml 无法解析，可能被加固或使用非标准格式。",
                    details={"error": manifest_error},
                    evidence=[manifest_evidence],
                    remediation="使用 apktool/JADX 复核，或补充动态分析。",
                    cvss="",
                    confidence=Confidence.LOW,
                )
            )

        if app.debuggable:
            observations.append(
                builder.make(
                    "APP-STATIC-001",
                    "APP 开启 android:debuggable",
                    Severity.HIGH,
                    summary="发布版 APK 允许调试，攻击者可借助 run-as/adb 读取私有数据或注入代码。",
                    details={"debuggable": True},
                    evidence=[manifest_evidence],
                    remediation="移除 android:debuggable，使用 release 签名构建。",
                    cvss="AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H",
                    tags=["app", "static", "debug"],
                )
            )

        if app.allow_backup is True:
            observations.append(
                builder.make(
                    "APP-STATIC-002",
                    "APP 允许 adb backup",
                    Severity.MEDIUM,
                    summary="android:allowBackup=true，物理接触者可通过备份导出应用私有数据。",
                    details={"allow_backup": True},
                    evidence=[manifest_evidence],
                    remediation="设置 android:allowBackup=false，并对敏感数据加密。",
                    cvss="AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
                )
            )

        if app.cleartext_traffic is True:
            observations.append(
                builder.make(
                    "APP-STATIC-003",
                    "APP 允许明文 HTTP 流量",
                    Severity.MEDIUM,
                    summary="usesCleartextTraffic=true，设备控制/云端接口可能以明文传输，易被同网段劫持。",
                    details={
                        "cleartext_traffic": True,
                        "http_urls_sample": [u for u in unique_urls if u.lower().startswith("http://")][:15],
                    },
                    evidence=[manifest_evidence, urls_evidence],
                    remediation="启用 networkSecurityConfig，限制明文域；服务端强制 HTTPS。",
                    cvss="AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                )
            )

        if exported:
            non_launcher = [
                item
                for item in exported
                if not any("MAIN" in action or "LAUNCHER" in action for action in item["actions"].split(","))
            ]
            observations.append(
                builder.make(
                    "APP-STATIC-004",
                    "APP 存在导出组件",
                    Severity.MEDIUM if non_launcher else Severity.INFO,
                    summary=f"共 {len(exported)} 个显式导出组件，其中 {len(non_launcher)} 个不是启动入口，可能被第三方 APP 直接调用。",
                    details={"exported": exported, "non_launcher": non_launcher},
                    evidence=[manifest_evidence],
                    remediation="对非必要组件设置 android:exported=false，并为导出组件增加权限校验。",
                    cvss="AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
                    confidence=Confidence.HIGH,
                )
            )

        if secret_hits:
            high_rules = {"pem_private_key", "aws_access_key", "aliyun_access_key", "google_api_key", "mqtt_credential_url"}
            has_critical = any(hit.rule in high_rules for hit in secret_hits)
            observations.append(
                builder.make(
                    "APP-STATIC-005",
                    "APP 内硬编码凭据/密钥",
                    Severity.CRITICAL if has_critical else Severity.HIGH,
                    summary=f"静态扫描发现 {len(secret_hits)} 条疑似凭据（值已脱敏）。硬编码密钥可被直接提取用于云端/设备横向移动。",
                    details={
                        "count": len(secret_hits),
                        "by_rule": _count_by(secret_hits, lambda h: h.rule),
                        "hits": [hit.to_dict() for hit in secret_hits[:40]],
                    },
                    evidence=[secrets_evidence],
                    remediation="移除客户端硬编码密钥，改用短期令牌/设备证书，并轮换已泄露凭据。",
                    cvss="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                )
            )

        if tls_hits:
            observations.append(
                builder.make(
                    "APP-STATIC-006",
                    "APP 存在 TLS 校验绕过实现",
                    Severity.HIGH,
                    summary="发现 TrustManager/HostnameVerifier 绕过标志，配合中间人代理可解密设备控制与云端流量。",
                    details={"markers": tls_hits},
                    evidence=[surface_evidence],
                    remediation="移除信任所有证书的实现，启用证书固定（pinning）并校验主机名。",
                    cvss="AV:A/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N",
                )
            )

        http_urls = [u for u in unique_urls if u.lower().startswith("http://")]
        if http_urls:
            observations.append(
                builder.make(
                    "APP-STATIC-007",
                    "APP 使用明文 HTTP 接口",
                    Severity.MEDIUM,
                    summary=f"发现 {len(http_urls)} 个 http:// 接口，可能泄露设备标识、令牌或控制指令。",
                    details={"count": len(http_urls), "sample": http_urls[:20]},
                    evidence=[urls_evidence],
                    remediation="全部改为 HTTPS，并对敏感接口增加签名与防重放。",
                    cvss="AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:N/A:N",
                )
            )

        protocol_surface = {
            "local_endpoints": [ep.model_dump() for ep in endpoints],
            "ble_uuids": ble_uuids,
            "dds_hint": dds_hint,
            "mqtt_hint": mqtt_hint,
            "grpc_services": grpc_services,
            "api_paths": api_paths[:30],
        }
        if endpoints or ble_uuids or dds_hint or grpc_services:
            observations.append(
                builder.make(
                    "APP-STATIC-008",
                    "APP 暴露的设备协议攻击面",
                    Severity.INFO,
                    summary="从 APP 中提取到本地服务端口、BLE UUID、DDS/gRPC 等协议线索，已自动写入设备 profile 供在线评估使用。",
                    details=protocol_surface,
                    evidence=[surface_evidence, urls_evidence],
                    remediation="结合实机扫描确认暴露面，关闭不必要的调试/维护端口。",
                    cvss="",
                    confidence=Confidence.MEDIUM,
                    tags=["app", "static", "surface"],
                )
            )

        if cloud_endpoints:
            hosts = sorted({ep.host for ep in cloud_endpoints if ep.host})
            observations.append(
                builder.make(
                    "APP-STATIC-009",
                    "APP 云端接口清单",
                    Severity.INFO,
                    summary=f"提取到 {len(hosts)} 个云端/第三方主机，作为授权范围内的 API 安全测试入口。",
                    details={"hosts": hosts[:40], "count": len(hosts)},
                    evidence=[urls_evidence],
                    remediation="对云端接口实施对象级授权、速率限制与密钥轮换。",
                    cvss="",
                    confidence=Confidence.HIGH,
                    tags=["app", "cloud"],
                )
            )

        dangerous = [p for p in app.permissions if p in DANGEROUS_PERMISSIONS]
        if dangerous:
            observations.append(
                builder.make(
                    "APP-STATIC-010",
                    "APP 申请敏感权限",
                    Severity.INFO,
                    summary=f"申请 {len(dangerous)} 项敏感权限，需核对最小权限原则。",
                    details={"permissions": dangerous},
                    evidence=[manifest_evidence],
                    remediation="按最小权限原则裁剪，并在运行时解释用途。",
                    cvss="",
                    confidence=Confidence.HIGH,
                )
            )

        stats = {
            "entries": len(entries),
            "scanned_bytes": scanned_bytes,
            "text_entries": len(text_by_entry),
            "dex_strings": len(dex_strings),
            "urls": len(unique_urls),
            "secrets": len(secret_hits),
            "api_paths": len(api_paths),
            "exported_components": len(exported),
        }

    return APKAnalysis(
        path=str(apk_path),
        sha256=sha256,
        size=size,
        app=app,
        profile=profile,
        observations=observations,
        urls=unique_urls,
        secret_hits=secret_hits,
        stats=stats,
        evidence=evidence.records,
        warnings=warnings,
    )


def _count_by(items: List[SecretHit], key_fn) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for item in items:
        key = key_fn(item)
        counts[key] = counts.get(key, 0) + 1
    return counts