"""HTTP API assessment adapter with declarative request/assertion specs."""

from __future__ import annotations

import json
import re
import time
from typing import Any, Dict, List, Optional

import requests
from requests.packages.urllib3.exceptions import InsecureRequestWarning

from ..models import CheckSpec, Confidence
from ..safety import redact
from .base import (
    AdapterContext,
    AdapterResult,
    observation_from_check,
    safe_body_excerpt,
)

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

READ_METHODS = {"GET", "HEAD", "OPTIONS"}


def _get_path(data: Any, dotted: str) -> Any:
    current = data
    for part in dotted.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            index = int(part)
            if 0 <= index < len(current):
                current = current[index]
            else:
                return None
        else:
            return None
    return current


def _match_expect(
    expect: Dict[str, Any],
    status: int,
    headers: Dict[str, str],
    body: bytes,
    duration: float,
) -> tuple[bool, List[str]]:
    reasons: List[str] = []
    text = body.decode("utf-8", errors="replace")
    ok = True

    wanted_status = expect.get("status")
    if wanted_status is not None:
        allowed = wanted_status if isinstance(wanted_status, list) else [wanted_status]
        if status not in allowed:
            ok = False
        else:
            reasons.append(f"status={status}")

    status_in = expect.get("status_in")
    if status_in is not None and status not in status_in:
        ok = False
    not_status = expect.get("not_status")
    if not_status is not None and status in not_status:
        ok = False

    json_data = None
    if body:
        try:
            json_data = json.loads(text)
        except (json.JSONDecodeError, UnicodeDecodeError):
            json_data = None

    json_has = expect.get("json_has") or []
    if json_has:
        if not isinstance(json_data, dict):
            ok = False
        else:
            missing = [key for key in json_has if key not in json_data]
            if missing:
                ok = False
            else:
                reasons.append("json_has=" + ",".join(json_has))

    json_absent = expect.get("json_absent") or []
    if json_absent and isinstance(json_data, dict):
        present = [key for key in json_absent if key in json_data]
        if present:
            ok = False
        else:
            reasons.append("json_absent=" + ",".join(json_absent))

    json_paths = expect.get("json_paths") or []
    if json_paths:
        missing_paths = [path for path in json_paths if _get_path(json_data, path) is None]
        if missing_paths:
            ok = False
        else:
            reasons.append("json_paths=" + ",".join(json_paths))

    json_equals = expect.get("json_equals") or {}
    if json_equals:
        for path, wanted in json_equals.items():
            if _get_path(json_data, path) != wanted:
                ok = False

    contains = expect.get("body_contains")
    if contains:
        needles = contains if isinstance(contains, list) else [contains]
        if not all(needle in text for needle in needles):
            ok = False
        else:
            reasons.append("body_contains")

    regex = expect.get("body_regex")
    if regex and not re.search(regex, text, re.IGNORECASE | re.MULTILINE):
        ok = False
    elif regex:
        reasons.append("body_regex")

    header_contains = expect.get("header_contains") or {}
    for name, needle in header_contains.items():
        value = ""
        for header_name, header_value in headers.items():
            if header_name.lower() == name.lower():
                value = header_value
                break
        if needle.lower() not in value.lower():
            ok = False

    duration_gt = expect.get("duration_gt")
    if duration_gt is not None:
        if duration <= float(duration_gt):
            ok = False
        else:
            reasons.append(f"duration>{duration_gt}s")

    duration_lt = expect.get("duration_lt")
    if duration_lt is not None and duration >= float(duration_lt):
        ok = False

    return ok, reasons


def _select_headers(headers: Dict[str, str], wanted: Optional[List[str]]) -> Dict[str, str]:
    if not wanted:
        wanted = ["content-type", "server", "location", "www-authenticate", "x-powered-by"]
    selected = {}
    for name, value in headers.items():
        if name.lower() in [item.lower() for item in wanted]:
            selected[name] = redact(value)[:300]
    return selected


def run(check: CheckSpec, ctx: AdapterContext) -> AdapterResult:
    params = check.params or {}
    requests_spec = params.get("requests") or []
    if not requests_spec:
        return AdapterResult(executed=False, reason="HTTP 检测项未配置 requests")

    host = ctx.target
    ctx.scope_guard.require_host(host, purpose=f"HTTP 检测 {check.id}")

    default_timeout = float(params.get("timeout", 4.0))
    verify_tls = bool(params.get("verify_tls", False))
    session = requests.Session()
    session.trust_env = False
    session.headers.update(
        {
            "User-Agent": "EASec/0.1 (authorized-robot-security-assessment)",
            "Accept": "*/*",
        }
    )

    matched: List[Dict[str, Any]] = []
    attempted: List[Dict[str, Any]] = []
    for spec in requests_spec:
        method = str(spec.get("method", "GET")).upper()
        port = int(spec.get("port") or ctx.endpoint_port("http", 80))
        scheme = str(spec.get("scheme", "http")).lower()
        path = str(spec.get("path", "/"))
        url = spec.get("url") or f"{scheme}://{host}:{port}{path}"
        expect = spec.get("expect") or {}

        if method not in READ_METHODS and ctx.safety.value == "read_only":
            attempted.append(
                {
                    "name": spec.get("name", path),
                    "method": method,
                    "url": url,
                    "skipped": "read_only 模式下不发送写请求",
                }
            )
            continue
        if ctx.dry_run:
            attempted.append(
                {
                    "name": spec.get("name", path),
                    "method": method,
                    "url": url,
                    "skipped": "dry-run",
                }
            )
            continue

        headers = {str(k): str(v) for k, v in (spec.get("headers") or {}).items()}
        timeout = float(spec.get("timeout", default_timeout))
        started = time.time()
        error = ""
        try:
            response = session.request(
                method,
                url,
                headers=headers,
                params=spec.get("params"),
                json=spec.get("json"),
                data=spec.get("data"),
                timeout=timeout,
                verify=verify_tls,
                allow_redirects=bool(spec.get("allow_redirects", False)),
            )
            duration = time.time() - started
            body = response.content or b""
            ok, reasons = _match_expect(expect, response.status_code, response.headers, body, duration)
            record = {
                "name": spec.get("name", path),
                "method": method,
                "url": url,
                "status": response.status_code,
                "duration_ms": int(duration * 1000),
                "request_headers": {k: redact(v) for k, v in headers.items()},
                "request_body": spec.get("json") or spec.get("data"),
                "response_headers": _select_headers(response.headers, spec.get("capture_headers")),
                "expect": expect,
                "body_excerpt": safe_body_excerpt(body, int(spec.get("body_limit", 1200))),
                "body_length": len(body),
                "matched": ok,
                "matched_reasons": reasons,
            }
            attempted.append(record)
            if ok:
                matched.append(record)
        except requests.RequestException as exc:
            attempted.append(
                {
                    "name": spec.get("name", path),
                    "method": method,
                    "url": url,
                    "error": str(exc),
                    "duration_ms": int((time.time() - started) * 1000),
                }
            )

    details = {
        "host": host,
        "requests": attempted,
    }
    if not matched:
        return AdapterResult(executed=True, details=details)

    details["matched_count"] = len(matched)
    evidence = [
        ctx.evidence.add_json(
            f"http_{check.id}.json",
            details,
            description=f"{check.id} HTTP 请求/响应证据",
        )
    ]
    summary = str(params.get("summary") or check.description or check.title)
    if len(matched) > 1:
        summary = f"{summary}（{len(matched)} 个请求命中）"

    observation = observation_from_check(
        check,
        summary=summary,
        details=details,
        evidence=evidence,
        component=f"HTTP API ({matched[0]['url']})",
        target=host,
        confidence=Confidence.HIGH if check.safety.value == "read_only" else Confidence.MEDIUM,
    )
    return AdapterResult(observations=[observation], details=details)