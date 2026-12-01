from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

from easec.evidence import EvidenceStore
from easec.models import DeviceProfile, Finding, SafetyLevel, Scope, Severity
from easec.poc.generator import generate_poc
from easec.poc.runner import PocRunner
from easec.safety import SafetyViolation, ScopeGuard


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def do_GET(self):
        body = json.dumps({"sn": "TEST-SN", "version": "1.0"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


@pytest.fixture()
def http_endpoint():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()


def _finding(port: int, safety: SafetyLevel = SafetyLevel.READ_ONLY) -> Finding:
    return Finding(
        id="RD-API-001",
        check_id="RD-API-001",
        title="未授权读取设备标识与状态",
        severity=Severity.HIGH,
        component="HTTP API",
        target="127.0.0.1",
        summary="test",
        details={
            "requests": [
                {
                    "matched": True,
                    "url": f"http://127.0.0.1:{port}/info",
                    "method": "GET",
                    "expect": {"status": 200, "json_has": ["sn"]},
                }
            ]
        },
        safety=safety,
        poc_template="http_unauth_read",
    )


def test_generate_and_verify_http_poc(tmp_path, http_endpoint):
    finding = _finding(http_endpoint)
    artifact = generate_poc(
        finding,
        run_dir=tmp_path,
        profile=DeviceProfile(id="test", name="test"),
        target="127.0.0.1",
    )
    script = tmp_path / artifact.path
    assert script.exists()
    assert "EASEC_ORACLE" in script.read_text(encoding="utf-8")

    runner = PocRunner(
        scope_guard=ScopeGuard(Scope(allowed_hosts=["127.0.0.1"])),
        evidence=EvidenceStore(tmp_path / "evidence"),
        allow_intrusive=False,
        run_dir=tmp_path,
    )
    verification = runner.verify(finding, artifact, target="127.0.0.1")
    assert verification.verdict == "confirmed"
    assert verification.oracle.get("ok") is True
    assert (script.parent / "verification.json").exists()


def test_intrusive_poc_requires_authorization(tmp_path, http_endpoint):
    finding = _finding(http_endpoint, safety=SafetyLevel.INTRUSIVE)
    artifact = generate_poc(
        finding,
        run_dir=tmp_path,
        profile=DeviceProfile(id="test", name="test"),
        target="127.0.0.1",
    )
    runner = PocRunner(
        scope_guard=ScopeGuard(Scope(allowed_hosts=["127.0.0.1"])),
        evidence=EvidenceStore(tmp_path / "evidence"),
        allow_intrusive=False,
        run_dir=tmp_path,
    )
    with pytest.raises(SafetyViolation):
        runner.verify(finding, artifact, target="127.0.0.1")