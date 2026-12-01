from __future__ import annotations

import zipfile
from pathlib import Path

from easec.app.apk import analyze_apk


def _make_apk(path: Path) -> None:
    js = """
    const base = "https://api.example-robot.test/v1";
    const local = "http://192.168.1.10:22000/api/status";
    const ws = "ws://192.168.1.10:1984/ws";
    const bleService = "5e5ad042-7fab-4171-ad4d-2b186455b78b";
    const bleChar = "23c06070-f5f3-439c-a16a-1cca088a733e";
    const secret = { password: "SuperSecret123" };
    function go(){ return fetch("/project/run"); }
    """
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr("assets/apps/__UNI__TEST/www/app-service.js", js)
        archive.writestr("assets/apps/__UNI__TEST/www/app.json", '{"pages":["pages/index"]}')
        archive.writestr("README.txt", "robot dog companion app")
        archive.writestr("classes.dex", b"not-a-real-dex-but-strings: https://cloud.example.test/api")


def test_analyze_apk_extracts_profile_and_findings(tmp_path, monkeypatch):
    apk = tmp_path / "fixture.apk"
    _make_apk(apk)
    analysis = analyze_apk(apk, work_dir=tmp_path / "out")

    assert analysis.sha256
    assert "https://api.example-robot.test/v1" in analysis.urls
    assert "5e5ad042-7fab-4171-ad4d-2b186455b78b" in analysis.app.ble_uuids
    ports = {endpoint.port for endpoint in analysis.profile.endpoints}
    assert 22000 in ports
    assert 1984 in ports
    assert analysis.profile.mqtt is not None

    ids = {observation.check_id for observation in analysis.observations}
    assert "APP-STATIC-005" in ids  # hardcoded credential
    assert "APP-STATIC-007" in ids  # cleartext HTTP endpoint
    assert "APP-STATIC-008" in ids  # protocol surface

    secret_observation = next(o for o in analysis.observations if o.check_id == "APP-STATIC-005")
    assert "SuperSecret123" not in str(secret_observation.details)


def test_analyze_missing_apk_raises(tmp_path):
    import pytest

    with pytest.raises(FileNotFoundError):
        analyze_apk(tmp_path / "missing.apk", work_dir=tmp_path)