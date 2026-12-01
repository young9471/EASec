from __future__ import annotations

import io
import zipfile

from fastapi.testclient import TestClient

from easec.api.app import create_app


def _synthetic_apk() -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(
            "assets/apps/__UNI__TEST/www/app-service.js",
            'const a="http://192.168.1.9:22000/api/status"; const p={password:"Abc12345"};',
        )
        archive.writestr("README.txt", "robot dog companion app")
    return buffer.getvalue()


def test_frontend_and_analysis_api(tmp_path, monkeypatch):
    monkeypatch.setenv("EASEC_RUNS_DIR", str(tmp_path / "runs"))
    client = TestClient(create_app())

    index = client.get("/")
    assert index.status_code == 200
    assert "EASec" in index.text
    assert client.get("/static/app.js").status_code == 200
    assert "viewDashboard" in client.get("/static/app.js").text
    assert client.get("/static/styles.css").status_code == 200

    health = client.get("/api/health").json()
    assert health["name"] == "EASec"

    upload = client.post(
        "/api/app/upload",
        files={"file": ("fixture.apk", _synthetic_apk(), "application/vnd.android.package-archive")},
    )
    assert upload.status_code == 200, upload.text
    payload = upload.json()
    assert payload["id"].startswith("app-")
    assert payload["summary"]["endpoints"] >= 1
    assert any(item["check_id"] == "APP-STATIC-005" for item in payload["observations"])

    analyses = client.get("/api/app/analyses").json()
    assert any(item["id"] == payload["id"] for item in analyses)

    detail = client.get(f"/api/app/analyses/{payload['id']}").json()
    assert detail["profile"]["endpoints"]
    assert detail["evidence_count"] >= 1

    overview = client.get("/api/overview").json()
    assert overview["apps"] >= 1
    assert overview["packs"] >= 8

    profile = client.get("/api/profiles/dobot-rover-x1").json()
    assert profile["profile"]["category"] == "robot_dog"

    artex = client.get("/api/artex/status").json()
    assert artex["tools"]
    assert artex["skill_installed"] is True

    bad = client.post(
        "/api/app/upload",
        files={"file": ("bad.apk", b"not-a-zip", "application/octet-stream")},
    )
    assert bad.status_code == 400

def test_token_guard(tmp_path, monkeypatch):
    monkeypatch.setenv("EASEC_RUNS_DIR", str(tmp_path / "runs"))
    monkeypatch.setenv("EASEC_API_TOKEN", "secret-token")
    client = TestClient(create_app())
    assert client.get("/api/health").status_code == 401
    assert client.get("/api/health", headers={"Authorization": "Bearer secret-token"}).status_code == 200
    assert client.get("/").status_code == 200
