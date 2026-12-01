from __future__ import annotations

from pathlib import Path

import pytest

from easec.kb import load_packs, select_packs
from easec.mock import MockDevice
from easec.models import SafetyLevel
from easec.orchestrator import CampaignRunner
from easec.reporting.bundle import build_report_bundle


@pytest.fixture()
def mock_device():
    mock = MockDevice().start()
    try:
        yield mock
    finally:
        mock.stop()


def test_readonly_campaign_and_report(tmp_path, mock_device):
    wanted = {"robotdog-network", "mqtt-iot", "ros2-dds", "ot-bus", "grpc-robotics", "uav-mavlink"}
    packs = [pack for pack in load_packs() if pack.id in wanted]
    runner = CampaignRunner(
        profile=mock_device.profile(),
        target="127.0.0.1",
        packs=packs,
        run_dir=tmp_path / "campaign",
        safety=SafetyLevel.READ_ONLY,
        mode="mock",
        verify_pocs=False,
        allow_intrusive=False,
    )
    state = runner.run()
    assert state.summary.status == "completed"
    ids = {finding.check_id for finding in state.findings}
    assert {"RD-API-001", "MQTT-001", "OT-MODBUS-001", "ROS2-DDS-001"} <= ids
    assert "RD-RCE-001" not in ids  # intrusive check must be skipped
    assert any(entry.outcome == "skipped" for entry in state.summary.coverage)

    info = build_report_bundle(tmp_path / "campaign")
    assert Path(info["markdown"]).exists()
    assert Path(info["html"]).exists()
    assert Path(info["csv"]).exists()
    assert Path(info["manifest"]).exists()
    assert info["files_hashed"] > 10

    markdown = Path(info["markdown"]).read_text(encoding="utf-8")
    assert "MQTT-001" in markdown
    assert "mock-telemetry-token" not in markdown  # redaction
    assert "## 9. 边界与限制" in markdown


def test_packs_validate_and_unique_ids():
    packs = load_packs()
    assert len(packs) >= 8
    ids = [check.id for pack in packs for check in pack.checks]
    assert len(ids) == len(set(ids))