from __future__ import annotations

from pathlib import Path

from easec.profiles import apply_target, load_profile, save_profile

PROFILES = Path(__file__).resolve().parent.parent / "profiles"


def test_all_profiles_load():
    paths = sorted(PROFILES.glob("*.yaml"))
    assert paths
    for path in paths:
        profile = load_profile(path)
        assert profile.id
        assert profile.category
        assert profile.endpoints


def test_apply_target_rewrites_local_endpoints():
    profile = load_profile(PROFILES / "dobot_rover.yaml")
    updated = apply_target(profile, "10.0.0.5")
    assert all(endpoint.host == "10.0.0.5" for endpoint in updated.endpoints)
    assert "10.0.0.5" in updated.hosts


def test_profile_roundtrip(tmp_path):
    profile = load_profile(PROFILES / "cyberdog2.yaml")
    path = save_profile(profile, tmp_path / "profile.yaml")
    loaded = load_profile(path)
    assert loaded.id == profile.id
    assert loaded.ble.service_uuid == profile.ble.service_uuid