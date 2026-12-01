from __future__ import annotations

import json
import urllib.request

from easec.mock import MockDevice


def test_vehicle_profile_and_api_routes():
    mock = MockDevice(
        http_ports={"main": 28080, "media": 28081, "alg": 28082, "debug": 28083},
        mqtt_port=11886,
        modbus_port=11511,
        grpc_port=15061,
        dds_port=17411,
        mavlink_port=11461,
        enable_dds=False,
        enable_mavlink=False,
    ).start()
    try:
        profile = mock.vehicle_profile()
        assert profile.category == "vehicle"
        assert profile.id == "mock-vehicle-tbox"
        assert any(endpoint.port == 28080 for endpoint in profile.endpoints)
        with urllib.request.urlopen("http://127.0.0.1:28080/api/status", timeout=3) as response:
            payload = json.loads(response.read().decode("utf-8"))
        assert payload["vin"].startswith("EASECMOCKVIN")
        with urllib.request.urlopen("http://127.0.0.1:28080/ota/check", timeout=3) as response:
            ota = json.loads(response.read().decode("utf-8"))
        assert "md5" in ota and ota["url"].startswith("http://")
    finally:
        mock.stop()