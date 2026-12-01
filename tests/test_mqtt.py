from __future__ import annotations

import socket

from easec.adapters.mqtt import (
    build_connect,
    build_publish,
    build_subscribe,
    decode_publish,
    probe,
)
from easec.mock import MockDevice


def test_connect_packet_shape():
    packet = build_connect("easec-test", username="u", password="p")
    assert packet[0] == 0x10
    assert b"MQTT" in packet
    assert b"easec-test" in packet


def test_subscribe_packet_shape():
    packet = build_subscribe(1, ["#"])
    assert packet[0] == 0x82
    assert b"#" in packet


def test_decode_publish():
    body = b"\x00\x05topic" + b"payload"
    decoded = decode_publish(body)
    assert decoded["topic"] == "topic"
    assert decoded["payload"] == b"payload"


def test_mock_broker_anonymous_subscribe():
    mock = MockDevice(
        http_ports={"main": 23010, "media": 23011, "alg": 23012, "debug": 23013},
        mqtt_port=11885,
        modbus_port=11510,
        grpc_port=15060,
        dds_port=17410,
        mavlink_port=11460,
        enable_dds=False,
        enable_mavlink=False,
    )
    mock.start()
    try:
        result = probe("127.0.0.1", 11885, duration=1.0)
        assert result["connected"] is True
        assert result["anonymous"] is True
        assert len(result["messages"]) >= 2
        topics = {message["topic"] for message in result["messages"]}
        assert "rover/telemetry" in topics
    finally:
        mock.stop()