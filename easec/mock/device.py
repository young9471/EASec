"""A deliberately vulnerable lab mock for EASec end-to-end verification.

The mock emulates a robot dog control stack:

* HTTP 22000/22001/22002/65500  (control API, media/logs, algorithms, debug log)
* MQTT 1883                    (anonymous broker with retained telemetry)
* Modbus/TCP 1502              (read-only identification + registers)
* HTTP/2 gRPC 50051            (health service)
* RTPS/DDS 7400 (UDP)          (fake discovery packets)
* MAVLink 14550 (UDP)          (heartbeat)

It never executes injected shell commands, never moves anything and never
flashes firmware. The "vulnerabilities" are simulated oracles used to verify the
assessment chain without touching real hardware.
"""

from __future__ import annotations

import json
import socket
import socketserver
import struct
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional

from ..config import utc_now_iso
from ..models import DeviceProfile, DdsInfo, Endpoint, MqttInfo


class MockState:
    def __init__(self) -> None:
        self.sn = "EASEC-MOCK-SN-0001"
        self.uid = "easec-mock-uid-0001"
        self.version = "1.0.0-mock"
        self.battery = 87
        self.mode = "standing"
        self.lock = threading.Lock()

    def snapshot(self) -> Dict[str, Any]:
        return {
            "sn": self.sn,
            "uid": self.uid,
            "version": self.version,
            "battery": self.battery,
            "mode": self.mode,
        }


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False).encode("utf-8")


def _make_http_handler(role: str, state: MockState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "EASecMock/0.1"
        sys_version = ""

        def log_message(self, fmt: str, *args: Any) -> None:  # silence
            return

        def _send(self, code: int, body: bytes, content_type: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)

        def _json(self, code: int, value: Any) -> None:
            self._send(code, _json_bytes(value))

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self.send_header("Allow", "GET, POST, OPTIONS")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            if role == "main":
                if path == "/":
                    html = (
                        "<html><head><title>ROVER Mock Console</title></head>"
                        "<body><h1>ROVER Mock Console</h1>"
                        f"<p>SN {state.sn} | mode {state.mode} | battery {state.battery}%</p>"
                        "<p>EASec lab emulator - no real actuators.</p></body></html>"
                    )
                    self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                elif path == "/info":
                    self._json(200, {"sn": state.sn, "version": state.version, "model": "EASec MockRover"})
                elif path == "/uid":
                    self._json(200, {"uid": state.uid, "sn": state.sn})
                elif path == "/state":
                    self._json(200, {"state": {"battery": state.battery, "mode": state.mode, "estop": False}})
                elif path == "/actions":
                    self._json(
                        200,
                        {
                            "actions": [
                                {"id": "stand_up", "name": "站立"},
                                {"id": "sit_down", "name": "坐下"},
                                {"id": "stop", "name": "停止"},
                            ],
                            "auth_required": False,
                        },
                    )
                elif path == "/ota/check":
                    self._json(
                        200,
                        {
                            "version": "1.0.1-mock",
                            "md5": "d41d8cd98f00b204e9800998ecf8427e",
                            "size": 1024,
                            "url": f"http://{self.server.server_address[0] if isinstance(self.server.server_address, tuple) else '127.0.0.1'}:{getattr(self.server, 'media_port', 22001)}/firmware/mock.bin",
                        },
                    )
                elif path == "/api/status":
                    self._json(200, {"vin": "EASECMOCKVIN0000001", "speed": 0, "doors": "locked", "battery": 78, "ignition": "off"})
                elif path == "/api/vehicle/status":
                    self._json(200, {"vin": "EASECMOCKVIN0000001", "speed": 0, "doors": "locked", "battery": 78, "ignition": "off"})
                elif path == "/properties/snCode":
                    self._json(200, {"snCode": state.sn})
                elif path == "/settings/uid":
                    self._json(200, {"time": utc_now_iso(), "uid": state.uid})
                elif path == "/settings/version":
                    self._json(200, {"controller": "1.0.0-mock", "system": "v1.0.0-mock", "algs": "1.0.0-mock"})
                elif path == "/connection/state":
                    self._json(200, {"value": "idle", "currentClient": 0, "clientName": "", "connectionType": ""})
                elif path == "/settings/movement/actions":
                    self._json(200, [
                        {"name": "STAND_DOWN", "id": 2, "type": 0},
                        {"name": "BALANCE_STAND", "id": 4, "type": 0},
                        {"name": "WALK", "id": 20, "type": 0},
                        {"name": "DANCE0", "id": 40, "type": 0},
                    ])
                elif path == "/settings/ota/updateProgress":
                    self._json(200, {"status": True, "progress": 0, "log": "", "failed": False, "updating": False})
                elif path == "/settings/systemTime":
                    self._json(200, {"systemTime": "2026-11-30 15:00:00", "timeZone": "Etc/GMT-8"})
                elif path == "/logs":
                    self._send(200, b"[log] mock control log\n", "text/plain")
                else:
                    self._json(404, {"error": "not found", "path": path})
            elif role == "media":
                if path == "/download/logs/all":
                    body = (
                        "[log] 2026-11-30T10:00:00Z boot ok\n"
                        "[log] 2026-11-30T10:00:05Z wifi connected ssid=MockNet\n"
                        "[log] 2026-11-30T10:00:10Z cloud link established\n"
                        "[log] 2026-11-30T10:00:15Z motor controller ready\n"
                    ).encode("utf-8")
                    self._send(200, body, "text/plain; charset=utf-8")
                elif path == "/firmware/mock.bin":
                    self._send(200, b"EASEC-MOCK-FIRMWARE-NO-SIGNATURE" * 32, "application/octet-stream")
                else:
                    self._json(404, {"error": "not found"})
            elif role == "alg":
                if path == "/algs":
                    self._json(200, {"algorithms": ["slam", "obstacle_avoidance", "gesture_follow"]})
                else:
                    self._json(404, {"error": "not found"})
            elif role == "go2rtc":
                if path == "/api/streams":
                    self._json(200, {
                        "camera1": {"producers": [{"format_name": "rtsp", "medias": ["video, recvonly, H264"]}]},
                        "camera2": {"producers": [{"format_name": "rtsp", "medias": ["video, recvonly, H264"]}]},
                    })
                elif path == "/":
                    self._send(200, b"go2rtc mock", "text/plain")
                else:
                    self._json(404, {"error": "not found"})
            elif role == "debug":
                if path == "/logs":
                    body = (
                        "[debug] mock debug stream\n"
                        "[debug] cloud_token=mock-cloud-token-0123456789\n"
                        "[debug] wifi_password=MockPass123\n"
                        "[debug] sn=EASEC-MOCK-SN-0001 uid=easec-mock-uid-0001\n"
                    ).encode("utf-8")
                    self._send(200, body, "text/plain; charset=utf-8")
                else:
                    self._json(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.split("?", 1)[0]
            length = int(self.headers.get("Content-Length", "0") or 0)
            raw = self.rfile.read(min(length, 65536)) if length else b""
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except (json.JSONDecodeError, UnicodeDecodeError):
                body = {}

            if role == "main" and path == "/action":
                action_id = str(body.get("action_id", ""))
                known = {"stand_up", "sit_down", "stop"}
                if action_id in known:
                    self._json(200, {"ok": True, "simulated": True, "action": action_id})
                else:
                    self._json(200, {"ok": False, "error": f"unknown action: {action_id}"})
            elif role == "main" and path == "/settings/systemTime":
                timezone = str(body.get("timeZone", ""))
                if any(marker in timezone for marker in (";", "sleep", "$(", "`")):
                    # Simulated command injection: delay only, no shell execution.
                    time.sleep(2.2)
                    self._json(200, {"ok": True, "simulated_injection": True, "timeZone": timezone})
                else:
                    self._json(200, {"ok": True, "timeZone": timezone})
            elif role == "main" and path == "/emergency_stop":
                self._json(200, {"ok": True, "simulated": True, "note": "mock only, no actuator"})
            else:
                self._json(404, {"error": "not found", "path": path})

    return Handler


class _ThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


# ---------------------------------------------------------------------------
# MQTT broker
# ---------------------------------------------------------------------------

RETAINED_MESSAGES: Dict[str, bytes] = {
    "rover/telemetry": json.dumps(
        {
            "sn": "EASEC-MOCK-SN-0001",
            "battery": 87,
            "mode": "standing",
            "gps": [31.2304, 121.4737],
            "cloud_token": "mock-telemetry-token-0123456789",
        }
    ).encode("utf-8"),
    "rover/status": json.dumps({"online": True, "estop": False, "firmware": "1.0.0-mock"}).encode("utf-8"),
    "rover/cmd": json.dumps({"cmd": "stand_up"}).encode("utf-8"),
}


def _mqtt_len(length: int) -> bytes:
    out = bytearray()
    while True:
        digit = length % 128
        length //= 128
        if length:
            digit |= 0x80
        out.append(digit)
        if not length:
            return bytes(out)


def _read_mqtt_packet(sock: socket.socket) -> Optional[tuple[int, bytes]]:
    header = sock.recv(1)
    if not header:
        return None
    remaining = 0
    multiplier = 1
    while True:
        digit_raw = sock.recv(1)
        if not digit_raw:
            return None
        digit = digit_raw[0]
        remaining += (digit & 0x7F) * multiplier
        if not digit & 0x80:
            break
        multiplier *= 128
        if multiplier > 128**3:
            return None
    payload = b""
    while len(payload) < remaining:
        chunk = sock.recv(remaining - len(payload))
        if not chunk:
            return None
        payload += chunk
    return header[0], payload


def _topic_matches(topic_filter: str, topic: str) -> bool:
    if topic_filter == "#":
        return True
    filter_parts = topic_filter.split("/")
    topic_parts = topic.split("/")
    for index, part in enumerate(filter_parts):
        if part == "#":
            return True
        if index >= len(topic_parts):
            return False
        if part == "+":
            continue
        if part != topic_parts[index]:
            return False
    return len(filter_parts) == len(topic_parts)


class _MQTTRequestHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(20)
        try:
            while True:
                packet = _read_mqtt_packet(sock)
                if not packet:
                    break
                packet_type = packet[0] >> 4
                payload = packet[1]
                if packet_type == 1:  # CONNECT
                    sock.sendall(b"\x20\x02\x00\x00")  # CONNACK accepted, no auth
                elif packet_type == 12:  # PINGREQ
                    sock.sendall(b"\xD0\x00")
                elif packet_type == 8:  # SUBSCRIBE
                    if len(payload) < 2:
                        break
                    packet_id = payload[:2]
                    filters: List[str] = []
                    offset = 2
                    while offset + 2 <= len(payload):
                        topic_len = struct.unpack_from("!H", payload, offset)[0]
                        topic = payload[offset + 2 : offset + 2 + topic_len].decode("utf-8", "replace")
                        filters.append(topic)
                        offset += 3 + topic_len
                        if offset > len(payload):
                            break
                    sock.sendall(b"\x90" + _mqtt_len(2 + len(filters)) + packet_id + bytes(len(filters)))
                    for topic, body in RETAINED_MESSAGES.items():
                        if any(_topic_matches(topic_filter, topic) for topic_filter in filters):
                            topic_raw = topic.encode("utf-8")
                            variable = struct.pack("!H", len(topic_raw)) + topic_raw
                            packet_body = variable + body
                            sock.sendall(b"\x31" + _mqtt_len(len(packet_body)) + packet_body)
                elif packet_type == 14:  # DISCONNECT
                    break
        except OSError:
            pass


class _ThreadingTCPServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


# ---------------------------------------------------------------------------
# Modbus/TCP server
# ---------------------------------------------------------------------------

MODBUS_OBJECTS = {
    0x00: "EASec",
    0x01: "MOCK-ROVER-CTRL",
    0x02: "v1.0",
    0x03: "https://example.invalid/easec",
    0x04: "Mock Rover Motor Controller",
    0x05: "MR-1000",
}


class _ModbusHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(20)
        try:
            while True:
                header = b""
                while len(header) < 7:
                    chunk = sock.recv(7 - len(header))
                    if not chunk:
                        return
                    header += chunk
                transaction, protocol, length, unit_id = struct.unpack("!HHHB", header)
                if length < 2 or length > 300:
                    return
                body = b""
                while len(body) < length - 1:
                    chunk = sock.recv(length - 1 - len(body))
                    if not chunk:
                        return
                    body += chunk
                function = body[0]
                if function == 0x2B and len(body) >= 4 and body[1] == 0x0E:
                    objects = b""
                    for obj_id, value in MODBUS_OBJECTS.items():
                        raw = value.encode("utf-8")
                        objects += bytes([obj_id, len(raw)]) + raw
                    pdu = (
                        bytes([0x2B, 0x0E, 0x01, 0x01, 0x00, 0x00, len(MODBUS_OBJECTS)])
                        + objects
                    )
                elif function == 0x03 and len(body) >= 5:
                    start, count = struct.unpack_from("!HH", body, 1)
                    count = min(count, 16)
                    registers = [100 + start + index for index in range(count)]
                    data = b"".join(struct.pack("!H", value) for value in registers)
                    pdu = bytes([0x03, len(data)]) + data
                else:
                    pdu = bytes([function | 0x80, 0x01])
                response = struct.pack("!HHHB", transaction, 0, len(pdu) + 1, unit_id) + pdu
                sock.sendall(response)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# HTTP/2 (gRPC health) server
# ---------------------------------------------------------------------------


def _h2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
    return (
        len(payload).to_bytes(3, "big")
        + bytes([frame_type, flags])
        + (stream_id & 0x7FFFFFFF).to_bytes(4, "big")
        + payload
    )


class _H2Handler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        sock: socket.socket = self.request
        sock.settimeout(20)
        try:
            preface = b""
            while len(preface) < 24:
                chunk = sock.recv(24 - len(preface))
                if not chunk:
                    return
                preface += chunk
            if preface != b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n":
                return
            sock.sendall(_h2_frame(0x04, 0x00, 0))
            headers_block = b"\x88" + b"\x5f" + bytes([len(b"application/grpc")]) + b"application/grpc"
            trailers = b"\x40" + bytes([len(b"grpc-status")]) + b"grpc-status" + b"\x01" + b"0"
            while True:
                header = b""
                while len(header) < 9:
                    chunk = sock.recv(9 - len(header))
                    if not chunk:
                        return
                    header += chunk
                length = int.from_bytes(header[:3], "big")
                frame_type = header[3]
                flags = header[4]
                payload = b""
                while len(payload) < length:
                    chunk = sock.recv(length - len(payload))
                    if not chunk:
                        return
                    payload += chunk
                if frame_type == 0x04 and not flags & 0x01:
                    sock.sendall(_h2_frame(0x04, 0x01, 0))
                elif frame_type == 0x01:
                    sock.sendall(_h2_frame(0x01, 0x04, 1, headers_block))
                elif frame_type == 0x00:
                    sink = b"\x00\x00\x00\x00\x02\x08\x01"
                    sock.sendall(_h2_frame(0x00, 0x00, 1, sink))
                    sock.sendall(_h2_frame(0x01, 0x05, 1, trailers))
                elif frame_type == 0x07:
                    return
        except OSError:
            pass


# ---------------------------------------------------------------------------
# DDS / MAVLink emitters
# ---------------------------------------------------------------------------


def _rtps_packet() -> bytes:
    guid = b"EASECMOCK01"[:12].ljust(12, b"\x00")
    header = b"RTPS" + bytes([2, 3]) + b"\x01\x10" + guid
    strings = [
        b"rt/lower/cmd",
        b"rt/lower/state",
        b"rt/camera/camera2/image_compressed",
        b"rt/voice/state",
        b"rt/leds/cmd",
    ]
    payload = b"\x00\x00\x00\x00" + b"\x00".join(strings) + b"\x00"
    timestamp = bytes([0x09, 0x01]) + struct.pack("<H", 8) + struct.pack("<II", int(time.time()), 0)
    data_sub = bytes([0x15, 0x05]) + struct.pack("<H", len(payload)) + payload
    return header + timestamp + data_sub


def _mavlink_heartbeat(sequence: int) -> bytes:
    payload = struct.pack("<IBBBBB", 0, 10, 4, 0, 4, 3)  # ground rover, PX4, armed? base_mode 0
    return (
        b"\xfd"
        + bytes([len(payload), 0, 0])
        + bytes([sequence & 0xFF, 1, 1])
        + bytes([0, 0, 0])
        + payload
        + b"\x00\x00"
    )


class MockDevice:
    def __init__(
        self,
        host: str = "127.0.0.1",
        *,
        http_ports: Dict[str, int] = None,
        mqtt_port: int = 1883,
        modbus_port: int = 1502,
        grpc_port: int = 50051,
        go2rtc_port: int = 1984,
        dds_port: int = 7400,
        mavlink_port: int = 14550,
        enable_dds: bool = True,
        enable_mavlink: bool = True,
    ):
        self.host = host
        self.http_ports = http_ports or {"main": 22000, "media": 22001, "alg": 22002, "debug": 65500}
        self.mqtt_port = mqtt_port
        self.modbus_port = modbus_port
        self.grpc_port = grpc_port
        self.go2rtc_port = go2rtc_port
        self.dds_port = dds_port
        self.mavlink_port = mavlink_port
        self.enable_dds = enable_dds
        self.enable_mavlink = enable_mavlink
        self.state = MockState()
        self._http_servers: List[_ThreadingHTTPServer] = []
        self._tcp_servers: List[socketserver.ThreadingTCPServer] = []
        self._threads: List[threading.Thread] = []
        self._stop = threading.Event()
        self.running = False

    # ------------------------------------------------------------------ start
    def start(self) -> "MockDevice":
        if self.running:
            return self
        for role, port in self.http_ports.items():
            server = _ThreadingHTTPServer((self.host, port), _make_http_handler(role, self.state))
            server.media_port = self.http_ports.get("media", 22001)
            thread = threading.Thread(target=server.serve_forever, daemon=True, name=f"mock-http-{role}")
            thread.start()
            self._http_servers.append(server)
            self._threads.append(thread)

        go2rtc_server = _ThreadingHTTPServer(
            (self.host, self.go2rtc_port), _make_http_handler("go2rtc", self.state)
        )
        go2rtc_server.media_port = self.http_ports.get("media", 22001)
        go2rtc_thread = threading.Thread(
            target=go2rtc_server.serve_forever, daemon=True, name="mock-go2rtc"
        )
        go2rtc_thread.start()
        self._http_servers.append(go2rtc_server)
        self._threads.append(go2rtc_thread)

        mqtt_server = _ThreadingTCPServer((self.host, self.mqtt_port), _MQTTRequestHandler)
        modbus_server = _ThreadingTCPServer((self.host, self.modbus_port), _ModbusHandler)
        h2_server = _ThreadingTCPServer((self.host, self.grpc_port), _H2Handler)
        for server, name in (
            (mqtt_server, "mock-mqtt"),
            (modbus_server, "mock-modbus"),
            (h2_server, "mock-grpc"),
        ):
            thread = threading.Thread(target=server.serve_forever, daemon=True, name=name)
            thread.start()
            self._tcp_servers.append(server)
            self._threads.append(thread)

        if self.enable_dds:
            self._threads.append(
                threading.Thread(target=self._dds_loop, daemon=True, name="mock-dds")
            )
            self._threads[-1].start()
        if self.enable_mavlink:
            self._threads.append(
                threading.Thread(target=self._mavlink_loop, daemon=True, name="mock-mavlink")
            )
            self._threads[-1].start()
        self.running = True
        return self

    # ------------------------------------------------------------------- stop
    def stop(self) -> None:
        self._stop.set()
        for server in self._http_servers:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
        for server in self._tcp_servers:
            try:
                server.shutdown()
                server.server_close()
            except Exception:
                pass
        for thread in self._threads:
            thread.join(timeout=2)
        self._http_servers.clear()
        self._tcp_servers.clear()
        self._threads.clear()
        self.running = False

    # -------------------------------------------------------------- emitters
    def _dds_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        packet = _rtps_packet()
        while not self._stop.is_set():
            for address in ((self.host, self.dds_port), ("239.255.0.1", self.dds_port)):
                try:
                    sock.sendto(packet, address)
                except OSError:
                    pass
            self._stop.wait(0.5)
        sock.close()

    def _mavlink_loop(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sequence = 0
        while not self._stop.is_set():
            try:
                sock.sendto(_mavlink_heartbeat(sequence), (self.host, self.mavlink_port))
            except OSError:
                pass
            sequence = (sequence + 1) & 0xFF
            self._stop.wait(0.5)
        sock.close()

    # --------------------------------------------------------------- profile
    def vehicle_profile(self) -> DeviceProfile:
        main_port = self.http_ports["main"]
        endpoints = [
            Endpoint(name="车机 HTTP API", protocol="http", host=self.host, port=main_port, source="mock"),
            Endpoint(name="MQTT 遥测", protocol="mqtt", host=self.host, port=self.mqtt_port, source="mock"),
            Endpoint(name="Modbus/TCP", protocol="modbus", host=self.host, port=self.modbus_port, source="mock"),
            Endpoint(name="gRPC 诊断", protocol="grpc", host=self.host, port=self.grpc_port, source="mock"),
        ]
        return DeviceProfile(
            id="mock-vehicle-tbox",
            name="EASec Mock T-Box (lab only)",
            vendor="EASec",
            model="MockTBox",
            category="vehicle",
            hosts=[self.host],
            endpoints=endpoints,
            mqtt=MqttInfo(
                enabled=True,
                host=self.host,
                port=self.mqtt_port,
                topics=list(RETAINED_MESSAGES.keys()),
                note="实验 Mock 车联网 broker，允许匿名订阅",
            ),
            dds=DdsInfo(enabled=self.enable_dds, domain=0, ports=[self.dds_port]),
            notes=[
                "本设备是 EASec 车联网/T-Box Mock，不具备真实车辆控制能力。",
                "用于验证车辆 API、OTA、MQTT、Modbus、CAN 只读检测与 PoC 验证链。",
                f"启动时间: {utc_now_iso()}",
            ],
            source={"mock": True, "created_at": utc_now_iso()},
        )

    def profile(self) -> DeviceProfile:
        endpoints = [
            Endpoint(name="主 HTTP API", protocol="http", host=self.host, port=self.http_ports["main"], source="mock"),
            Endpoint(name="媒体/日志 API", protocol="http", host=self.host, port=self.http_ports["media"], source="mock"),
            Endpoint(name="算法/SLAM API", protocol="http", host=self.host, port=self.http_ports["alg"], source="mock"),
            Endpoint(name="调试日志", protocol="http", host=self.host, port=self.http_ports["debug"], source="mock"),
            Endpoint(name="go2rtc", protocol="http", host=self.host, port=self.go2rtc_port, path="/api/streams", source="mock"),
            Endpoint(name="gRPC 控制", protocol="grpc", host=self.host, port=self.grpc_port, source="mock"),
            Endpoint(name="Modbus/TCP", protocol="modbus", host=self.host, port=self.modbus_port, source="mock"),
        ]
        return DeviceProfile(
            id="mock-robot-dog",
            name="EASec Mock Rover (lab only)",
            vendor="EASec",
            model="MockRover",
            category="robot_dog",
            hosts=[self.host],
            endpoints=endpoints,
            mqtt=MqttInfo(
                enabled=True,
                host=self.host,
                port=self.mqtt_port,
                topics=list(RETAINED_MESSAGES.keys()),
                note="实验 Mock broker，允许匿名订阅",
            ),
            dds=DdsInfo(
                enabled=self.enable_dds,
                domain=0,
                ports=[self.dds_port],
                observed_topics=["rt/lower/cmd", "rt/lower/state", "rt/camera/camera2/image_compressed"],
                note="实验 Mock RTPS 流量",
            ),
            notes=[
                "本设备是 EASec 实验室 Mock，不具备真实运动能力，不会执行 shell 或刷写固件。",
                "用于验证：网络发现、未授权 API、OTA、MQTT、DDS、Modbus、gRPC、MAVLink 与 PoC 验证链。",
                f"启动时间: {utc_now_iso()}",
            ],
            source={"mock": True, "created_at": utc_now_iso()},
        )