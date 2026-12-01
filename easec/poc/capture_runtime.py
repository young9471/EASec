"""Standalone socket-level traffic recorder injected into generated PoC processes.

The generated PoC scripts are plain Python; we inject this module through a
temporary sitecustomize.py + PYTHONPATH. It records TCP/UDP payloads at the
socket API boundary, so it works without Npcap/tcpdump and without root.
"""

from __future__ import annotations

import base64
import json
import os
import socket
import threading
import time

_OUT = os.environ.get("EASEC_CAPTURE_JSONL", "")
_LOCK = threading.Lock()
_INSTALLED = False
_ORIG = {}


def _local(sock):
    try:
        return sock.getsockname()
    except Exception:
        return ("127.0.0.1", 0)


def _peer(sock):
    try:
        return sock.getpeername()
    except Exception:
        return None


def _write(record):
    if not _OUT:
        return
    try:
        line = json.dumps(record, ensure_ascii=False, separators=(",", ":")) + "\n"
        with _LOCK:
            with open(_OUT, "a", encoding="utf-8") as handle:
                handle.write(line)
    except Exception:
        pass


def _record(sock, direction, proto, data, peer=None):
    try:
        payload = bytes(data)
    except Exception:
        return
    if not payload:
        return
    local = _local(sock)
    remote = peer or _peer(sock)
    if not remote:
        return
    try:
        if direction == "out":
            src, sport = local[0], int(local[1])
            dst, dport = remote[0], int(remote[1])
        else:
            src, sport = remote[0], int(remote[1])
            dst, dport = local[0], int(local[1])
    except Exception:
        return
    _write(
        {
            "ts": time.time(),
            "direction": direction,
            "proto": proto,
            "src": str(src),
            "sport": sport,
            "dst": str(dst),
            "dport": dport,
            "payload": base64.b64encode(payload).decode("ascii"),
            "length": len(payload),
        }
    )


def install():
    global _INSTALLED
    if _INSTALLED:
        return
    _INSTALLED = True
    names = ["connect", "connect_ex", "send", "sendall", "sendto", "recv", "recv_into", "recvfrom", "close"]
    for name in names:
        _ORIG[name] = getattr(socket.socket, name)
    orig = _ORIG

    def connect(self, address):
        result = orig["connect"](self, address)
        return result

    def connect_ex(self, address):
        return orig["connect_ex"](self, address)

    def send(self, data, flags=0):
        sent = orig["send"](self, data, flags)
        try:
            _record(self, "out", "tcp", bytes(data)[:sent])
        except Exception:
            pass
        return sent

    def sendall(self, data, flags=0):
        result = orig["sendall"](self, data, flags)
        try:
            _record(self, "out", "tcp", data)
        except Exception:
            pass
        return result

    def sendto(self, data, *args):
        result = orig["sendto"](self, data, *args)
        try:
            peer = args[-1] if args and isinstance(args[-1], tuple) else None
            _record(self, "out", "udp", data, peer=peer)
        except Exception:
            pass
        return result

    def recv(self, bufsize, flags=0):
        data = orig["recv"](self, bufsize, flags)
        try:
            _record(self, "in", "tcp", data)
        except Exception:
            pass
        return data

    def recv_into(self, buffer, nbytes=0, flags=0):
        size = orig["recv_into"](self, buffer, nbytes, flags)
        try:
            _record(self, "in", "tcp", memoryview(buffer)[:size])
        except Exception:
            pass
        return size

    def recvfrom(self, bufsize, flags=0):
        data, address = orig["recvfrom"](self, bufsize, flags)
        try:
            _record(self, "in", "udp", data, peer=address)
        except Exception:
            pass
        return data, address

    def close(self):
        try:
            return orig["close"](self)
        finally:
            pass

    socket.socket.connect = connect
    socket.socket.connect_ex = connect_ex
    socket.socket.send = send
    socket.socket.sendall = sendall
    socket.socket.sendto = sendto
    socket.socket.recv = recv
    socket.socket.recv_into = recv_into
    socket.socket.recvfrom = recvfrom
    socket.socket.close = close