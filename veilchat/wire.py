"""Length-prefixed JSON framing over TCP - boring on purpose.

All cryptography lives in ratchet/x3dh/identity; the wire only moves
dicts. 4-byte big-endian length, then UTF-8 JSON.
"""

from __future__ import annotations

import json
import socket


def send_frame(sock: socket.socket, obj: dict) -> None:
    data = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    sock.sendall(len(data).to_bytes(4, "big"))
    sock.sendall(data)


def recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = b""
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("peer closed mid-frame")
        buf += chunk
    return buf


def recv_frame(sock: socket.socket) -> dict:
    length = int.from_bytes(recv_exact(sock, 4), "big")
    return json.loads(recv_exact(sock, length).decode("utf-8"))
