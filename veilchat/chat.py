"""Console chat over TCP with the Double Ratchet doing all the heavy work.

Handshake choreography (joiner = X3DH initiator):

  1. host  -> joiner : host's prekey bundle (public, signature-checked)
  2. joiner          : verifies bundle, runs initiate(), sends
                       {"type":"open", ik_a, ek_a, opk_id}
  3. both            : build a DoubleRatchet; the responder reuses its
                       signed prekey as the first ratchet key (Signal
                       convention), so Alice's first turn ratchets fresh DH
  4. frames flow     : {"dh","pn","n","ct"} - server-blind ciphertexts

The host burns the chosen one-time prekey and persists the smaller pool,
so restarting and replaying the SAME open packet fails loudly.
"""

from __future__ import annotations

import socket
import threading
from pathlib import Path

from veilchat import wire
from veilchat.identity import Identity, PreKeyBundle
from veilchat.ratchet import DoubleRatchet, RatchetError
from veilchat.x3dh import InitiationPacket, initiate, respond


def _bundle_to_frame(b: PreKeyBundle) -> dict:
    return {
        "type": "bundle",
        "name": b.name,
        "ik_dh": b.ik_dh.hex(),
        "ik_sign": b.ik_sign.hex(),
        "spk": b.spk.hex(),
        "spk_sig": b.spk_sig.hex(),
        "opks": {str(i): k.hex() for i, k in b.opks.items()},
    }


def _frame_to_bundle(frame: dict) -> PreKeyBundle:
    return PreKeyBundle(
        frame["name"],
        bytes.fromhex(frame["ik_dh"]),
        bytes.fromhex(frame["ik_sign"]),
        bytes.fromhex(frame["spk"]),
        bytes.fromhex(frame["spk_sig"]),
        {int(i): bytes.fromhex(k) for i, k in frame["opks"].items()},
    )


def _print(peer: str, text: str) -> None:
    try:
        print(f"\r[{peer}] {text}\n> ", end="", flush=True)
    except (OSError, ValueError):
        pass                       # stdout closing during interpreter shutdown


def _pump(sock: socket.socket, ratchet: DoubleRatchet, peer: str,
          running: threading.Event) -> None:
    while running.is_set():
        try:
            frame = wire.recv_frame(sock)
            if frame.get("type") == "bye":
                break
            text = ratchet.decrypt(frame).decode("utf-8")
            _print(peer, text)
        except (ConnectionError, RatchetError) as exc:
            _print("system", f"connection ended: {exc}")
            break


def _console(sock: socket.socket, ratchet: DoubleRatchet,
             running: threading.Event) -> None:
    print("encrypted session live - type messages, /quit to leave\n> ",
          end="", flush=True)
    # The responder cannot derive a sending chain until the initiator's
    # first frame arrives, so early keystrokes are buffered, not lost.
    pending: list[bytes] = []

    def flush() -> None:
        while pending:
            try:
                wire.send_frame(sock, ratchet.encrypt(pending[0]))
            except RatchetError:
                return                      # still waiting on peer's opener
            except OSError:
                pending.clear()             # connection died mid-burst
                return
            pending.pop(0)

    while running.is_set():
        line = input()
        if line.strip() == "/quit":
            try:
                wire.send_frame(sock, {"type": "bye"})
            except OSError:
                pass                        # peer already gone - that's fine
            break
        if not line.strip():
            continue
        pending.append(line.encode("utf-8"))
        flush()
    running.clear()


def host(port: int, name: str, keydir: str = "keys", settle: float = 0.0) -> None:
    identity = _ensure_identity(keydir, name)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(1)
    print(f"[{name}] listening on 127.0.0.1:{port} - waiting for a peer...")
    conn, addr = srv.accept()
    print(f"peer connected from {addr[0]}:{addr[1]}")
    ratchet, peer_name = host_handshake(conn, identity, keydir)
    _run_chat(conn, ratchet, peer_name, settle=settle)


def host_handshake(conn: socket.socket, identity: Identity,
                   keydir: str) -> tuple[DoubleRatchet, str]:
    """Bundle exchange + X3DH on the responder side. Returns live session."""
    wire.send_frame(conn, _bundle_to_frame(identity.bundle()))
    their_bundle = _frame_to_bundle(wire.recv_frame(conn))
    their_bundle.verify()

    open_frame = wire.recv_frame(conn)
    packet = InitiationPacket(bytes.fromhex(open_frame["ik_a"]),
                              bytes.fromhex(open_frame["ek_a"]),
                              open_frame.get("opk_id"))
    secret = respond(identity, packet)
    identity.save(keydir)     # persist the burned one-time prekey

    ratchet = DoubleRatchet(secret.root_key, secret.associated_data,
                            initiator=False,
                            initial_ratchet_key=identity.spk_key)
    return ratchet, their_bundle.name


def join(address: str, port: int, name: str, keydir: str = "keys",
         settle: float = 0.0) -> None:
    identity = _ensure_identity(keydir, name)
    sock = socket.create_connection((address, port))
    print(f"connected to {address}:{port}")
    ratchet, peer_name = join_handshake(sock, identity)
    _run_chat(sock, ratchet, peer_name, settle=settle)


def join_handshake(sock: socket.socket,
                   identity: Identity) -> tuple[DoubleRatchet, str]:
    """Fetch bundle, verify it, fire the X3DH initiation packet."""
    their_bundle = _frame_to_bundle(wire.recv_frame(sock))
    their_bundle.verify()
    wire.send_frame(sock, _bundle_to_frame(identity.bundle()))

    secret, packet = initiate(identity, their_bundle)
    wire.send_frame(sock, {
        "type": "open",
        "ik_a": packet.ik_a.hex(),
        "ek_a": packet.ek_a.hex(),
        "opk_id": packet.used_opk_id,
    })
    ratchet = DoubleRatchet(secret.root_key, secret.associated_data,
                            initiator=True,
                            remote_initial_ratchet=their_bundle.spk)
    return ratchet, their_bundle.name


def _run_chat(sock: socket.socket, ratchet: DoubleRatchet, peer: str,
               settle: float = 0.0) -> None:
    running = threading.Event()
    running.set()
    reader = threading.Thread(target=_pump, args=(sock, ratchet, peer, running))
    reader.start()
    try:
        if settle:
            import time
            time.sleep(settle)     # scripted demos: let the peer speak first
        _console(sock, ratchet, running)
    finally:
        running.clear()
        sock.close()
        reader.join(timeout=2)


def _ensure_identity(keydir: str, name: str) -> Identity:
    path = Path(keydir) / f"{name}.json"
    if path.exists():
        return Identity.load(keydir, name)
    identity = Identity.create(name)
    identity.save(keydir)
    return identity
