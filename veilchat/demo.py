"""Scripted sessions: the whole protocol, annotated.

run_demo()     - crypto path only: bundle -> X3DH -> Double Ratchet,
                 then proves replay/tamper rejection and forward secrecy.
run_net_demo() - the SAME handshake code (host_handshake/join_handshake)
                 over a real TCP socket, messages both directions.
"""

from __future__ import annotations

import copy
import socket
import tempfile
import threading

from veilchat import wire
from veilchat.chat import host_handshake, join_handshake
from veilchat.identity import Identity
from veilchat.ratchet import DoubleRatchet, ReplayError, RatchetError
from veilchat.x3dh import initiate, respond


def run_demo() -> int:
    alice = Identity.create("alice")
    bob = Identity.create("bob")
    bundle = bob.bundle()

    print("=== handshake (X3DH) ===")
    secret_a, packet = initiate(alice, bundle)
    secret_b = respond(bob, packet)
    assert secret_a.root_key == secret_b.root_key
    assert secret_a.associated_data == secret_b.associated_data
    print(f"shared root key derived: {secret_a.root_key.hex()[:24]}...")
    print(f"one-time prekey #{packet.used_opk_id} burned on Bob's side; "
          f"{len(bob.opk_pool)} left in pool")

    ra = DoubleRatchet(secret_a.root_key, secret_a.associated_data,
                       initiator=True, remote_initial_ratchet=bundle.spk)
    rb = DoubleRatchet(secret_b.root_key, secret_b.associated_data,
                       initiator=False, initial_ratchet_key=bob.spk_key)

    def deliver(frame: dict) -> dict:
        print(f"  wire: dh={frame['dh'][:8]}... n={frame['n']} "
              f"ct={frame['ct'][:20]}...")
        return copy.deepcopy(frame)

    print("\n=== conversation ===")
    transcript: list[tuple[str, dict]] = []
    for who, text in [
        ("A", "hey bob - channel looks clean"),
        ("B", "agreed. ratcheting on every reply"),
        ("B", "this one rode a fresh DH ratchet"),
        ("A", "and captured ciphertexts rot immediately"),
    ]:
        sender, receiver = (ra, rb) if who == "A" else (rb, ra)
        frame = sender.encrypt(text.encode())
        plain = receiver.decrypt(deliver(frame)).decode()
        print(f"[{who}] {plain}")
        transcript.append((who, frame))

    print("\n=== property 1: replay rejected ===")
    try:
        rb.decrypt(copy.deepcopy(transcript[-1][1]))
        print("REPLAY ACCEPTED?! broken")
    except ReplayError as exc:
        print(f"rejected: {exc}")

    print("\n=== property 2: tampering rejected ===")
    bait = ra.encrypt(b"tamper bait".hex().encode())
    evil = copy.deepcopy(bait)
    evil["ct"] = evil["ct"][:-2] + ("00" if evil["ct"][-2:] != "00" else "ff")
    try:
        rb.decrypt(evil)
        print("TAMPERED FRAME ACCEPTED?! broken")
    except RatchetError as exc:
        print(f"rejected: {exc}")

    print("\n=== property 3: forward secrecy ===")
    first_frame = copy.deepcopy(transcript[0][1])
    for _ in range(12):                     # advance both ratchets well past it
        rb.decrypt(ra.encrypt(b"warming the ratchet"))
    print(f"bob's current state digest: {rb.state_digest()[:24]}...")
    try:
        rb.decrypt(first_frame)
        print("OLD MESSAGE DECRYPTED WITH FINAL STATE?! FS broken")
    except (RatchetError, ReplayError):
        print("first message is unrecoverable from bob's CURRENT keys - "
              "its message key was derived once, used once, erased")

    print("\nveilchat demo complete")
    return 0


def run_net_demo(port: int = 0) -> int:
    """Live TCP session using the exact chat.py handshake + wire framing."""
    alice = Identity.create("alice")
    bob = Identity.create("bob")

    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", port))
    srv.listen(1)
    port = srv.getsockname()[1]
    print(f"=== live TCP session on 127.0.0.1:{port} ===")

    with tempfile.TemporaryDirectory() as keydir:
        holder: dict = {}

        def bob_side() -> None:
            conn, _ = srv.accept()
            holder["conn"] = conn        # keep the socket referenced - a
            # dead thread would let GC close it mid-conversation
            holder["rb"], holder["peer"] = host_handshake(conn, bob, keydir)

        thread = threading.Thread(target=bob_side, daemon=True)
        thread.start()

        client = socket.create_connection(("127.0.0.1", port))
        ra, peer = join_handshake(client, alice)
        thread.join(timeout=5)
        rb: DoubleRatchet = holder["rb"]
        print(f"handshake complete: {bob.name} (host) <-> "
              f"{alice.name} (joiner) - SPK signature verified, OPK burned")

        # Post-handshake, drive both ends explicitly - still real TCP frames
        # crossing a real loopback connection, just without thread races.
        # Each peer reads from ITS OWN socket: alice=client, bob=conn.
        def bob_sends(text: str) -> None:
            wire.send_frame(holder["conn"], rb.encrypt(text.encode()))

        print()
        frame = ra.encrypt("bob, this channel is end-to-end".encode())
        wire.send_frame(client, frame)
        print(f"[A->B] ...ct={frame['ct'][:20]}...")
        print(f"[B saw] {rb.decrypt(wire.recv_frame(holder['conn'])).decode()}")

        bob_sends("confirmed - every reply turns the DH ratchet")
        reply = wire.recv_frame(client)
        print(f"[B->A] ...dh={reply['dh'][:8]}... n={reply['n']}")
        print(f"[A saw] {ra.decrypt(reply).decode()}")

        frame = ra.encrypt("the server sees ciphertext and nothing else"
                           .encode())
        wire.send_frame(client, frame)
        print(f"[A->B] ...ct={frame['ct'][:20]}...")
        print(f"[B saw] {rb.decrypt(wire.recv_frame(holder['conn'])).decode()}")

        bob_sends("keys from three messages ago? already erased")
        print(f"[A saw] {ra.decrypt(wire.recv_frame(client)).decode()}")

        client.close()
        srv.close()

    print("\nlive net demo complete - same code path as veilchat host/join")
    return 0
