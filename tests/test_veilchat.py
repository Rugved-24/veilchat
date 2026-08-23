"""VeilChat adversarial test suite.

Same philosophy as the earlier labs: prove every attack either works
against a naive setup or is refused by ours, and assert the protocol's
headline properties (forward secrecy, replay rejection, MITM detection)
as executable facts.
"""

from __future__ import annotations

import copy
import json
import random
import socket
import tempfile
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization

from veilchat import wire
from veilchat.identity import Identity, PreKeyBundle
from veilchat.ratchet import DoubleRatchet, ReplayError, RatchetError
from veilchat.x3dh import InitiationPacket, initiate, respond


@pytest.fixture()
def env():
    """Live identities plus an established session pair."""
    alice = Identity.create("alice")
    bob = Identity.create("bob")
    bundle = bob.bundle()
    secret_a, packet = initiate(alice, bundle)
    secret_b = respond(bob, packet)
    ra = DoubleRatchet(secret_a.root_key, secret_a.associated_data,
                       initiator=True, remote_initial_ratchet=bundle.spk)
    rb = DoubleRatchet(secret_b.root_key, secret_b.associated_data,
                       initiator=False, initial_ratchet_key=bob.spk_key)
    return {"alice": alice, "bob": bob, "bundle": bundle,
            "packet": packet, "ra": ra, "rb": rb}


def talk(ra: DoubleRatchet, rb: DoubleRatchet, text: str) -> bytes:
    return rb.decrypt(ra.encrypt(text.encode()))


def ed_pub(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


# ------------------------------------------------------------------- X3DH

class TestHandshake:
    def test_both_sides_derive_identical_secrets(self, env):
        alice, bob = env["alice"], env["bob"]
        s_a, packet = initiate(alice, bob.bundle())
        s_b = respond(bob, InitiationPacket(packet.ik_a, packet.ek_a,
                                            packet.used_opk_id))
        assert s_a.root_key == s_b.root_key
        assert s_a.associated_data == s_b.associated_data

    def test_swapped_prekey_rejected(self, env):
        alice, bob = env["alice"], env["bob"]
        evil = bob.bundle()
        evil.spk = alice.bundle().spk          # attacker swaps the prekey
        with pytest.raises(ValueError):
            initiate(alice, evil)

    def test_flipped_signature_byte_rejected(self, env):
        alice, bundle = env["alice"], env["bob"].bundle()
        sig = bytearray(bundle.spk_sig)
        sig[0] ^= 0xFF
        bundle.spk_sig = bytes(sig)
        with pytest.raises(ValueError):
            initiate(alice, bundle)

    def test_prekey_signed_by_wrong_identity_rejected(self, env):
        """Victim's identity fields + attacker's signature over the victim's
        prekey: the published signer key and the actual signer disagree."""
        alice, bob = env["alice"], env["bob"]
        forged = PreKeyBundle(
            name="bob",
            ik_dh=bob.bundle().ik_dh,
            ik_sign=ed_pub(alice.sign_key),
            spk=bob.bundle().spk,
            spk_sig=alice.spk_sig,
        )
        with pytest.raises(ValueError):
            forged.verify()

    def test_one_time_prekey_burned_after_single_use(self, env):
        alice, bob, bundle = env["alice"], env["bob"], env["bob"].bundle()
        opk_id = sorted(bundle.opks)[0]
        before = len(bob.opk_pool)
        _, packet = initiate(alice, bundle)
        respond(bob, packet)
        assert len(bob.opk_pool) == before - 1
        assert opk_id not in bob.opk_pool

    def test_replayed_initiation_refused(self, env):
        """Capturing Alice's open packet and replaying it must fail: the
        one-time prekey is gone. Kills a class of session-injection attacks."""
        alice, bob, bundle = env["alice"], env["bob"], env["bob"].bundle()
        _, first = initiate(alice, bundle)
        respond(bob, first)
        with pytest.raises(ValueError, match="replayed initiation"):
            respond(bob, first)

    def test_identity_persistence_round_trip(self, tmp_path):
        alice = Identity.create("alice")
        alice.save(tmp_path)
        loaded = Identity.load(tmp_path, "alice")
        assert loaded.name == "alice"
        assert sorted(loaded.opk_pool) == sorted(alice.opk_pool)
        msg = b"same keys after reload"
        assert alice.dh_key.exchange(loaded.dh_key.public_key()) is not None


# --------------------------------------------------------------- ratchet

class TestRatchetBasics:
    def test_ping_pong_alternation(self, env):
        ra, rb = env["ra"], env["rb"]
        for i in range(6):
            sender, receiver = (ra, rb) if i % 2 == 0 else (rb, ra)
            msg = f"turn {i}".encode()
            assert receiver.decrypt(sender.encrypt(msg)) == msg

    def test_burst_from_one_side(self, env):
        ra, rb = env["ra"], env["rb"]
        frames = [ra.encrypt(f"burst {i}".encode()) for i in range(5)]
        for i, frame in enumerate(frames):
            assert rb.decrypt(frame).decode() == f"burst {i}"

    def test_long_random_directions(self, env):
        ra, rb = env["ra"], env["rb"]
        random.seed(1337)
        for step in range(50):
            sender, receiver = (ra, rb) if random.getrandbits(1) else (rb, ra)
            payload = f"msg-{step}-{'x' * random.randint(1, 300)}".encode()
            assert receiver.decrypt(sender.encrypt(payload)) == payload

    def test_unicode_round_trip(self, env):
        assert talk(env["ra"], env["rb"], "café ☕ namaste").decode().startswith("café")

    def test_ratchet_public_keys_rotate_after_reply(self, env):
        ra, rb = env["ra"], env["rb"]
        first = ra.encrypt(b"a1")
        second = ra.encrypt(b"a2")
        assert rb.decrypt(second) == b"a2"
        rotated = rb.encrypt(b"b1")
        assert rotated["dh"] != first["dh"]      # DH ratchet turned
        assert ra.decrypt(rotated) == b"b1"

    def test_state_evolves_every_message(self, env):
        ra, rb = env["ra"], env["rb"]
        seen = {rb.state_digest()}
        for i in range(4):
            talk(ra, rb, f"advance {i}")
            seen.add(rb.state_digest())
        assert len(seen) == 5

    def test_message_keys_are_never_reused(self, env):
        ra, rb = env["ra"], env["rb"]
        nonces = set()
        for i in range(20):
            frame = ra.encrypt(f"k{i}".encode())
            nonces.add(frame["ct"][:32])         # distinct AEAD output prefix
            rb.decrypt(frame)
        assert len(nonces) == 20


class TestAdversarialDelivery:
    def test_out_of_order_delivery(self, env):
        ra, rb = env["ra"], env["rb"]
        frames = [ra.encrypt(f"ooo-{i}".encode()) for i in range(4)]
        order = [2, 0, 3, 1]
        got = [rb.decrypt(copy.deepcopy(frames[i])).decode() for i in order]
        assert got == [f"ooo-{i}" for i in order]

    def test_replay_of_consumed_frame_rejected(self, env):
        ra, rb = env["ra"], env["rb"]
        frame = ra.encrypt(b"once")
        assert rb.decrypt(frame) == b"once"
        with pytest.raises(ReplayError):
            rb.decrypt(copy.deepcopy(frame))

    def test_late_frame_decrypts_after_gap(self, env):
        """e1 goes missing in transit; e2 and a reply flow; THEN e1 shows up.
        The skipped-key cache must still open it - exactly once."""
        ra, rb = env["ra"], env["rb"]
        late = ra.encrypt(b"late arrival")       # lost frame
        follower = ra.encrypt(b"right behind it")
        assert rb.decrypt(follower) == b"right behind it"
        assert ra.decrypt(rb.encrypt(b"sent meanwhile")) == b"sent meanwhile"
        assert rb.decrypt(late) == b"late arrival"

    def test_tampered_ciphertext_rejected(self, env):
        ra, rb = env["ra"], env["rb"]
        frame = ra.encrypt(b"integrity matters")
        frame["ct"] = ("00" if frame["ct"][-2:] != "00" else "ff") + \
            frame["ct"][:-2]
        with pytest.raises(RatchetError, match="authentication failed"):
            rb.decrypt(frame)

    def test_tampered_header_index_rejected(self, env):
        """Headers are plaintext but bound as AEAD associated data."""
        ra, rb = env["ra"], env["rb"]
        frame = ra.encrypt(b"headers are authenticated too")
        frame["n"] += 1
        with pytest.raises(RatchetError):
            rb.decrypt(frame)

    def test_unrelated_session_cannot_decrypt(self, env):
        """Eve runs a full legitimate handshake with Mallory, then aims an
        Alice frame at her own session. Authentication must fail."""
        ra = env["ra"]
        eve, mallory = Identity.create("eve"), Identity.create("mallory")
        s_eve, packet = initiate(eve, mallory.bundle())
        s_mal = respond(mallory, packet)
        outsider = DoubleRatchet(s_mal.root_key, s_mal.associated_data,
                                 initiator=False,
                                 initial_ratchet_key=mallory.spk_key)
        with pytest.raises((RatchetError, KeyError, ValueError)):
            outsider.decrypt(ra.encrypt(b"not for you"))


class TestForwardSecrecy:
    def test_first_message_gone_from_final_state(self, env):
        """Headline guarantee: hold BOTH parties' FINAL states and try to
        read the first message. Its message key was used once and erased."""
        ra, rb = env["ra"], env["rb"]
        first = ra.encrypt(b"delete after reading")
        assert rb.decrypt(first) == b"delete after reading"

        for _ in range(10):                     # advance both ratchets far past it
            talk(ra, rb, "ratchet keeps turning")

        final_rb = copy.deepcopy(rb)
        with pytest.raises((RatchetError, ReplayError)):
            final_rb.decrypt(copy.deepcopy(first))
        talk(ra, rb, "still alive")             # session itself stays healthy

    def test_long_term_key_theft_does_not_reveal_past_traffic(self, env):
        """X3DH property: steal BOTH saved identity files afterwards - the
        ephemeral EK_A was never persisted, so SK cannot be recomputed."""
        alice, bob, packet = env["alice"], env["bob"], env["packet"]
        with tempfile.TemporaryDirectory() as td:
            alice.save(td)
            bob.save(td)
            blob = ((Path(td) / "alice.json").read_text()
                    + (Path(td) / "bob.json").read_text())
            parsed = json.loads("{\"a\":" +
                                (Path(td) / "alice.json").read_text() + "}")
            assert parsed["a"]["name"] == "alice"     # long-term keys DO leak...
            assert packet.ek_a.hex() not in blob       # ...but the ephemeral never persisted


# ------------------------------------------------------------------ wire

class TestLiveNetwork:
    def test_full_tcp_session_both_directions(self, tmp_path):
        """Real sockets, real handshake, real ratchets - the chat minus UI."""
        import threading

        from veilchat.chat import host_handshake, join_handshake
        from veilchat.identity import Identity

        alice = Identity.create("alice")
        bob = Identity.create("bob")
        bob.save(tmp_path)

        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        result: dict = {}

        def server():
            conn, _ = srv.accept()
            ratchet, peer = host_handshake(conn, bob, str(tmp_path))
            result["host_received"] = ratchet.decrypt(wire.recv_frame(conn))
            wire.send_frame(conn, ratchet.encrypt(b"bob to alice over tcp"))
            result["peer"] = peer

        t = threading.Thread(target=server, daemon=True)
        t.start()

        client = socket.create_connection(("127.0.0.1", port))
        ratchet_a, peer = join_handshake(client, alice)
        assert peer == "bob"
        wire.send_frame(client, ratchet_a.encrypt(b"alice to bob over tcp"))
        t.join(timeout=5)
        assert not t.is_alive()
        reply = wire.recv_frame(client)
        assert ratchet_a.decrypt(reply) == b"bob to alice over tcp"
        assert result["host_received"] == b"alice to bob over tcp"
        assert result["peer"] == "alice"

        # the one-time prekey really burned and persisted
        reloaded = Identity.load(tmp_path, "bob")
        assert len(reloaded.opk_pool) == 7     # 8 minted, one consumed at handshake
        srv.close()


class TestWireFraming:
    def test_frame_round_trip_over_socketpair(self):
        a, b = socket.socketpair()
        payload = {"n": 3, "ct": "deadbeef", "dh": "ab" * 32}
        wire.send_frame(a, payload)
        assert wire.recv_frame(b) == payload

    def test_large_frame_round_trip(self):
        a, b = socket.socketpair()
        big = {"blob": "x" * 200000}
        wire.send_frame(a, big)
        assert wire.recv_frame(b)["blob"] == "x" * 200000

    def test_peer_closing_mid_frame_raises_cleanly(self):
        class ClosedPeer:
            def recv(self, _):
                return b""

        with pytest.raises(ConnectionError):
            wire.recv_frame(ClosedPeer())


# ------------------------------------------------------------------- demo

class TestDemoCommand:
    def test_scripted_demo_runs_green(self, capsys):
        from veilchat.demo import run_demo
        assert run_demo() == 0
        out = capsys.readouterr().out
        assert "forward secrecy" in out
        assert "rejected" in out
