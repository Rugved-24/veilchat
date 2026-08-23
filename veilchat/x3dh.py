"""X3DH - Extended Triple Diffie-Hellman (Signal spec, signal.org/x3dh).

Lets Alice open an encrypted session while Bob is OFFLINE: she fetches his
published prekey bundle from a server and does four DH operations against
it. Each DH covers a different failure mode:

  DH1 = DH(IK_A, SPK_B)   authenticates Bob to Alice (identity-bound prekey)
  DH2 = DH(EK_A, IK_B)    proves the initiator knows Bob's real identity key
  DH3 = DH(EK_A, SPK_B)   forward secrecy via Alice's fresh ephemeral
  DH4 = DH(EK_A, OPK_B)   one-time secrecy; burned on use

SK = HKDF(0xFF*32 || DH1 || DH2 || DH3 || DH4). The leading 0xFF block is
the spec's domain separator: no sequence of raw DH outputs can collide
with it. The initiator's ephemeral + identity public keys travel inside
the first message so Bob can reproduce all four operations offline.
"""

from __future__ import annotations

from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from veilchat.identity import Identity, PreKeyBundle, x25519_from_raw

KDF_INFO = b"veilchat/X3DH/v1"
SPEC_PREFIX = b"\xff" * 32


def _raw_pub(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


@dataclass(frozen=True)
class InitiationPacket:
    """What rides along in Alice's first message (all public values)."""

    ik_a: bytes            # her identity X25519 public - authenticates DH1/DH2
    ek_a: bytes            # her fresh ephemeral public
    used_opk_id: int | None


@dataclass(frozen=True)
class SessionSecret:
    """The shared result of X3DH plus what every AEAD call must bind to."""

    root_key: bytes
    associated_data: bytes      # ik_a || ik_b - tampering with either breaks AEAD
    initiator_packet: InitiationPacket | None = None   # set on Alice's side only


def _derive(dh1: bytes, dh2: bytes, dh3: bytes, dh4: bytes) -> bytes:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF

    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=KDF_INFO).derive(SPEC_PREFIX + dh1 + dh2 + dh3 + dh4)


def initiate(identity: Identity, bundle: PreKeyBundle) -> tuple[
        SessionSecret, InitiationPacket]:
    """Alice side. Refuses tampered bundles BEFORE any secret is derived."""
    bundle.verify()

    ek = X25519PrivateKey.generate()
    dh1 = identity.dh_key.exchange(x25519_from_raw(bundle.spk))
    dh2 = ek.exchange(x25519_from_raw(bundle.ik_dh))
    dh3 = ek.exchange(x25519_from_raw(bundle.spk))

    opk_id: int | None = None
    dh4 = b""
    if bundle.opks:
        opk_id = sorted(bundle.opks)[0]     # any entry works; sorted keeps tests stable
        dh4 = ek.exchange(x25519_from_raw(bundle.opks[opk_id]))

    sk = _derive(dh1, dh2, dh3, dh4)
    packet = InitiationPacket(_raw_pub(identity.dh_key), _raw_pub(ek), opk_id)
    ad = packet.ik_a + bundle.ik_dh
    return SessionSecret(sk, ad, packet), packet


def respond(identity: Identity, packet: InitiationPacket) -> SessionSecret:
    """Bob side. Burns the chosen one-time prekey as part of deriving SK."""
    peer_ik = x25519_from_raw(packet.ik_a)
    peer_ek = x25519_from_raw(packet.ek_a)

    dh1 = identity.spk_key.exchange(peer_ik)
    dh2 = identity.dh_key.exchange(peer_ek)
    dh3 = identity.spk_key.exchange(peer_ek)

    dh4 = b""
    if packet.used_opk_id is not None:
        opk = identity.consume_one_time_prekey(packet.used_opk_id)
        if opk is None:
            raise ValueError(
                f"one-time prekey {packet.used_opk_id} already consumed - "
                f"possible replayed initiation")
        dh4 = opk.exchange(peer_ek)

    sk = _derive(dh1, dh2, dh3, dh4)
    ad = packet.ik_a + _raw_pub(identity.dh_key)
    return SessionSecret(sk, ad)
