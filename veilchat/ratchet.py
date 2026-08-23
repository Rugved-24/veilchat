"""The Double Ratchet (Signal spec, signal.org/docs/specifications/doubleratchet).

Three KDF chains run per session:

  root chain     RK  --KDF_RK(rk, dh_out)-->  RK', CK'   (DH ratchet)
  send chain     CKs --KDF_CK(ck)-->          mk, CKs'   (symmetric ratchet)
  recv chain     CKr --KDF_CK(ck)-->          mk, CKr'

Forward secrecy: every message key is HMAC-derived from its chain key and
the chain key is replaced in the same step, so used keys are unrecoverable
from current state. Break-in recovery: each reply advertises a FRESH DH
ratchet public; the DH output is folded into the root chain, so an attacker
holding stolen state loses the thread at the next ratchet turn.

Headers are plaintext but AEAD-bound as associated data together with the
X3DH identity binding - flipping n, pn or dh breaks decryption.

Skipped message keys (bounded cache) allow out-of-order delivery; a frame
whose index was already consumed and discarded is REPLAY and is rejected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAX_SKIP = 128
MAX_SKIPPED = 256
CHAIN_RATCHET_INFO = b"veilchat/ratchet/root/v1"


class RatchetError(Exception):
    pass


class ReplayError(RatchetError):
    pass


@dataclass(frozen=True)
class Header:
    dh: bytes        # sender's current ratchet public key
    pn: int          # how many messages the PREVIOUS send chain had
    n: int           # index of this message in the current send chain

    def to_bytes(self) -> bytes:
        return canonical({"dh": self.dh.hex(), "n": self.n, "pn": self.pn})

    @classmethod
    def from_dict(cls, raw: dict) -> "Header":
        return cls(bytes.fromhex(raw["dh"]), int(raw["pn"]), int(raw["n"]))


def canonical(obj: dict) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def _kdf_rk(rk: bytes, dh_out: bytes) -> tuple[bytes, bytes]:
    okm = hmac.new(rk, dh_out + CHAIN_RATCHET_INFO, hashlib.sha512).digest()
    return okm[:32], okm[32:64]


def _kdf_ck(ck: bytes) -> tuple[bytes, bytes]:
    mk = hmac.new(ck, b"\x01", hashlib.sha256).digest()
    nxt = hmac.new(ck, b"\x02", hashlib.sha256).digest()
    return mk, nxt


def _nonce_for(mk: bytes) -> bytes:
    return hmac.new(mk, b"nonce", hashlib.sha256).digest()[:12]


class DoubleRatchet:
    """One direction-agnostic session. Feed frames in any order."""

    def __init__(self, root_key: bytes, associated_data: bytes,
                 initiator: bool, remote_initial_ratchet: bytes | None = None,
                 initial_ratchet_key: X25519PrivateKey | None = None):
        self.ad = associated_data
        self.dh_self = initial_ratchet_key or X25519PrivateKey.generate()
        self.dh_remote: bytes | None = remote_initial_ratchet
        self.ck_send: bytes | None = None
        self.ck_recv: bytes | None = None
        self.n_send = 0
        self.n_recv = 0
        self.pn_prev_send = 0
        self.skipped: dict[tuple[bytes, int], bytes] = {}
        self.root_key = root_key

        if initiator and remote_initial_ratchet is not None:
            # Signal convention: Bob's signed prekey doubles as his first
            # ratchet key, so Alice's first turn already mixes fresh DH in.
            self.ck_send = self._dh_step(remote_initial_ratchet)

    # ------------------------------------------------------------- sending

    def encrypt(self, plaintext: bytes) -> dict:
        if self.ck_send is None:
            raise RatchetError("cannot encrypt before the peer's ratchet "
                               "key is known")
        mk, self.ck_send = _kdf_ck(self.ck_send)
        header = Header(
            dh=self._pub(self.dh_self), pn=self.pn_prev_send, n=self.n_send)
        self.n_send += 1
        nonce = _nonce_for(mk)
        ct = AESGCM(mk).encrypt(nonce, plaintext,
                                self.ad + header.to_bytes())
        return {"v": 1, "dh": header.dh.hex(), "pn": header.pn,
                "n": header.n, "ct": ct.hex()}

    def decrypt(self, frame: dict) -> bytes:
        header = Header(bytes.fromhex(frame["dh"]), int(frame["pn"]),
                        int(frame["n"]))
        ct = bytes.fromhex(frame["ct"])

        skipped_mk = self.skipped.pop((header.dh, header.n), None)
        if skipped_mk is not None:
            return self._open(skipped_mk, header, ct)

        if header.dh != self.dh_remote:
            self._skip_to(self.dh_remote or b"", self.ck_recv or b"",
                          header.pn)      # finish the OLD receiving chain
            self._dh_ratchet(header)

        if self.ck_recv is None:
            raise RatchetError("no receiving chain established")
        while self.n_recv < header.n:
            if len(self.skipped) >= MAX_SKIPPED:
                raise RatchetError("too many skipped messages")
            mk, self.ck_recv = _kdf_ck(self.ck_recv)
            self.skipped[(header.dh, self.n_recv)] = mk
            self.n_recv += 1
        if header.n < self.n_recv:
            raise ReplayError(
                f"frame {header.n} already consumed (chain at {self.n_recv})")

        mk, self.ck_recv = _kdf_ck(self.ck_recv)
        self.n_recv += 1
        return self._open(mk, header, ct)

    # ---------------------------------------------------------- internals

    def _open(self, mk: bytes, header: Header, ct: bytes) -> bytes:
        try:
            return AESGCM(mk).decrypt(_nonce_for(mk), ct,
                                      self.ad + header.to_bytes())
        except InvalidTag as exc:
            raise RatchetError(
                "authentication failed - wrong key, tampered ciphertext "
                "or tampered header") from exc

    def _dh_step(self, remote_pub: bytes) -> bytes:
        """Turn the DH ratchet: fold new DH output through the root chain."""
        dh_out = self.dh_self.exchange(X25519PublicKey.from_public_bytes(
            remote_pub))
        self.root_key, ck = _kdf_rk(self.root_key, dh_out)
        return ck

    def _dh_ratchet(self, header: Header) -> None:
        # Spec 2.3: update the root chain TWICE - once with the OLD self key
        # against the new remote key (yields the receiving chain), then
        # generate a fresh self key and fold again (the sending chain).
        self.pn_prev_send, self.n_send = self.n_send, 0
        self.dh_remote = header.dh
        self.ck_recv = self._dh_step(header.dh)
        self.dh_self = X25519PrivateKey.generate()
        self.ck_send = self._dh_step(header.dh)
        self.n_recv = 0

    def _skip_to(self, remote_pub: bytes, chain_key: bytes, until_pn: int) -> None:
        if until_pn > MAX_SKIP:
            raise RatchetError(f"skip of {until_pn} messages exceeds policy")
        ck = chain_key
        for i in range(until_pn):
            if len(self.skipped) >= MAX_SKIPPED:
                raise RatchetError("too many skipped messages")
            mk, ck = _kdf_ck(ck)
            self.skipped[(remote_pub, i)] = mk

    @staticmethod
    def _pub(key: X25519PrivateKey) -> bytes:
        return key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)

    # ------------------------------------------------------------ introspection
    # Exposed ONLY so tests can prove properties like forward secrecy.

    def state_digest(self) -> str:
        blob = json.dumps({
            "rk": self.root_key.hex(),
            "cks": self.ck_send.hex() if self.ck_send else "",
            "ckr": self.ck_recv.hex() if self.ck_recv else "",
            "ns": self.n_send, "nr": self.n_recv,
            "skipped": sorted(h.hex() + ":" + str(n)
                              for (h, n) in self.skipped),
        }, sort_keys=True)
        return hashlib.sha256(blob.encode()).hexdigest()
