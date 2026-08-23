"""Long-term identities and the prekey bundle X3DH hands out.

Three key pairs per party, exactly as Signal's X3DH specification lays out:

  IK   identity key        long-lived. X25519 for DH plus an Ed25519 twin
                           used ONLY to sign the prekey (the spec's XEdDSA
                           role; we keep the keys separate for clarity).
  SPK  signed prekey       medium-lived. Signs prove it belongs to the
                           identity, so fetching it from an untrusted
                           server is safe.
  OPK  one-time prekeys    a pool of prekey DH keys consumed once each;
                           burning one adds early forward secrecy even
                           if the responder never comes online.

Bundles travel over untrusted channels BY DESIGN - the signature is what
makes that safe, which is why bundle tampering is tested adversarially.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)

SPK_SIGNATURE_DOMAIN = b"veilchat/spk/v1"
OPK_POOL_SIZE = 8


def _x_pub(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _ed_pub(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_from_raw(data: bytes) -> X25519PublicKey:
    return X25519PublicKey.from_public_bytes(data)


@dataclass
class PreKeyBundle:
    """What a server would publish for anyone wanting to talk to us."""

    name: str
    ik_dh: bytes            # identity X25519 public
    ik_sign: bytes          # identity Ed25519 public (verifies spk_sig)
    spk: bytes              # signed prekey public
    spk_sig: bytes          # Ed25519 signature over SPK_DOMAIN || spk
    opks: dict[int, bytes] = field(default_factory=dict)

    def verify(self) -> None:
        """Refuse bundles whose prekey was swapped by a man-in-the-middle."""
        try:
            Ed25519PublicKey.from_public_bytes(self.ik_sign).verify(
                self.spk_sig, SPK_SIGNATURE_DOMAIN + self.spk)
        except InvalidSignature as exc:
            raise ValueError(
                "prekey bundle rejected: SPK signature does not match "
                "identity key (MITM or corrupted server record)") from exc


@dataclass
class Identity:
    """Everything a peer holds LONG-TERM. Persisted under keys/<name>/."""

    name: str
    sign_key: Ed25519PrivateKey
    dh_key: X25519PrivateKey
    spk_key: X25519PrivateKey
    spk_sig: bytes
    opk_pool: dict[int, X25519PrivateKey] = field(default_factory=dict)

    @classmethod
    def create(cls, name: str) -> "Identity":
        sign = Ed25519PrivateKey.generate()
        spk = X25519PrivateKey.generate()
        sig = sign.sign(SPK_SIGNATURE_DOMAIN + _x_pub(spk))
        pool: dict[int, X25519PrivateKey] = {}
        while len(pool) < OPK_POOL_SIZE:
            pool[secrets.randbits(32)] = X25519PrivateKey.generate()
        return cls(name, sign, X25519PrivateKey.generate(), spk, sig, pool)

    def bundle(self) -> PreKeyBundle:
        live = {i: _x_pub(k) for i, k in self.opk_pool.items()}
        return PreKeyBundle(self.name, _x_pub(self.dh_key), _ed_pub(self.sign_key),
                            _x_pub(self.spk_key), self.spk_sig, live)

    def consume_one_time_prekey(self, opk_id: int) -> X25519PrivateKey | None:
        """Burn a one-time prekey. Second request for the same id: gone."""
        return self.opk_pool.pop(opk_id, None)

    # ------------------------------------------------------------ storage

    def save(self, keydir: str | Path) -> None:
        d = Path(keydir)
        d.mkdir(parents=True, exist_ok=True)
        raw = {
            "name": self.name,
            "sign_key": _priv_b64(self.sign_key),
            "dh_key": _priv_x_b64(self.dh_key),
            "spk_key": _priv_x_b64(self.spk_key),
            "spk_sig": self.spk_sig.hex(),
            "opks": {str(i): _priv_x_b64(k) for i, k in self.opk_pool.items()},
        }
        (d / f"{self.name}.json").write_text(json.dumps(raw))

    @classmethod
    def load(cls, keydir: str | Path, name: str) -> "Identity":
        path = Path(keydir) / f"{name}.json"
        raw = json.loads(path.read_text())
        opks = {int(i): _priv_x_from_b64(v) for i, v in raw["opks"].items()}
        return cls(raw["name"], _priv_from_b64(raw["sign_key"]),
                   _priv_x_from_b64(raw["dh_key"]),
                   _priv_x_from_b64(raw["spk_key"]),
                   bytes.fromhex(raw["spk_sig"]), opks)


# ------------------------------------------------------------- encodings

def _raw_b64(data: bytes) -> str:
    import base64
    return base64.b64encode(data).decode()


def _b64_raw(text: str) -> bytes:
    import base64
    return base64.b64decode(text)


def _priv_b64(key: Ed25519PrivateKey) -> str:
    return _raw_b64(key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ))


def _priv_from_b64(text: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(_b64_raw(text))


def _priv_x_b64(key: X25519PrivateKey) -> str:
    return _raw_b64(key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    ))


def _priv_x_from_b64(text: str) -> X25519PrivateKey:
    return X25519PrivateKey.from_private_bytes(_b64_raw(text))
