"""VeilChat - end-to-end encrypted console chat.

X3DH handshake (Signal spec) for asynchronous session setup, Double
Ratchet for forward secrecy and break-in recovery, AES-256-GCM per
message. The server relays ciphertext; it can neither read nor forge.

Author: Rigved Londhe
"""

from veilchat.identity import Identity, PreKeyBundle
from veilchat.ratchet import DoubleRatchet, RatchetError
from veilchat.x3dh import SessionSecret, initiate, respond

__version__ = "1.0.0"

__all__ = [
    "Identity",
    "PreKeyBundle",
    "DoubleRatchet",
    "RatchetError",
    "SessionSecret",
    "initiate",
    "respond",
]
