# VeilChat — End-to-End Encrypted Chat

**Author: Rigved Londhe**

A Signal-style secure messenger in miniature: X3DH asynchronous key
agreement over X25519 prekey bundles, the Double Ratchet with per-message
AES-256-GCM keys, forward secrecy and break-in recovery — implemented from
the official specifications, no signal-protocol library anywhere.

Built while studying the Signal documentation set (X3DH spec, Double
Ratchet spec), the Cohn-Gordon et al. formal analysis of Signal, and the
deployment literature around WhatsApp's prekey infrastructure.

## See it run

![VeilChat X3DH + Double Ratchet scripted session](assets/demo.png)

![VeilChat live TCP session](assets/net_demo.png)

## The guarantees (each proven by a test)

| Property | Proof |
|---|---|
| Forward secrecy | holding BOTH final session states cannot open the first message |
| Long-term key theft ≠ past traffic | EK_A never persisted; SK unrecomputable |
| MITM bundle swap | refused — SPK signature verified before any DH |
| Handshake replay | refused — one-time prekey burned on use |
| Message replay | rejected — `ReplayError` names the consumed chain index |
| Ciphertext tampering | GCM authentication failure |
| Header tampering | headers ride as AEAD associated data |
| Out-of-order delivery | bounded skipped-key cache decrypts late frames once |

## Layout

```
veilchat/
  identity.py   IK/SPK/OPK key hierarchy, signed prekey bundles, persistence
  x3dh.py       the four DHs, HKDF(0xFF*32 || DH1..4), initiation packets
  ratchet.py    Double Ratchet: root/send/receive chains, DH ratchet steps,
                skipped-key cache, replay detection, state introspection
  wire.py       length-prefixed JSON framing over TCP
  chat.py       host/join consoles + reusable handshake functions
  demo.py       scripted sessions: crypto path and live TCP path
```

## Quickstart (CMD)

```cmd
cd /d E:\VS Code Projects\veilchat

:: scripted demo of the full protocol, single window
.venv\Scripts\python -m veilchat demo

:: same handshake across a real TCP socket
.venv\Scripts\python -m veilchat demo --net

:: two real consoles chatting
start .venv\Scripts\python -m veilchat host --port 9400 --name bob
.venv\Scripts\python -m veilchat join --address 127.0.0.1 --port 9400 --name alice
```

27 tests: handshake symmetry, four MITM variants refused, OPK burn +
replay refusal at protocol level, 50-message random-direction ratchet,
out-of-order delivery, replay/tamper/header attacks rejected, forward
secrecy proven against final states, live TCP integration test.

## Learning path

`docs/` holds three course books (.docx) with CMD walkthroughs:

1. The Asynchronous Handshake — prekey bundles, the four DHs, where MITM dies
2. The Double Ratchet — KDF chains, break-in recovery, out-of-order life
3. Adversary Day & the Field — attack scoring, what production adds, interview narrative

Regenerate: `.venv\Scripts\python make_docs.py`

## Scope notes

Local lab for learning and portfolio demonstration. Two-party only (no
group sender keys), no server persistence layer, and no post-quantum
handshake — PQXDH is documented in Lesson 03 as the production answer to
harvest-now-decrypt-later adversaries.
