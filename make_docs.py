"""Generate VeilChat course books (.docx) into docs/.

Run:  .venv\\Scripts\\python.exe make_docs.py
"""

from pathlib import Path

from docx import Document
from docx.shared import Pt, RGBColor

DOCS = Path(__file__).parent / "docs"
GREEN = RGBColor(0x0B, 0x6E, 0x3D)


def style_doc(doc):
    doc.styles["Normal"].font.name = "Calibri"
    doc.styles["Normal"].font.size = Pt(11)


def title(doc, text, subtitle):
    p = doc.add_paragraph()
    r = p.add_run(text)
    r.bold = True
    r.font.size = Pt(26)
    r.font.color.rgb = GREEN
    s = doc.add_paragraph()
    r2 = s.add_run(subtitle)
    r2.italic = True
    r2.font.size = Pt(12)
    r2.font.color.rgb = RGBColor(0x55, 0x55, 0x55)


def h2(doc, text):
    p = doc.add_heading(text, level=1)
    for run in p.runs:
        run.font.color.rgb = GREEN


def h3(doc, text):
    doc.add_heading(text, level=2)


def para(doc, text, bold_prefix=""):
    p = doc.add_paragraph()
    if bold_prefix:
        p.add_run(bold_prefix + " ").bold = True
    p.add_run(text)


def bullets(doc, items):
    for item in items:
        doc.add_paragraph(item, style="List Bullet")


def numbered(doc, items):
    for item in items:
        doc.add_paragraph(item, style="List Number")


def code(doc, lines):
    for line in lines:
        p = doc.add_paragraph()
        p.paragraph_format.left_indent = Pt(18)
        p.paragraph_format.space_after = Pt(0)
        run = p.add_run(line if line else " ")
        run.font.name = "Consolas"
        run.font.size = Pt(9.5)


def cmd_section(doc, intro, lines):
    h3(doc, "Run it from CMD")
    para(doc, intro)
    code(doc, ["cd /d E:\\VS Code Projects\\veilchat"] + lines)


def qa(doc, pairs):
    for q, a in pairs:
        pq = doc.add_paragraph()
        pq.add_run("Q: " + q).bold = True
        doc.add_paragraph("A: " + a)


def exercise(doc, items):
    h3(doc, "Exercises")
    numbered(doc, items)


def save(doc, name):
    DOCS.mkdir(exist_ok=True)
    doc.save(DOCS / name)
    print(f"wrote {name}")


# ================================================================ lesson 01
doc = Document()
style_doc(doc)
title(doc, "VeilChat Lesson 01 - The Asynchronous Handshake",
      "X25519 - prekey bundles - the four DHs of X3DH - why a MITM fails here")

h2(doc, "Transport encryption is not end-to-end")
para(doc, "HTTPS encrypts CLIENT-TO-SERVER. The server reads everything - gets "
          "breached, subpoenaed, or merely curious. End-to-end moves the crypto "
          "into the ENDPOINTS: the relay ships ciphertext it can neither read "
          "nor forge. Trust shifts from an institution to mathematics.")

h2(doc, "The problem X3DH solves")
para(doc, "Bob is offline; Alice wants privacy NOW. Classic DH needs both live. "
          "Signal's answer: Bob pre-publishes a bundle of public keys so anyone "
          "can derive a shared secret with him while he sleeps.")
code(doc, [
    "bundle = { IK_B  identity key      long-lived X25519 (+Ed25519 signing twin)",
    "           SPK_B  signed prekey     rotated; signed by IK_B's Ed25519 key",
    "           OPK_B  one-time prekeys  pool of 8; each burns on first use }",
])

h2(doc, "The four Diffie-Hellmans - and what each buys")
code(doc, [
    "DH1 = DH(IK_A, SPK_B)   authenticates Bob to Alice via his signed prekey",
    "DH2 = DH(EK_A, IK_B)    proves initiator knows Bob's REAL identity key",
    "DH3 = DH(EK_A, SPK_B)   forward secrecy from Alice's fresh ephemeral",
    "DH4 = DH(EK_A, OPK_B)   one-time secrecy even if Bob never replies",
    "",
    "SK = HKDF( 0xFF*32 || DH1 || DH2 || DH3 || DH4 )",
])
bullets(doc, [
    "The 0xFF*32 prefix is the spec's domain separator - raw DH outputs can never collide with it.",
    "EK_A lives only in RAM during setup and is NEVER persisted. Stealing both parties' long-term keys LATER still cannot read old traffic.",
    "The burned OPK makes replaying Alice's captured open-packet fail loudly on Bob's side.",
])

h2(doc, "Where the man-in-the-middle dies")
para(doc, "An attacker relaying the bundle can swap SPK_B for his own key - but "
          "cannot SIGN it under Bob's published signing key. initiate() refuses "
          "tampered bundles BEFORE any secret is derived; tests prove swapped "
          "prekeys, flipped signature bytes, and wrong-signer bundles all die. "
          "Residual risk: substituting the ENTIRE identity defeats signatures - "
          "only out-of-band fingerprint comparison catches that (why Signal has "
          "safety numbers).")

qa(doc, [
    ("Why Ed25519 alongside the X25519 identity?", "The spec signs prekeys with XEdDSA over the same curve; we keep a dedicated signing key so roles stay explicit - one authenticates in DH, the other vouches for prekeys."),
    ("AES-GCM instead of Signal's AES-CBC+HMAC?", "GCM gives confidentiality plus integrity in one pass with a nonce derived uniquely per message key. Both constructions are sound when used correctly."),
])

cmd_section(doc, "Watch one secret derive identically on two sides:", [
    ".venv\\Scripts\\python -m veilchat demo",
    ".venv\\Scripts\\python -m veilchat demo --net   REM same handshake over real TCP",
])
exercise(doc, [
    "Remove Bob's OPKs entirely and identify which of the four DHs disappears - and why X3DH still works (the spec marks DH4 optional).",
    "Explain to a rubber duck why DH(IKa_priv, SPKb_pub) equals DH(SPKb_priv, IKa_pub).",
])
save(doc, "Lesson 01 - The Asynchronous Handshake.docx")

# ================================================================ lesson 02
doc = Document()
style_doc(doc)
title(doc, "VeilChat Lesson 02 - The Double Ratchet",
      "Three KDF chains - per-message keys - break-in recovery - out-of-order delivery")

h2(doc, "One key per message, forever")
para(doc, "Reusing an AES key across messages leaks structure and turns every "
          "future compromise into a total archive breach. The ratchet derives a "
          "fresh message key per frame via a KDF chain:")
code(doc, [
    "mk, CK' = KDF_CK(CK)      mk = HMAC(CK, 0x01), CK' = HMAC(CK, 0x02)",
    "ciphertext = AES-256-GCM(mk, plaintext, AD = identity_binding || header)",
    "erase mk and the old CK immediately",
])
para(doc, "Forward secrecy is not a feature bolted on - it is the DISCIPLINE of "
          "deleting keys faster than an attacker can steal them. After ten more "
          "messages, today's state says nothing about message #1. The tests hold "
          "BOTH final session states and still cannot open the first ciphertext.")

h2(doc, "Why a SECOND ratchet exists")
bullets(doc, [
    "Symmetric ratchet alone: steal chain keys once and you read everything future, forever.",
    "The DH ratchet: every reply advertises a fresh X25519 public; folding its DH output through the ROOT chain re-keys both sides.",
    "Compromise becomes quarantined to messages under the stolen key - the next reply evicts the attacker (break-in recovery / post-compromise security).",
])
code(doc, [
    "on receiving header.dh != known:",
    "    cache skipped keys for the old receiving chain (up to header.pn)",
    "    RK, CK_recv = KDF_RK(RK, DH(DHs_old, header.dh))",
    "    DHs = fresh keypair",
    "    RK, CK_send = KDF_RK(RK, DH(DHs_new, header.dh))",
])

h2(doc, "Headers are public - and authenticated anyway")
para(doc, "Frame headers (ratchet pub, pn, n) travel in plaintext so routing "
          "works, but they ride as AEAD associated data bound to the X3DH "
          "identity binding. Flipping n by one breaks decryption; the tests do "
          "exactly that.")

h2(doc, "Messy real life: out-of-order and replays")
bullets(doc, [
    "Skipped-key cache (bounded): late frames decrypt exactly once from cache.",
    "Consumed index arriving again = REPLAY - rejected by name.",
    "Cache bounds are policy: MAX_SKIP/MAX_SKIPPED stop memory-exhaustion games.",
])

qa(doc, [
    ("Where does deniability come from?", "MACs here are symmetric-key constructions - either party could have computed them. Unlike PGP signatures, transcripts prove nothing to a third party about who said what."),
    ("Why does Bob's signed prekey double as his first ratchet key?", "Signal's convention: it lets Alice's very first frame already turn the DH ratchet, so even a one-message session gets fresh-DH protection."),
])
cmd_section(doc, "See all three properties proven live:", [
    ".venv\\Scripts\\python -m veilchat demo",
    ".venv\\Scripts\\python -m pytest tests -q",
])
exercise(doc, [
    "Raise MAX_SKIP to 10^9 and describe the denial-of-service you just built against yourself.",
    "Send A,A,A,B,B,B and trace which chain each of the six frames used.",
])
save(doc, "Lesson 02 - The Double Ratchet.docx")

# ================================================================ lesson 03
doc = Document()
style_doc(doc)
title(doc, "VeilChat Lesson 03 - Adversary Day and the Field",
      "Attack scoring - what Signal runs in production - saying it in interviews")

h2(doc, "The attack catalog, scored")
code(doc, [
    "ATTACK                              RESULT IN VEILCHAT",
    "swap SPK in bundle                  REFUSED - signature check before any DH",
    "flip signature bytes                REFUSED",
    "sign prekey with wrong identity     REFUSED",
    "replay Alice's open packet          REFUSED - OPK already burned",
    "replay consumed message frame       REFUSED - ReplayError with chain state",
    "tamper ciphertext                   REFUSED - GCM authentication failure",
    "tamper header index                 REFUSED - header rides as AEAD data",
    "cross-session decryption            FAILS - unrelated SK, auth dies",
    "steal BOTH long-term keys later     OLD TRAFFIC SAFE - EK_A never persisted",
    "steal FINAL session states          FIRST MESSAGE UNREADABLE - keys erased",
])

h2(doc, "What production systems add on top")
bullets(doc, [
    "Key transparency logs (the ChainVault pattern!) so bundle substitution by a malicious server is detectable.",
    "PQXDH: Signal adds ML-KEM to the handshake against harvest-now-decrypt-later adversaries.",
    "Sealed sender hides the sender even from the server; device lists, safety-number verification flows, multi-device sessions.",
    "Message-timing padding and metadata minimization - crypto rarely wins alone.",
])

h2(doc, "Interview narrative - 45 seconds, learned by doing")
para(doc, "'I implemented Signal's core: X3DH asynchronous key agreement over "
          "X25519 prekey bundles with Ed25519-signed prekeys, then the Double "
          "Ratchet - root, sending and receiving KDF chains, per-message AES-GCM "
          "keys that are erased after use. My adversarial suite proves forward "
          "secrecy by holding both FINAL states and failing to open the FIRST "
          "message, proves replay and MITM rejection, and burns one-time prekeys "
          "so captured handshakes cannot be replayed.'")

cmd_section(doc, "Run the full gauntlet:", [
    ".venv\\Scripts\\python -m veilchat demo --net",
    "REM two real consoles:",
    "start .venv\\Scripts\\python -m veilchat host --port 9400 --name bob",
    ".venv\\Scripts\\python -m veilchat join --address 127.0.0.1 --port 9400 --name alice",
    ".venv\\Scripts\\python -m pytest tests -q",
])
exercise(doc, [
    "Add a fingerprint command printing SHA-256 of both identity keys - your own safety numbers.",
    "Model the 'harvest now, decrypt later' adversary and write down exactly which property PQXDH adds that this lab lacks.",
    "Log every handshake rejection with enough detail for an SOC analyst - without leaking key material.",
])
save(doc, "Lesson 03 - Adversary Day and the Field.docx")

print("all lessons generated")
