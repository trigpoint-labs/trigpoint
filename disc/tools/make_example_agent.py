#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the example agent disc in examples/agent/, byte for byte the same on every run.

    python3 tools/make_example_agent.py [OUT]          (default OUT: examples/agent)

OUT is a folder (made if it is not there); its three files are written again, replacing any already there. -h or
--help prints this usage; any other argument that starts with "-" is refused (exit 2), so an option is never taken
for a folder.

Writes:
    OUT/example-agent.disc   the export
    OUT/owner.vkey           the owner's verifier key, for trigpoint-verify --owner: the key that approved the disc's
                             first roles statement
    OUT/witness.vkey         the test witness's verifier key, for trigpoint-verify --witness

Its approvals are in all three kinds. The owner's Ed25519 key approves the first roles statement and the first
papers, caps and reflection slot. An es256 approver (an ECDSA P-256 key, as a Mac's Secure Enclave holds one; here an
example key in this file) approves the change that carries out the accepted proposal. A webauthn-es256 approver (a
passkey registration) approves the accept: that assertion is SYNTHETIC, made by this script's own test signer over
the decision's hash with an example key, not by any real authenticator (examples/agent/README.md says so too).

The agent is made up: a helper that keeps a small book group's reading list. Nothing in it names a real person,
company, product or project.

Every key here is an EXAMPLE KEY. Its seed is the SHA-256 of a string printed in this file, so anyone can make it
and sign with it. That is what lets the example rebuild byte-identically. It also means the example proves nothing
about who wrote it: never use these keys for a real disc. No private key is written to OUT.
"""
import hashlib
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import json  # noqa: E402

from trigpoint_disc import approval, ed25519, fmt, note, p256_sign, place, witness  # noqa: E402
from trigpoint_disc import roles as R  # noqa: E402

DISC = "example-agent"
WITNESS_NAME = "test-witness.example.invalid"


def example_seed(label):
    return hashlib.sha256(("trigpoint-disc EXAMPLE KEY, published, not secret: example-agent " + label)
                          .encode()).digest()


OWNER = example_seed("owner")
LOG = example_seed("log")
WITNESS = example_seed("test witness")
ES256 = int.from_bytes(example_seed("es256 approver"), "big") % (p256_sign._n - 1) + 1
PASSKEY = int.from_bytes(example_seed("webauthn-es256 approver, synthetic"), "big") % (p256_sign._n - 1) + 1
RP_ID = "example.invalid"
ORIGIN = "https://example.invalid"
CREDENTIAL_ID = example_seed("webauthn-es256 credential id")[:16]
ACCEPT_NONCE = "example-agent-accept-1"
# The first roles statement's 128 random bits (ROLE-3), here derived from a printed string so that the example
# rebuilds byte for byte; trigpoint-disc init draws a real disc's from os.urandom.
GENESIS_NONCE = example_seed("genesis nonce").hex()[:32]

T0_MS = 1793955600000                 # 2026-11-06T09:00:00.000Z (a Friday), the writer's (made-up) clock
COSIGN_TIME = 1794560400              # 2026-11-13T09:00:00Z, the test witness's (made-up) clock


def t(minutes):
    return fmt.format_time(T0_MS + minutes * 60000)


PAPERS = {
    "stands-for.md": (
        b"# What it stands for\n\n"
        b"This is a made-up agent, for the walk-through in this repository.\n\n"
        b"It keeps a small book group's reading list. It says plainly what is on the list and who suggested it,\n"
        b"and it asks before it changes anything that someone else added.\n"),
    "keeps.md": (
        b"# What it keeps\n\n"
        b"- the reading list: each book's name, its author, who suggested it\n"
        b"- one short note after each meeting\n"),
    "reaches-for.md": (
        b"# What it reaches for\n\n"
        b"- a library catalogue search, read only\n"
        b"- the group's shared calendar, read only\n"),
}
KEEPS_2 = PAPERS["keeps.md"] + b"- the date of each meeting\n"
CAPS = {"hosts": 2, "spend_cents_per_day": 0, "tool_calls_per_hour": 60}
# A pass once 5 new rows, 10 runs or 3 notable rows have built up since the last one (SPEC.md section 9.3), at least
# 6 hours and at most 7 days apart while anything is new; at most 2 proposals and 10 minutes a pass.
REFLECTION = {"trigger": {"notable": 3, "rows": 5, "runs": 10}, "min_gap_s": 6 * 3600, "max_gap_s": 7 * 86400,
              "budget": {"minutes": 10, "proposals": 2}, "lands_in": "growth"}
HARNESS = {"name": "example-harness/0.1", "sha256": fmt.digest(b"example-harness 0.1, a made-up harness")}
BRAIN = {"name": "example-model/1", "sha256": fmt.digest(b"example-model 1, a made-up model, reached directly")}

PROPOSAL_ACCEPTED = ("keep-meeting-dates", b"Also keep the date of each meeting, so the notes can be found by date.\n",
                     "paper:keeps.md")
PROPOSAL_PENDING = ("reminder-mail", b"Reach for the group's mailing list, to send a reminder the day before each "
                    b"meeting.\n", "paper:reaches-for.md")


def es256_key():
    return R.Key("es256", p256_sign.public_key(ES256))


def passkey():
    """The webauthn-es256 approver's registration: the credential ID, the P-256 key, the RP ID and the origin."""
    return R.Key("webauthn-es256", p256_sign.public_key(PASSKEY), CREDENTIAL_ID, RP_ID, ORIGIN)


def synthetic_assertion(priv, h, credential_id=CREDENTIAL_ID, rp_id=RP_ID, origin=ORIGIN, count=1, flags=0x05):
    """A SYNTHETIC WebAuthn assertion over the decision hash h, made with an example key by this test signer, in
    the form a platform authenticator gives one: authenticatorData (rpIdHash, flags UP and UV, a counter),
    clientDataJSON (type webauthn.get, challenge base64url(h), the origin) and the signature over authenticatorData
    || SHA-256(clientDataJSON). No authenticator made it. Returns the approval's fields (APR-15)."""
    import hashlib
    ad = hashlib.sha256(rp_id.encode()).digest() + bytes([flags]) + count.to_bytes(4, "big")
    cdj = json.dumps({"type": "webauthn.get", "challenge": approval.b64url(h), "origin": origin,
                      "crossOrigin": False}, separators=(",", ":")).encode()
    sig = p256_sign.sign(priv, ad + hashlib.sha256(cdj).digest())
    return {"kind": "webauthn-es256", "key": approval.fingerprint("webauthn-es256", p256_sign.public_key(priv)),
            "credential_id": note.b64encode(credential_id), "authenticator_data": note.b64encode(ad),
            "client_data_json": note.b64encode(cdj), "sig": note.b64encode(sig)}


def owner_vkey():
    return note.Verifier(fmt.owner_key_name(DISC), ed25519.public_key(OWNER)).vkey()


def witness_vkey():
    return note.Verifier(WITNESS_NAME, ed25519.public_key(WITNESS), note.ALG_COSIGNATURE_V1).vkey()


def build_place(path, work):
    """The example as a place. `work` is a scratch folder for the test witness's state."""
    p = place.Place.create(path, DISC, OWNER, LOG, PAPERS, CAPS, REFLECTION, HARNESS, BRAIN, t(0),
                           approvers=[es256_key(), passkey()], genesis_nonce=GENESIS_NONCE)
    # The record: what the agent did, as counts and short labels.
    p.append_many("record", [
        ("step", {"kind": "tool-call", "tool": "catalogue-search", "results": 4}, t(30)),
        ("step", {"kind": "list-edit", "added": 1, "list_size": 7}, t(31)),
        ("step", {"kind": "tool-call", "tool": "calendar-read", "results": 1}, t(32)),
    ])
    p.checkpoint(LOG, logs=["record"])
    # Growth: the agent proposes; the owner accepts on a passkey (a synthetic webauthn-es256 assertion, made
    # elsewhere and recorded exactly as given); and an es256 key on the owner's own machine approves the change that
    # carries it out.
    pid, text, target = PROPOSAL_ACCEPTED
    p.propose(pid, text, target, t(60))
    when = t(24 * 60)
    try:
        p.decide(pid, True, R.Propose(when, t(24 * 60 + 5), ACCEPT_NONCE), when, note_text="yes, dates help")
    except place.Proposed as e:
        decision = e.decision
    p.decide(pid, True, R.Given(decision, synthetic_assertion(PASSKEY, approval.decision_hash(decision))), when,
             note_text="yes, dates help")
    p.change_paper("keeps.md", KEEPS_2, R.LocalKey("es256", ES256), t(24 * 60 + 1), growth=pid,
                   note_text="carries out keep-meeting-dates")
    # A new seal: the same harness and brain, the new papers.
    p.seal(HARNESS, BRAIN, t(24 * 60 + 2))
    p.append_many("record", [
        ("step", {"kind": "meeting-note", "bytes": 412}, t(24 * 60 + 90)),
    ])
    # A reflection pass proposes something; the owner has not decided it yet. It was the disc's first pass, due once
    # the record held 5 new rows (the slot's `rows` threshold: the second seal, at minute 1442), and it ran later.
    pid, text, target = PROPOSAL_PENDING
    p.propose(pid, text, target, t(4023), via="reflection")
    # The owner names the witness it used (informational: a checker trusts only the witnesses its user names).
    p.change_witnesses([witness_vkey()], OWNER, t(4024))
    p.checkpoint(LOG)
    # One test witness sees the record log once (a first sighting) and cosigns its latest checkpoint.
    w = witness.Witness(os.path.join(work, "witness-state"), note.Signer(WITNESS_NAME, WITNESS),
                        clock=lambda: COSIGN_TIME)
    for origin, vkey in witness.disc_origins(path):
        w.trust(origin, vkey)
    size = p.checkpoint_sizes("record")[-1]
    line = w.add_checkpoint(witness.request_for(path, "record", 0, size))
    p.add_cosignature("record", size, line)
    p.sign(LOG)
    return p


def build(out):
    """Write the example's three files into out, replacing any already there (as make_example_sealed_run.py does).
    Returns the export's bytes. The export is made in a work folder first, so a failure writes nothing to out."""
    os.makedirs(out, exist_ok=True)
    work = tempfile.mkdtemp(prefix="tp-example-agent-")
    try:
        build_place(os.path.join(work, "place"), work)
        data = place.export(os.path.join(work, "place"), os.path.join(work, "example-agent.disc"))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    for name, blob in (("example-agent.disc", data), ("owner.vkey", (owner_vkey() + "\n").encode("ascii")),
                       ("witness.vkey", (witness_vkey() + "\n").encode("ascii"))):
        with open(os.path.join(out, name), "wb") as f:
            f.write(blob)
    return data


def out_folder(argv, default, prog):
    """The OUT argument of an example builder: a folder, the default when none is given. -h and --help print the
    usage (exit 0); another argument that starts with "-", a second argument, or an OUT that is there and is not a
    folder, is a usage error (exit 2). Returns (folder, None) or (None, exit status)."""
    import argparse
    ap = argparse.ArgumentParser(prog=prog, allow_abbrev=False,
                                 description="Write the example's three files into OUT (default %s), replacing any "
                                             "already there. The same bytes on every run." % os.path.relpath(
                                                 default, ROOT))
    ap.add_argument("out", nargs="?", metavar="OUT", help="the folder to write into (made if it is not there)")
    try:
        a = ap.parse_args(argv)
    except SystemExit as e:
        return None, e.code
    if a.out is not None and a.out.startswith("-"):              # "-" alone, or a name given after "--"
        ap.print_usage(sys.stderr)
        print("%s: error: %s starts with \"-\", which is taken for an option, never a folder; nothing was written"
              % (prog, a.out), file=sys.stderr)
        return None, 2
    out = a.out if a.out is not None else default
    if os.path.lexists(out) and not os.path.isdir(out):
        ap.print_usage(sys.stderr)
        print("%s: error: %s is there and is not a folder; nothing was written" % (prog, out), file=sys.stderr)
        return None, 2
    return out, None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    out, code = out_folder(argv, os.path.join(ROOT, "examples", "agent"), "make_example_agent.py")
    if out is None:
        return code
    data = build(out)
    print("wrote %s (%d bytes, sha256 %s), owner.vkey, witness.vkey"
          % (os.path.join(out, "example-agent.disc"), len(data), hashlib.sha256(data).hexdigest()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
