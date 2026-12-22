# The example agent disc

SPDX-License-Identifier: CC-BY-4.0

`example-agent.disc` is the disc of a made-up agent that keeps a small book group's reading list. No real person,
company, product or project is named in it. This folder is in the checkout only: installing with pip does not copy
it. It is built by `tools/make_example_agent.py`, which writes the same bytes every time:

```sh
python3 tools/make_example_agent.py            # rewrites the three files below
```

Run it from the checkout's root. It takes one optional argument, a folder to write the three files into
instead (made if it is not there), for example `python3 tools/make_example_agent.py /tmp/example-agent` to compare the bytes
with these; `--help` prints its usage, and any other argument that starts with `-` is refused (exit 2). It replaces
the three files each time.

| file | what it is |
|---|---|
| `example-agent.disc` | the export |
| `owner.vkey` | the owner's root key, as a verifier key, for `trigpoint-verify --owner`: the key that approved the disc's first roles statement |
| `witness.vkey` | the test witness's public key, for `trigpoint-verify --witness` |

No private key is shipped. **But the keys are example keys:** each is made from a string printed in the script, so
anyone can sign with them. The example shows how a disc is checked. It shows nothing about who wrote it. Never use
these keys for a real disc.

**The passkey approval is synthetic.** One approval in the disc is of kind `webauthn-es256`: a WebAuthn assertion,
as a phone's passkey gives one. This one was made by the script's own test signer, with an example key, over the
decision's hash, in the form a platform authenticator gives (authenticatorData with its UP and UV flags set, for a
user present and a user verification passed; clientDataJSON naming an assertion, the challenge, and the origin, on
the reserved name `example.invalid`). No authenticator, phone or browser made it. It shows how such an approval is recorded and
checked, and nothing about any device.

What it holds:

- **papers:** `stands-for.md` (what it stands for), `keeps.md` (what it keeps), `reaches-for.md` (what it reaches
  for);
- **growth:** two proposals written for the agent: `keep-meeting-dates`, accepted by the owner on a passkey (the
  synthetic `webauthn-es256` approval above, recorded as given) and carried out by a change to `keeps.md` approved
  with an `es256` key (an ECDSA P-256 key, as a Mac's Secure Enclave holds one); and `reminder-mail`, whose row says
  it came from a reflection pass (`via`), not yet decided. Nothing in a disc shows who wrote a proposal;
- **the record:** six rows: a `seal` (the harness, brain and papers fingerprints), three steps, a second `seal` after
  the papers changed, and one more step. Rows hold counts and short labels, not content;
- **the lock:** eight rows: the roles statement (the log key; the owner's Ed25519 key, the one owner; and three
  approvers, that key, the `es256` key and the passkey registration); the three papers, the caps and the reflection
  slot when the disc was made, each a change the owner key approved; the change that carries out
  `keep-meeting-dates`, approved with the `es256` key; and the change naming the witness, approved by the owner key.
  So the disc holds approvals of all three kinds: `ed25519`, `es256` and `webauthn-es256`;
- **the reflection slot:** a pass once 5 new rows, 10 runs or 3 notable rows have built up since the last one, at
  least 6 hours and at most 7 days apart while anything is new; at most 2 proposals and 10 minutes a pass, landing
  in growth;
- **the witness part:** checkpoints of all three logs, signed by the log key (which also signs the manifest, and
  approves nothing), and one cosignature by a throwaway test witness (`test-witness.example.invalid`) on the record
  log's latest checkpoint.

The times are made up as well.

What `trigpoint-verify` says about it:

| command | result |
|---|---|
| `trigpoint-verify example-agent.disc` | *unanchored*: you pinned nothing, so every key came from the disc |
| `... --owner owner.vkey` | *consistent-unwitnessed*: its first roles statement was approved by the root key you pinned, which binds the log key |
| `... --owner owner.vkey --witness witness.vkey` | *consistent-unwitnessed*: the witness cosigned the record once (a first sighting), so it is not *witnessed* |
| `... --owner <another key>` | *diverged*: another key than the one you pinned approved its first roles statement |

Each result exits 0 except *diverged* (exit 3). What each result does not show, exit 0 included, is in the
repository's [README](../../README.md), under "What this does NOT show"; the README also walks through these, and
more.
