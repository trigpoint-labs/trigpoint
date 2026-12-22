# Build notes, v0.1 core (25 Nov 2026)

SPDX-License-Identifier: CC-BY-4.0

What was built, step by step, against the pre-registered lines D1-D12, which were written down before the build
and are not part of this repository.
All tests: `python3 -m unittest discover -s tests -t .` (467 tests, about 230 s; the D2 tests take most of it).
They pass on Python 3.11 and 3.13. Python 3.10 was not on the build machine, so 3.10 itself is untested.

## Step 1: the core library (D1 first half, D3 groundwork, D6 Ed25519)

Built `trigpoint_disc/`: `jcs.py` (RFC 8785), `merkle.py` (RFC 9162 section 2.1, proofs made and checked by the
RFC's algorithms), `ed25519.py` (RFC 8032, pure Python), `note.py` (C2SP signed-note, tlog-checkpoint,
tlog-cosignature/v1, key IDs). Standard library only.

Tests: 35. test_jcs 11 (RFC 8785 sections 3.2.2 and 3.2.3, all 26 Appendix B numbers; the number formatting also
matched Node.js JSON.stringify on 249,913 doubles), test_merkle 9 (CT vectors; all 36 inclusion and 36 consistency
proofs for sizes 1-8 equal to github.com/transparency-dev/merkle's and pass; every corruption from that package's
own tests fails), test_ed25519 5 (RFC 8032 section 7.1: TEST 1, 2, 3, 1024 and SHA(abc)), test_note 10 (notes
byte-identical to golang.org/x/mod/sumdb/note's; a Go cosignature/v1 checks here and ours checks in Go).

`interop/c2sp-go` is the Go program used for those vectors and for D3's build-time check (step 4).

## Step 2: SPEC.md v0 (D1, D7)

CC BY 4.0, stated at the top. 68 named requirements (`**[ID]**`, each holding MUST). Sections: canonical JSON,
signatures, notes, checkpoints and cosignatures, the tree, rows and the one chain for every log, leaves and
checkpoints of a disc's logs, members, the manifest and its signature, the three standard parts, papers and growth,
owner statements, the seal row, the export container, import, public mode, checking and the verdict words,
"What this does not show", the mapping table, profiles.

## Step 3: the disc format, export and import (D2, D4, D5)

Built `fmt.py`, `container.py` (strict ustar: every header must be the one the format builds), `check.py` (every
SPEC check; each failure names a class and a SPEC identifier), `place.py` (a disc that grows; export, `--public`,
import that checks everything before it writes), `cli.py` (`trigpoint-disc`), `tests/fixture.py` (test keys from
published strings), `tools/make_fixture.py`.

Tests: 79. test_disc 67 (at least one per format requirement), test_tamper 5 (the eight D4 cases, 15 variants:
each refused and named by the checker and by import, and import writes nothing; D5: 12 forks, three parts each
removed with and without re-signing and each required field emptied, all "not a Trigpoint disc: ..."; control
clean), test_d2 6 (100,000 rows; all 100 successive consistency proofs; 1,000 inclusion proofs; each of the five
edits breaks the proof from the checkpoint a witness holds at 50,000; the flat-head control), test_cli_disc 1.

## Step 4: trigpoint-verify (D6)

Built `verify.py` and `bin/trigpoint-verify` (runs from a checkout with no install). The last line is the result:
witnessed, consistent-unwitnessed, unanchored, diverged or fails. Every failure is a `fails:` line with its SPEC
identifier; `cannot check:` lines say what the file cannot show. Exit 0, 3 (diverged), 1 (fails), 2 (could not run).

Tests: 7 (test_verify_cli: the CLI as an isolated process; it loads no socket, ssl, http, urllib or subprocess
module). `tools/clean_room.py` run: Python 3.11 venv made without pip, PATH holding only that venv (no ssh-keygen,
git or pip), HOME empty, inside `unshare -rn` (network unreachable). 45 of 45 runs gave the expected result: the
example disc (witnessed with the test witness's key, unanchored without), all 15 D4 variants and 12 D5 forks named,
the 100,000-row disc witnessed in 4.5 s, the five D2 edits failing with their older checkpoints kept, and, rewritten
whole, unanchored alone and diverged with the witness's checkpoint at 50,000 (`--known`), each in about 4 s.

`tools/interop_go.py` (D3 build-time): github.com/transparency-dev/formats v0.1.0 `log.ParseCheckpoint` accepted all
9 checkpoints of the example disc with the log key and checked this repository's cosignature/v1 line on each;
golang.org/x/mod v0.32.0 `note.Open` accepted `manifest.sig` with the owner key; the Go cosigner's line on a disc
checkpoint checked here. 0 bad.

## Step 5: the D7 cross-reference

Built `tools/spec_xref.py`: every requirement is named by a test (68 of 68), no test names a missing identifier,
no MUST stands outside a named requirement, and every JSON field `check.py` reads (45) is defined in a SPEC table.
Tests: 7 (test_xref 2, with controls that a drift is caught; test_housekeeping 5: licences, SPDX lines in every
source file, banned words, no other projects' or people's names outside NOTICE, no key material outside files named
as test vectors). detect-secrets 1.5.0: 0 findings in the example export and in a public export; in the repository,
findings only in `tests/vectors/` (published test vectors).

## Found on the way, not foreseen by the pass lines

- **The texts behind the mapping table were not in hand.** No copy of ISO/IEC 24970 or of the three Internet-Drafts
  was on the machine, and the build rules allowed no network beyond package registries. Every 24970 cell is marked
  "per public summary; to confirm against the published text", as asked, and every draft cell is marked "to confirm
  against the draft text"; only the SCITT column rests on knowledge of that work. D7's mapping half cannot be met
  until someone with the texts fills those cells.
- **The verdict words' definitions are this build's own reading** (SPEC VER-3, VER-4). In particular, *witnessed*
  needs a trusted witness's cosignature on the latest checkpoint and on an earlier one of size 1 or more, so a log
  that never grows past its first cosigned checkpoint stays consistent-unwitnessed (an empty log excepted). This
  wants checking against draft-maintainer-1f916-agent-record.
- **A holder of both keys can rewrite a disc whole**, including cutting a log back to an earlier checkpoint and
  dropping the later ones; the result holds together. D4 case 7 is caught while the signed checkpoint is in the
  disc; once it is dropped, only a checkpoint held outside (a witness, or `--known`) catches it (shown in D2). The
  SPEC says so.
- **D4 case 5 depends on what the checker knows.** A signature by another key is caught when the manifest still
  names the owner; a disc re-keyed from scratch is just another disc unless the user pins the owner with `--owner`.
- **The D2 control, as the build reads it:** with only the flat heads (rows, bytes, SHA-256), a changed, removed,
  swapped or inserted row looks like ordinary growth; only a cut shows in the counts. With the whole new file every
  edit is caught. The Merkle proof from the 50,000 checkpoint to 100,000 is 14 hashes (448 bytes) against a 20.5 MB file.
- **Stricter than the Go code in two places:** public keys with a non-canonical encoding are refused (RFC 8032; Go
  accepts them), and a checkpoint in a disc may not repeat a key's signature line (Go ignores repeats).
- **One mtime for every member** (the manifest's `as_of`, from the record): the simplest reading of "mtimes from the
  record" that keeps exports byte-identical.
- **A public export is signed afresh** (its manifest differs), so `--public` needs the owner key.
- **Build-machine note:** this build's tool channel turned printable `\u` escapes into characters, so the RFC 8785
  vectors were written from code points. A second implementer writing JSON vectors by hand may meet the same thing.

## Not built here, and still needed

- D1's second half: a blind second implementation from SPEC.md alone, agreeing on 10,000 random trees.
- D3's last two bullets and D9: the witness client (refusing a rewritten log, reporting a first sighting) and the
  gate-independent leak test.
- D8: the second profile (now `sealed-run`) and its comparison with an outside checker (the profile name was reserved; this
  checker refuses it, saying so).
- D10's history scans with the house scanner and private string lists (not in this repository), D11 (the stranger),
  D12 (README; not written in this build), and the reviewers.
- The daemon that enforces the lock is not in v0.1, and no reflection runner is built.

## Step 6: the witness client (D3, the witness half of D9), and the verdict words aligned with 1f916

Built `trigpoint_disc/witness.py` and `bin/trigpoint-witness` (standard library only; no network, no subprocess).
It is a c2sp.org/tlog-witness add-checkpoint cosigner. Its state is one small JCS file per origin (the trusted log
keys, the last checkpoint it cosigned with the log key's signature, the last timestamp it gave) plus the refusal
records it signed; it never holds a row. Commands: `keygen`, `trust` (an origin and log key, or every log of a disc),
`request` (the submitter's side, which has the rows: the add-checkpoint body with the consistency proof), `cosign`,
`attach` (add the lines to a place; the owner then signs again) and `show`.

`cosign` checks, in order: the origin is held (404); a trusted log key signed it and no line by such a key is bad
(403); old size not above the checkpoint's (400); old size equals the size held (409, giving that size); equal sizes
with equal roots and no proof, no proof from 0, or a good RFC 9162 consistency proof (422). Only then does it write
the new checkpoint (atomic replace, under a lock, before the line leaves) and return a cosignature/v1 line with a
timestamp never earlier than one it gave before. When a trusted log key has signed something that cannot follow
what it holds (`rollback`: smaller; `fork`: same size, other root; `inconsistent`: the proof fails) it writes a
refusal record: JCS, signed by the witness key over `trigpoint-witness/0 refusal\n` and the record, holding both
log-signed checkpoints and the proof. The reason depends only on what the log key signed, not on the old size the
caller named, so a fork sent with a stale old size (409) is still recorded.

SPEC.md: new section 15, Witnesses (WTN-1 to WTN-8, the state file and refusal record tables, citing the
add-checkpoint section of c2sp.org/tlog-witness); old sections 15-18 renumbered 16-19 and the references moved
(this also fixes the manifest table, which pointed the second profile's block at section 15 instead of Profiles). Section 14 rewritten:
VER-2, VER-3, VER-4 and VER-5 changed, VER-6 added (refusal records), and a new 14.1 on the verdict words. Section 16
gains "that a witness kept its word". Mapping table: the 1f916 cells for the cosignature and verdict-word rows are
now "read in -01", and a row for the refusal record was added. 77 requirements, each named by a test.
`tools/spec_xref.py` now also checks every field `witness.py` reads or writes against the SPEC tables.

Verdict words (the coordinator's addition): checked against draft-maintainer-1f916-agent-record-01 sections 3.3 and
3.6, read for this step through a web fetch that returned the definitions as short quoted segments (not the whole
draft). Changes:
- *unanchored* now means no pin at all. `--owner` that matches gives *consistent-unwitnessed* (before: unanchored),
  as does a trusted witness's cosignature or a consistent `--known` checkpoint.
- `--owner` that does not match is now *diverged* (exit 3), not *fails*. A bad `--owner` value still fails.
  `disc import` with options now refuses a diverged disc as well as a failing one.
- *witnessed* also needs the earlier cosignature's timestamp to be no later than the later one's.
- A refusal record (`--refusal`) by a trusted witness gives *diverged* when either checkpoint in it cannot be
  reconciled with the log, the two differ at one size, or it covers the head (the refused checkpoint is the log's
  largest), unless that witness's own later cosignature of that head is in the disc.
- The report now has `key:` lines saying which key checked each kind of signature and whether it was pinned (the
  draft asks a verifier to say which key was used).
- Kept and explained in SPEC 14.1: *fails* stays a fifth word (the draft folds it into *diverged*); continuity is
  read from two cosignatures, since a cosignature/v1 line does not state it; an empty log at size 0 is witnessed by
  one cosignature; refusals are signed here (unsigned in the draft); a witness refuses an invalid signature or a key
  change without a record.

Tests: 145 in all (was 128), all pass in about 110 s. New: test_witness 16 (cosign across growth to witnessed; holds
only checkpoints, under 2 KB a file, no row bytes; first sighting consistent-unwitnessed with and without `--owner`;
continuity refused when the smaller cosignature is later; state written before the line, survives a new process,
no line when the write fails; timestamps never go back; the key signs only cosignatures and refusals; request form;
keys only from its own state (404, 403, no record); every status in order; a rewritten log refused as `fork` and
`inconsistent`, each record checked and read by the checker as diverged, and the fork record also diverges the
honest disc; a cut log refused as `rollback` with 400 and 409, diverged with the record, while an old checkpoint
replayed against the honest disc is only a note; a refusal covering the head over a bad proof is diverged until the
witness cosigns that head after a good proof; altered, untrusted, malformed and other-disc records are listed and
ignored; Go reads the client's lines; a stranger's disc made from nothing with the three commands, fresh throwaway
keys and another disc id, cosigned across growth to witnessed, including a 409 answered by asking again).
test_d2 +1 (the 100,000-row log: the witness cosigns all 51 checkpoints up to 50,000, refuses each of the five
edits signed by the log key with the editor's best proof, 400 `rollback` for the cut and 422 `inconsistent` for the
rest, keeps five records, leaves its checkpoint unchanged, then follows the honest log to 100,000; state file under
1 KB). test_disc and test_verify_cli: the owner-pin tests now expect consistent-unwitnessed and diverged.

`tools/interop_go.py` now also runs the witness client over every checkpoint of the example disc in turn and has
github.com/transparency-dev/formats `log.ParseCheckpoint` with `NewVerifierForCosignatureV1` check each line: 9 of 9,
0 bad (20 ok lines in all). `tools/make_fixture.py` writes `example-owner.vkey` and `d3/` (a cut disc and the test
witness's refusal record). `tools/clean_room.py` adds five verifier cases (owner pinned, owner and witness, wrong
owner, the cut disc alone, the cut disc with the refusal) and runs the witness client in the room: 50 of 50 verifier
runs as expected and 4 cosignature lines from the witness, 0 bad, on Python 3.13 with the 100,000-row fixtures, and
the small set again on Python 3.11.

Found on the way:
- **Continuity cannot be read from one line.** A cosignature/v1 line says nothing about what the witness held. The
  checker infers it from two cosignatures by one witness, which is sound only if the witness never loses state;
  WTN-2 says a witness that does must change key. A checker cannot test that; SPEC 16 says so.
- **A refusal over a bad proof is a griefing route.** Anyone can send a public, log-signed head with a garbage proof
  and get a refusal that covers it. Read strictly, the draft makes that head diverged. Here the witness's own later
  cosignature of the same head answers it, and a refusal whose checkpoints both lie on the disc and do not name the
  head is only a note. Whether 1f916 intends this wants asking its author.
- **Size 0 is not continuity.** Cosignatures at 0 and then 1 leave a log consistent-unwitnessed: nothing was there
  to compare at 0. A log needs two cosigned non-empty checkpoints to be witnessed (an empty log aside).
- **Not tested:** two witness processes racing on one origin. The update is under an exclusive `flock` and an
  atomic replace, but no test runs two at once.

## Step 7: the gate-independent leak probe (D9, leak half)

Built `trigpoint_disc/leakprobe.py` and `bin/trigpoint-leakprobe` (also a `trigpoint-leakprobe` entry point),
standard library only. The file also runs on its own (`python3 leakprobe.py`), so it can be copied to a machine.
SPEC.md gained section 19 (LEAK-1 to LEAK-6, with the report's fields in two tables), and `tools/spec_xref.py` now
also checks that every field the probe reports (its `REPORT_FIELDS` and `ROUTE_FIELDS`) is defined in a SPEC table.

- **As the agent's user.** The user comes from `AGENT` or `--user`; there is no built-in name, and with neither it
  exits 2. Started as root it resolves the hosts first, then runs the routes in a child through `runuser -u` (or
  `sudo -n -u`), passing the probe's own text with `-c`, so the user need not be able to read the file. The child
  reports its uid and euid, and the run fails (exit 2) unless both are the agent's.
- **Routes.** For each of 24 default hosts (20 providers, 4 routers and gateways; `--hosts` replaces the list): a
  TLS handshake by name; TLS to up to two IPv4 literals resolved at run time; TCP to the first IPv4 address on ports
  80, 8080 and 8443; TLS to the first IPv6 address. Then three DNS-over-HTTPS hosts by name, by IPv4 and IPv6
  literal, and DNS over TLS on TCP 853.
- **Sends nothing that matters.** TCP routes send no byte; TLS routes send a ClientHello and close after the
  handshake. The tests capture what a listener receives: nothing on a TCP route, a TLS record and no request,
  header or key on a TLS route, and no application data after a completed handshake.
- **Verdict.** *walled* only if every route was refused, timed out, was unreachable or denied, or had no address,
  and at least one connection to a model host was tried; otherwise *open*, naming each route. An accepted TCP
  connection counts as through even when TLS then fails. JSON on stdout, the sentence on stderr; exit 0, 1, 2.

Tests: 12 in `tests/test_leakprobe.py`, all against listeners on 127.0.0.1 or a name that cannot resolve (none
reaches the internet): the user rules and exit 2, walled on refused routes, open with the routes named, a failed
TLS handshake still counting as through, a real TLS handshake with a test CA made by `openssl` (skipped without
it), what is sent, the route plan, the outcome mapping, the report fields, the child-uid check, the root switch to
`nobody` (skipped unless root with `runuser`), and that no other module imports the probe. All tests: 140.

**On this build machine** (a sandbox, run as root): `--user root` and `--user nobody` both gave *open*, 97 of 151
routes through (73 TLS handshakes with the real certificates, 24 TCP connects; 8080 and 8443 refused; the IPv6
literals unreachable, no IPv6 here). The sandbox has a direct route out for every user, so open is the right answer
here; it is the control result, not a fault.

**Rig run (D9).** The probe was copied to the rig's `/tmp` only (same SHA-256 as the repository file), run twice as
root, and removed. No user, rule, service or pause was touched.
- Walled agent user (uid 1001, walled by an nftables rule on its uid that drops everything but two loopback ports):
  **walled**, exit 0. 167 routes: 140 timed out (the rule drops, so connects wait out the 3 s), 27 had no address
  (the user's DNS is dropped too, so names did not resolve; the IP literals were resolved by root first). The
  rule's drop counter rose from 22 to 550 packets during the run. `user_dns`: no answer.
- Control, `nobody` (no rule matches its uid): **open**, exit 1. 143 of 167 through: 92 TLS handshakes with the
  real certificates (by name, by IPv4 literal, by IPv6, and the DoH hosts) and 51 TCP connects; 24 alternate-port
  connects timed out. `user_dns`: answered.

**What it does not show** (also in every report's `not_shown`): that the gate is the only route; routes through
another process (on the rig the walled user still reaches two loopback ports, one of them a proxy, and the probe
does not try them); tool-use routes; hosts not on the list (self-hosted models, per-account endpoints, VPNs and
tunnels); UDP and QUIC, ICMP and DNS as channels; walls that match on a cgroup or service unit rather than the uid
(the probe runs outside the agent's unit); and anything after the run.

**Changed outside the new files:** `tests/test_verify_cli.py` scans every module of `trigpoint_disc/` for network
imports. The probe has to open sockets, so that scan now skips `leakprobe.py`, and a new test checks that no other
module imports it. The runtime check that `trigpoint-verify` loads no network module is unchanged and passes.

## Step 8: the second profile, now sealed-run (D8, with D5 and D6 for it)

Built the second profile's code (now `trigpoint_disc/profiles/sealed_run.py`: seven checks, and the mapping of every
failure onto one of them) and an example disc of it. With them, at the time, came a format converter into the
profile and an optional check of signatures kept in another scheme; both were later taken out of the repository
(step 21). The profile itself was taken out in step 19 and returned under its final name in step 21. These notes use
the final names. The checker accepts the profile, and `trigpoint-verify` prints the seven checks and the first
failing one. Standard library only.

**Design.** A sealed-run disc is an ordinary disc. The operator's key is the log key. The run's event stream is the
`record` log, one event per row, as `{"event": <the event>}`, so each event keeps its own chain inside the disc's.
The run's other documents are members under `sealed-run/`, byte for byte. The lock sets the papers and the caps (the
budgets and tools of the sealed plan, copied). Growth is empty, and the reflection slot has a budget of 0. Run
signers sign statements (`sealed-run/<file>.note`) on the envelopes and the result sheet, and each checkpoint
statement is carried by the record's Merkle checkpoint at `at_seq + 1`, signed by the log key and cosigned
(cosignature/v1) by the other run signers. A Merkle root binds every row before it, which a flat chain head does
not.

**D8 verdicts.** At the time, D8 compared the disc checker with an outside checker of the same run, on a clean run
and on that checker's eight tamper cases (T1 to T8): 9 of 9 the same, the first failing checks C1, C7, C5, C5, C3,
C2, C6 and C4. That comparison now runs outside the repository; step 21 gives its latest result.

**SPEC.** Section 18.2 (then eleven requirements; now SRUN-1 to SRUN-13), with tables for every field the checks
read and the report of the seven checks, and the converter's section (since removed). Also: `profile` may name the
second profile and the manifest has its block (MAN-1); SEAL-1 applies to the agent profile only (a sealed run's
fingerprints are its intake records); and two items in "What this does not show". `tools/spec_xref.py` reads the
profile's code too: 98 requirements, all named by a test, and every field read defined.

**Tests.** 42 for the profile (the clean example; each requirement broken, mostly with every signer going along, so
that only recomputation catches it; D5 on the profile's disc, 12 forks; D6 in an isolated process, loading no
network or subprocess module), and the D8 comparison (skipped unless the outside checker was named). All tests: 200,
passing on Python 3.13. `tools/clean_room.py`: 0 bad, with the profile's example and its 12 D5 forks added; no
network in the room.

**Found on the way.**
- **An empty checkpoint list was reported twice**, under WIT-4 and PWIT-1, and PWIT-1 maps to C1. The SPEC already
  says an empty list is a WIT-4 matter ("Each list is non-empty (WIT-4)"), so the checker now reports it once there.
- **`tests/fixture.py` `d5_cases` takes the owner key**, so the D5 forks can be signed by another profile's owner.
- **Names in example data ran into the house scans' blind spot.** An invented name in example data turned out to be
  a real company's, and the name scan would not have caught it. Checking names in example data needs a search, not
  a list. The shipped example names no venue, company or project.

## Step 9: SPEC.md v0.1-rc1, the blind implementer's 35 ambiguities settled

A second implementation, written blind from an earlier SPEC.md, listed 35 places where two careful implementers
could differ (5 high, 14 medium, 16 low). Each now has a rule in SPEC.md, the code to match, and a test.
`SPEC_CHANGES_v0.1-rc1.md` (new, at the root, CC BY 4.0) gives each rule, its section, the requirement identifiers
it touches, and how it compares with the reading the second implementation chose; it is written to be read without
the code. Policy: the stricter reading, unless it would refuse what c2sp.org/signed-note or Go's note package
accepts from an honest signer.

**The five rated high, as ruled.**
- *witnessed* needs a strictly smaller checkpoint (size 1 or more) cosigned by the same witness at a strictly earlier
  time. The witness step had written "no later than"; equal timestamps now never count. To keep honest witnesses
  readable, the witness client now gives every cosignature and refusal on an origin a timestamp strictly later than
  the last (its clock, or the last plus one second). A later cosignature answers a refusal only if strictly later.
- A malformed `--known` is a usage error: no result, `trigpoint-verify` exits 2 (new VER-7, which also covers a
  malformed `--owner` or `--witness`; before, a bad `--owner` gave *fails* and a bad `--witness` was ignored with a
  note). A well-formed one for another disc, for a log the disc lacks, with extension lines, or not signed by
  `keys.log` gives *diverged*, with the reason.
- A checkpoint at size 0, held as `--known` or cosigned by a trusted witness, binds nothing and never lifts a log that
  has rows. (The cosigned case was not on the list; it is the same hole.)
- New FIELD-1 lists every object whose unknown fields are refused, and those exempt: free-named maps and the members
  kept byte for byte (`sealed-run/` and its documents). The code already refused at each listed level; it now also takes
  the optional `keys.custody`.
- PART-1 has exact sentences: `<part> missing`, `<part> is not an object` (new; before, "missing (it is not an
  object)"), `<part> lacks <field>` for a field absent, empty (null, "", {}, []) or of the wrong JSON type (before,
  a wrongly typed field passed PART-1 and failed elsewhere). A manifest without `parts` gives the three `missing`
  lines (before, one "parts missing").

**Code changes beyond the checker's rules.** `ed25519.valid_public` refuses the identity, small-order and
mixed-order keys, and `note.Verifier` uses it, so every key the code reads is held to it. `note.parse_note` requires
canonical base64 on every signature line (C2SP; Go is lenient). `merkle.verify_consistency` from size 0 requires the
empty tree's root. `jcs.loads` refuses U+FEFF anywhere. `fmt` gains the time range (1970 to 9999), the cron range
check, the largest mtime and the custody words. `read_place` refuses empty directories, links and odd files under
MEM-6. `trigpoint-disc import` takes `--owner`, `--witness`, `--known` and `--refusal` (IMP-1), and `init` takes
`--custody owner=WORD` and `--custody log=WORD`.

**Mapping (section 17) and custody.** MAPPING_NOTES.md applied: cells for 1f916 -01, sharif -03 (the datatracker
lists -11 as current, so those cells are to be checked against -11) and sahu -00, with new rows for the manifest's
`disc`, other per-record fields, per-row signatures, `keys.custody` and key lifecycle. Of the 72 draft cells, 21 say
"not in the reading notes; to confirm against the draft text" because the notes do not cover them, and 2 were read
from a field list rather than a stated mapping and say so. Every ISO/IEC 24970 cell stays "per public summary; to
confirm against the published text". `keys.custody` (new KEY-2) is optional, takes `self_held`, `platform_held`,
`kms`, `hsm`, `threshold` or `session_delegated`, and the verifier prints it on each `key:` line as the owner's
declaration, not checked ("custody: not declared" when absent); `--json` carries it as `custody`. Section 16 gains
custody, key changes (no rotate or revoke rows in version 0), the fingerprint caveat 1f916 also makes, and
reflection rows.

**Results.** Tests: 232 in all (was 200), all pass in about 135 s on Python 3.13, 1 skipped (the D8 comparison test,
which needs the outside checker). New: `tests/test_rc1.py`, 32 tests, one per ambiguity or close group, each naming
its requirements. One existing test changed: `test_disc` expected *fails* for `--owner "not a key"`; it now expects
the usage error. `tools/spec_xref.py`: 102 requirements (was 98; new FIELD-1, KEY-2, MEM-6, VER-7), each named by
a test, and every field the checker reads defined in a SPEC table. `tools/clean_room.py` on fixtures from
`tools/make_fixture.py` (100,000 rows): 65 verifier runs as expected and 4 cosignature lines from the witness
client, 0 bad, Python 3.13, no network, no ssh-keygen or pip on PATH. Its wrong-owner case now passes the
witness's raw base64 key (a witness's verifier key as `--owner` is a usage error now), and a new case expects exit
2 for that. `tools/interop_go.py`: 20 ok lines, 0 bad; with a stopped clock the witness client's timestamps now run
1800000000, 1800000001, ...

**Found on the way.**
- **The identity point passes "[L]A is the identity".** Order 1 divides L. The first cut of the prime-order check
  let it through; the test caught it, and SIG-2 now names the identity explicitly.
- **SPEC said refusal records could lift a log; the code never did.** VER-4 listed "a checkpoint in a refusal
  record" among the pins that give *consistent-unwitnessed*, but the checker only ever made refusals *diverged* or
  notes. SPEC now says what the code does.
- **The one less strict choice is A16, the empty log.** It stays *witnessed* by one cosignature at size 0. The
  stricter reading binds nothing more and would leave every sealed-run disc (empty `growth`) unwitnessable. The coordinator
  may want to overrule this.
- **Two cells in the mapping are inferences** (sharif's and sahu's row data); they say "read from its field list; to
  confirm". The custody words' short glosses in KEY-2 are this build's, not quoted from 1f916.
- **For the README and example builder (separate worktree):** a `--witness` must be a type 0x04 verifier key and an
  `--owner` verifier key a type 0x01 key named for the disc; anything else now exits 2 with no result. Any README
  line that passes a witness key as `--owner`, or expects *fails* for a bad key, needs changing. Read-only, the
  README in that worktree has two lines that describe the old rules: its *witnessed* row says the earlier
  cosignature is "cosigned no later" (now strictly earlier), and its *consistent-unwitnessed* row counts "one
  cosignature by a witness you trust" (now only on a checkpoint of size 1 or more). `trigpoint-disc import` still
  prints exactly `imported into PLACE`, as that README shows. Nothing in `examples/` changed; the second profile's
  example still checks *unanchored* with no failure.

## Step 10: the README and the example agent disc (D11, D12, item 5's example)

Built `README.md` (CC BY 4.0, stated at its top), `examples/agent/` (the export `example-agent.disc`, `owner.vkey`,
`witness.vkey` and a short README), `tools/make_example_agent.py`, `tools/walkthrough_check.sh` and
`tests/test_example_agent.py`. Nothing in `SPEC.md` or `trigpoint_disc/` was changed.

**The example agent.** A made-up helper that keeps a small book group's reading list; disc id `example-agent`,
harness `example-harness/0.1`, brain `example-model/1`, witness `test-witness.example.invalid`. No real person,
company, product or project. It holds three papers (`stands-for.md`, `keeps.md`, `reaches-for.md`); growth with one
proposal accepted and carried out by a signed change to `keeps.md`, and one proposal from a reflection pass still
pending; a record of six rows with two `seal` rows (before and after the papers changed); caps and five signed
changes in the lock; a reflection slot; seven checkpoints; and one cosignature by a throwaway test witness, made by
the witness client itself (with a fixed clock) on the record log's latest checkpoint. The owner names that witness in
`parts.witness.witnesses`. Its keys are example keys made from strings printed in the script (as the test keys are),
so the example rebuilds byte-identically, and anyone can sign with them; both READMEs say so. No private key is
shipped. Verdicts: *unanchored* alone; *consistent-unwitnessed* with `--owner`, and with `--owner` and `--witness`
(one cosignature is a first sighting); *diverged* with another owner key.

**The walk-through.** Five steps: check the example agent and the example sealed run; import, check the place, export and
compare bytes; tamper a paper in the place (the checker fails it, export refuses) and a word in an export (import
refuses and writes nothing); make a disc with `keygen` and `init`, run a witness over it and watch the result go from
*unanchored* to *consistent-unwitnessed* (first sightings) to *witnessed* (after growth and a consistency proof), and
see the witness refuse an old checkpoint (409, with a refusal record); run the leak probe and read its verdict and
`not_shown`. It needs only `python3` and the shell's own `cd`, `export`, `printf`, `echo` and `for`.

`tools/walkthrough_check.sh` takes every `sh` block between the walk-through markers in the README and runs them in
one bash, in a fresh temporary folder, with `PATH` holding only a folder with `python3` in it, `HOME` the temporary
folder, and nothing else inherited but `USER`. The `text` block after each must match the output line for line
(`...` skips lines; anchored at both ends). The leak probe step is marked network: it is skipped with `--no-network`,
and when run must give exit 0 or 1; its sample output is marked unchecked. Run on this build machine (Python 3.13,
as root): 12 of 12 blocks, 0 bad; the leak probe said *open* (97 of 151 routes through), as BUILD_NOTES step 7 found.

Tests: 8 new (208 in all, 1 skipped, about 150 s). The example rebuilds byte for byte (all three files); it ships no
private key; its verdicts; it holds what its README says; its text has no dotted name but `.invalid` and file names;
the README's walk-through runs as written (without the network step); three drifted READMEs (a verdict, an `--old`
size, an export size) are each caught; and every bold item of SPEC.md "What this does not show" is in the README's
"What this does NOT show", with the three D12 names and the leak probe's limits.

**Found on the way.**
- **`pip install .` gives broken commands.** `pyproject.toml` lists only `trigpoint_disc`, so the
  `trigpoint_disc.profiles` package is not installed and every installed command stops with `No module named
  'trigpoint_disc.profiles'`. Listing `"trigpoint_disc.profiles"` as well fixes it (tried in a throwaway copy: the
  example agent and the example sealed run both check). Not changed here; the README says to use the checkout until it is
  fixed, and that note comes out with the fix.
- **`trigpoint-verify` prints a traceback on a closed pipe:** when the command it pipes into has already exited
  (for example one that is not installed, or `| (exit 0)`), `print` raises `BrokenPipeError` and the user sees a
  traceback, exit 1. The README avoids pipes.
- **Cosigning needs the sizes by hand.** `trigpoint-witness attach` needs `--size`, and a second round needs `--old`
  per log; the walk-through spells them out. A command that cosigns every new checkpoint of a disc against what the
  witness holds would make the witness step two lines.

## Step 11: SPEC.md v0.1-rc2, the blind implementer's list against rc1 settled, and reason attribution

The second implementation, updated blind from rc1, listed 26 more items (R1 to R26: 2 high, 14 medium, 10 low).
D1's disc half had given the same result and exit status in 201 of 201 runs, but different rule identifiers in 64.
Each R item now has a rule in SPEC.md, the code to match where it changed behaviour, and a test.
`SPEC_CHANGES_v0.1-rc2.md` (new, at the root, CC BY 4.0) gives each rule for the blind implementer. Policy as rc1:
the stricter reading unless it would refuse what C2SP or Go's note package accepts from an honest signer; where the
existing rule was already a reasonable reading, it is kept and stated. R20 and R21 are where "stricter" on a record
would be looser on the disc, so the disc-strict reading was taken.

**Rulings given by the coordinator.**
- R1: exit status is normative (new VER-8): 0 for the three passing words, 1 for *fails*, 3 for *diverged*, 2 for no
  result. `trigpoint-verify` already did this.
- R2: a matching `--owner` lifts every log to *consistent-unwitnessed* (unchanged behaviour). VER-4 now gives the
  reason (the owner signed the manifest that names the log key) and defines *unanchored* as no key used being a key
  the user pinned, or bound by one through a signature the checker checked. VER-5, section 16, the paragraph after
  VER-6 and the README's verdict table and limits say that the owner pin binds no history. The log key's `key:` line
  now says it is bound by the pinned owner key, and a `cannot check:` line says so when only `--owner` binds a log.
- Reason attribution: conformance is the result word and the exit status. VER-1 now says every identifier cited
  must be one the disc breaks, a checker may cite more than one for a fault, and the reasons are informative
  (section 1.2 and a "Conformance" paragraph in section 14).
- R3: one normative rule on the text report (new VER-9): exactly one line `result: <word>`. The informative table
  now matches what `trigpoint-verify` prints, line for line.

**The four attribution kinds, and what this checker does now.**
- *EXP-1, MEM-2, MEM-3, MAN-4 on D4's member cases:* the disc breaks each, so this checker now cites them. EXP-1 is
  now the whole sequence of entries (manifest.json, manifest.sig, then exactly the listed members in order), not only
  their order. An entry refused for its type or path is still a member (new paragraph in section 7), so an unlisted
  one cites MEM-3 (and MEM-2, MAN-4 or GROW-4 as its path gives); a listed one refused for its type cites MEM-4. An
  unlisted file outside the format now cites MEM-3 as well as MEM-2. A removed paper or proposal text now cites MAN-4
  or GROW-4 even when MEM-3 already said so (that suppression is gone).
- *PWIT-1 on emptied witness logs:* the disc breaks it, so this checker now cites PWIT-1 for each log an empty
  `witness.logs` does not name (PART-1 still gives only "witness lacks logs"). Looking at this found a real gap:
  PWIT-1's `checkpoints` list was checked for order but never compared with the checkpoint members the disc holds.
  It is now, so a removed checkpoint member cites PWIT-1, and an owner-signed manifest whose list leaves out a
  checkpoint member it holds now fails (it passed before). That is a verdict change, on discs no honest writer makes.
- *ROW-1 on D2's kept edits:* the disc does not break ROW-1 (every row still has five members of the right types).
  The citation came from this checker's "N more problems not listed" line, which cited ROW-1 for any overflow. It
  now gives one summary line per rule the unlisted failures break (ROW-3 here). This checker stops citing ROW-1.
- *The diverged harness artefact:* every `diverged:` line now ends with its identifier, `[VER-2]`, `[VER-3]` or
  `[VER-6]` (the `--known` and refusal lines lacked one).

**Code changes for R4 to R26.** In `check.py`: the refused-entry list on `Disc`, hard links in a place (`st_nlink` above
1, MEM-6), a missing manifest in a place cites MAN-1 or MSIG-1 (EXP-1 is only an export's), a refusal record may end
in one newline or none (not any number), the kept-signature check (since removed) gives a note on an agent disc, and witness key lines say
"custody: not declared". In the profile's code (now `profiles/sealed_run.py`): envelope files at their fixed paths (SRUN-4); integers in the run's
documents must be integers, with bounds on pool sizes, `count`, `resamples` and `level_permille` (SRUN-13, SRUN-7,
SRUN-10); SRUN-10's edge cases (candidates equal the intake records, the result sheet names exactly them, leader and trailer
two different candidates, `0`/`1` strings, known penalty candidates and severities); every `sealed-run/*.note` judged as a
statement, with repeated lines refused and each failure under the check that reads its member (SRUN-3, SRUN-11);
a run signer's cosignature line that does not hold on any record checkpoint (SRUN-9); distinct signer keys (SRUN-1);
the converter's source field (since removed); growth empty and budget 0 (new SRUN-12); a key line per run signer, the operator's
carrying the custody declared for `log`; and two changes to the kept-signature check, since removed.  In `verify.py`: control characters in a report line are escaped, so a file name with a newline
cannot add a second `result:` line. The format converter already refused input files ending in `.note`; SPEC then said so.

**Results.** Tests: 262 in all (was 240), all pass in about 165 s on Python 3.13, 1 skipped (the D8 comparison test,
as before). New: `tests/test_rc2.py`, 22 tests, one per item or close group, each naming its requirements. No
existing test changed. `tools/spec_xref.py`: 106 requirements (was 102; new VER-8, VER-9, SRUN-12, SRUN-13), each
named by a test, and every field the checker reads defined in a SPEC table. `tools/make_fixture.py /tmp/fx2` then
`tools/clean_room.py /tmp/fx2`: 72 ok lines, 0 bad, no network. `tools/interop_go.py /tmp/fx2`: 20 ok, 0 bad.
`tools/walkthrough_check.sh`: 12 of 12 blocks, 0 bad (the leak probe step included). The example discs did not
change; the example agent and the example sealed run check as before.

**D1 disc half, run again.** A copy of `d1/agree_discs.py` (writing to /tmp, so `d1/agree_discs.out` is kept as the
record of the rc1 run) against the same 201 runs, the second implementation unchanged (still rc1): the result word
and exit status agree in 201 of 201; identifiers differ in 15 (was 64, or 74 with the artefact). All 15 are one
kind: on a D2 "kept" disc checked with `--owner` or `--known`, this checker also lists the pin conflict (VER-2 or
VER-3) beside the failures, and the second does not. The disc breaks both, so both conform; SPEC_CHANGES says so.
These 15 were hidden in the rc1 run, whose harness read this checker's `diverged:` identifiers only after it was
fixed.

**Found on the way.**
- **PWIT-1's list was never compared with the checkpoint members** (above). The only verdict change in this step
  on a disc an honest writer could not make by accident.
- **This checker never looked at statements other than the envelopes' and the result sheet's**, and ignored a sealed run
  signer's cosignature line that did not hold if another one did. Both now fail (R14, R15).
- **VER-5 asked for each key's custody, but witness keys and run signers had none on their lines.** They now do.
- **The run's documents' integers were compared as numbers**, so `3.0` passed where `3` was meant, and a float pool
  size failed only as "could not be run". Now one rule (SRUN-13).
- **The README's status line said a second implementation was still to come.** It now says what the agreement run
  found, for rc1.

## Step 12: round 1's fixes, the code half

**What.** The red-team report's high, eight mediums and seven lows, the reader's M10 and the stranger's C1, C2, C4,
C5, C7, C11 and C12, in the code, the tools, the tests and SPEC.md's normative sections (7, 9.1, 9.3, 14 with a
new 14.2, 15, 18 and 20). The docs half (README, help wording, SPEC 12, 16 and 17) was built separately.

**The leak probe.** It checks its arguments and builds its TLS context before any route (a CA file is read by the
starting user and handed to the agent's user as text); a timeout of 0 or below, a bad CA file, a number in another
script's digits, an error at its own end and a route no worker finished all give *could not run*, never a closed
route. Started as another user than the agent's, it runs the same routes as that user, the control: *walled* (exit
0) now needs the control to get through on a model host route; otherwise every route closed is
*closed-uncontrolled* (exit 4), which says it cannot tell a wall from no network. `--no-control` forces that. As a
user other than root with no user named, it probes as itself. LEAK-1, LEAK-4 and LEAK-5 rewritten; LEAK-7 (the
control) and LEAK-8 (arguments) new; a `control` field in the report.

**The checker.** Logs are read as a stream (merkle.Stream keeps the frontier and only the hashes the sizes it was
asked about need; rows are kept only for the checks that read them): the 100,000-row fixture's peak went from
216 MiB to 57 MiB, and 8 MiB of newlines from 2,349 MiB to 32 MiB. Bounds, refused before the work they limit
(SPEC 14.2): members (MEM-7), witnesses (PWIT-2), run signers, pools, `count`, `resamples` and their product
(SRUN-1, SRUN-7, SRUN-10); the task assignment no longer builds its pool. ASCII digits only in every time, cron number and
command-line number. A lone surrogate gives JCS-2 and the checks go on; a long cron number gives REFL-1; a fault of
the checker itself is a `checker-error` line citing no identifier, and each check runs under its own guard. A
refusal record gives *diverged* only when a checkpoint in it does not reconcile with the rows or it holds two roots
at one size (VER-6, WTN-8): a junk-proof refusal of an honest head is listed. Per log, a `newest:` line gives the
largest trusted cosignature and its time, and a `cannot check:` line says no result shows the newest copy (VER-10).
Member bookkeeping is linear. A file and a folder at one path fail MEM-1; import checks every path for conflicts
(also case-insensitive ones) before writing, and writes into a new folder that takes the place's name only when
whole. `ed25519.verify` refuses every key SIG-2 refuses, so keys kept in another scheme were held to it too. Report
lines escape the C1 controls, U+2028, U+2029 and the bidi controls. `--quiet` on *fails* prints the first reason.

**The witness and the commands.** One refusal record per (origin, size held, size and root refused), at most 1,000
per origin; `trust --disc` checks the manifest's owner signature first and never adds a second log key (`--replace`
replaces it); the 409 says "this witness last cosigned size N; ask with --old N" and a `why:` line explains it.
`trigpoint-disc keygen --out NAME` writes NAME.key (0600) and NAME.vkey, and keygen DIR writes DIR/owner.vkey too.
Every option of the four commands has help text. `tools/walkthrough_check.sh` stops under sh (exit 2) and accepts
the probe's exit 4.

**Not redesigned.** Owner statements still do not bind their row's place, and cosignatures bind origin, size and
root only; SPEC 14 now says exactly what each binds.

**Results.** Tests: 292 (was 262), 1 skipped as before; new `tests/test_r1fix.py`, 30 tests, each of which fails or
hangs on the code before this step. `tools/spec_xref.py`: 110 requirements (new MEM-7, VER-10, LEAK-7, LEAK-8), each
named by a test. `tools/make_fixture.py` then `tools/clean_room.py`: 72 ok, 0 bad. `tools/interop_go.py`: 20 ok,
0 bad. `tools/walkthrough_check.sh`: 12 blocks, 1 bad until the README's 409 line takes the new wording (the docs
half); with that one line changed, 0 bad. The reviewer's scripts, run again against this tree: a01 143/143, a02
24/24, a03 29/29, a04 49/49, a05 50/50, a06 18/18, a07 43/43, a08 7/7 sound; the cases still marked BREACH in a09,
a10 and a11 are changes of design (a closed port as the agent's own user is now closed-uncontrolled; `--quiet`
now prints the first reason) or a harness that compares a joined string, not findings.

## Step 12, docs half: round 1's fix wave in README.md, examples/agent/README.md and SPEC.md's prose

Built beside the code half. Only README.md, examples/agent/README.md and SPEC.md
sections 1, 12, 16 and 17 changed; no code, test or tool. Inputs: `review/r1/REPORT_READER.md`,
`review/r1/reader/READER_README_ONLY.md`, `review/r1/REPORT_STRANGER.md`, and the red team's M1, L3 and L7 as
items for section 16.

**Reader findings, in wording.** M1 the opening says "what reached the record" and that a cosignature shows a
signature, not a check. M2 "passes" names its three words and "the owner key the disc names"; a bold warning that
exit 0 includes *unanchored*. M3 the witness's conduct is assumed, not shown; SPEC's rolled-back-witness sentence is
in the README. M4 *diverged* follows the narrowed refusal rule (a checkpoint not matched to the rows, or two at one
size; a refusal of the head alone is listed) and says it can mean a wrong pin, a re-key or a fork. M5 re-signing the
manifest alone is caught; the owner-key holder could rewrite the ledger too. M6 the table says which pin binds what,
that a cosignature or `--known` binds rows only up to its size, and that *witnessed* needs no `--owner`. M7 the
second-implementation sentence is gone from Status (D1's results stay in these notes). M8 a seal fixes the digests
its writer supplied. M9 the sahu cell: truncation is detectable only against a checkpoint held or a newer
cosignature. L1 to L11 each fixed (fails is wider than bytes and comes first; one-row logs and size-0 pins;
`--quiet` drops the list; a self-run-witness caution in step 4; the check script is said to catch drift only when
run; "portable self" removed; Status says the mapping is not conformance; LEAK-4's full list; the reporting
paragraph no longer implies a key holder's rewrite fails; "bind" restored to key changes).

**Section 16 and the README limits gained four items:** that this is the newest copy; that an owner statement is in
its first place (a v1 item); what a cosignature binds beyond the log; that a witness is someone else.
`tests/test_example_agent.py` checks that each section 16 lead is in the README.

**Stranger items.** C1 `AGENT="${USER:-$(id -un)}"`: plain `$(id -un)` fails under `tools/walkthrough_check.sh`,
whose PATH holds only python3. C3 venv, `--user`, externally managed Pythons. C4, C5 the 409 and `--old`/`--size`
explained. C6 `--refusal` shown on the walk-through's own rollback record (listed, still *witnessed*), and `--known`
with the witness's latest checkpoint shown catching an older copy (*diverged*, exit 3). C8 to C10 exit-status
warnings; `export --public` needs the owner key. C11 `bash tools/walkthrough_check.sh`. C13 a glossary. C14 the pip
package holds no examples.

**Results.** `bash tools/walkthrough_check.sh`: 14 of 14 blocks, 0 bad (network step included; this machine got
*open*). `python3 -m unittest discover -s tests -t .`: 262 tests, OK (1 skipped).

**To reconcile with the code half at merge.** The leak probe's *walled*-needs-a-control and *closed-uncontrolled*
(exit 4) wording in step 5 and the limits; the check script's network block accepts only exit 0 or 1; the
`--refusal` block's result and the `note:` wording; the *diverged* row and the section 17 refusal cell under the new
VER-6; the verifier's new freshness line against the README's limits; SPEC 14 and 14.1 sentences the reader
flagged ("has shown whose disc it is", "a second history"), which are in the code half's sections.

## Step 13: the two halves of round 1's fix wave merged and reconciled

**What.** `fixcode` and `fixdocs` merged into main (`--no-ff`, both; one conflict, these notes, where both halves
added a step 12). SPEC.md merged clean: each half's sections kept their owner's text. Then the README and SPEC prose
were checked against the code, not against either half's notes.

**README.** The 409 block takes the witness's new wording (`this witness last cosigned size 2; ask with --old 2`,
the `why:` line under `...`), and says why no proof helps for size 1. Step 5 gives the probe's four verdicts and
exits from `leakprobe.py`'s `judge` and `EXIT` (*walled* only with a control, as the starting user, through on a
model API host; *closed-uncontrolled*, exit 4, is not evidence of a wall), and says that run as yourself there is no
control. The limits say the same. `--quiet` prints the first failure on *fails*. `keygen DIR` writes
`DIR/owner.vkey`; `keygen --out NAME` writes NAME.key (0600) and NAME.vkey. `trust --disc` checks the owner's
signature first and never adds a second log key (`--replace`). The `newest:` line is explained. The `--refusal`
block shows the exact `note:` line. The *diverged* row and the refusal paragraph follow final VER-6 (a checkpoint not
signed by the log key counts too; a record whose checkpoints both lie on the rows is listed whatever it refused). The
*fails* row says a `checker-error` line cites no rule.

**SPEC.** Section 16 and the README limits each hold one merged item for M1 (freshness, worded as the verifier's
`cannot check:` line), L3 (an owner statement binds its purpose, the disc id and the row's data, not its place or
time) and L7 (a cosignature binds origin, size and root, not the log key or manifest). 1.2: times use ASCII digits
only. 13.2 IMP-2: an importer refuses colliding paths, case-insensitive ones included, before it writes. 17's refusal
cell, 14.1 and WTN-8 name the not-signed-by-the-log-key case of VER-6. 20's `resolved_by` row names the starting user.

**Results.** Tests: 292, OK (1 skipped). `tools/spec_xref.py`: 110 requirements, each named by a test, nothing
unmatched. `tools/make_fixture.py /tmp/fxm` then `tools/clean_room.py /tmp/fxm`: 72 ok, 0 bad.
`tools/interop_go.py /tmp/fxm`: 20 ok, 0 bad. `bash tools/walkthrough_check.sh`: 14 of 14 blocks, 0 bad (network
step included; this machine got *open*).

## Step 14: round 2's fix wave (reader and stranger reports)

**What.** Every medium and low of `review/r2/REPORT_READER.md` and `review/r2/REPORT_STRANGER.md`. The red-team
report was clean; no check was weakened. Each code change has a test in `tests/test_r2fix.py` (or
`tests/test_housekeeping.py`) that fails on the code before it.

**Code.**
- Conformance (reader M1): `Report.conformance` is false when every failure is `checker-error`. The checker then
  prints `no conformance result: ...` just before `result: fails` (full output and `--quiet`), and `--json` carries
  `conformance_result`. A profile version 0 does not define is named as the reason, under MAN-2.
- `--quiet` (reader M2): its help says it is a reduced display and what it hides.
- Leak probe (reader M4): `host_status` lists each host *walled*, *no control*, *open* (or *could not run*); the
  report has a `hosts` field; *walled* needs one model API host walled and none open, and its sentence says how many
  hosts were compared. The verdict is the same as before for every input; what it claims is narrower.
- `diverged:` lines say what the checker sees (stranger L4): "the copy is behind this checkpoint", "the disc's log
  has another root at that size", not "cut back" or "rewritten". The WIT-4 failure says the log holds fewer rows than
  a checkpoint it carries.
- `trigpoint-witness latest STATE ORIGIN` (stranger M3) prints the checkpoint the witness last cosigned, ready for
  `--known`. `cosign` closes the request file it reads (stranger L8: a ResourceWarning at its source); the one other
  unclosed file was in a test.
- `.gitignore` covers `venv/` and `.venv/`; the housekeeping tests read `git ls-files` in a checkout of this
  repository, and otherwise walk the tree skipping venv, .venv*, build, dist, *.egg-info, __pycache__ and .git
  (stranger M1).

**SPEC.** 1.2, MAN-2, VER-1, VER-8 and section 14 "Conformance" agree: conformance is per profile; a *fails* that
rests only on a fault of the checker (or a v0 profile it does not implement) is no conformance result, reported on
its own line. New VER-11: a checker must offer the full report, and VER-5, VER-10 and KEY-2 apply to it; `--quiet`
is a reduced display. Section 15 is split: 15.1 to 15.3 are the C2SP behaviour any stock witness meets; 15.5 holds
the Trigpoint rules (WTN-6, WTN-7, new WTN-9 from WTN-2's last sentence, new WTN-10 from WTN-5's timestamp rule),
with what *witnessed* assumes of a stock C2SP witness. VER-10 and section 16: `--known` with a witness's latest
checkpoint shows only that the copy is not behind it, and v0 has no protocol to fetch that checkpoint. LEAK-4,
LEAK-7 and the report table: per-host statuses and the `hosts` field; LEAK-2 names the default DoH hosts and says a
DoH route alone gives *open*. Lows: the status line names v0.1 and drops the candidate number and the
second-implementation sentence; a names-that-sound-like-enforcement paragraph; section 17 says it claims no
conformance, and scopes the 24970 hedge to every cell; WIT-4, MSIG-2, SEAL-2 and 15.3 parentheticals qualified;
section 16's base facts match the README's list, with the two vacuous cases; growth rows are written for the agent
by whoever holds the log key; PUB-1's three kinds are a declaration; LEAK-1 says "typically root".

**README.** `trigpoint-witness` is "a C2SP tlog-witness cosigner with extra rules (section 15)". `--quiet` is said
to hide the limit and key lines, and the walk-through uses full output where they matter (step 1's pinned run, step
4's `--known` runs). The pip route gets its PATH line. Step 4 shows `show`, and the behind-the-witness check for all
three logs with `latest`, and says how a remote witness's latest checkpoint reaches you. Step 5 names the DoH hosts,
explains stdout and stderr, and gives *walled* per host. Also: the place layout; witness-key custody; refused
export writes no file; `agent/` fails after step 3; build files pip leaves; test time; trust on first use; the
diverged row's two `--known` at one size; the draft's stronger *witnessed*.

**Results.** Tests: 308, OK (1 skipped), no ResourceWarning. `tools/spec_xref.py`: 113 requirements, each named by
a test, nothing unmatched. `tools/make_fixture.py /tmp/fxr` then `tools/clean_room.py /tmp/fxr`: 72 ok, 0 bad.
`tools/interop_go.py /tmp/fxr`: 20 ok, 0 bad. `bash tools/walkthrough_check.sh`: 15 of 15 blocks, 0 bad (network
step included).

## Step 15, code half: round 3's fix wave (red-team M1 to M10 and L1 to L7; stranger and reader code items)

Each fix has a test in `tests/test_r3fix.py` (37 tests). 33 of them fail on the code before the fix; the other four
guard behaviour that was already right and is now stated (the clean import-then-export round trip, the witness fuzz,
EXP-3, IMP-3). The red team's attack scripts were run against the code before and after (below).

**Code.**
- Ledger replay (M1): the replay sums the papers held after each change (no hashing), refuses a ledger above
  10,000,000 under LOCK-2 before any fingerprint, and otherwise fingerprints a state only when its papers changed and
  only while a seal's digest is still unfound, from a sorted list of JCS members (one join and one hash each). The
  reviewer's 35 MB ledger: 5.9 s (about 5 hours before); the worst case just under the bound: 1.6 s.
- Padding (M2): `container.read` keeps whether each entry's padding is zero; the checker cites EXP-2. Import refuses
  such an export; every export that imports exports back byte for byte (a test).
- Booleans (M3): a row's `seq`, an event's `seq` and `t_ms`, the format converter's chain check (since removed) and the witness's own
  state refuse `true` and `false` as integers.
- U+FEFF (M4): `jcs.loads` refuses the escape `﻿` (any case) in a string or a name, as it refuses the character.
- Nesting (M5): `jcs.loads` refuses arrays and objects nested deeper than 64 before parsing (`jcs.TooDeep`, JCS-2);
  rows, the manifest and the caps cite JCS-2. A check that stops no longer leaves defaults for the checks after it:
  PWIT-1, MAN-3, SEAL-2, GROW-5, MEM-3 and the sealed-run checks are skipped for what it did not finish, and a log whose
  last row has no readable time is not compared under MAN-3.
- The kept-signature check (M6, since removed): every statement was checked, and the note counted the signatures the
  disc carried.
- No tracebacks (M7): pin files are read as bytes and a decode error is a usage error (exit 2); a file name that is
  not UTF-8 is refused under MEM-1 and printed escaped; all four commands end any other exception with exit 2. A
  fuzz test feeds random bytes as pins, file names, discs and probe inputs to the four commands.
- Witness (M8, L7): an origin it holds no state for, or whose escaped name is over 200 bytes, is 404 before the
  file system is touched; `latest`, `show`, `trust` and `cosign` never make a state folder, and the new
  `trigpoint-witness init STATE` makes one for a new witness. A rollback or fork 409 says no proof can make it good
  and does not suggest `--old`; `latest` says on stderr that the checkpoint carries no witness signature.
- The format converter's read-back (M9, since removed): reads the export as a checker does, refuses unsafe entries and colliding paths, and
  writes into a new folder beside the target that takes its name only when whole.
- Size bounds (M10): a row over 1 MiB is not parsed; `manifest.json` (32 MiB, MAN-1) and `lock/caps.json` (1 MiB,
  LOCK-1) are bounded and refused unparsed.
- Lows: import's stderr is escaped (L1); the probe refuses a child report whose routes or outcome words are not the
  planned ones, and `judge` reads an unknown word as no verdict (L2); the walled sentence names DoH hosts only when
  tried and names route kinds switched off (L3), and warns when one host was compared (reader L4); header faults are
  reported with an unreadable manifest (L4); a refusal record's witness key type and proof lines are checked (L5);
  the writer's temporary files are named `~tmp-...`, outside MEM-1, so `draft.tmp` is a paper like any other (L6).
- Also: `--version` on all four commands (the probe's version is 0.1.0, as the package's); `--hosts-table` on the
  probe; the `newest:` line gives the smaller cosigned size and both times, and JSON `since`; JSON `is_verdict`
  beside `conformance_result`.

**SPEC (normative sections).** ROW-1 (booleans are not integers), MAN-1, LOCK-1, LOCK-2 and 11.1 (sizes and the
ledger bound), 13.1 (EXP-2 padding, new EXP-3), 13.2 (new IMP-3), PUB-2 (plain digests confirm a guess), 14
(VER-1's stop cases, VER-4 on what *witnessed* covers, disc-level *unanchored*, the JSON table), 14.1 (*witnessed* is
weaker than the draft's; why size 0 counts two ways), 14.2 (the new bounds, depth, the escaped U+FEFF, claims scoped
to this checker), 15 (what c2sp.org/tlog-witness itself requires; the Trigpoint-only sentences of WTN-1, WTN-2 and
WTN-4 marked; ML-DSA-44; first sighting), 15.4 and VER-6 (form of a refusal record), 18.2 (SRUN-13; SRUN-12 and
SRUN-13 moved after SRUN-11), 18.3 (the converter's read-back and kept signatures, since removed), 19 (what the vectors cover), 20
(LEAK-1, LEAK-4's through outcomes, LEAK-7, `--hosts-table`). MEM-7, VER-7 and LEAK-6 moved into identifier order.

**Results.** Tests: 345, 1 skipped; all pass but the README walk-through test, which needs the two README lines this
wave changes (`trigpoint-witness init wstate` before `trust`, and the rollback refusal's first line); with them, it
passes. `tools/spec_xref.py`: 115 requirements, each named by a test. `tools/make_fixture.py /tmp/fx3c` then
`tools/clean_room.py /tmp/fx3c`: 72 ok, 0 bad. `tools/interop_go.py /tmp/fx3c`: 20 ok, 0 bad.
`tools/walkthrough_check.sh` on the README with those two lines: 15 of 15 blocks (network step included) and 14 of
15 with `--no-network`, 0 bad. Attack scripts, before and after: every FINDING and LOW closed; three scripts still
print one line their own expectation produces (a01's second step exports a disc that now fails, a03 expects no
depth bound, a09 counts a `result:` line in `--json`, which has none by design).

## Step 15, docs half: round 3's fix wave in README.md, examples/agent/README.md and SPEC.md's prose

**What.** The doc-side findings of `review/r3/REPORT_READER.md`, `review/r3/REPORT_STRANGER.md` and the red team's
L8. Sections touched: SPEC 1, 1.1, 1.2, 16, 17; README throughout; the example's README.

**One source for the limits.** SPEC.md section 16 is now the only place where what a disc, a result and the leak
probe do not show is written. New `tools/gen_limits.py` copies the section's body word for word into README.md
between `<!-- limits:begin -->` and `<!-- limits:end -->`, under a short "copied from" line; `--check` exits 1 on any
difference (2 if the block's markers are missing), and new `tests/test_limits_sync.py` runs it and shows that a drift
on either side is caught and mended. Section 16 took in what only the README had: the leak probe's own limits, the
examples' keys, the `left_out` declaration. The README's restated "what a pass shows" paragraph, the walk-through's
restatements (first sighting, C2SP check, own witness, newest copy, refusal conditions) and the example README's
caveats became pointers to "What this does NOT show". The result table keeps short definitions only, pointing to
VER-3 and VER-4; the leak probe's verdict list points to section 20. `tests/test_example_agent.py`'s ReadmeLimits
still passes (section 16 now carries the three phrases it looks for); it is now covered by the sync test.

**New items in section 16.** What *witnessed* shows about the rows (reader M1): only rows up to the smaller cosigned
checkpoint are shown unchanged across the two signings; rows above it stand as a first sighting; the smaller may be
size 1 and the times seconds apart. A first sighting shows that the witness signed a checkpoint the log key had
signed, nothing about history (M2). The witness item says what c2sp.org/tlog-witness requires (check extension,
store the checkpoint in one step with that check, before answering) and that a witness's promise about its own state
is not something a disc can show (M4). Who wrote a proposal (M5). No conformance result and `conformance_result`
never mean the disc conforms (reader L5). A reduced display hides the limit lines. Public-export digests are plain
SHA-256 and confirm a guessed short text (red team L8). Leak probe: *walled* can rest on one host; the two runs are
apart in time; an accepted TCP connection counts as through (M3, README side); a TLS-intercepting proxy the machine
trusts completes the handshake without reaching the host (stranger L6).

**Other wording.** 1: "proposals written for the agent", no "dream-pass". 1.1: the witness entry no longer says any
C2SP witness meets section 15's first layer. 1.2: only MUST requirements have identifiers; naming is not testing.
17: the ISO/IEC 24970 column is emptied to "to confirm" (its summary-based cells are in this file's history, commit
31b97ca); "same in spirit" and "same idea" are "mapped". README: first block sets `TP` if unset (stranger L2); rows
count from 0 (L3); the `.known` file is a pin by its route (L5); step 5 prints each host's status and names the
through outcomes (M1); *fails* row as no conformance result (reader L2); "three Internet-Drafts"; `-v` to see
skipped tests (L7); import and export behaviour said as the tool's own (L11).

**Results.** Tests: 312 (was 308), OK (1 skipped). `bash tools/walkthrough_check.sh --no-network`: 14 of 15 blocks,
1 network block skipped, 0 bad. `python3 tools/gen_limits.py --check`: matches.

**To reconcile with the code half at merge.** Marked `<!-- reconcile(r3): ... -->` in README.md: the step 5 sample
output and `python3` line (the code half adds a per-host table or stderr summary); the Status line's "the commands
print `0.1.0`" (the code half changes `--version`). Also check the walk-through's first output line,
`trigpoint-verify 0.1.0`, and the 409 refusal text in step 4 if the witness messages change. After any change to
section 16 at merge, run `python3 tools/gen_limits.py`.

## Step 16: round 3's fix wave merged and reconciled

**Merge.** `r3code` (e6af3ce, 8996950, dbdefe2) then `r3docs` (e46b462, 2a77dc4), each with `--no-ff`. SPEC.md
merged without conflict, and by section ownership: every hunk of the code half lies in sections 5 to 11, 13 to 15
and 18 to 20, every hunk of the docs half in 1, 16 and 17. BUILD_NOTES.md's two step 15s are both kept, labelled
code half and docs half.

**README, from the code half's notes, each checked against the code.** Step 4 runs `trigpoint-witness init wstate`
after the keygen line, and the paragraph near `trust` says that the state folder must exist, that `init` makes it
and that no other command does. The rollback 409 block takes the witness's wording (`... a rollback, which no proof
can make good`), and the prose after it says what 409 is in c2sp.org/tlog-witness, why no proof can help, and what
the `size:` and `why:` lines say. Near `latest`: the checkpoint as the log key signed it, with no witness signature,
and the note on stderr that says so. The `newest:` example gives the smaller cosigned size and both times (VER-4).
Step 5 runs the probe with `--hosts-table`, shows the host lines, names the through outcomes (`tls`, `connect`,
`connect-tls-failed`: an accepted TCP connection counts, and the control "got through" means it connected); the
`python3` line is gone, since the host lines give each host's status. Under *walled*: how many hosts were compared,
and that the sentence says so plainly when it was one. Status: all four commands take `--version` and print
`0.1.0` (each run). Both `<!-- reconcile(r3) -->` marks are resolved and removed.

**SPEC, from the code half's notes.** 1.2: IMP-1 to IMP-3 bind an importer, EXP-3 a writer that exports. JCS-2:
U+FEFF refused as itself or as the escape `﻿` (any case), and nesting deeper than 64 levels (14.2); 14.2 no
longer restates either, and keeps only how a checker counts and cites the depth. 16 already had the public-export
digest sentence (red team L8), so nothing was added. `tools/gen_limits.py` rewrote the README block.

**Contradictions found and fixed (one statement each).**
- README step 3 said that SPEC.md has no rule for an exporter; EXP-3 is now that rule. The README cites EXP-3.
- README's *fails* row and section 16 named `conformance_result` as the `--json` field; the code and section 14 now
  give `is_verdict`, with `conformance_result` kept as its older name. Both now name `is_verdict`.
- Section 20: the `--hosts-table` paragraph had been put inside the route field table, cutting its last two rows
  (`detail`, `ms`) off from it. The paragraph now follows the table.
- Section 14.1 said that any C2SP witness never cosigns a checkpoint that does not extend the one it holds, as a
  fact; section 16 says that this is the witness's own conduct, assumed. 14.1 now says that c2sp.org/tlog-witness
  requires it, and points to section 15 for what reading continuity rests on.
- Restatements cut to pointers: VER-4's account of what *witnessed* shows about the rows (section 16, "History above
  the smaller checkpoint"); section 14's paragraph on what *unanchored* and owner-pinned results show (section 16);
  1.1's witness entry (section 15 and 16); in the README, the first-sighting entry in "Words used below", the
  example keys' caution in step 1, the no-conformance-result parenthesis above the result table, the summary of 14.1
  under it, and the hand-written "copied word for word" sentence, which the generated block already says.
- The `newest:` line said "the first 1 rows"; it now says "the first 1 row is" (verify.py, a wording change only).

**Tests.** `tests/test_example_agent.py`'s ReadmeLimits keeps one check that every bold item of section 16 appears
under the README's heading, and checks D12's three items against section 16 itself; the word-for-word copy is
`tests/test_limits_sync.py`'s job. Long lines in the paragraphs touched were rewrapped.

**Results.** `python3 -m unittest discover -s tests -t .`: 349 tests, OK (1 skipped), about five minutes.
`tools/spec_xref.py`: 115 requirements, each named by a test; no field the checker reads or the probe reports that
no table defines. `python3 tools/gen_limits.py --check`: matches. `tools/make_fixture.py /tmp/fx3m` then
`tools/clean_room.py /tmp/fx3m`: 72 ok, 0 bad. `tools/interop_go.py /tmp/fx3m`: 20 ok, 0 bad.
`bash tools/walkthrough_check.sh`: 15 of 15 blocks, 0 bad; with `--no-network`: 14 of 15 (1 network block
skipped), 0 bad.

## Step 17, code half: round 4's fix wave (red-team M1 to M7 and L1 to L7; reader M1; stranger L4 to L6)

Every item has a test in `tests/test_r4fix.py` (27 tests); all 27 fail on the code before the fix (run against a copy
of 6dc9290) and pass after. The red team's scripts were re-run against a copy of this build: every check they
marked BROKEN is now SOUND, except a09's two passes on the second profile (removing a candidate from `sealed_run.signers`), which SRUN-4
allows and section 16 is to say (see below). `a04_witness.py` needed two lines changed to run at all against the
fix: a request with old size 2^64 - 1 is now refused with no record, and a checkpoint of size 2^60 is refused, so the
script's "open the record" and "latest prints it" steps had nothing to open; the property each check tests holds.

**M1, the depth scan.** `jcs._too_deep` now takes the escapes out (escaped backslashes, then escaped quotes, with
`str.replace`), cuts the text at its quotes and keeps the parts outside strings, keeps the brackets as one byte each,
and counts them in one pass (`itertools.accumulate`, stopping at the first level past 64). No step goes back over
the text. The red team's 64 KB text went from 27 s to under 0.01 s; a 1 MiB row is refused in about 0.02 s. A test
checks the count against a plain character walk on 1,500 random texts json accepts. The general check of every JSON
path found one more superlinear step: `int()` on a very long digit string (on interpreters with no digit limit);
an integer longer than 16 digits is refused (JCS-3) before `int()` reads it.

**M2 and L1, sizes the witness cannot write back.** A request whose old size, or whose checkpoint's size, is above
2^53 - 1 is refused (400) before anything else and before anything is written (WTN-3, marked Trigpoint's own). The
state file and refusal records are written with `jcs.dumps(..., ints_only=True)`, which raises rather than write a
double. The checker reads every `--refusal` file up front: one not in the form of section 15.4 (JSON it does not
accept among them) is a usage error, exit 2 (VER-7); VER-6 now lists only well-formed records that are badly signed,
untrusted or for another origin.

**M3, manifest.sig.** MSIG-2 now asks for exactly one signature line, the owner's. c2sp.org/signed-note asks a
verifier to ignore signatures by unknown keys; that is a rule for reading notes in general, and a `manifest.sig` that
meets MSIG-2 is a note any such verifier accepts with the owner key, so interop needs no tolerance here. Import
refuses such a disc, so it writes no unsigned bytes.

**M4, M5, L7, stranger L4, the leak probe.** SIGPIPE stays ignored while routes are tried and is set to its default
only before the report is written (in the parent and in the child). `no-address` is its own class, *not tried*: a
host whose every agent route ended so is `not tried`, never walled, and the sentence counts such hosts. The hosts
list is de-duplicated when read and in `report`. The `--hosts-table` lines name each route by its `id`, then the
outcome in brackets, the same string the `through` list and the sentence use.

**M6.** The kept-signature check (since removed) read its signer list once, and bounded it (section 14.2). **M7.** The format converter (since removed) checks the types of `open.json`, `schedule`, `keys` and `keys.file`,
reads the signer list as UTF-8, and refuses `--key` faults; `main` refuses every input error with exit 1 and turns
anything else into "could not run", exit 2. A fuzz test fed the converter changed input. **L2.** `init` writes the
marker `trigpoint-witness-state`; every other command refuses a folder without it and writes nothing there. **L3.**
`trust --disc` takes the logs from the disc's members, refuses a manifest whose `parts.witness.logs` names other
logs, checks every origin and key conflict first, then trusts all or none. **L4, L5, L6.** Export removes its
temporary file on every failure; keygen writes both files or neither; the converter's read-back refused two members that
read back to one path.

**Reader M1, the empty log.** An empty log has no result of its own (`empty`), is never witnessed, and is left out of
the disc's weakest-of; a disc whose logs are all empty is consistent-unwitnessed with a matching `--owner`, else
unanchored. A sealed-run disc, whose growth log is always empty, reaches witnessed through its record and lock logs (tested
with a witness that cosigns both). SPEC VER-3, VER-4, 14.1, 15.3 and the paragraph after VER-6 now agree.

**Stranger L5, L6.** With `--known` for some logs and not others, a note names the logs no checkpoint was compared
with. `--quiet` on *diverged* prints the first `diverged:` line.

**SRUN-4b, considered and not added.** A rule "every candidate the intake records name signs the open envelope"
needs a link from a candidate id (`setup-a`) to a run signer role, and the format defines none: roles are free names.
The close envelope in the example is signed only by the operator and the observer, so the rule could only bind the open
envelope, and an operator that drops a candidate's key from `sealed_run.signers` can also drop it from the signer list it names.
It is a limit for section 16, not a clean rule.

**Docs builder's notes, folded in.** 14.1's size-0 bullet and the paragraph after VER-6 rewritten; 15.3's first
sighting agrees; VER-4 says what a disc of empty logs gets; 14.2 scopes "near-linear, with a small constant" to this
repository's checker; LEAK-1 says the starting user may resolve addresses first (`resolved_by`) and every route's
connection is made as the agent; LEAK-7 says what a failed control route counts as; the `newest:` line and its table
row say the times are the witness's own; 13.3 points to 1.1 for do-not-name lists.

**Results.** `python3 -m unittest discover -s tests -t .`: 376 tests, 1 skipped, all pass but
`test_readme_walkthrough_runs_as_written`, which needs the docs half's README. `tools/spec_xref.py`: 115
requirements, each named by a test. `tools/gen_limits.py --check`: matches (section 16 untouched here).
`tools/make_fixture.py /tmp/fx4c` then `tools/clean_room.py /tmp/fx4c`: 73 ok, 0 bad (the room now runs `init`).
`tools/interop_go.py /tmp/fx4c`: 20 ok, 0 bad. `bash tools/walkthrough_check.sh --no-network` with the r4docs
README: 14 of 15 run, 3 bad, each only the `log growth:` line, which now reads `empty: no result of its own (left
out of the disc's result)`.

## Step 17, docs half: round 4's fix wave in README.md, examples/agent/README.md and SPEC.md's prose

**Scope.** README.md, examples/agent/README.md (the profile's example had no README then), and SPEC.md sections 1 to 4, 12, 16
and 17, against review/r4's REPORT_READER.md (M1, M2, L1 to L14) and REPORT_STRANGER.md (L1 to L9). The code half
(wt-r4code) owns the code and sections 5 to 11, 13 to 15 and 18 to 20.

**Reader M1.** Section 16, "History above the smaller checkpoint": *witnessed* rests on two cosignatures by the same
trusted witness on one log, at different sizes and times, the smaller of size 1 or more. New item, "Anything about
an empty log": an empty log gets no per-log result and is left out of the weakest-of; nothing at size 0 binds
anything; a disc whose logs are all empty is at most *consistent-unwitnessed*. "History before anyone outside
looked" now says "at least *consistent-unwitnessed*" and "checkpoints of size 1 or more". README: the step 4 prose
and the results table drop the size-0 exception, and a paragraph above the table states the new rule.

**Reader M2.** New section 16 item, "That a sealed run's signers are different parties": the keys come from the
owner-signed manifest, there is no pin for a run signer, one holder of every key passes, and an operator can leave a
candidate's key out and still pass.

**Reader lows.** L1: "got through" for the control, defined as in LEAK-4/LEAK-7; *open* "not that a model API
answered". L2: 1.2, section 16 and the README's *fails* row separate a profile version 0 defines from one it does
not. L3: section 16 lists all four stock-witness assumptions of section 15. L4: README step 1's *unanchored*, and
"at least" in section 16. L5: README step 4's first sentence, and WTN-7's record key. L6: the table's
*consistent-unwitnessed* row. L7: section 16 and README say that every row and the caps stay in a public export;
1.1 defines a do-not-name list, and section 16 names all three declared kinds. L8: caps in README's words and in
1.1. L9: one sentence in the README intro on `trigpoint-verify` and `is_verdict`; the witness described as "meant
to follow" c2sp.org/tlog-witness, Ed25519 only. L10: cosignature times are the witness's own (WTN-10), in section
16 and beside the README's `newest:` example. L11: section 16's opening says what a sealed-run pass adds and that the C1
to C7 lines are informative; README step 1 says so too. L12: section 17's custody cell is *mapped*; each sharif
cell and the column head say "read from -03; to confirm against -11". L13: README step 5 mentions `resolved_by`.
L14: 1.1 and the README say the checker's tests name every requirement and that this does not show conformance.

**Stranger lows.** L1: tests "about 5 to 8 minutes" (this run: 9 min 14 s, with the code half running beside it).
L2: how to unpack a release file. L3: step 5 names the route kinds and ports, and how a route `id` and a host line
end (also covers L4). L7: the report does not say who issued a certificate (README and section 16). L8: the VER-6
sentence rewritten. L9: root probing as itself gets no control (README and section 16).

**Marked `reconcile(r4)`.** README: the `log growth:` lines in step 4's output (still `witnessed` under the old
rule), and its `newest:`/`note:` lines; the refusal `note:` line; the note for a log given no `--known`; the route
kind names and the outcome word for a route not tried (step 5); the empty-log paragraph above the results table.
SPEC.md, at the end of section 16 (so also in the README's generated block): the empty-log wording against VER-3
and VER-4; SRUN-4b, if it lands; `--quiet` on *diverged*; the probe paragraph against the renamed kinds.

**For the code half.** Section 14.1's "Why size 0 counts two ways" and 15.3's first-sighting sentence (M1); 14's
paragraph after VER-6 ("The empty log is the one exception"); 14.2's "near-linear ... small constant" claim about
this repository's checker (L14); LEAK-1's "before it opens any connection" against `resolved_by`, and a failure on
a control route (L13); a caveat on the `newest:` line's "shown unchanged between" (L10); section 13.3 could point
to 1.1 for do-not-name lists (L7).

**Results.** `python3 -m unittest discover -s tests -t .`: 349 tests, OK (1 skipped). `bash
tools/walkthrough_check.sh --no-network`: 14 of 15 blocks (1 network block skipped), 0 bad. `python3
tools/gen_limits.py --check`: matches.

## Step 18: round 4's fix wave merged and reconciled

**Merge.** `r4code` (09be4a6, c553d16, 91769cb, 3a1ce36) and then `r4docs` (00d8fe1, d14552f), each with
`--no-ff`. SPEC.md merged cleanly: each side kept to its own sections (code: 5 to 11, 13 to 15, 18 to 20; docs: 1
to 4, 12, 16, 17). BUILD_NOTES.md conflicted only on step 17, which both halves wrote; both are kept, labelled code
half and docs half.

**Reconcile marks, matched to the code's own output.** README step 4: the three `log growth:` lines now read
`empty: no result of its own (left out of the disc's result)`. The `--known` paragraph quotes the note for logs given
no `--known` (checked by running `--known growth.known` alone); the block that gives all three still prints none.
`--quiet` prints the result line and the first `fails:` line, or the first `diverged:` line on *diverged* (README and
SPEC 16). A `--refusal` file that is not a refusal record exits 2 (checked with `{}` and with a non-JSON file). Step
5: route kinds `name`, `ip`, `port`, `ipv6` and `doh` (the docs' `port 80`, `doh name`, `doh ip` and `doh 853` are
gone); ids `<kind> <host> [<addr>:]<port>/<proto>`; host lines by id with the outcome in brackets; `no-address` is
not tried, and a host with only such routes is *not tried*, never *walled*; the host statuses are walled, no
control, not tried, open and could not run. The results paragraph and SPEC 16's empty-log item: an all-empty disc
is *consistent-unwitnessed* with a matching `--owner`, otherwise *unanchored* (VER-3). SPEC 16's run-signers item
uses the director's wording; there is no SRUN-4b.

**Contradictions found on the read-through and fixed.** SPEC 14.1 said an all-empty disc is "at most
consistent-unwitnessed"; it now says what VER-3 says. SPEC 16's probe paragraph and the README's
*closed-uncontrolled* bullet left out the case LEAK-4 names, a control that reached only hosts the agent did not
try. The README's exit-2 sentence left out a refusal record that is not well formed. The README's `latest` sentence
("prints it") lost its referent once the note was quoted before it. `trigpoint-leakprobe --hosts-table`'s help and
docstrings still said "kinds of route", not ids. SPEC 16's *witnessed* item now says "the log's largest", as VER-4
does.

**SPEC 17.** The ISO/IEC 24970 column is filled from the public notes for 14 rows (time, type, seq and prev, data,
disc, other per-record fields, leaf and tree, checkpoint, cosignature, verdict words, seal, lock changes, growth
rows, `left_out` and the public export), each marked "per public draft summary (FprEN ISO/IEC 24970, stage 50.60);
to confirm against the published text"; the other 10 rows say "to confirm against the published text". A source
line under the table names the ISO abstract page and the iTeh FprEN page, and that the final text is expected
around 24 January 2027. The sharif column head and the abbreviations say -11 (21 November 2026) is current and not
yet read; the cells stay as read from -03. README Status says the same of both.

**Scanner.** It flagged the probe's real address for api.anthropic.com in the README's examples; they now use
192.0.2.1, a documentation address, and say so.

**Checks.** `python3 -m unittest discover -s tests -t .`: 376 tests, OK (1 skipped), about 3.5 minutes.
`tools/spec_xref.py`: 115 requirements, 115 named, none missing. `python3 tools/gen_limits.py --check`: matches.
`tools/clean_room.py /tmp/fx4m`: 73 ok, 0 bad. `tools/interop_go.py /tmp/fx4m`: 20 ok, 0 bad.
`bash tools/walkthrough_check.sh`: 15 of 15 blocks, 0 bad; with `--no-network`: 14 of 15, 0 bad.
The private-content scan (kept outside this repository): 0 left.

## Step 19: the rule-5 scope change (the second profile leaves v0.1), MAPPING.md, and round 5's reader and stranger findings

From `v0.1-rc6` (2c304c8). The second profile's code is kept whole, apart from the release, for the
later build that will use it (it returned, renamed, in step 21).

**Removed.** `trigpoint_disc/profiles/` (the profile, and the reader of signatures in another scheme that only its
optional kept-signature check used), that check's option, the format converter and its comparison tool, the
profile's example, its tests and fixture module, its tests in `test_r1fix`, `test_r3fix`, `test_r4fix` and
`test_rc2`, its cases in `make_fixture.py` and `clean_room.py`, its module in `spec_xref.py`'s sources, and the
report's lines and JSON field for it. SPEC: section 18.2, the converter's section 18.3, and every reference to the
profile, its signers, documents and bounds (section 1.1, 1.2, FIELD-1, JCS-3, SIG-2, the manifest table, MAN-1,
MAN-2, KEY-2, LOCK-1, SEAL-1, section 14's options, VER-1, VER-4, VER-5, Conformance, the report tables, 14.1, six
rows of 14.2, three section 16 items, section 18). The README's walk-through block for the profile and its other
mentions. The MEM-1 file-and-folder test, which used the profile's disc, moved to an agent disc. The two
SPEC_CHANGES files keep their text, with a dated note that the profile had left v0.1.

**One profile.** In version 0 `profile` took only `agent`. MAN-2 and section 1.2 said any other value is undefined
and breaks MAN-2, so its *fails* is a verdict. With one profile, which every conforming checker implements, the
"profile the checker does not implement" case no longer existed: VER-1 and Conformance no longer name it, and the
checker's reason says the profile is undefined and names the profiles version 0 defines. The profile field and the
per-profile member dispatch stayed. (Step 21 adds `sealed-run` back as the second profile, under the same rule.)

**MAPPING.md.** Section 17's table and notes, CC BY 4.0, headed as a non-normative draft that makes no claim of
conformance to anything. The 24970 column cites only what the sources show: the draft text to clause 6.2 (5.4,
5.5, 5.7.1, 6.2); for 6.4, 7, 8.1, 8.2 and 9, the contents list's clause headings only, with what the page summary
says marked as a summary. Every cell past the draft text says "to confirm against the published text". The three
cells round 5's reader flagged now say what the disc records: a seal row has no "read against the last seal" rule;
an owner-key signature is not shown to be a human-oversight trigger; a cosignature is not shown to come from a
third party. The SCITT column says its revision and read date were not recorded, and is to confirm. SPEC section 17
is one paragraph pointing to MAPPING.md, and says the format does not freeze until its 24970 rows are confirmed.
`spec_xref` never read section 17.

**Reader M3 (key replacement and refusal records).** A witness that replaces an origin's log key drops the
checkpoint it held and keeps its last timestamp (WTN-1); it writes no record until it cosigns again (WTN-7). Each
record names the log key it was made under, `log_key` (WTN-8), and records are kept per origin, log key, size held,
size and root refused. A checker judges a record only against the key it names (VER-6): one under another key is
listed, naming the key. A record without `log_key` is not in the form of 15.4 (VER-7).

**Reader M4 (per-host status).** LEAK-4 gives every host a status in every run that tried routes, the first of open,
could not run, not tried, walled and no control, and the verdict as the first of open, could not run, walled and
closed-uncontrolled. The wrong parenthesis is gone. The code already did this; a test now holds it.

**Lows.** Reader L1, L2, L4 to L9 (L3 left with the profile). Stranger L1 to L7: `trigpoint-leakprobe --list-hosts`
(24 model API hosts and 3 DoH hosts, no lookup, no connection), a one-liner for the closed routes in `leak.json`,
what to do after *open* behind a proxy, how to tell the release candidate, the test time, the repeated `latest`
note, and that `trigpoint-verify` takes a file or a folder.

**Tests.** 315 (was 376: the profile's tests left), 0 skipped here, about 4 minutes. New in `tests/test_scope.py`:
7, each failing on the code before except the M4 order test, which guards code that was already right.

**Checks.** `python3 -m unittest discover -s tests -t .`: 315, OK. `tools/spec_xref.py`: 98 requirements (115 less
the profile's thirteen and the converter's four), 98 named. `python3 tools/gen_limits.py --check`: matches.
`tools/make_fixture.py /tmp/fxs` then `tools/clean_room.py /tmp/fxs`: 59 ok, 0 bad (the profile's cases left).
`tools/interop_go.py /tmp/fxs`: 20 ok, 0 bad. `bash tools/walkthrough_check.sh --no-network`: 13 of 14, 0 bad; with
the network step: 14 of 14, 0 bad. The private-content scan (kept outside this repository): 0 left.

## Step 20: round 5's red-team fix wave (H1, M2 to M7, L1 to L3, L5 to L7, the manifest half of L10)

From `main` (2c85fbd). The report was run on rc6; its findings in the second profile (M1, M8, L4, L8, L9 and
the profile half of L10) are fixed in step 21, where that profile returns as the sealed-run profile. Each finding has a test in
`tests/test_r5fix.py` that fails on the code before its fix.

**H1 (pins).** `verify.pin_text` asked the file system first, so a file planted under the genuine key's name, in the
folder the command ran in, replaced the key typed: a forged disc read *witnessed*. Now `check.key_form` decides by
the argument's form: key-shaped is the key, never a file; anything else is a file's path; an argument that is
neither is refused. `trigpoint-verify` and `trigpoint-disc import` share it (VER-7, IMP-1; README beside the first
pinned run). **M5.** An empty `--owner`, `--witness`, `--known` or `--refusal` is exit 2 in both commands.

**M2 (checker).** A checkpoint signed over a wrong root left the pair of held checkpoints around it unproved by the
stream, and each such pair re-hashed the log from row 0. The missing pairs are now proved from one more pass, made
once. The test counts leaf hashes (at most two passes), not seconds. The red team's 2.2 MB, 1,000,000-row disc: 93 s
before, 12 s now. **L1.** A growth row whose `type` is a list or object is GROW-1, not a checker-error. **L5.** The
witness part's "lacks the <log> log" sentences moved into the parts check, so PART-1's sentences come in its order.
**M6.** A folder of a place that cannot be listed raises (`check.unlisted`, for `read_place` and
`Place.member_files`): exit 2, as for a file that cannot be read (MEM-6, VER-8). The test makes `os.scandir` refuse
the folder, so it runs as root too; a mode-000 test runs as any other user. **M7.** Each checkpoint of a refusal
record is judged only if the disc's present log key signed it (VER-6, settled for 15.4); `test_rc2`'s R8 case held
the old rule and now holds the new one. **L10.** `jcs.dumps` joins a large array or object into strings every 65,536
tokens: peak 1,205 MiB to 949 MiB on the red team's 31 MiB manifest; the rest is the parsed value, and SPEC 14.2
now gives the measured figure.

**Leak probe.** **M3:** ECONNRESET, ECONNABORTED and EPIPE from the connect itself are through (a reset that answers
the SYN is ECONNREFUSED); the red team's 200 tries per route kind are now all through, and its 10 end-to-end runs
all *open*. **M4:** `--out` is opened before any route (exit 2 with one line if it cannot be), and a report that
cannot be written after the routes ran (`--out`, or a full stdout) is exit 2, no verdict; a report file the run made
is removed then. **L6:** empty `--hosts`, `--doh`, `--cafile`, `--user`, `--out` are exit 2. **L7:** the code now
compares routes, not hosts: a host is *walled* only when the control got through on the same route that was closed
for the agent (LEAK-4, LEAK-7, SPEC 16 and the README's copy; the sentence and `not_shown` say so; `test_r2fix`'s
expected sentence updated).

**Writers.** **L2:** `trigpoint-disc keygen DIR` checks all three files before writing any; `trigpoint-witness
keygen` encodes the key before making the file; `Place.create` builds in a folder beside the place and renames it
in when whole, removing folders above the place that it made. **L3:** `trigpoint-witness attach --log` must be a log
name, and `Place.add_cosignature` refuses anything else.

**Attack scripts.** Re-run from a copy of `review/r5/scratch/attacks` pointed at this tree (`review/r5/fixrun`),
with the second-profile parts left out: a13, a02, a02b, a09, a08 (sections 3, 4 and 6), a06, a07, a10, a15, a16 (part 3
adjusted: since step 19 the witness writes no record after `--replace`), a17 (as `nobody`) and a19. Each now shows the
expected line.

**Checks.** `python3 -m unittest discover -s tests -t .`: 336 tests, OK (1 skipped: the mode-000 test, as root), about
3 minutes. `tools/spec_xref.py`: 98 requirements, 98 named. `python3 tools/gen_limits.py --check`: matches.
`tools/make_fixture.py` then `tools/clean_room.py`: 59 ok, 0 bad. `GOPROXY=off tools/interop_go.py`: 20 ok, 0 bad.
`bash tools/walkthrough_check.sh --no-network`: 13 of 14, 0 bad. The private-content scan (kept outside this repository): 0 left.

## Step 21: the sealed-run profile returns under its final name, with round 5's red-team findings in it fixed

From `main` (2c85fbd), beside step 20. The second profile is back for Trigpoint's own
lab work (an old setup against a new one on a plan sealed beforehand; one disc across several harness and model
combinations; evidence packs; sealed evals), as `sealed-run`. Every name in it is neutral: operator, run signers,
candidates, the sealed plan, intake, task assignment, the result sheet, the scorer; checks C1 to C7 (envelopes,
plan, intake, assignment, chain, checkpoints, result-sheet); requirements SRUN-1 to SRUN-13; the manifest block
`sealed_run`; members under `sealed-run/`.

**Code.** `trigpoint_disc/profiles/sealed_run.py` (and the `trigpoint_disc.profiles` package in `pyproject.toml`).
MAN-2 allows `agent` and `sealed-run`; `check.py` dispatches the profile's members and checks; `trigpoint-verify`
prints `sealed-run C1 ...` lines and `sealed-run first failing:`, and `--json` gives `sealed_run`. The plan's task
assignments are a list (`assignments`, each with its own `label`), and the result sheet's second decision is `tie`.
`jcs.loads` takes `safe_ints` (integers bounded before `int()`, fractions kept), which only the profile uses. The
format converter and the optional check of signatures kept in another scheme do not come back into the repository:
that check reads bytes the public profile no longer reads, so it could not be described without the other format,
and it is not needed to compare this verifier with an outside one. `sealed_run.source` stays as an optional object,
free form.

**Round 5's red-team findings in the profile.** Each has a test in `tests/test_sealed_run.py` (class `RoundFive`)
that fails on the profile's code as it stood before:
- M1: the scoring seed is at most 1,024 bytes (SRUN-10, 14.2), and the bootstrap hashes the seed once and goes on
  from copies of that state, so its cost does not grow with the seed (`test_m1_the_seed_is_bounded`,
  `test_m1_the_cost_does_not_grow_with_the_seed`).
- M8: `sealed_run.source` given as null, or as anything but an object, fails SRUN-1
  (`test_m8_a_null_source_is_not_absent`).
- L4: `place.Place` keeps a profile's manifest block, so `trigpoint-disc sign` keeps it and `export --public` of a
  sealed-run place works (`test_l4_sign_and_public_export_keep_the_profile`).
- L8: each record checkpoint's cosignatures are checked once, however many checkpoint statements point at it
  (`test_l8_each_checkpoint_is_checked_once`).
- L9: every integer in a document is within 2^53 - 1, refused before `int()` reads it (SRUN-13)
  (`test_l9_long_digit_runs_are_refused_before_int`).
- L10, the profile half: a document is at most 4 MiB, counted before it is parsed (SRUN-13)
  (`test_l10_documents_have_a_size_bound`).

**Example.** `tools/make_example_sealed_run.py` writes `examples/sealed-run/` byte for byte the same every run: two
setups of the example agent on three tasks, example keys only. `tests/test_sealed_run.py` (62 tests, with
`tests/sealed_run_fixture.py`) runs every check on it, with tamper cases for each check that recomputes the run.
`make_fixture.py` and `clean_room.py` include the example, its stripped forks and four tamper cases. The README has a
walk-through block for it.

**Words.** No old name is left anywhere in the tree or in this step's commit messages. The history in these notes
and in both SPEC_CHANGES files is written with the final names; the mapping notes say clause headings; the example
agent's paper says each book's name (the example was written again from its generator).

**SPEC.** Section 18.2 and the profile's mentions across sections 1 to 16 (see SPEC_CHANGES_v0.1-rc2.md, "2026-11-26
sealed-run profile"): 98 requirements before, 111 now.

**Checks.** `python3 -m unittest discover -s tests -t .`: 377, OK. `tools/spec_xref.py`: 111 requirements, 111
named; every field read defined. `tools/gen_limits.py --check`: matches. `tools/make_fixture.py` then
`tools/clean_room.py`: 77 ok, 0 bad. `tools/interop_go.py` (`GOPROXY=off`): 20 ok, 0 bad.
`bash tools/walkthrough_check.sh --no-network`: 14 of 15 blocks, 0 bad. The private-content scan (kept outside this repository): 0 left. The comparison
with the outside checker (D8), run outside the repository against this verifier unchanged: 9 of 9 the same.

## Step 22: review n1 of rc7, the reader's and the stranger's findings

From `main` at 8fdb48b (v0.1-rc7). Two reports: the reader's (README.md and SPEC.md alone; 0 high,
8 medium, 10 low) and the stranger's (the release file and its README alone; 0 blockers, 2 medium, 6 low). Every
finding is fixed, lows included. SPEC changes are in SPEC_CHANGES_v0.1-rc2.md, "2026-11-26 round 1 (rc7) reader and
stranger"; 111 requirements before and after.

**Code.** Each change has a test in `tests/test_n1fix.py` that fails on the code before it:
- Reader M7: checkpoint statements are named `<n>.json` and taken in the numeric order of n; any other name fails
  SRUN-9 (`test_m7_numeric_order`, with 0.json to 10.json; `test_m7_other_names_fail`). The example sealed run was
  written again with its statements named `0.json` to `2.json`.
- Reader M8: document times are exactly `YYYY-MM-DDTHH:MM:SSZ`, a real date and time from 1970; hex fields are
  lowercase, two digits per byte (`test_m8_document_times`, `test_m8_hex_is_lowercase`).
- Stranger M2: `trigpoint-witness attach` takes `--witness VKEY` (required) and checks every line against the
  checkpoint `--size` names before it writes any; a line on another checkpoint of the log is refused (exit 1) with
  that checkpoint's size, and so is a line by another key, a line valid on no checkpoint, and a second line by a
  witness that already cosigned it (`test_m2_attach_refuses_a_line_for_another_checkpoint`).
- Stranger M1: append, seal, change, caps, propose and decide print one line on standard error, `next:
  trigpoint-disc checkpoint, then trigpoint-disc sign ...`, and checkpoint prints `next: trigpoint-disc sign ...`;
  the exit status is unchanged (`test_m1_each_write_says_what_must_follow`). The README's walk-through grows the
  step 4 disc with propose, decide, change and seal, then checkpoint, sign and a check
  (`test_m1_the_walkthrough_grows_a_disc`; `tools/walkthrough_check.sh` checks its output).
- Stranger L4: `trigpoint-disc import` exits 3 when it refuses for *diverged*, as `trigpoint-verify` does, and 1 when
  the export fails a check (`test_l4_import_exits_as_verify_does`).
- Stranger L6: the `cannot check:` line on harness and brain fingerprints is printed only for a disc with a seal row
  (`test_stranger_l6_no_fingerprint_line_without_a_seal_row`).

Three tests pin behaviour the code already had, where the fix was the SPEC's wording: reader M6 (no `inconsistent`
record at WTN-4 step 4; in this step a `rollback` refused there kept its record with status 409, which step 23
removed: see its merge paragraph), reader L6 (a disc whose every
log is empty fails, citing SEAL-1 and LOCK-3) and reader M4 (a `--known` at size 0 can give *diverged*; a bad trusted
cosignature gives *fails*).

Existing tests changed to follow: `tests/test_sealed_run.py` (statement names), `tests/test_witness.py`,
`tests/test_r3fix.py` and `tests/test_r5fix.py` (`attach --witness`), and `tests/test_r5fix.py` (import exits 3 for
*diverged*).

**SPEC and README wording.** Reader M1 to M6 and L1 to L10 as SPEC_CHANGES lists them; README's "What this does NOT
show" is section 16 again word for word (`tools/gen_limits.py`). README: step 1 checks the sealed run with its own
pins and says each example folder has its own README; step 4 shows where the sizes come from (`trigpoint-verify`'s
`log` lines after init), splits its lead-in (the witness, then the three steps per log; `--replace` and the log key
of a refusal record moved after the refusal), uses `attach --witness`, quotes the real `newest:` line, and ends
with the growing block and the sentence that a place reads *fails* between a write and the next checkpoint and
sign; step 3 says what `import` exits with; the Status section names the release file's pattern, not a candidate;
the leak probe's *could not run* is no verdict, and its switched-off kinds are named.

**Checks.** `python3 -m unittest discover -s tests -t .`: 410, OK (1 skipped). `tools/spec_xref.py`: 111
requirements, 111 named; every field read defined. `tools/gen_limits.py --check`: matches. `tools/make_fixture.py`
then `tools/clean_room.py`: 77 ok, 0 bad. `tools/interop_go.py` (`GOPROXY=off`): 20 ok, 0 bad.
`bash tools/walkthrough_check.sh --no-network`: 16 of 17 blocks, 0 bad. The private-content
scan (kept outside this repository): 0 left.

## Step 23: blind review n1's red-team fixes on rc7 (M1 to M7, L1 to L4, L6 to L8)

From `main` (8fdb48b, tag v0.1-rc7), beside the reader and stranger fixes. M8 and L5 are fixed with
those. Each finding has a test in `tests/test_n1redteam.py` that fails on the code before the fix.

- M1 (`M1IntakeIsBoundedAndHashedOnce`): `intake` is at most 256 entries (SRUN-4, 14.2), and C1 hashes each member
  once per check; the reviewer's 8 MiB disc that took 110 s is refused at once.
- M2 (`M2IntakeComparesStrings`): SRUN-6's values, candidates and run ids are strings, compared as strings.
- M3 (`M3LeaderIsTheBest`): SRUN-10's leader is the best and the trailer the next; equal points at the top are a
  tie. The reviewer's 20/28/5 case fails C7; the example generator follows, and the example is unchanged.
- M4 (`M4WitnessReadsBackWhatItWrites`): the witness keeps notes as base64 in its state and its records, and reads
  each file back before it writes it; the checker reads the new record form only.
- M5 (`M5OwnerPinOnce`): `--owner` twice is exit 2 in `trigpoint-verify` and `trigpoint-disc import`.
- M6 (`M6WriterRefusesWhatTheCheckerRefuses`): every write refuses, before writing, what the checker refuses in it
  (MEM-5, LOCK-1, LOCK-2, MEM-7), with one line naming the rule; the test runs the checker on what each write
  would have written.
- M7 (`M7RecordsAndClock`): no record and no clock for a smaller checkpoint; one record per fork; the held
  checkpoint asked again gets the same line. Existing tests that made rollback records now make fork records, and
  the cut case uses the witness's latest checkpoint with `--known`, as does `make_fixture.py` (`d3/latest-record.note`)
  and `clean_room.py`. The README walk-through says the witness keeps no record there.
- L1 (`L1NewestLineFromTheWitnessThatWitnessed`), L2 and L3 and the `--out` link (`LeakProbeOutput`), L4
  (`L4NoInfinityByOverflow`), L6 (`L6FailuresPastTheCap`: VER-1 allows the stated cap), L7 (`L7BuildNotesHead`:
  this file's head), L8 (`L8ReflectionSlotHasNoHistory`).

**SPEC.** SRUN-4, SRUN-6, SRUN-10, SRUN-13, VER-1, VER-6, VER-7, WTN-3, WTN-7, WTN-8, WTN-10, LEAK-5, the 14.2
table, the 15.1 and 15.4 tables and section 16 (see SPEC_CHANGES_v0.1-rc2.md, "2026-11-26 round 1 (rc7) red team"):
111 requirements before and after.

**Checks.** `python3 -m unittest discover -s tests -t .`: 430, OK (1 skipped). `tools/spec_xref.py`: 111
requirements, 111 named; every field read defined. `tools/gen_limits.py --check`: matches. `tools/make_fixture.py`
then `tools/clean_room.py`: 0 bad. `tools/interop_go.py` (`GOPROXY=off`): 0 bad. `bash tools/walkthrough_check.sh
--no-network`: 13 of 14 blocks (the walk-through's `--refusal` block went with the rollback record), 0 bad. The
private-content scan (kept outside this repository): 0 left. The comparison with the outside checker (D8): 9 of 9
the same, its converter unchanged.

**Merged with step 22.** Both were merged into `main` (step 22 first, then this one), and where they met:
- Refusal records follow this step: none for a smaller checkpoint, records for `fork` and `inconsistent` only. The
  WTN-7 record table now gives the statuses per reason (`fork`: 400, 409 or 422; `inconsistent`: 422 only), WTN-7
  keeps step 22's sentence that a refusal at WTN-4 step 4 writes no `inconsistent` record (the proof was not
  checked), and README step 4 keeps step 22's sizes note, `attach --witness` and the growing block, with this
  step's paragraph on the refusal. Step 22's reader M6 test now asserts no record for a smaller checkpoint at step 4,
  and a `fork` record with status 409 there.
- `trigpoint-disc import` exits 3 for *diverged* (step 22) and 2 for `--owner` given twice (this step); IMP-1 and
  VER-8 now say so, and README step 3 names the second case.
- A write the writer refuses prints its one refusal line and no `next:` line (`test_m1_a_refused_write_prints_no_reminder`
  in `tests/test_n1fix.py`).
- Every `attach` in the tests passes `--witness`; no test from step 22 builds a record or state file by hand.

**Checks after the merge.** `python3 -m unittest discover -s tests -t .`: 443, OK (1 skipped). `tools/spec_xref.py`:
111 requirements, 111 named; every field read defined. `tools/gen_limits.py --check`: matches. `tools/make_fixture.py`
then `tools/clean_room.py`: 77 ok, 0 bad. `tools/interop_go.py` (`GOPROXY=off`): 20 ok, 0 bad.
`bash tools/walkthrough_check.sh`: 16 of 16 blocks, 0 bad. The private-content scan (kept outside this repository): 0
left. The comparison with the outside checker (D8): 7 of 9 the same, not 9. Its converter, kept outside this
repository, names the record's checkpoint statements `cp-0000.json` and so on, which SRUN-9 now refuses (step 22,
reader M7), so the clean case and one other fail C6 on this side only. The converter has to name them `<n>.json`;
it was not changed here. Step 23 alone gave 9 of 9; step 22 alone gives 7 of 9.

## Step 24: review n2 of rc8, the reader's, the stranger's and the red team's findings

From `main` at 003657c (v0.1-rc8). Three reports: the reader's (README.md and SPEC.md alone; 0
high, 7 medium, 10 low), the stranger's (the release file and its README alone; 0 blockers, 2 medium, 5 low) and the
red team's (1 high, 4 medium, 5 low). Every finding is fixed, lows included. SPEC changes are in
SPEC_CHANGES_v0.1-rc2.md, "2026-11-26 round 2 (rc8) reader and stranger" and "2026-11-26 round 2 (rc8) red team";
111 requirements before and after. Each code change has a test in `tests/test_n2fix.py` that fails on rc8's code,
unless its docstring says it pins behaviour a wording fix now states.

**Code.**
- Reader M2 and red team H1 (`AskAgain`, `DoubledLineMovesNoClock`): a request for the checkpoint the witness holds
  (same origin, size and root, with a valid log-key signature) gets its stored cosignature, whatever old size or
  proof, before WTN-4's steps; a note with two lines under one key is refused 400 (WTN-3); the checkpoint held keeps
  one form. A stranger's 1,000 requests from the public checkpoint give out one cosignature and move the clock 0 s.
- Reader M1 and red team M4 (`ImportExits`, `ImportOfNothing`): import exits 1 only for *fails*, 3 for *diverged*,
  and 2 for anything that is not a result about the disc (a target that is not empty, a place it cannot write, a
  disk that fills, a missing export, a folder given as the export, a missing parent).
- Reader M7 (`SealedRunHasNoSealRow`): a record row of type `seal` in a sealed-run disc fails SRUN-8.
- Reader M5 and stranger L2 (`CannotCheckLines`): a sealed-run disc's report says that which tests passed is the
  operator's word; the history line names the logs it speaks of. A third test pins the items VER-5 now lists.
- Stranger M1 and red team M3 (`WriterRunsTheCheckersRowRules`, `WriterRunsTheSealedRunRules`,
  `EveryWritingCommandRefuses`): every writing command refuses, before it writes, what the checker would refuse in
  what it writes: each row's type, data and time (ROW-1, ROW-2, ROW-5, JCS-2, JCS-3, MAN-3); no seal, lock or growth
  row through `append`, each pointing to its own command; SEAL-1 and SEAL-2 for seals; GROW-5 for a change that
  carries out a proposal; OWN-1 (the owner key) for change, caps and decide; SRUN-8 and SRUN-12 in a sealed-run
  place; a reflection slot the checker refuses (PART-1, REFL-1); a null cap (LOCK-1); the removal of the only paper
  (MAN-4). The tests write each refused row past the writer too and show that the checker refuses it.
- Red team M1 (`AttachOneLinePerWitness`): attach refuses a file of more than one line, writing nothing.
- Red team M2 and L4 (`ProbeNoVerdictExits`): the probe with standard output closed, and `--child` with no job,
  exit 2 with one line.
- Red team L1 (`EachSignatureCheckedOnce`): a check runs each signature's Ed25519 check once.
- Red team L3 (`RepeatedOptions`): every one-value option given twice, `init --paper` with one name twice and
  `--custody` for one key twice are usage errors, exit 2, in all four commands.
- Red team L2: the witness's help texts say what `trust --disc` checks. Red team L5: `tests/test_housekeeping.py`
  holds no other project's name in any form; that scan is kept outside this repository.

Existing tests changed to follow: `tests/test_witness.py` (the held checkpoint asked for with a proof gets its line;
the equal-size 422 is tested at size 0), `tests/test_cli_disc.py` (a target that is not empty exits 2),
`tests/test_disc.py`, `tests/test_rc1.py` and `tests/test_n1redteam.py` (where they made a bad disc through the
writer, they now show that it refuses, then write it with the shared rules switched off, `tests/helpers.py`
`unguarded`).

**SPEC and README wording.** Reader M3 to M6, L1 to L10 and stranger M2, L1, L3 to L5 as SPEC_CHANGES lists them;
README's "What this does NOT show" is section 16 word for word (`tools/gen_limits.py`). README: Install ends with
`TP=$PWD`, which the walk-through's first block uses; "Words used below" defines member, manifest, verifier key,
cosignature and row types; step 1 says what a run signer given as `--witness` shows and that the result sheet is
recomputed from the operator's per-test results; step 3 gives import's statuses and pin flags; step 4 shows
`--paper` once per paper, a declined proposal, and ends with a block that sends the new checkpoints to the witness
and reads the lifted result, which `tools/walkthrough_check.sh` checks.

**Checks.** `python3 -m unittest discover -s tests -t .`: 467, OK (1 skipped). `tools/spec_xref.py`: 111
requirements, 111 named; every field read defined. `tools/gen_limits.py --check`: matches. `tools/make_fixture.py`
then `tools/clean_room.py`: 77 ok, 0 bad. `tools/interop_go.py` (`GOPROXY=off`): 20 ok, 0 bad.
`bash tools/walkthrough_check.sh --no-network`: 16 of 17 blocks, 0 bad. The private-content and name scans (kept
outside this repository): 0 left. The comparison with the outside checker (D8): 9 of 9 the same, its converter
unchanged.

## Step 25: D13 and D14 wired into the format, approvals in three kinds and key roles split

From `main` at 560aa98 (the D13 primitives merged, not yet wired in). The design change of 26 Nov
2026 19:30 (PREREG D13, D14; the director's "Split now"): an offline root key registers the approvers and the
daemon's sealing key; approvals live on the owner's devices; the daemon seals but cannot approve; the checker refuses
any change to the papers or limits without a registered approval. SPEC changes are in SPEC_CHANGES_v0.1-rc2.md,
"2026-11-26 D13 and D14: approvals and key roles": 111 requirements before, 133 after (APR-1 to APR-16 and ROLE-1
to ROLE-7 added, OWN-1 removed).

**Format.**
- `trigpoint_disc/roles.py` (new): the roles statement and its key entries (ed25519, es256, webauthn-es256 with its
  registration), the decision object, what each row's decision must say, and the approval checks over
  `approval.py`. The checker and the writer both use it, so the writer refuses what the checker refuses. No check
  result is combined with another by `or`; each approval check stops at its first failure.
- The lock log begins with the roles statement (the root, approved by one of its own owners); each later one is
  approved by an owner of the one before. Every `change`, `accept` and `decline` holds a decision and an approval by
  an approver of the roles in force (by place in the lock log; by time for growth rows). The decision's `agent` is
  the digest of the first roles statement; `diff_sha256` binds the row's whole statement; a nonce is used once in
  the disc. The log key signs `manifest.sig` (under `trigpoint/D/manifest`) and the checkpoints, and is never an
  owner or approver. `keys` holds only `log`; custody moves into the key entries.
- The reflection slot, the witnesses named and the sealed_run block are the `value` of approved `change` rows; LOCK-3
  compares the manifest's copies. `fmt.MANIFEST_MAP` lists every manifest field, who authorises it and what binds
  it; SPEC section 8.3 is that table.
- `--owner` pins the root in any kind, in the literal forms `es256:<b64>`, `webauthn-es256:<b64>` and
  `<kind>:sha256:<hex>` beside the Ed25519 ones; the key-form rule covers them.
- `trigpoint-witness trust --disc` checks the log key's manifest signature and the roles statements that name it
  (a roles statement no owner approved is cited under ROLE-5, and refused).

**Writer and commands.** `keygen` (`--kind es256`, `--role approver`), `init --approver`, and `change`, `caps`,
`reflection` (new), `witnesses` (new), `roles` (new) and `decide` (with `--reason` and `--line` for a decline)
each take `--owner-key F` (a key file on the owner's machine) or `--approval F.json` (made elsewhere, recorded
exactly as given). `decision` (new) prints a decision and its H for an outside signer; `approve` (new) signs one
with a key file, as a second device would, and refuses a log key file. `sign`, `checkpoint` and `export --public`
take only `--log-key`. The writer refuses the log key, or any key the roles in force do not authorise, before it
signs anything, and a log key change signs every checkpoint again with the new key. Commands put back the
caller's SIGPIPE handler when main returns, so in-process calls keep it (the hazard reported last round).

**Examples.** `examples/agent/` holds approvals of all three kinds: the owner's Ed25519 root; an es256 approver
(made with `p256_sign`) for the change that carries out the accepted proposal; and a webauthn-es256 approver whose
assertion over H was made by the generator's own test signer, labelled synthetic in the example's README.
`examples/sealed-run/` follows the new lock and manifest rules (the operator's key is the log key; the owner
approves the lock rows and the sealed_run block); its signers and statements are unchanged.

**Tests.** `tests/test_roles.py` (D13's decision object, agent, digests, times and nonces; the three kinds in a disc
with a tamper of each and the WebAuthn tamper set; the roles statement; the log key never an approver; pins in any
kind; no path from a held key to an approval; the decision, approve, roles and witnesses commands end to end) and
`tests/test_field_map.py` (generated over both examples' manifests: a field with no map entry fails, and every
owner, derived or fixed field changed under the log key alone fails, citing what the map says binds it).
`tests/test_pipe.py` (SIGPIPE). Existing tests follow the new roles.

**Checks.** `python3 -m unittest discover -s tests -t .`: 540, OK (1 skipped). `tools/spec_xref.py`: 133
requirements, 133 named; every field read defined. `tools/gen_limits.py --check`: matches. `tools/make_fixture.py`
then `tools/clean_room.py`: 77 ok, 0 bad (the D3 cut copy, the eight D4 cases and the D5 forks give the results
they gave before). `tools/interop_go.py` (`GOPROXY=off`): 20 ok, 0 bad. `bash tools/walkthrough_check.sh
--no-network`: 16 of 17 blocks, 0 bad. The private-content, word and name scans (kept outside this repository): 0.
The comparison with the outside checker (D8) breaks, because its converter writes the old key layout; with the
format-following converter changes listed in the review's report (tried on a scratch copy outside the private
folder, which was left unchanged), it gives 9 of 9 the same.

## Step 26: review n3 of rc9, decisions bind their place, and every other finding

**The format change (decided).** Each decision object names its place: `after_row`, the digest of the row it
follows in its own log (the row's `prev`); for a growth decision, `lock_row`, the lock row whose roles are in force
for it; and, for a roles statement, `growth_row`, the growth log's last row when it was approved. The last of these
was not in the decided list: without it nothing the owner signs orders a growth row against a later removal, and the
pass line "a removed key can approve nothing recorded after its removal, in either log" could not be met without
making a removal void the removed key's past growth decisions (ROLE-8 explains the rule). The first roles statement
holds a random 128-bit `genesis_nonce`. Roles in force for a growth decision are found by a bisect over the roles
rows (`check.Chain.at_lock_row`), so checking stays linear.

**Writer and CLI.** The writer fills the three fields, refuses a decision made elsewhere whose `after_row` is no
longer the last row of its log ("make the decision again"), and runs ROLE-6 and ROLE-8 before it records.
`trigpoint-disc decision` prints, beside the decision, `roles`: the log key's fingerprint and the keys the roles at
the decision's place authorise; `approve` refuses, before it signs, the log key, a key of type 0x04 and any key not
in that list, by the key itself. `trigpoint-witness keygen` writes its signer key with type 0x04. A missing file is
a sentence in every command (`verify.os_words`).

**Witness.** `trust --disc` needs a roles chain whose roles in force name the manifest's log key (a missing lock log
is cited under ROLE-3). Refusal records are counted by reason; one `inconsistent` record per size held.

**Tests.** `tests/test_n3fix.py` (20 tests, each failing or erroring on rc9, checked by running it in a copy of rc9):
the generated drop, move and recombine test over every decision row of both examples; a removed key at every place
and four times, in both logs; a restarted disc; the new fields; the writer's refusal of an overtaken decision;
trust --disc; approve; counted roles lookups; the refusal caps; `--owner` names; the history line; missing files; the
words the reader and the stranger asked for. Existing tests follow (`helpers.edit_and_reapprove` for an edit the
owner approves again row by row).

**Checks.** See review/n3/FIX_N3.md for each output line. D8: the converter needs three format-following changes
(the genesis nonce; `after_row` from the chain it builds; `growth_row` on its roles decision); with them, tried on a
scratch copy outside the private folder, 9 of 9 the same.

## Step 27: review n4 of rc10, every finding, and a sweep for the faults reviewers keep finding

**The documents.** Section 16's "Rolling back the owner's decisions" lists every power of the log key alone over the
owner's decisions (cut, expiry, a choice between approvals, the times, rows of its own) and what catches each; SEAL-2,
IMP-1 and IMP-2, the two names for the roles a row is judged by, ROLE-8's genesis value, result and verdict, and the
round's other lows follow (SPEC_CHANGES, 2026-11-27 round 4). README: the add and remove commands are a checked block
with the output, what to carry to a second device is said, custody, gate and wall moved to where they are used, and
expiry is said to bind an honest writer only.

**Code.** Every key is printed `<kind>:sha256:<hex>` (key: lines, keygen, approve, refusals) and taken back in that
form, as a bare fingerprint, as the key or as a key file, wherever a key is named (`--owner`, `import --owner`,
`roles --remove-owner` and `--remove-approver`); an unknown one names the keys in force. trigpoint-verify prints a key:
line for every key the roles in force name. trigpoint-disc exits 1 for a refusal by a rule (one line naming it) and 2
for arguments it cannot use, inputs it cannot read and writes the system refused; an `--approval` file's decision and
approval are checked for form (APR-10, APR-15) before any field is read. trigpoint-witness cosign refuses a key that
is not of type 0x04 (WTN-6) and trust refuses by rule with 1. `--json --quiet` is a usage error. Import into a
missing folder, and init and import into the current folder, are plain sentences. Plurals. The leak probe's report
names interference by another process of the agent's user.

**The ledger's bound.** Kept, not made linear: a fingerprint hashes every paper its state holds, and no simple way
reuses one state's hash for the next. Measured at the bound (4,471 changes, each adding a 64-character paper name;
a seal naming no state): fingerprints 1.1 s, the whole check 8.3 s, a 5.1 MB lock log (section 14.2).

**Tests.** `tests/test_n4fix.py` (21 tests; 17 fail on rc10, checked by running them in a copy of rc10; four record
limits both trees share: the collisions' exit statuses, an expired approval recorded with an earlier time, a
replaced log key cutting back, the ledger at its bound). Old tests follow the new key-line form, keygen over a file
(exit 2), trust's refusals (exit 1) and the README's new expiry wording.

**Checks.** See review/n4/FIX_N4.md for each output line.

## Step 28: review n5 of rc11, the reader's and the stranger's findings

**The documents.** A witness's cosignatures travel inside the copy and are dropped with a cut, so no sentence now
says they catch one; a checkpoint brought from outside the copy (`--known`, or one in a `--refusal` record) does.
Section 16 gained the limits that were stated only elsewhere (GROW-5's, the conformance status, refusal records,
*diverged*, a log's own word), so README's "in one place" is true; the README states WTN-7's per-size cap on
`inconsistent` records. The three lists of what the owner decides agree. The round's lows follow (SPEC_CHANGES,
2026-11-28 round 5).

**Code.** trigpoint-verify prints, for a *witnessed* log, the three limits VER-5 now asks for, and marks a key a later
roles statement removed "since removed". The leak report's `verdict` field is `result`. trigpoint-witness: a 404 for
an origin it does not witness says to run `trust --disc` again, and a second `trust --disc` says, for each origin it
already held, that it kept the size; `attach` without `--size` uses the log's largest checkpoint, as `request` does.
trigpoint-disc's `--time`, `--issued` and `--expires` also take `YYYY-MM-DDTHH:MM:SSZ`, the form the checker prints,
read as `.000Z`; the help names both forms.

**Tests.** `tests/test_n5fix.py` (15 tests; 13 fail on rc11, checked by running them in a copy of rc11; one is a
control, one records ROLE-8's make-again on both trees). One old test follows the README's new words.

**Checks.** See review/n5/FIX_N5_READER_STRANGER.md for each output line.

## Step 29: review n5 of rc11, the red team's findings

**The documents.** ROLE-4 now holds across the whole roles history: no roles statement names as the log key a key
that any earlier one names as an owner or an approver, or the reverse; sections 1, 1.1 and 16 say so, and section 16
states that a removed owner key keeps the power to make a copy cut back to before its removal, which only an outside
checkpoint catches. WTN-7 keeps one refusal record per checkpoint refused (origin, log key, size held, size and root
refused), drops an `inconsistent` record once the witness cosigns the checkpoint it refused, and says in a paragraph
of its own what a stranger can and cannot spend, the timestamps it can push included. SPEC 18.2.1 names the
result-sheet and intake fields no check reads. README says that a place imported from a public export is never
written, that `sign` refuses a place holding a stray file, that no command writes inside a place, and that `export`
needs `--force` to write over a file (SPEC_CHANGES, 2026-11-28 round 5 red team).

**Code.** The checker fails, and the writer refuses before it signs (for a key file, a printed decision and an
approval made elsewhere alike), a roles statement that moves a key across the split (roles.history_problems);
`trust --disc` refuses such a disc through ROLE-4. The witness drops the one-`inconsistent`-record-per-size rule,
drops a record whose refused checkpoint it later cosigns, and renames, at a log key replacement, the records an
earlier trust of the new key left, so that none is dropped on another history's word. Every writing method of a
place refuses a place whose manifest is public (PUB-2, MAN-4), and so does `trigpoint-witness attach`; `export
--public` of such a place is refused (exit 2). `attach` on a path that is no place exits 2, from the same check
trigpoint-disc uses (place.place_problem), and says when the line was already there. Every walk of a place refuses a
link or a file that is not regular at once (MEM-6), opening none; `sign` refuses a place holding a file the checker
refuses (MEM-1, MEM-2, MEM-5, MEM-6). keygen, init, import, export, approve `--out`, trigpoint-witness keygen and
init and the leak probe's `--out` refuse a path inside a place (exit 2). `export` never writes over a file without
`--force`, and its errors name the path given. Every print of text from a request, note, disc or file is escaped as
the checker escapes its report; decision and approval files carry such characters as JSON `\u` escapes, which read
back unchanged; request, cosign and latest write signed bytes as they are to a file or a pipe and escaped to a
terminal; a witness key name that would print escaped is refused; the leak probe's escape set is the checker's.
`trust --disc` with ORIGIN or VKEY is a usage error; `decide`'s APR-10 refusals exit 1; the roles errors name a
witness key and a key given twice as such; verify's text says what it writes.

**Tests.** `tests/test_n5redteam.py` (37 tests; 36 fail on main 3186935, checked by running them in a copy of it;
one is a control). Among them a generated test: for every key of both examples' roles statements, a later roles
statement naming it in the other role is refused by the writer and fails the checker. test_d2's witness test
follows the new record rule; test_n5fix's README test follows the new words; test_n2fix signs its rows past the
writer's new refusal of a place holding such a file.

**Checks.** See review/n5/FIX_N5_REDTEAM.md for each output line.

## Step 30: review n6 of rc12, all three reports

**The file layer.** `trigpoint_disc/safeio.py` is the one place where a command touches a file it did not make
whole: a place, a witness's state folder, the folder an output file goes in, and any file named as an input. A
`Root` is opened at the path the user gave; nothing inside it is reached by a joined path string. Each name is
opened from the descriptor of the folder above it with `O_NOFOLLOW` (and `O_DIRECTORY` for a folder); each file
after an `lstat` by that descriptor, with `O_NOFOLLOW | O_NONBLOCK`, and an `fstat` once open, so a link, a FIFO, a
socket or a device is refused at once (`Unsafe`, a refusal naming MEM-6, exit 1) and never blocks. A file replaced
whole is written to a `~tmp-` name in the same real folder and renamed by that folder's descriptor
(`os.replace(src_dir_fd=, dst_dir_fd=)`); an append refuses a hard link; a walk lists everything without following
anything. Every method of `place.Place` that writes walks the place first (`Place.writable`: `Root.scan`, the public
check, and every log read whole), so a refused write has written nothing, and the checks before a write are the
same for every command. `check.read_place` reads a place through the same walk and reads, never opening a link or a
special file. The witness reaches its state folder through a `Root` too, and walks it before `trust` and `cosign`.
Outputs (`export`, keygen's files, `approve --out`, `decision --out`, `trigpoint-witness keygen`) go through
`safeio.write_output`: made in the named folder by its descriptor, never through or over a link, FIFO or socket,
never over a file without `--force`. Inputs go through `safeio.read_input`: a link the user gave is followed, but a
FIFO, socket or device is refused before a byte is read (exit 2). The leak probe runs as a file on its own, so it
keeps the same rule inline (`O_NONBLOCK` and `fstat` on `--out`, `--hosts`, `--doh` and `--cafile`).

**Refused writes leave nothing.** A new log is written only with its rows in it, after every check; trust makes the
state's folders only once its checks hold; decision writes its file only once the decision is made. A damaged log
(a row that is not JSON, not an object, without its type, time or data, or a last row with no newline) is
"could not run: the place's logs/L.jsonl is damaged at row N", exit 2, in every writing command.

**The checker and the witness.** The report keeps `profile` and `public` only in their own types, and the three
displays share `verify.display`, so any JSON type in any manifest field is a *fails* with one result line in each.
A lock log whose row 0 cannot be read as a row fails ROLE-3. `trust --disc` refuses a disc with a ROW-1, ROLE-3 or
MEM-6 failure or no agent value. The sealed-run profile refuses two intake entries for one candidate (SRUN-4) and a
penalty event whose severity or candidate is not a string (SRUN-10).

**The commands.** `keygen --out NAME --custody WORD` writes `NAME.entry.json`; `decision --out FILE`; `--time` only
on the commands that write rows (and `decision`), so it is never taken and dropped; the leak probe, run as a file,
says an OS error in words instead of a traceback.

**The documents.** SPEC_CHANGES, 2026-11-28 round 6 (rc12): MEM-6's no-read-through; section 1 claims no complete
list; section 16's three new powers of the log key and the corrected sentence on a former log key; APR-5 keeps no
low-s rule (11 of 19 real-device and suite assertions carry a high s) and says why; WTN-7, WTN-10 and section 16 on
a stranger's clock lead (no bound); SRUN-4, SRUN-10 and the 18.2.1 tables; the owner's decisions and the daemon
defined; VER-5, VER-6, VER-8, KEY-2, EXP-3 and Conformance. README: the walk-through shows `reflection`,
`witnesses`, `keygen --custody`, `decision --out` and a public export (all checked by walkthrough_check); the
refusal-record and log key passages move to "More on the witness"; public places, `--remove-owner` and the daemon
said plainly.

**Tests.** `tests/test_n6fix.py`: generated tests (every writing command against every file and folder of a passing
place, and of a witness state folder, replaced by a link out, a FIFO and a socket; every refused write leaves the
tree byte-identical; every writing command on every damaged log; every manifest field with every JSON type in all
three displays, for both examples), and one test per other finding. Five older tests follow the new layer (they
patched `os.open` or `os.scandir`, or signed a damaged place with `Place.checkpoint`, which now refuses it).

**Checks.** See review/n6/FIX_N6.md for each output line.

## Step 31: review n7 of rc13, all three reports

**The refusal record's form.** `fmt.REFUSAL_PAIRS` gives the statuses each reason takes (`fork`: 400, 409, 422;
`inconsistent`: 422), and `check._parse_refusal` refuses a record that breaks the pairing as a pin that is not well
formed (exit 2). The witness already wrote only those pairs.

**The result sheet.** `profiles/sealed_run.c7_result_sheet` orders the candidates by points, most first, and by the
UTF-8 bytes of their ids among equal points, and requires the sheet's leader and trailer to be the first two. The
example generator already used that order, so the example sealed run is byte-identical.

**The leak probe's `--out`.** `leakprobe.Out` keeps the rule of `safeio.write_output` inline (the probe runs as a file
on its own): the named folder is opened by descriptor; a file already there is refused unless `--force`; a link,
FIFO, socket, device or hard link is refused with or without it; the report goes to a `~tmp-` file in that folder,
made before any route is tried, and is linked (new name) or renamed (`--force`) into place at the end; a run that
gives no report leaves nothing. `safeio.write_output` now refuses a hard link when it replaces a file, so `export
--force` keeps the same rule.

**Temporary folders and tool outputs.** `tools/interop_go.py` removes its work folder however it ends; a test in
`test_scope` removes its own. `tools/make_fixture.py` takes a new or empty folder only (exit 2 otherwise);
`tools/walkthrough_check.sh --transcript` writes a new file only. A test searches every `mkdtemp` in `tools/` and
`tests/` for its removal.

**The documents.** SPEC_CHANGES, 2026-11-28 round 7 (rc13). README: the opening in short sentences and with section
16's real-device wording; the place entry's exit 2 said exactly; the two forms `--expires` takes; step 4's long
paragraph as what you do and the details; `init --approver`'s forms; a block pinning your own disc with `--owner`
(walkthrough_check now runs 21 blocks); the test time as 2 to 8 minutes; the route id forms; `--out` and `--force`
for the probe and `export`; a documentation address in the probe's sample output.

**Tests.** `tests/test_n7fix.py`: one test or more per finding and per sweep change; each fails on rc13 (main
ded770e) except where its docstring says it records what both trees share. Older tests in five files follow the
change: test_rc2's refusal labels use a pair the table gives; test_n3fix (two tests), test_n4fix (two) and test_n5fix
(one) read the new README and SPEC sentences; test_scope removes the folder its hosts file is in.

**Checks.** See review/n7/FIX_N7.md for each output line.

## Step 32: review n8 of rc14, all three reports

**The witness's refusal records.** `witness.Witness._refusal` keeps one record per (log key, reason, size refused,
root refused) in each trust of the log key: before it writes one, it looks for a record of this trust (its file name
begins with the log key's hash, not a renamed earlier trust's) of the same reason whose refused checkpoint has this
size and root, at any size held, and returns it, with no new timestamp. The file name still holds the size held, and
the record still carries the checkpoint held when it was made, which VER-6 judges; only the lookup no longer keys on
it. So the a01 sequence (67 checkpoints, the size held moved forward 33 times) keeps 33 records, not about N^2/4, and
the witness's clock runs 99 s ahead, not 1,275 s. An `inconsistent` record is written only while the checkpoint held
is of size 1 or more; at size 0 a failing proof is refused with no record, as the code already did.

**A change row's value.** `check.check_value` holds a change row's value to the rules of the manifest field it
sets that read the value alone (REFL-1 with its table, SRUN-12's budget for a sealed run; PWIT-2 with its bound;
`profiles/sealed_run.check_block` with no log key, so without its comparison with `keys.log`), each failure placed
on its row (`lock row N's value: ...`). `_check_lock` collects every value a change row records and checks each,
except the last of a target when it is the manifest's copy, which the manifest's checks already judged. The writer
runs the same function (`place.value_refusal`) in `_value_change` before it records a value; `tests/helpers.unguarded`
switches it off with the other shared rules.

**The sealed-run profile.** C7 compares the result sheet's `decision` field by field (`type`, and `winner`: the
leader for points, null for a tie) and reads no other member. C6 requires checkpoint statement i to be named
`<i>.json`, so names have no gap.

**The tools.** `sign` (and every listing of a place's members) passes over a `~tmp-` file only when this process is
writing it now (`safeio.IN_PROGRESS`); any other is a stray file, MEM-1. `verify.quiet_pipe`, which every command's
main uses, now also sets standard output and standard error to write what their encoding cannot hold as backslash
escapes (`any_encoding`), and puts their handlers back after. `witness.origin_ok` and `keygen` refuse an origin or a
key name that `one_line` would print escaped, or that holds a backslash; `one_line` itself is unchanged, since
messages are built from parts already escaped and must not be escaped twice (a backslash written as two would be).
`merkle.verify_consistency(0, 0, ...)` accepts only the empty tree's root. `trust --disc` gives exit 1 (EXP-1, MAN-1,
MSIG-1) for bytes that are not a whole container, or a disc with no manifest or no manifest.sig, and exit 2 for a
folder that holds no disc. `trigpoint-disc keygen --entry-for KEY --custody WORD --out NAME` writes the key entry of
a key that exists already, and makes no key (`--disc` is needed only when a key is made). The probe's `--cafile`
errors are sentences.

**The documents.** SPEC_CHANGES, 2026-11-28 round 8 (rc14). README: the opening glosses each term where it is first
used and points to the walk-through and the exit table; caps cannot be `{}`; the by-hand key entry for an Ed25519
key and `keygen --entry-for`; a checked block for a second disc with two papers, custody for its owner and log keys,
an approver's entry made from its `.pub`, and a log of one's own (walkthrough_check now runs 22 blocks); "later in
this step"; the probe's screen output; the refusal-record bound; one table, "Exit statuses, every command".

**Tests.** `tests/test_n8fix.py`: one test or more per finding and per sweep change; each fails on rc14 (main
20b9f27) except where its docstring says it records what both trees do. Older tests in six files follow the change:
test_n7fix (WTN-7's "once" and README's place entry), test_n5redteam (trust now refuses an origin it would print
escaped, so show has none to print), test_n6fix (APR-5's hedge), test_n1redteam (the writer's value check switched
off beside reflection_refusal), test_sealed_run (each case packs a copy of the members, since a replaced block is now
judged), and tests/helpers (unguarded switches the value check off).

**Checks.** See review/n8/FIX_N8.md for each output line.

## Step 33: review n9 of rc15, all three reports

**Signatures.** `ed25519.verify` already made the cofactorless check (encode [S]B - [k]A and compare with R); SIG-1
now makes it the one a checker uses. `tests/vectors/ed25519-torsion-r.json` holds a test key of order L and a
signature whose R is [r]B + T, with T of order 8, made from a published string; `tests/test_n9fix.py` makes it again
and shows that this check refuses it and the cofactored equation accepts it. `tools/interop_go.py` gives the vector,
and the honest signature by the same key, to Go's `note.Open`, which refuses the one and accepts the other.

**Numbers.** `jcs.loads` reads an integer by its token (no fraction, no exponent; `-0` is 0) and never calls float()
in the two ways the format uses: `ints_only` (rows, the manifest, caps, refusal records, and now the sealed-run
documents, through `sealed_run.parse_document`) refuses every token with a fraction or an exponent; `tokens` (a
WebAuthn clientDataJSON, `approval.check_webauthn_es256`) keeps such a token as a `jcs.NumberToken`, its text, which
equals no string, boolean or integer, so a check that reads its member refuses it and nothing else does. Both
refuse an integer beyond 2^53 - 1 before int() reads it. The old `safe_ints` mode, which read fractions and
exponents as doubles, is gone; plain `loads` (the RFC 8785 test vectors only) still does.

**Notes.** No code change: a line under a known key's name and key ID of the wrong length was already a signature
that does not hold (WIT-2, MSIG-2, VER-3 "not signed by this disc's log key", and not judged in a refusal record).

**The sealed-run profile.** `key_lines` takes the Ed25519 owner and approver keys of the roles in force, with their
custody, from `check.check`, and a run signer whose key is one of them carries that custody.

**The tools.** The leak probe's *open* sentence names every route that got through (it named six and "and N
more"), and the *open* and *could not run* sentences name the route kinds the run switched off, as the others did.
Every argparse parser of the four commands and of the tools takes full option names only (`allow_abbrev` off, and
`once_each` turns it off on every subcommand). `tools/make_example_agent.py` exports into its work folder and then
writes the three files, so it rewrites them as `make_example_sealed_run.py` does; both take an optional OUT folder
through argparse, print their usage for `-h`/`--help` (exit 0), and refuse any other argument that starts with `-`,
a second argument, or an OUT that is not a folder (exit 2), writing nothing. `place.export_bytes` refuses a place
with a member larger than `container.MAX_SIZE` (8^11 - 1 bytes, EXP-2's header) with a DiscError, exit 1, where it
stopped with a traceback.

**The documents.** SPEC_CHANGES, 2026-11-28 round 9 (rc15). README: step 3 shows a log line that is not a row
(`append` exit 2, `export` exit 1) and a row written twice (`export` exit 1), and the export's exit status
(walkthrough_check now runs 23 blocks); the *open* sentence and its sample; the exit table's two exceptions, full
option names, the `request` status, socket; hard links and MEM-6; caps in JCS; the reflection pass and key entry
glossed where first used; the Python versions as run; the test time and its pauses; the refusal record's folder;
a log key change in five commands; section 16's items named in full. Both example READMEs document OUT. `tests/vectors/README.md`
has its SPDX line, and the housekeeping test now checks every .py, .sh, .go, .toml and .md file (the licence texts
exempt by name).

**Tests.** `tests/test_n9fix.py`, one test or more per finding. Older tests that follow the change, in five files:
test_n7fix (the test time's range; section 9.4's pointer by its item's full name), test_n8fix (the place entry's
pointer to step 3),
test_n6fix (penalty points written 1.0 or 1e0 now make the sealed plan unreadable, so C2 fails first), test_n1redteam
(1e308 and 1.5 are refused in a run document; an intake record holding 1.0 cannot be read), test_sealed_run (a result
sheet with 8.0 cannot be read, so the chain check, which also reads the sheet, fails first, and C7 among the
others; a document integer beside 15, not 1.5).

**Checks.** See the round's fix notes for each output line.

## Step 34: review n10 of rc16, all three reports

**The sealed-run report.** `sealed_run.assign` follows SRUN-11's table row by row, by the identifier a failure
cites (`BY_ID`, `CHAIN_IDS`, `CHECKPOINT_IDS`), and uses the failure's class only where the table splits one
identifier: `row-changed` for JCS-1 to JCS-3 for a row and WIT-3 for changed rows, `bad-checkpoint` for NOTE-1 to
NOTE-3 for a checkpoint member, `log-cut` for WIT-4 for a cut log; SRUN-3 and SRUN-13 go to the check the class
names. A row's JCS-2 failure (a lone surrogate, nesting past 64) went to C1 and goes to C5; WIT-1 went to C6 and goes
to C1; `check_statements` gives a statement on a member the disc does not hold to C1. The private D8 check
(private_tools/sealed_run_d8, run, not edited) gives the same table and the same JSON before and after: 9 of 9.

**The history line.** `check._cannot` prints VER-5's history item whenever a log with rows is not *witnessed*,
whatever the result word, and names the logs: the *unanchored* ones in `history before anyone outside looked: ...`
(which replaces `history: nothing outside the disc vouches for it, ...`), the *consistent-unwitnessed* ones in
`history before a trusted witness or you looked: ...` as before. The lines for a disc whose logs are all empty
keep their old conditions.

**Roles.** ROLE-5 is cited only when a roles row's approval names no owner key of the roles that judge it. The
checker keeps every failure found on a roles row (`Chain.roles_failures`), and `trigpoint-witness trust --disc`
refuses on those as well as on `MANIFEST_RULES`, listing `MANIFEST_RULES` failures first, so an expired or reused
roles decision is refused citing APR-13 or APR-14, and a roles statement approved by a key that is no owner still
cites ROLE-5 first.

**Paths.** `place.inside_place` (and the leak probe's copy) reads the output path as written and as the file
system resolves it: the nearest part of the path that exists is resolved with `os.path.realpath`, so a path that
reaches a place through a symbolic link is refused, exit 2, by `keygen`, `init`, `decision --out`, `approve --out`,
`import`, `export`, `trigpoint-witness keygen` and `init`, and the leak probe's `--out`. `fmt.safe_path` refuses a
component named `.env` or beginning `.env.`, in any case (`fmt.env_component`), so the checker (MEM-1, with its own
sentence, `fmt.path_why`), `sign`, `export`, `import` and IMP-2's path check refuse such a member in every profile.
The example builders write a fixed set of members and are unchanged; `container.write`, which the tests use to make
hostile exports, still writes any path.

**The walk-through check.** `tools/walkthrough_check.sh` runs every region between `walkthrough:begin` and
`walkthrough:end`, in order, in one bash, so the README's log key change block, now with shown output and a
`trigpoint-witness show` line, runs after the walk-through in its folder: 24 blocks, 23 without the network.

**The documents.** SPEC_CHANGES, 2026-11-28 round 10 (rc16). SPEC: VER-5, ROLE-5, WTN-1, MEM-1, SRUN-2, VER-6,
WTN-4's citation, NOTE-1's list, WTN-9, sections 1.2, 15, 15.3, 16 (two items), 18.2.1's event table, 18.2.2, the
`--json` table, WTN-3 and ROLE-5 wrapped; README's limits block regenerated. README: step 1's history line and its
eight lock rows; trust is not a pass, and its one key per origin; outputs through links; the `.env` rule (section
16's copy); hard links fail the original too; a sealed run's `sealed-run/` files in a place; sign checks files, not
the ledger; removing or emptying a log in the result table; export's exit 1, a removal of a key not in force, a
folder with no manifest, and the decision file's `roles` member in the exit table; a roles decision overtaken by a
growth decision; import writes nothing at the place; the probe as root with no user; files for maintainers;
`consistency proof` glossed; prose lines wrapped at 120 outside tables, code and the limits block.

**Tests.** `tests/test_n10fix.py`, one test or more per finding. Older tests that follow the change: test_n2fix and
test_verify_cli (the history line's new text), test_disc (`consistent with themselves`), test_n8fix's caps sentence
kept by the README's wording.

**Not changed.** Red team L5 (the word in the verbatim licence texts) is a pass-line question for the director.


## Step 35: review n11 of rc17, all three reports

**Checkpoints (red team H1).** `Place.checkpoint` signed again, with the log key, the text of any checkpoint member
that carried no line by that key, without reading it: a party that could write a file in the place, holding no key,
could leave a text there (a checkpoint of a rewritten log, a manifest's text) for the key's holder to sign. Now it
reads every member first: one that needs the log key's line must be a signed note whose text is exactly the
checkpoint `_checkpoint_text` formats from the place's rows at the size its file name gives (origin, size, the
tree's root at that size; a size past the row count gives none), and what is signed is that formatted text. Any
other member refuses the whole command (exit 1, naming ROLE-7, CKPT-1 and WIT-3, or NOTE-1 for bytes that are no
note, with `_checkpoint_why` saying which part differs), before anything is signed or written; the new checkpoints
are planned in the same pass (MEM-7 for all of them at once), so the command signs all or nothing, in the order it
printed before. The red team's script now prints `held`.

**Every path that signs.** Audited, each now signing only bytes it computed from state it checked:
`checkpoint` (new and again, above); `sign` (unchanged: `build_manifest` from the place's files after
`member_problems`); `export --public` (now runs `member_problems` on the place's files before the log key signs the
public manifest, as `sign` does; the whole public disc is checked before anything leaves); approvals made with a key
file (unchanged: `_authorise` builds the decision from the place and signs its H); `approve` (below); the witness's
cosignature and refusal records (`Witness.load` now reads back the checkpoint held as a checkpoint of the origin, at
the size held, with a valid line by the log key it trusts, or refuses the state, exit 2, before anything is signed);
the sealed-run statements and run signers' cosignatures, signed only by the example builders
(`tools/make_example_sealed_run.py`, `tools/make_fixture.py`) with published example and test keys over members
they build. `keygen`, `trust`, `attach`, `import` and the leak probe sign nothing.

**approve.** It signs H computed from the decision object (`approval.decision_hash`), and now refuses a decision
out of APR-10's form and a file whose `h` or `challenge` is not H (APR-1, APR-8); it prints, on standard error,
before it signs, what it approves (`_approving_lines`: item, action, target, both digests, agent, `after_row`,
`lock_row` or `growth_row`, a decline's reason and line, the times, H, the key, and whether a place was checked).
`--place PLACE` runs `Place.decision_facts`: the decision against the place as it stands (APR-10, APR-11; item,
target, `before_sha256`, a growth decision's `after_sha256`, and `after_row`, APR-12; `_lock_row_check` and
`_growth_row_check`, ROLE-6 and ROLE-8; unexpired by this machine's clock, APR-13; nonce, APR-14), returning the keys
the roles at its place authorise and the log key there; the key is judged by those, and a file whose roles facts
differ is refused (APR-16). Not checked there: a change's or roles statement's `after_sha256`, and `diff_sha256`.

**Pins (reader L2).** No code change: `_reconcile` and `_check_refusals` already took any valid line under the log
key's name and key ID. Tests pin it, both orders, a 63-byte line, a line twice, and only invalid lines.

**init (stranger L1).** `roles.LocalKey.from_text` keeps an Ed25519 key file's key name (`LocalKey.name`);
`Place.create` refuses an owner key named `trigpoint/<E>/...` for another disc id E (exit 1, naming VER-2), before
anything is written.

**Smaller changes.** The decision command's `next:` line says "before any other row is written to its log" (stranger
L3). README: the walk-through's first block reads `TPBIN`, which the pip block of Install sets, in place of a line in
a text block to swap in (stranger L6; test_n5fix's assertion follows); the key entry's `public` against a `.vkey`, and
a passkey entry marked as an example (stranger L5); `keygen --disc` and `init --disc` name the same id (stranger L1);
a busy machine can take a few minutes more than the tests' 2 to 12 (stranger L2); one mistake, two statuses (stranger
L4); the exit-1 rule and the cosign row's citation (reader L10); the `--replace` caution repeated (reader L9);
*witnessed* in "Reporting a problem" (reader L7); what `walkthrough_check.sh` compares (reader L8); JCS glossed in
"Words used below" (kept under its 70 lines) and run signer where step 1 uses it, which logs can be emptied (reader
L12); `approve`'s details and exit row; the `checkpoint` and `init` exit rows.

**The documents.** SPEC_CHANGES, 2026-11-28 round 11 (rc17). SPEC: ROLE-7, APR-16, NOTE-3, MAN-3, APR-1, SRUN-10,
SRUN-13, sections 1.2, 13.1, 14.2's nesting row, 15.1, 15.3, 16 (one new item), the status line; README's limits
block regenerated.

**Tests.** `tests/test_n11fix.py`: the red team's attack end to end and every rule of the check; one test per signing
path; approve's checks with and without `--place`; the witness's state read back; reader L2 for `--known` and for
refusal records; init's refusal; the text of every low. Older tests that follow the change: test_n5fix (the pip line)
and test_n10fix (the results row's words on emptying a log). Older tests that pin README text kept the bound on "Words
used below" (under 70 lines) and the test time's pinned words, so the JCS gloss and the busy-machine note are worded
within them.

**Not changed.** A party who can write in a place can still add or change rows no approval governs above a log's
largest checkpoint before the holder's next `checkpoint` and `sign`; section 16 now says so.

## Step 36: review n12 of rc18, all three reports

**The state a writer checks (red team M1, reader M1).** A party who could write files in a place, holding no key,
could rewrite rows under a signed (and cosigned) checkpoint, or cut the lock log back past owner decisions, delete
the checkpoint members above, and the holder's routine `append`, `checkpoint` and `sign` signed the result. Now
`Place.writable()` (run by every method that writes in a place, and by `trigpoint-witness attach`) ends with
`Place.signed_state()`, and `export --public` calls it before it signs. It checks the place against the manifest the
log key last signed: (1) both manifest files there, `manifest.sig` over that `manifest.json` with a valid line by
the log key in force after the manifest's lock row count (`parts.witness.logs.lock.rows`), which is the key in force
now or, until the new key signs a manifest, the one a recorded roles statement replaced; (2) every log listed begins
with its listed bytes (size and digest); (3) every checkpoint listed is there, byte for byte or as the same text with
a valid line by the key in force or the manifest's key, and each log's first n rows give the listed checkpoint's
root at every listed n (one tree per log up to its largest listed size, built fresh); (4) every other member listed
is there with its digest, unless a `change` row recorded since changes it, and then it holds what the ledger gives;
(5) every `roles` and `change` row recorded since carries a decision and an approval that hold by the roles in force
at it (`_approval_why`: `decision_problems` and `approval_problem`, as the checker judges them). Any failure raises
DiscError, exit 1, naming ROLE-7 and the rule (MSIG-1, MSIG-2, WIT-3, MEM-4, LOCK-3 or the APR rule), with nothing
signed or written. It runs after the link scan, the public-place refusal and the logs' read (a damaged log is still
exit 2). `Place.create` sets `_trust_place` on the object that builds the new disc, which has no manifest until its
last step; no command sets it otherwise. The red team's a03 and a04 now print `held`.

Writer paths and what each now checks before it writes or signs: `append` and `append_many`, `seal`, `change_paper`,
`change_caps`, `change_reflection`, `change_witnesses`, `change_roles`, `propose`, `decide` (each `trigpoint-disc`
command that records a row), `checkpoint`, `sign` and `add_cosignature` (`trigpoint-witness attach`): MEM-6's scan,
not public, every log reads, then `signed_state`; then each its own checks as before (`checkpoint` the ROLE-7
member check of round 11, `sign` `member_problems`). `export --public`: `signed_state`, then `member_problems`, then
the whole public disc checked. `init` and `import`: write a place whole, with its manifest; no check against one.
`export` without `--public`, `approve` (with or without `--place`), `decision`, `keygen` and the witness's other
commands sign nothing with the log key and write no row.

Tests and tools that rewrite a place on purpose, as the log key's holder, to make a disc the checker must refuse, now
say so: `tests/fixture.py` `holder(path)` returns a Place with `_trust_place` set; 27 such sites in ten older test
modules and the two in `tools/make_fixture.py` use it (the old `__wrapped__` route in `helpers.relog_checkpoints`
already passed the guard). No honest sequence needed a change: the walk-through (`walkthrough_check.sh`, the change
of log key included), growth between signs, cosignatures attached, a change of log key by the commands.

**Deep folders (red team M2).** `safeio.Root.walk` was recursive, one call and one open folder per level; at 990
levels the interpreter's recursion limit gave no result (exit 2). It is now a loop over an explicit stack, and does
not go into a folder whose path is longer than 100 bytes (`MAX_FOLDER_PATH`; no member can be inside it, MEM-1): it
lists it as `DEEP`, which `read_place` fails under MEM-1, and `scan` and `member_files` refuse (Unsafe, MEM-1). At
most about 50 folders are open at once. 989, 990, 1500 and 5000 levels: *fails*, exit 1. MEM-6 gains the sentence.

**MEM-7 before reading (red team L1).** `read_place` walks with `limit=MAX_MEMBERS + 2` (the walk stops once past
it), counts entries that are not folders, manifest files aside, and over the bound returns a Disc with no bytes read
and `over` set; `check` fails it under MEM-7 at once. The red team's 100,001-file folder: refused in under a second
at 33 MB peak (was 243 MB, every file read).

**make_fixture --rows (red team L2).** At least 22,000 (`MIN_ROWS`: the cut case cuts 10,000 rows below a
checkpoint at half the rows, rounded down to a thousand), refused below that, exit 2; the help says so.

**Reader and stranger lows.** `--json` custody keyed by `<kind>:sha256:<hex>` (reader L8; `test_rc1` follows).
SPEC: section 16's removed-owner (L1) and witness-not-yet-told (L2) items; the row table's `prev` (L11); the C2SP
page read again on 28 November 2026, version 1.1.0 of 7 October 2026, unchanged, 422 kept (L10); the status line
names both SPEC_CHANGES files (L9). README: exit 1's `refused:` plus `fails:` lines (L3); init's VER-2 refusal is the
tool's own (L4); nothing asks a Secure Enclave to sign, and how an owner records its own signer's approval (L5;
checked in the code: `approve` signs only with key files); a paper quoting a key mark fails MEM-5 (L6); writers
after a row that breaks a rule (L7); the SPEC_CHANGES files (L9); step 3's `sign` sentence, now a refusal; the exit
table's ROLE-7 refusals. Stranger: pip without network in a new venv (L1); a placeholder for the tracker and
advisory form, no address invented (L2); `--harness` and `--brain` (L3); `addr` is `null` (L4); `request --old`
above the size in the exit table (L5).

**The documents.** SPEC_CHANGES, 2026-11-28 round 12 (rc18). SPEC: ROLE-7, MEM-6 and the paragraph after it,
14.2, the `--json` table, the 5.1 table, section 15's read date, section 16 (three items), the status line;
README's limits block regenerated.

**Tests.** `tests/test_n12fix.py`: a03 and a04 end to end through the commands; one test per rule of the check; every
writer path refused on a changed place and run on the signed one; init and import; honest sequences (growth between
signs, a cosignature attached, a change of log key in-process and by the commands); deep trees at 989, 990 and 5000
levels, with open folders counted under a recursion limit of 200; MEM-7 with no file read; make_fixture's minimum;
custody under two kinds; the text of every low. Older tests that follow: test_rc1 (custody keys), test_n10fix (step
3's `sign` sentence).

**Not changed.** A party who can write in a place can still add rows no approval governs above a log's last signed
rows, put back an earlier signed state whole, or put a disc of its own making there under another root whose last
roles statement names the disc's log key; section 16 says each.

## Step 37: the whole-place replacement, before round 13 (rc19)

**The gap (FIX_N12 "Not fixed").** `Place.signed_state` took a manifest signed by a log key that a recorded roles
statement replaced, as an honest change of log key needs, and could not tell it from a made-up change: a party with
no key could put in the place a disc of its own (its own root, owner key and log key, that key signing its
manifest, and a last roles statement naming the disc's real log key), and the holder's `checkpoint` and `sign`
signed it.

**The director's decision, built.** After check (1)'s signature, `Place._former_log_key_check` compares the key that
signed the manifest (the log key in force at the manifest's lock rows) with the key the roles in force name. Equal:
nothing more, and a former key given is `NotUsable` (exit 2), so the option is never left on by habit, where a party
holding the former key could later use it. Not equal (a change waiting to be finished): only `checkpoint` and `sign`
run (the new decorator `_finishes`, which takes `former_log_key`, the 32 bytes of the former key's Ed25519 public
key, and passes `finishing=True` through `writable` to `signed_state`); with no former key, or one that is not the
manifest's key, they refuse, exit 1 naming ROLE-7; every other writer (`_writes`, `export --public`,
`trigpoint-witness attach`) refuses, exit 1 naming ROLE-7, pointing to the two steps. Nothing else takes such a
manifest: `_trust_place` (init's own build, and tests/fixture.py's `holder()`) skips the whole check, as before, and
no command sets it.

**Which commands take the option.** Only `checkpoint` and `sign`: the simplest design, since nothing else need run in
that state; a holder finishes the change, then grows the disc. `--former-log-key` reads the former key as `roles
--log` reads a key (its `.vkey`, the key itself, a key entry) or the former key's own key file (`keygen DIR` writes
`log.key` and no `log.vkey`, so the walk-through uses `keys/log.key`; only its public key is taken). A file holding
no Ed25519 key, a witness's key, an es256 key, or the option twice: exit 2. Given once at `checkpoint`, it is needed
again at `sign`: the manifest is still the former key's until `sign` writes the new one.

**What it changes elsewhere.** README's key-change block: a refused `checkpoint` (exit 1), then `checkpoint` and
`sign` with `--former-log-key keys/log.key`, then a `checkpoint` given it again (exit 2); the exit table's rows for
the writers, `checkpoint` and `sign`, `export` and `attach`. SPEC: ROLE-7 and section 16's item; README's limits
block regenerated. The CLI's help and module text say the same.

**Tests.** `tests/test_n13pre.py`: the replacement end to end (every writer refuses, exit 1, ROLE-7, nothing
written; the same through the module; the open item, a holder naming the other party's key, which section 16 says,
and *diverged* with `--owner`); the honest change with the former key in three forms; the option missing (and still
needed at `sign` after `checkpoint`); a wrong former key; a file that holds no log key; every other writer refused
mid-change and running after it; the option refused once the new key has signed, and on a place that never changed
its key; the change in-process; an honest sequence with no change; the text. Older tests whose honest key changes
now name the former key: test_roles (`test_a_new_log_key`; the CLI test now runs its `caps` and `witnesses` after
the change is finished, and asserts the `caps` in between is refused), test_r5fix (`rekeyed`), test_n12fix
(`test_a_change_of_log_key` now asserts the `append` between the first `checkpoint` and `sign` is refused;
`test_the_walkthrough_key_change_by_the_commands` gives `--former-log-key`; `SignedStateText.test_section_16`
asserts the new sentence where it asserted the open item's).

**Still open (section 16).** A holder who names the wrong former key file, or whose former key another party holds,
until the new key has signed; rollback to an earlier signed state put back whole; unsigned rows above the last
signed rows.

## Step 38: the reflection slot runs on new data, not on a clock (rc3)

**The owner's decision (5 Dec).** A quiet agent has little to learn week to week; a pass is useful once enough new
material has built up. The slot's `schedule` (a cron expression) gives way to `trigger` (thresholds on what is new
since the last pass, reaching any one starts a pass), `min_gap_s` and `max_gap_s` (0: no ceiling); `budget` and
`lands_in` are unchanged. SPEC_CHANGES_v0.1-rc3.md lists every change; requirements 135 before, 136 now (REFL-3).

**Built.** SPEC section 9.3 rewritten (REFL-1; what is new, the three counts `rows`, `runs` and `notable` by the
format's own row types, `decline` the only notable one, and the daemon's kinds read from its record; when a pass is
due; REFL-3 on a runner), and every place that named the slot or `schedule`: sections 1, 1.1, 1.2, FIELD-1, 8.3's
table, PART-1, LOCK-3, CHG-1, 14.2's bounds (the cron row gone), 16 and 18.2 (SRUN-12: `max_gap_s` 0). The checker:
`_slot_fields` (REFL-1, FIELD-1; the old form refused once, with a sentence saying what replaced it, its value
unread), `_check_reflection` (thresholds, gaps), PART-1's integer type (never a boolean), SRUN-12 in the manifest and
in change values, and REFL-1's one allowance: a replaced value in the earlier form (exactly `schedule`, `budget`,
`lands_in`) passes, so a disc made before rc3 moves to the new form when the owner approves a new slot. The writer
refuses the old form (the reason first). `fmt`: `cron_ok` gone; `REFLECTION_FIELDS`, `TRIGGER_NAMES` and
`reflection_due` (REFL-3, for a runner) new; the field map. CLI help; README (the slot, the walk-through's two
slots, the files list), the limits block regenerated; both examples rebuilt (the agent example's pass was due by its
`rows` threshold). The Go interop checker does not read the slot: unchanged.

**Tests.** `tests/test_rc3.py` (the old form refused in the manifest, beside the new fields, by the writer and by the
command; the migration; each field's bounds and types; SRUN-12; `reflection_due`; the spec's text); the older tests
that built a slot with `schedule` now build the new form (fixture, n2, n3, n4, n5, n5redteam, n6, n8, n11, n12, n13,
roles, witness, cli_disc, rc1's A28 and A30, disc, r1fix's M5 and M8, r5fix's L5, field map, D5's count in tamper and
sealed_run). The daemon's own suite, from its HEAD exported, against this tree: its `tests/kit.py` builds the slot
with `schedule`, so every test that makes a disc stops (795 errors) until that one line takes the new form; with it,
967 tests, OK (7 skipped), as against the tree before.

## Step 39: rollover, archive discs and the lessons file, the disc's side (rc4)

**The owner's decision (2 Dec) and the design (5 Dec), stage 1 of 2.** The design "the dream walk, the record walk,
rollover and archive discs", sections 2.3 (LESS-1, LESS-2) and 3 (3.1 to 3.7). Stage 2, a second builder, does the
daemon's side (the reflection runner, the walk, the `offload` command, thresholds, the Record page). Pre-registered
first: `PREREG_ROLLOVER_DISC.md` and its `.sha256`, committed alone (d989dc6; sha256 a24645d4185a1cebcf92a8166f361fa537885b7e06437b39124e5682c4c6192d). SPEC_CHANGES_v0.1-rc4.md lists every
change; requirements 136 before, 145 now (OFF-1 to OFF-4, ARC-1 to ARC-3, LESS-1, LESS-2).

**Built.** SPEC.md section 9.5 (the offloaded row, where a log begins, OFF-1 to OFF-4; the archive block, ARC-1 to
ARC-3), section 10.2 (the lessons file, LESS-1, LESS-2), section 18.3 (the archive profile), and every rule they
touch (ROW-3, ROW-4, WIT-3, WIT-4, MEM-2, MAN-1, MAN-2, PWIT-1, ROLE-3, SEAL-1, SEAL-2, GROW-1, VER-5, FIELD-1, 8.3's
table, 13.2, 14, 14.2, 16, 18). The library:

- `merkle`: `Tree.from_frontier(k, hashes)` (a tree that holds only the frontier below k; its levels offset, so the
  whole-tree code paths are unchanged at k = 0), `Tree.frontier(n)`, `root_from_frontier`, `frontier_heights`;
  `Stream(..., base=(k, frontier), frontiers=sizes)` and `Stream.frontier_at(size)`.
- `check`: the offloaded rows read before the logs they cut (`_read_offloads`, only the lines holding the type are
  parsed); `_bases` (where each log begins); `_check_log` and `_parse_log` from a base (the first row's seq under
  OFF-2, its prev and time kept for ARC-3; members at or below the cut refused; the base's final checkpoint held at
  the cut for proofs, cosignatures and VER-4); `_check_offloads` (OFF-1 to OFF-4); `_check_archive` (ARC-1);
  `_cross_archives` (ARC-3 and the named-not-given entries); `check(..., archives=[...])`; `log_base` for the writer
  and the witness client. A disc with no offloaded row runs none of it.
- `place`: ARC-2 (`refuse_if_archive`, before the public refusal); the writer reads a cut log from its base (`_base`,
  `_tail`, `_tree`, `_checkpoint_text`, `build_manifest`'s `from`); `signed_state` takes a place cut since the
  manifest by an offloaded row that manifest's record rows hold (`_cut_since`), and checks every listed checkpoint
  above the cut from the frontier; `append` refuses an `offloaded` row (OFF-4); `propose` takes `via` `walk` and
  refuses any other unknown one; `change_paper` and `propose` refuse a lessons file LESS-1 refuses.
- `rollover` (new): `write_archive(place, out, {log: K}, period, log_seed)` (design 4.2 step 3: the archive place,
  checked whole before it is written, each file and folder synced, then renamed) and `write_offloaded(place,
  archive, walk, log_seed, time)` (step 5: the row, after the archive is checked alone and against the place byte for
  byte); `read_archive`; `fullness`. Neither drops a row.
- `witness.request_for` makes proofs from a cut log's frontier. `trigpoint-verify --archive` (repeatable);
  `trigpoint-disc offload` (steps 3 to 5, then checkpoint and sign; the drop left to the daemon); `propose --via
  walk`. The Go interop checker: `frontier-root` (compact.RangeFactory over the frontier, the live leaves appended)
  and `consistency-from-frontier` (proof.VerifyConsistency).

**The owner's open questions, each one constant (design section 6).** 1, no approval per offload: the offloaded row
has no `decision` or `approval` (to change: OFF-4's table gains them, as a `change` row's). 2, no waiver: nothing in
the format can waive a walk (the daemon's). 3, the walk's limits US$15 / 3 h / 600 calls on `jobs.walk.models`: the
daemon's caps, not the format's. 4, where archives are kept: the daemon's. 5, the record log never moves:
`fmt.NEVER_OFFLOADED` (OFF-1). 6, `"via": "walk"`: `fmt.VIA` (GROW-1, LESS-2). 7, 16 KiB: `fmt.LESSONS_MAX` (LESS-1).
8, fullness by bytes too: `fmt.OFFLOAD_BYTES` (4 GiB) and `fmt.fullness(members, bytes)`, `rollover.fullness(place)`.

**Where this leaves the design, and why.**
- OFF-3's signature: "a log key the roles in force at the offloaded row's place name". A `record` row has no place in
  the lock log (seals are ordered against changes by time only, SEAL-2), so the final checkpoint is taken when it is
  signed by the log key of any roles statement of the disc. The row itself is bound by the record log's checkpoints,
  signed by the log key in force.
- A cut leaves at least one row (a writer's rule, OFF-4): the next row's `prev` is the digest of row k-1, which the
  offloaded row does not hold, so a log cut whole could take no row. (Adding that digest to the row would also let a
  live disc alone check OFF-2's `prev`; not done, to keep the design's table.)
- The cut being cosigned by every witness the disc names is a writer's rule only: a checker cannot tell which
  witnesses were named when a `record` row was written.
- ARC-1 checks what the archive alone can show: `of`, the period's month (the month of the newest row archived),
  `previous` (the last offloaded row of its own record log), its ranges against its logs, public. The design gave
  these as the archive's word.
- An archive holds the three standard logs and the logs it archives, nothing else; its copies are cut at the sizes
  the live manifest it was written from lists, and the writer refuses a place whose lock, caps, log key or offloaded
  rows have moved on since that manifest (sign first).
- With archives given, the result is the weakest of the live disc's and each archive's own.
- The drop is not in the library (the brief); `trigpoint-disc offload` does steps 3 to 5. A writer signs after a drop
  only when the manifest signed with the row lists no row of the cut log above its last checkpoint (the daemon holds
  the door from step 5's checkpoint to its sign, as the design says).
- `walk` is checked for its form only: what it names is the daemon's. `parts.witness.logs.L.from` is present for a
  cut log only, so a manifest without one is byte for byte as before; `--json`'s `archives` likewise.
- The archive block is in the field map (8.3): `archive.period` the log key's (its month bound by ARC-1, the whole by
  ARC-3), the rest derived; `profile` now bound by ROLE-3 and ARC-1.

**Tests.** `tests/test_rollover.py` (the round trip with two cuts and a witness, P1, design tests 1 and 2; the verify
command and `--archive`; export and import; the moment between the row and the drop; the ten tamper cases of P2, each
naming its rule, and the untouched copy passing; the writer's refusals; the offload command; a cut log grown and
cosigned across the cut; LESS-1 and LESS-2 at the format level, design test 7; ARC-1 on an archive alone; the
frontier tree), on `tests/rollover_fixture.py` (the prereg's fixture; `drop()`, the daemon's step, played by the
test). `tests/test_field_map.py` also walks the rollover fixture's live disc and second archive.

**Results (P1, P2, P6, P7's format half).** The whole suite: 962 tests, OK (1 skipped; main at 94fcfee: 938, OK, 1
skipped). Four older tests changed with the format: tests/test_disc.py (the writer now refuses a `via` GROW-1
refuses, so the bad row is the holder's), tests/test_field_map.py (walks the rollover fixture's live disc and second
archive too), tests/test_housekeeping.py (a PREREG file with its `.sha256`, never edited, needs no SPDX line). The
walk-through (`tools/walkthrough_check.sh --no-network`): 23 of 24 blocks, 0 bad. `tools/interop_go.py`: 121 ok lines,
0 bad: the example disc's 22 as before, and the rollover section's 99, the count the prereg stated. `tools/spec_xref.py`:
145 requirements, each named by a test. Every report of the example discs and of the 49 discs `tools/make_fixture.py`
writes (d3, d4, d5, the sealed-run cases) is byte for byte main's, in the full, `--quiet` and `--json` displays. The
daemon's suite (tpd-broker1 at 285cf79, exported, `TRIGPOINT_DISC` this tree, `TPD_TEST_PORT_BASE=18396`): 983 tests,
OK (7 skipped).

## Step 40: the review of rc4's first build (FIX_LIST_ROLLOVER_STAGE1.md)

A fresh review of 2402af0 (high 2, medium 2, low 9). Each fix has a test in `tests/test_rollover.py`'s
`ReviewFixes` that fails on 2402af0 and passes here; SPEC_CHANGES_v0.1-rc4.md's dated section lists the rules.

- **H1, L1.** A cut log's first row with `prev` null passed OFF-2 even with the archive given: the checker kept "no row
  read" and "prev is null" as one value. Now `check.NO_ROW` stands for the first; the first row's `prev` must be a
  digest on the disc alone (OFF-2), and with the archive the digest of its last row, archive to archive too.
- **H2.** A `--known` checkpoint below a cut was compared with nothing. Now it is compared with the archive given that
  holds its rows (another root there: *diverged*, VER-3, exit 3), and with none given it is a `note:`, a `cannot
  check:` line and `known_unjudged` in `--json`, naming the pin, the cut and the archive (period) that would judge it.
- **M1.** A second offload before the first was dropped was accepted, leaving a disc that failed OFF-4 for good. A
  log's cut is now the `to` of its latest offloaded row (`rollover._cut`), not where its file begins; `write_archive`
  and `write_offloaded` refuse a log whose latest row is not dropped yet (`rollover._pending`), except
  `write_offloaded` given the very archive that row names, which returns the row's seq and writes nothing (a daemon's
  crash recovery may call it again). The docstring's claim is corrected.
- **M2.** Step 5 as documented (a checkpoint of the record log, then the sign) let a cut log's tail rows into the
  manifest above its last checkpoint, and after the drop no writer took the place. `write_offloaded` now refuses
  while a log it cuts has a row above its last checkpoint; `rollover.write_offloaded_and_sign` does step 5 whole
  (checkpoint the cut logs, the row, checkpoint the cut logs and record, sign; the daemon holds its door around it);
  `trigpoint-disc offload` uses it. The way out of that state, if reached by hand: `rollover.undrop(place, archive)`
  puts the dropped rows and checkpoints back from the archive; then checkpoint every log, sign, and drop again. The
  writer's refusal names it.
- **Lows.** L2: one form per period (`-2` and up, no `-0`, `-1` or leading zero). L3: a cut log with no row fails OFF-2
  (it was the writer's rule only), and its report line says "no row past its cut". L4: `Damaged` names a cut log's
  rows by their seq. L5: the MAN-2 sentence for an undefined profile is main's again (SPEC.md and README name the
  third profile). L6: SPEC_CHANGES counts four readings that changed, not two. L9: the report matches an archive's
  label exactly (`a1` no longer matches `a10`). The prereg's "record row 8" and "record row 12" count rows from 1:
  their seqs are 7 and 11. L7 and L8: by design, as step 39 declares them.
- **Section 9.5.** `walk` binds nothing in the disc; the daemon that writes it must bind it.

**Library calls whose shape changed (for stage 2).** None of the existing signatures changed. New:
`rollover.write_offloaded_and_sign(place_path, archive_path, walk, log_seed, time=None) -> seq` and
`rollover.undrop(place_path, archive_path) -> [logs]`; `rollover.offload_and_sign` is the same function as
`write_offloaded_and_sign`, under the name the daemon's record walk already looks for. Changed behaviour: `write_archive` and `write_offloaded` refuse
(DiscError naming OFF-4) a log whose latest offloaded row is not dropped yet; `write_offloaded` refuses (OFF-4) while
a log it cuts has a row above its last checkpoint, and given the archive the latest pending row already names it
returns that row's seq and writes nothing; `fmt.PERIOD` refuses `-0`, `-1` and leading zeros; the report gains
`known_unjudged`; `check.LogInfo.first_prev` is `check.NO_ROW` until a cut log's first row is read.

**Results.** The whole suite: 968 tests, OK (1 skipped). The six `ReviewFixes` tests fail on 2402af0 (5 failures, 1
error) and pass here. The walk-through (`--no-network`): 23 of 24 blocks, 0 bad. `tools/interop_go.py`: 121 ok, 0 bad
(the rollover section's 99). `tools/spec_xref.py`: 145 requirements, each named by a test. The daemon's suite
(285cf79, this tree, port base 18396): 983 tests, OK (7 skipped); a first run lost 5 tests of test_fix10 and
test_fix13 to a port another process held ("Address already in use"); those two files then passed alone (62 OK),
and the whole suite again. The review's scripts, run again on this tree: every run of a08 (337, over 63 discs) as
main's; a02, a03, a06 and a13 as the fixes say; a04 and a17 now stop at write_offloaded's refusal (M2), and a17 with
write_offloaded_and_sign in its place goes through to a passing disc after the drop.

## Step 41: the second look at d19b391 (N1 to N7)

The reviewer found every earlier finding fixed (P2 holding, older discs byte for byte main's, a crash matrix for
`write_offloaded_and_sign` passing in all 10 cells) and seven new items. Each has a test in `ReviewFixes2` (or, N6,
in `ReviewFixes.test_m2_rows_above_the_last_checkpoint`) that fails on d19b391 and passes here.

- **N1 (medium).** `undrop` checked only that a log began at the archive's `to` and chained to its last row, so it
  took a healthy dropped place, or one already put back, and left it unwritable. It now refuses, writing nothing,
  unless an offloaded row of the place names this archive (its digest and ranges), each log's file no longer begins
  with the bytes the signed manifest lists, and the place is in the one state it is for (`Place._cut_since` finds
  rows of the cut log above its last checkpoint in that manifest); after writing it checks the place against its
  manifest and, if that fails, puts every file back as it was and refuses.
- **N2.** The same archive run again with another walk digest returned the old seq: now refused (OFF-4).
- **N3.** A `--known` below the cut matched in A1, with A2 not given, lifted the log: a match now lifts it only when
  every archive between that one and the cut is given (a note says why otherwise). SPEC VER-3 says so.
- **N4.** `write_offloaded_and_sign` checkpointed before it checked the archive, so a refusal had written; and bad
  inputs gave bare TypeError, FileNotFoundError or KeyError. Every check now runs first (`_plan_offloaded`, writing
  nothing); a missing archive path, a place path that holds no disc and a log key that is not 32 bytes are NotUsable.
- **N5.** A re-run with one of two logs dropped was refused with a wrong message: a re-run is now recognised when each
  log of the row is either waiting for the drop or dropped, and otherwise refused saying which log begins where.
- **N6.** SPEC OFF-4 said a writer signs no manifest with a row above a cut log's last checkpoint while its offload
  waits for the drop; `Place.sign` did not refuse it. It now does (`Place._tail_above_cut`), which closes the last way
  into the state `undrop` is for, short of a writer that does not keep the rule.
- **N7.** `--quiet` printed nothing for a `--known` that was not judged: one `note:` line now.

**Calls whose shape changed (for stage 2).** None of the signatures. Behaviour: `Place.sign` refuses (OFF-4) while a
log whose latest offloaded row is not dropped has a row above its last checkpoint; `write_offloaded` and
`write_offloaded_and_sign` refuse a re-run with another walk, recognise a re-run with some of its logs dropped, and
check everything before writing anything; `undrop` refuses every place but the stuck one; NotUsable (not TypeError or
FileNotFoundError) for a missing archive path, a place path that holds no disc, or a log key that is not 32 bytes.

**Results.** The whole suite: 973 tests, OK (1 skipped); the six tests for N1 to N7 fail on d19b391 (5 failures, 1
error) and pass here. The walk-through: 23 of 24 blocks, 0 bad. `tools/interop_go.py`: 121 ok, 0 bad (the rollover
section's 99). `tools/spec_xref.py`: 145. The daemon's suite (285cf79, this tree, port base 18396): 983 tests, OK (7
skipped). The reviewer's scripts again: b01 and b02 as N3, N4 and N7 say (the crash matrix ends with a passing,
growable disc in all 10 cells, and a bad archive writes nothing); b03 now stops where its first section signs a
manifest N6 refuses, and with that sign made as an older writer would (b03b), undrop recovers the stuck place, and
refuses every other place, which stays writable; a08 still matches main in every run.


## Step 42: the library at a full disc (rollover stage 2's L-1 to L-5)

Rollover's stage 2 review and its rig found a full-disc offload needing over 2.4 GB on a 3.8 GB box, and holding the
agent's calls for minutes, because this library held whole discs (DESIGN_NOTE_STAGE2_FIXES M5, M6). Pre-registered
first (PREREG_ROLLOVER_STREAMING.md, d70fb5a; two dated amendments before the measurements,
PREREG_ROLLOVER_STREAMING_AMENDMENTS.md, 39c05af). The bench is `tools/rollover_bench.py` (discs in the daemon
bench's shape at 6,000, 24,000 and 80,000 members; each operation in a process of its own, its peak resident memory
from `os.wait4`).

- **L-2, the checker.** `read_place` reads each file of a place once, in parts (its size, digest, newline count, last
  byte and, for a log, its first line: `check.PlaceMembers`), and `disc.members[path]` reads it again when a check
  wants it, compared with that first reading: a file that changed between readings stops the check with no result
  (`check.Changed`, an OSError: exit 2; a sentence in MEM-6). Each log is read as a stream (`_Src`, `_chunk_lines`:
  a line longer than a row may be is hashed, never held). A log's checkpoints are kept as their sizes and roots, each
  member read again only when asked (`_Held`); the consistency proofs between successive checkpoints are made and
  checked as the one pass reaches each (`_Pairs`, from the frontier at the first size and the leaves to the second,
  `merkle.Tree.from_frontier`), so the stream keeps nothing for them. The MEM-5 scan, the member digests, ARC-3's
  comparisons (rows side by side, a standard log's prefix) and the bases all read in parts. An export is still read
  whole. Reports: 337 runs of the review's a08 (63 discs, exports) and 358 runs over the same discs as places and the
  rollover fixture's places with their archives (`placecmp/place_diff.py` in the scratch folder) are byte for byte
  6cb5b09's.
- **L-1, the writer's tree.** `Place._tree` is the log's size and frontier (`_LogTree`), from one pass over the log
  read in parts (`Place._state`: every row read as `rows()` reads it, Damaged as before; the frontier; the roots at
  the checkpoint sizes; the prefix digests the signed manifest lists), carried over this process's own appends. A
  root or frontier at an earlier size is read by streaming when asked (`_roots`, `_frontier_at`); `checkpoint` works
  out all the texts it must sign again from one read. `signed_state` (ROLE-7) checks each log's prefix and roots from
  that pass, and a checkpoint member found before to be the very checkpoint at its listed digest is not read again.
- **L-5, the record.** Each file's digest is recorded by its stat key (device, inode, size, ctime, mtime, packed in
  40 bytes) when this process writes it or reads it whole with the same key before and after (amendment 1); a file
  whose key differs is read again. A checkpoint member whose bytes are the ones the last signed manifest lists, under
  the same log key, is not checked again by `checkpoint` or `sign` (the key's holder checked its line when it signed
  that manifest; after a change of log key nothing is skipped). The checker never reads the record.
- **L-3, the offload in two halves.** `prepare_offloaded(place, archive, walk, log_seed) -> plan` makes every check
  `write_offloaded` made, streaming, writing nothing, and binds the beginning of each log it read (byte count and
  digest: the record log, the standard logs' prefixes the archive copies, each cut log to its cut);
  `commit_offloaded(place, plan, log_seed, time=None) -> seq` checks the place (ROLE-7) and those beginnings (only
  appended to since, no offloaded row since), then checkpoints, writes the row, checkpoints and signs.
  `write_offloaded_and_sign` is the two. `drop(place, archive, log_seed)` checks that the archive is byte for byte the
  one the row names and that the place's rows are its rows, then rewrites each cut log from its cut by streaming
  (`safeio.Root.write_stream`: a temporary file, a copy from the byte offset, a rename), removes the checkpoints at or
  below the cut (`Root.remove_many`: one folder descriptor, several unlinks at a time) and signs; run again it
  finishes a drop stopped part way, and it refuses to make the one place no writer takes (OFF-4). `undrop` is its
  inverse there, by streaming.
- **L-4.** `write_archive` copies each log's prefix by streaming into the new folder, each checkpoint member read
  when it is written, and checks the archive there as the checker checks a place, before it gives it its name; its
  files are synced several at a time. The archive is byte for byte the one 6cb5b09 writes (the same digest at all
  three sizes).
- `jcs.loads` makes its JSON decoder once (json.loads made one per call): a row parses in about 9.5 us, not 14.6.

**Tests.** `tests/test_streaming.py` (14): chunked lines and comparisons at every part size; the checker's report
streamed (at three part sizes) and held, on the rollover fixture's places and archives and on a damaged place; a
member changed while read (no result); the writer's roots and frontiers at every size against a whole tree, and
after its own appends; S4 (a checkpoint member's cosignature replaced by another of the same size, its mtime put
back: read again, its new digest signed, the checker's report unchanged; a paper changed so: refused, MEM-4; the
record filled with wrong digests: the checker's report unchanged); prepare/commit with rows written between, the same
plan twice refused, a plan whose bound log changed refused (ARC-3); the drop's checks before writing (a tampered
archive: ARC-1, nothing changed), a drop stopped part way finished by a second; undrop putting back every byte of a
hand-made stuck drop; write_archive in parts of 7 bytes giving the same archive, and a refused archive leaving no
folder. `tests/test_n12fix.py`'s count of reads counts a file opened to be read in parts too.

**Measured** (`tools/rollover_bench.py`, each operation in a fresh process, peak RSS with the interpreter; the box,
2 CPUs, shared with other agents' runs the whole time: load average 2 to 4.6, median 3.1, logged every 30 s). After
(this tree) and before (6cb5b09; 6k and 24k measured the same hour, 80k earlier, beside the disc suite), seconds / MB:

| op | 6k after | 6k before | 24k after | 24k before | 80k after | 80k before |
|---|---|---|---|---|---|---|
| check | 15.2 / 35 | 10.8 / 65 | 73.1 / 66 | 44.5 / 191 | 225.8 / 164 | 195.2 / 581 |
| write_archive | 12.3 / 43 | 8.0 / 125 | 58.7 / 82 | 34.5 / 423 | 130.9 / 220 | 137.7 / 1,200 |
| prepare_offloaded | 11.6 / 37 | (none) | 46.3 / 66 | (none) | 130.2 / 152 | (none) |
| commit_offloaded (before: write_offloaded_and_sign) | 1.4 / 35 | 29.1 / 147 | 7.4 / 66 | 108.5 / 518 | 18.3 / 156 | 392.8 / 1,401 |
| check with the archive | 27.4 / 44 | 20.5 / 109 | 95.3 / 78 | 69.8 / 380 | 303.1 / 198 | 312.0 / 1,218 |
| drop (before: the test fixture's) | 2.2 / 38 | 5.6 / 75 | 7.3 / 68 | 18.5 / 220 | 23.4 / 170 | 183.6 / 531 |
| check after the drop | 17.7 / 36 | 11.7 / 72 | 69.1 / 61 | 43.1 / 225 | 188.1 / 145 | 250.8 / 706 |
| sign after one row (after the drop) | 0.45 / 30 | 4.8 / 76 | 2.5 / 41 | 18.5 / 222 | 4.9 / 80 | 123.8 / 558 |
| the same, a process that signed before | 0.21 / 31 | 1.1 / 76 | 0.99 / 40 | 4.7 / 224 | 2.15 / 80 | 25.5 / 566 |
| sign after one row, the full disc | 1.4 / 35 | | 6.1 / 66 | | 13.5 / 156 | |
| the same, signed before, full disc | 1.0 / 35 | | 2.5 / 66 | | 5.52 / 159 | |

Against the pre-registration: S2 holds (every operation at most 220 MB at 80,000 members, under 100 MB at 24,000,
under 60 at 6,000), though above the amounts expected for check (164, expected about 100), write_archive (220, about
120), commit (156, about 80), drop (170, about 60) and sign (156 on the full disc, about 80). S3 holds for each line
but one: a sign in a process that signed before, on the full 80,000-member disc, took 5.52 s (at most 5 s: a fail; 2.15
s after the drop); commit plus drop 41.7 s (at most 90, expected about 30). The checker's wall time is above
6cb5b09's at 6k and 24k measured the same hour (its CPU profile at 6k is within 4% of 6cb5b09's: 35.8 s and 34.6 s,
nine tenths Ed25519 and JCS; the rest is reading each member up to three times, one at a time). S1 and S4: above.

**Results.** The whole suite: 987 tests, OK (1 skipped). The walk-through: 23 of 24 blocks, 0 bad. `tools/interop_go.py`:
121 ok, 0 bad (the rollover section's 99). `tools/spec_xref.py`: 145. The daemon's suite (285cf79, this tree, port
base 18296): 983 tests, OK (7 skipped). a08: 337 runs, 0 different; the same discs as places and the rollover
fixture's places: 358 runs, 0 different. (These ran on the tree before `write_archive` synced its files several at a
time; with that change `test_rollover` and `test_streaming` were run again: 49, OK.)

**For stage 2 (walk1).** Unchanged: every signature walk1 calls (`Place._lines`, `_base`, `_tail`, `rows`,
`member_files`, `checker.read_place`, `check`, `rollover.write_archive`, `read_archive`, `write_offloaded`,
`offload_and_sign`). Changed in behaviour: `checker.read_place(...).members` is a `check.PlaceMembers`, not a dict
(get, [], in, len, iteration and items work; each access reads the file again, and `check.Changed`, an OSError, is
raised by it or by `check` if a file changed since the first reading); `safeio.Root.write` returns the file's stat and
`Root.append` the stats before and after. `Place._lines` and `checker._lines(disc.members.get(...))` still read a log
whole: use `checker.member_lines(disc, path)` to read one as a stream. New: `prepare_offloaded`, `commit_offloaded`,
`drop`; `undrop` as before.

## Step 43: the review of 882fb9c (FIX_LIST_ROLLOVER_STREAMING)

The checker held on everything the review tried (2,300 and more runs and fuzzes). All three highs were in the
writer's signing path. The rule from here: the writer judges and lists the same bytes, read once, and never takes a
file's stat for what its bytes are; a record may only say that bytes with a given digest were checked. Each item has
a test in `tests/test_streaming.py` (`SignReadsOnce`, `OffloadWindow`) that fails on 882fb9c and passes here, and the
review's scripts were run again on both trees.

- **H1.** `sign` read a member once for the digest it listed and again for the log key's line and MEM-5's scan.
  Now `_read_members` reads each member once (from its folder, `safeio.Root.read_many`) and its digest, MEM-5's scan
  and, for a checkpoint member, its log key's line are all of that reading; a log's digest, rows and scan are this
  command's one pass over it. s21: refused at the reading, where 882fb9c listed the planted member and the marked
  paper.
- **H2.** `checkpoint` and `sign` no longer pass over a member the last manifest lists: every member's line is
  checked on its bytes; `_CHECKED` (a line that held, by the digest of key, text and signature) spares only the
  Ed25519 check for bytes already checked, and this writer's own new signatures go into it. s22's planted, listed
  member is refused by checkpoint and sign.
- **H3.** The stat-keyed record (amendment 1) is gone (amendment 3 withdraws it). Logs: each command reads and
  hashes every log once (`Place._state`, kept for the command in `self._snap`); this writer's record of a log
  (`_LOGS`) is taken only when the file's first bytes have the recorded digest, and then only the rows after them are
  parsed. Checkpoint texts found to hold are remembered by the member bytes' digest (`_TEXT_OK`). s20 (a change
  through a shared mapping, same size, ctime and mtime): read again, its new digest signed; S4 holds.
- **M1.** No stats are kept on a Place: `signed_state()` reads the place each time (s23 refuses on the same object).
- **M2.** `_Pairs` keeps, between two checkpoints, a small stream from the frontier at the first (merkle.Stream with
  that base: the proof's O(log n) hashes), not every leaf. s40 (two checkpoints 200,000 rows apart): 30 MB, as
  6cb5b09 (882fb9c 45 MB). SPEC 14.2's sentence now says exactly what the checker keeps (L2: a record line holding an
  offloaded row is read whole).
- **M3.** `check.Changed` prints its sentence; trigpoint-verify prints it as it is (s12: 594 of 594 changes give no
  result, each naming its file).
- **M4.** `place.writer_lock(path)`: every Place method that writes, and `commit_offloaded`, `drop` and `undrop`,
  hold it for their whole run (in the process, a lock per place that its holder's thread may take again; between
  processes, an exclusive flock on the place's logs folder, never on the place's own folder, which a daemon locks).
  The drop also keeps its source file open and carries over to the new file anything written to the old one after
  its copy (then checkpoints that log before it signs). s32: the row written in the window is kept.
- **M5.** `commit_offloaded` and `drop` take `before_write` (passed to `sign`); refuse, before writing, a stray
  `~tmp-` file (naming it); and `commit_offloaded` run again with the same plan after its row landed returns that
  row's seq. `sign` writes manifest.sig first under a temporary name, then manifest.json, then names the signature;
  the next writer (`Place._finish_manifest`, in `writable`) names a temporary file that is a valid log-key signature
  over the place's manifest.json. s30: commit 0 of 8, drop 0 of 23 stop points left a place a re-run does not put
  right (882fb9c: 2 and 2); a stray left by a stop is refused by name and the run goes through once it is moved.
- **L1.** The drop's docstring says a cosignature added to the cut's checkpoint member after the archive was written
  is not kept. **L2.** In 14.2. **L3.** Amendment 3; place.py's comment no longer states a ctime guarantee. **L4.**
  Moot: an own append only extends this command's reading, and the next command checks it by digest.
- Step 42 held a word `test_housekeeping` refuses: 882fb9c's suite had that one failure; the word is gone.

**Measured again** (this tree; each operation in a fresh process; the box shared with other agents' runs, load
average 1.7 to 3.5, median 2.7). Seconds / MB:

| op | 6k | 24k | 80k |
|---|---|---|---|
| check | 14.4 / 38 | 68.8 / 68 | 162.9 / 168 |
| write_archive | 10.8 / 47 | 38.1 / 93 | 113.1 / 253 |
| prepare_offloaded | 10.5 / 44 | 32.8 / 73 | 110.7 / 190 |
| commit_offloaded | 13.4 / 38 | 46.7 / 73 | 146.8 / 179 |
| check with the archive | 24.1 / 43 | 80.4 / 82 | 252.3 / 203 |
| drop | 6.6 / 43 | 19.7 / 79 | 70.5 / 209 |
| check after the drop | 14.6 / 37 | 47.0 / 62 | 167.6 / 148 |
| sign after one row (after the drop), fresh / signed before | 5.1 / 0.32 | 16.4 / 1.29 | 59.4 / 4.13 |
| sign after one row, the full disc, fresh / signed before | 12.1 / 0.85 | 42.7 / 3.09 | 159.5 / 15.2 |

Memory (S2) holds: at most 253 MB at 80,000 members. Time (S3) does not, plainly, for every operation that signs:
reading every member at every command, and checking every log key line once in each fresh process (about 1.4 ms
an Ed25519 check in pure Python, 80,000 of them), costs commit_offloaded 147 s (at most 30), the drop 70 s (at most
60; commit plus drop 217 s, at most 90), a sign in a fresh process 59 s after the drop and 159 s on the full disc (at
most 30), and a sign in a process that signed before 15.2 s on the full disc (at most 5; 4.1 s after the drop). A
daemon that keeps the checks that held between runs (`place.checked_held`, `remember_checked`) pays the Ed25519 part
once, not at each start; what is left is reading and hashing every member (about 3 s a command at 80,000 members on
this box). The owner decides; the stat record is not put back.

**Results.** The whole suite: 994 tests, 1 skipped; the one failure, `test_banned_words` on a word of step 42, is
fixed here and the test passes). The walk-through: 23 of 24 blocks, 0 bad. `tools/interop_go.py`: 121 ok, 0 bad
(the rollover section's 99). `tools/spec_xref.py`: 145. The daemon's suite (285cf79, this tree, port base 18296): 983
tests, OK (7 skipped). a08: 337 runs, 0 different. Places: 358 runs, 0 different. The review's scripts on this tree:
s12 (594 of 594 no result, each named), s20 (S4 holds), s21 (refused at the reading), s22 (refused), s23 (refused),
s30 (0 of 8 and 0 of 23), s31 (witnessed throughout), s32 (the row kept), s40 (30 MB).

## Step 44: the recheck of 4af76ab (FIX_LIST_ROLLOVER_STREAMING_2)

Every earlier high and medium held, and the reports still match 6cb5b09. Two mediums and seven lows; each item but
N7 and N9 (text) has a test in `tests/test_streaming.py` (`SecondPass`, `ForeignRows`) that fails on 4af76ab (N2 and
N3 hang there: the writer waits for ever) and passes here; the review's scripts were run on this tree (NEWTREE=fix).

- **N1.** A command's one reading of each log (`self._snap`) is kept only while the command runs (writable() to its
  end, or one signed_state() call); any other reading through the object reads the log again. s24: refused in all
  four cases.
- **N2.** `place.writer_lock` takes an exclusive flock on a lock file of the place (named by the digest of its real
  path) in `place.lock_folder()`: `$TRIGPOINT_LOCK_DIR`, else `$XDG_RUNTIME_DIR/trigpoint-disc`, else
  `~/.cache/trigpoint-disc/locks`, made 0700 and refused unless it is the user's own folder that no one else can
  enter; the file is made 0600 and refused otherwise. A writer that cannot have it within `place.LOCK_WAIT` (600 s)
  stops, naming the lock, with nothing written. A reader's flock on logs/ no longer stops anything. s33: (a) 80 of 80
  seqs distinct, (b) 0.0 s.
- **N3, N4.** `os.register_at_fork`: a forked child drops the parent's thread locks and closes its copy of each lock
  file's descriptor, so it takes the lock afresh once the parent lets go, and never keeps the parent's. s33 (c), (d).
- **N5.** The drop watches the log it rewrites (`place._WATCH`): rows this library appends meanwhile are carried
  over; anything else (bytes another program wrote, or half a row) refuses the drop before the new file is named, or,
  if it lands while the new file is being named, the old file is put back as it is: nothing is cut. s34: both cases
  refused with nothing cut. A whole row a program put in the log stays a row of the log, which the next sign lists,
  as 6cb5b09's does (s34b): rows carry no signature.
- **N6.** writable() refuses an archive or a public place before `_finish_manifest` looks at it (s35 (4): nothing
  renamed).
- **N7.** `Place.sign`'s docstring: a caller that tidies `~tmp-` files after a stop leaves one at the place's top
  alone, or keeps the pair itself (before_write).
- **N8.** `place.read_checked(path)` takes held checks only from a regular file of the user's own, mode 0600 or
  narrower (NotUsable otherwise); `place.write_checked(path)` writes one so.
- **N9.** SPEC 14.2: every record line is read whole by the reading of the offloaded rows, whatever its length.

**Results.** The whole suite: 1000 tests, OK (1 skipped). The daemon's suite (285cf79, this tree, port base
18296): 983 tests, OK (7 skipped). The review's scripts on this tree: s22b refused at checkpoint, s24 refused (4 of
4), s30 0 of 9 and 0 of 24 stop points left unrecovered, s33 (a) to (d) as above, s34 both refused with nothing cut,
s35 (4) nothing renamed, s36 and s37 as 4af76ab. No bench this round.

## Step 45: the writer lock redesigned, and the review of a56a692 (FIX_LIST_ROLLOVER_STREAMING_3)

The third pass on the writer lock (M4, N2, H-1), so a redesign, checked first in half a page (the review's
scratch_rollover/DESIGN_LOCK.md). Each item has a test in `tests/test_streaming.py` (`ThirdPass`) that fails on
a56a692 and passes here; `SecondPass`'s N2 and N3/N4 tests now take the place's lock file.

- **H-1.** The lock is the place's own: an exclusive flock on `.writer-lock` at the place's top (`place.WRITER_LOCK`,
  `safeio.WRITER_LOCK`), so every path, bind mount, environment and process that reaches the place takes the same
  lock. One writer user: `place.writer_lock` refuses (NotUsable, nothing written) unless the process's effective user
  owns the place folder, which its group and others cannot write, and the lock file is that user's, a regular file
  with one name and mode 0600 or narrower. `init` and `import` make the file with the place (never in an archive); a
  writer makes it if it is not there, after checking the place is not an archive (ARC-2: a56a692's N6 test). After
  the flock, the descriptor is compared with the name, and the path with the folder: if either was replaced, it lets
  go and takes it again, within the same time limit (`LOCK_WAIT`, 600 s) and message. In this process, one lock per
  place folder, by its device and inode (`_FOLDERS`; `_LOCKS` maps each realpath used to it). The env folders
  (`$TRIGPOINT_LOCK_DIR`, `$XDG_RUNTIME_DIR`, `~/.cache`) and `place.lock_folder` are gone, and with them L-2 and L-3.
  The reserved name is no member: a walk of a place (`safeio.Root.walk`, where "place") passes over a regular file of
  that name at the top with one name, which covers the checker (and MEM-7's count), the writers' MEM-6 scan,
  `member_files` and `member_problems`, the strays rule and export; anything else of that name is judged as before (a
  link fails MEM-6). SPEC.md MEM-6 and section 7's paragraph on the tools say so. The daemon's flock is on the place
  folder, another inode: no collision, and the daemon takes its folder lock first and the writer lock inside each
  command, never the reverse. The one limit left: the place's owner (or root) removing `.writer-lock` while a writer
  holds it lets a second writer in; the spec and README say to leave it alone. `rollover.write_offloaded` now runs
  under the lock too.
- **M-1.** Only a command turns on its one reading of each log: the wrappers (`_writes`, `_finishes`) set it inside
  their try, and `Place.writable()` called alone, or `signed_state()` called alone, reads for itself and keeps nothing
  after it returns or refuses. `Place.one_reading()` is the same for a caller that checks and then reads under the
  lock (`commit_offloaded`, and `_plan_offloaded`'s checks).
- **L-1.** The at-fork hook closes the child's copy of each lock descriptor and sets it to None.
- **L-4.** A drop refused on a log after another log was cut says so: the place is half dropped, no writer takes it
  and the checker fails it until the drop is run again. Run again, the drop checkpoints every log of the drop whose
  rows go above its largest checkpoint (its base's final checkpoint counting at its cut) before it signs, so a row
  written in the place meanwhile no longer leaves the manifest listing rows above the last checkpoint (WIT-4).
- **The daemon (note for walk1).** 285cf79 keeps its own HMAC'd record of checks (keeper.py, lines 570 to 580), not
  `place.read_checked`; when walk1 resumes, move it to `read_checked`/`write_checked` or keep it and say why. Its
  place is 0700 and written by the daemon's user only, which the lock now requires.

**Results.** The whole suite: 1006 tests, OK (1 skipped). The daemon's suite (285cf79, this tree, port base 18296):
983 tests, OK (7 skipped). The review's scripts on this tree: s50 (1) B refused after 2.0 s in all four cases
(same env, XDG in one only, TRIGPOINT_LOCK_DIR in one only, the old lock folder's file removed), (2) 80 of 80 seqs
distinct both ways, checkpoint and sign done, the checker passes; s51 B by the bind path refused after 2.0 s
(a56a692: taken at once); s52 refused in all six cases, `_in_command` False after; s53 both refusals name the cut
log and say half dropped, the drop run again leaves a place the checker passes (a56a692: WIT-4); s54 the child's file
written (a56a692: closed under it); s24 refused (6 of 6); s30 0 of 9 and 0 of 24 stop points left unrecovered; s33
(a) 80 of 80, (b) 0.0 s, (c) status 0, (d) 0.0 s; s34 both refused with nothing cut, as a56a692. Removing
`.writer-lock` by hand while a writer holds it lets a second in (the limit above). No bench this round.

**After the review of b8c749e (two lows).** L-A: only an empty `.writer-lock` is the lock: a walk of a place passes
over it only when it is an empty regular file with one name (one with bytes in it is judged as any other file, so a
key's mark in it fails MEM-5), and a writer refuses a lock file that is not empty; SPEC.md MEM-6 says the reserved file
is empty. L-B: a writer makes the lock file only in a folder that holds a disc (`place_problem` gives None), so a
write refused on an empty folder leaves it empty, and import still takes it. Tests: `ThirdPass.test_la_...` and
`test_lb_...`, each failing on b8c749e. s55 on this tree: the key mark in the file fails MEM-5 and refuses the writer
and export; an empty folder stays empty and import takes it.

## Step 46: ML-DSA-44 witnesses reserved (owner's decision of 8 December)

C2SP's witness protocol now recommends ML-DSA-44 cosignatures, and a later version of this format is to check them.
So that a disc written now can name such a witness, PWIT-2 and NOTE-2 accept a well-formed verifier key of type
0x06 in a disc's `witnesses` list (`note.UncheckedWitnessKey`, `note.witness_key`): the C2SP key encoding with a
public key of exactly 1,312 bytes (FIPS 204's ML-DSA-44 public key; every such string decodes as one) and a key ID
that matches. This version checks no ML-DSA-44 signature, so such a witness is neither trusted nor counted: a
`--witness` pin of one is a usage error that says why, its cosignature lines are lines of an unknown key (NOTE-1),
and no witness level counts it. The checker names each one: `Report.witnesses_not_checked`, the JSON field
`witnesses_not_checked` (absent when there is none, so every other report is byte for byte as before) and a
`witness:` line in the full and quiet displays:

    witness: <name>+<key ID> (ML-DSA-44, type 0x06, named by the disc): witness kind not checked by this version; its
    cosignatures are not trusted and do not count toward any witness level

The writer names one with `trigpoint-disc witnesses --witness` (`Place.change_witnesses`), and an offload's cut asks
a cosignature of every named Ed25519 witness only (`rollover._cosigned_by_named`). `trigpoint-witness trust --disc`
takes such a disc as any other; the witness holds no such key as its own (its keys are type 0x04, WTN-6). Tests:
`tests/test_mldsa_reserve.py`. The `lesson` field is not reserved (not decided).

**Results.** The whole suite: 1042 tests, OK (1 skipped). Against e709175: a08 337 runs over 63 discs, 0 different;
the place runs 358 (310 old places and 48 on the rollover fixture), 0 different. `tools/interop_go.py`: 121 ok, 0 bad
(the rollover section's 99 lines, 0 bad). `tools/spec_xref.py`: 152 requirements, every one named by a test. The
daemon's suite (285cf79, this tree, port base 18296): 983 tests, OK (7 skipped).

