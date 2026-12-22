# SPEC.md changes for v0.1-rc4 (5 Dec 2026)

SPDX-License-Identifier: CC-BY-4.0

This file lists what changed in `SPEC.md` for rc4, and, dated, every later candidate's. `SPEC_CHANGES_v0.1-rc1.md`
holds rc1's, `SPEC_CHANGES_v0.1-rc2.md` rc2's and every candidate's to rc19, and `SPEC_CHANGES_v0.1-rc3.md` rc3's.

## 2026-12-05 rollover: offloaded rows, archive discs and the lessons file (rc4)

The owner's decision of 2 December 2026: a disc stays where it is and its papers never move; when it is nearly full,
the oldest rows of the logs a daemon keeps beside `record`, `lock` and `growth` go into an archive disc, named by the
period it covers, checkable alone, and named by a signed row of the live disc; before an offload the daemon walks the
rows, and what they teach goes into a short lessons file, which the owner signs like any paper. This is the format's
side (the design of 5 December 2026, sections 2.3 and 3); the daemon's walk, thresholds and `offload` command are
not in this format.

Requirements: 136 before, 145 now. New: OFF-1 to OFF-4, ARC-1 to ARC-3, LESS-1 and LESS-2. Changed: ROW-3, ROW-4,
WIT-3, WIT-4, MEM-2, MAN-1, MAN-2, PWIT-1, ROLE-3, SEAL-1, SEAL-2, GROW-1 and VER-5, and FIELD-1's list. None was
removed or renumbered.

- **Section 9.5 (new): rollover.** Words: the live disc, an archive disc, a cut, a cut log, its base, the final
  checkpoint and the frontier (the RFC 9162 hashes of the largest aligned subtrees covering the rows before the cut,
  one per set bit of the cut, from which the root at the cut and every later root are computed). The offloaded row of
  the `record` log, with its table: `period`, `archive` (the digest of the archive's `manifest.json`), `previous` (the
  chain), `logs` (per log: `from`, `to`, `checkpoint`, `frontier`) and `walk` (the digest of the daemon's walk row;
  its meaning is the daemon's). No approval per offload (the owner's open question 1, built on "no"). Where a log
  begins: the latest offloaded row naming it gives its range; a file that begins at `to` (or is empty) is cut there;
  one that begins at `from` still holds the rows (the moment between the row and the drop).
- **OFF-1.** Any log of an agent disc but `record`, `lock` and `growth` may be offloaded; those three never (the
  owner's open question 5, built on "the record log never moves"). A sealed-run disc offloads nothing.
- **OFF-2.** A cut log's file begins with row k (`seq` k), and holds no checkpoint member at k or below. Its first
  row's `prev` (the digest of row k-1) and time order are checked with the archive (ARC-3).
- **OFF-3.** For every offloaded row and log: the frontier's form, the final checkpoint's form and origin and size,
  the frontier hashing to its root, and its signature by the log key of a roles statement of the disc (a final
  checkpoint is never signed again after a change of log key). A cut log is checked from its base: its tree from the
  frontier, its row count its cut and its file's rows, its base's final checkpoint standing as its checkpoint at the
  cut for proofs, cosignatures and VER-4, so *witnessed* reaches across a cut.
- **OFF-4.** The row's fields (FIELD-1), `from` the previous cut and `to` above it, `period`'s form and uniqueness,
  `previous` the chain; an `offloaded` row in the `record` log only; every log named one the disc has; while a log
  still holds the rows the latest row names, the row's frontier and root are its own and the disc holds its checkpoint
  at `to`. A writer cuts no log whole (a cut leaves at least one row), cuts only at a checkpoint every witness the disc
  names has cosigned, and checks the archive alone and against the place before it writes the row.
- **Section 9.5, the archive block, ARC-1 to ARC-3 (new).** An archive's manifest holds `archive`: `of`, `period`,
  `logs` (per log `from`, `to`), `previous`. ARC-1: the block's form and values (`of` the disc id; `period`'s month
  that of the newest row archived; `previous` the last offloaded row of its own record log); an archive is public; it
  holds the three standard logs and exactly the logs it archives, each holding exactly its range; its roles
  statements name `agent`. ARC-2: a writer refuses every write in an archive. ARC-3: an archive given with the live
  disc is checked alone, then against the live disc: its digest is a row's `archive`; its period, previous and ranges
  are the row's; its checkpoint at each `to` is byte for byte the row's final checkpoint and its rows give the row's
  frontier; rows the live disc still holds are the archive's; its standard logs are prefixes of the live disc's, with
  the same checkpoint texts; across each cut, the next row's `prev` and time chain to the archive's last row; an
  archive named and not given is reported, not a failure; the result is the weakest of the live disc's and each
  archive's own.
- **Section 10.2 (new): the lessons file.** `papers/lessons.md`, a paper like any other. LESS-1: at most 16,384 bytes
  (the owner's open question 7, built on 16 KiB) and UTF-8 text, checked where the disc holds the text, and refused
  by a writer in a change or a proposal targeting it. LESS-2: a writer marks the record walk's proposals
  `"via": "walk"` (the owner's open question 6, built on `walk`), conduct no check sees, as REFL-2.
- **GROW-1, section 10.1's table.** `via` is `reflection` or `walk`.
- **Section 18.3 (new), MAN-1, MAN-2, MEM-2, section 1.2.** Version 0 defines three profiles: `agent`, `sealed-run` and
  `archive`; a conforming checker implements all three. The manifest's table gains `archive`, present exactly in an
  archive. An archive's members are the agent profile's.
- **ROW-3, ROW-4, WIT-3, WIT-4, PWIT-1, section 9.1's table.** A cut log's first row has the cut as its `seq` (OFF-2);
  its roots are computed from its base; its base's final checkpoint counts as a checkpoint at the cut; its
  `parts.witness.logs` entry holds `from` (its cut, for a cut log only) and its `rows` is the whole tree's size.
- **ROLE-3, SEAL-1, SEAL-2.** An archive's roles statements name `agent`; SEAL-1 and SEAL-2 apply to an archive's
  record log, a copy of an agent disc's.
- **FIELD-1.** Lists the offloaded row's data and its `logs` entries (OFF-4), and the archive block and its `logs`
  entries (ARC-1).
- **Section 8.3's table.** New rows: `parts.witness.logs.*.from` (derived, PWIT-1); `archive` and its fields (derived,
  ARC-1; `archive.period` the log key's, its month bound by ARC-1 and the whole of it by ARC-3). `profile` is now bound
  by ROLE-3 and ARC-1 (an archive's roles say `agent`; ARC-1 refuses an archive block in a manifest of another
  profile).
- **Section 13.2.** A disc with cut logs, and an archive, export and import as any disc; an archive imported is
  read-only (ARC-2).
- **Section 14.** `--archive A` (repeatable): not a pin, checked alone and against the disc. VER-5 gains "The offloaded
  rows, unless their archive is given". The report: the `log L:` line of a cut log says the rows its file holds, its
  cut and the archive its base names; a new `archive:` line per offloaded row; `--json` gains `archives` and a cut
  log's `from`. Section 14.2's bounds: a frontier of at most 53 hashes (OFF-3), the lessons file of 16,384 bytes
  (LESS-1).
- **Section 16 (new item).** "The offloaded rows, unless their archive is given"; "Which rows a reflection pass wrote,
  or who wrote a proposal" names the record walk too. README's limits block regenerated.

*Against the earlier reading:* a disc without an offloaded row is read as before, with four exceptions: a row of
type `offloaded` in a log other than `record` now fails (OFF-4), where its data was free; a manifest whose `profile`
is `archive`, which failed MAN-2, is now checked as an archive; a paper named `lessons.md` longer than 16,384 bytes,
or not UTF-8, now fails LESS-1 where the disc holds its text; and a `propose` row with `"via": "walk"`, which failed
GROW-1, now passes. The library: `fmt.PROFILE_ARCHIVE`, `fmt.OFFLOADED`, `fmt.NEVER_OFFLOADED`,
`fmt.LESSONS_PAPER`, `fmt.LESSONS_MAX`, `fmt.VIA`, `fmt.OFFLOAD_BYTES`, `fmt.PERIOD`, `fmt.fullness` and
`fmt.lessons_problem`; `merkle.Tree.from_frontier`, `Tree.frontier`, `merkle.root_from_frontier`,
`merkle.frontier_heights`, and `merkle.Stream`'s `base` and `frontiers`; `check.log_base`; the new module
`rollover` (`write_archive`, `write_offloaded`, `read_archive`, `fullness`); `trigpoint-disc offload` and
`trigpoint-verify --archive`. The Go interop checker gains `frontier-root` and `consistency-from-frontier`.

## 2026-12-06 rc4, after review: OFF-2, OFF-4, VER-3 and VER-10

From a review of the rc4 branch. Requirements: 145, unchanged.

- **OFF-2.** The first row of a cut log's file has a `prev` that is a digest, checked on the disc alone; with the
  archive given it must be the digest of the archive's last row, and a `prev` of null is never taken for a row it
  could not judge (a checker had passed one). A cut log's file holds at least one row (it was the writer's rule only).
- **OFF-4.** `period` has one form: `-2` and up after the month, no `-0`, `-1` or leading zero. A writer writes no
  second offloaded row for a log whose latest one is not yet dropped (a re-run of that same row is recognised, not
  written again), and no row, and no signature, while a log it cuts has a row above its last checkpoint.
- **Section 9.5's table.** `walk` binds nothing in the disc: the daemon that writes it must.
- **VER-3, VER-10, section 14's `--json` table.** A `--known` checkpoint below a log's cut is judged against the
  archive given that holds its rows (another root there is *diverged*); with none given it is reported as not judged,
  naming the cut and the archive that would judge it (`known_unjudged` in `--json`), and lifts no log.
- The checker's MAN-2 sentence for an undefined profile is main's again, word for word.

## 2026-12-06 rc4, after the second look: VER-3, `--quiet`

- **VER-3.** A `--known` checkpoint below a cut that matches the archive given that holds its rows lifts the log only
  when every archive between that one and the cut is given too (otherwise nothing links those rows to the disc's).
- **Section 14, `--quiet`.** When a `--known` checkpoint below a cut was not judged, it prints one `note:` line saying
  so, before the result line.
- OFF-4's writer sentence (no manifest signed with a row above a cut log's last checkpoint while its offload waits
  for the drop) is now kept by `trigpoint-disc sign` and every writer of the library, which refuse to sign then.


## 2026-12-06 rc4, the library at a full disc (rollover stage 2's L-1 to L-5)

No requirement added or removed (145); no report changes. Two sentences:

- **MEM-6.** A checker that reads a file of a place more than once (so as not to hold every file at once) and finds
  it changed between its readings gives no result (exit 2), as one that cannot read a file gives none: never a result
  over bytes from two states of the place.
- **Section 14.2.** This repository's checker reads a place one file at a time and each log as a stream, never held
  whole, and reads a file again rather than keep it; its memory grows with a place's members and checkpoints, not
  with the bytes of its logs. An export is still read into memory whole.

Library (not the format): `rollover.prepare_offloaded` and `rollover.commit_offloaded` (design 4.2 step 5 in two
halves: every check outside any lock, then a short write), `rollover.drop` (step 6, by streaming; `undrop` its
inverse for the one place no writer takes); `write_archive` and `undrop` by streaming; the writer holds each log's
frontier (old roots and frontiers read by streaming when asked); `check.Changed`, `check.member_lines`,
`check.PlaceMembers`.

## 2026-12-06 rc4, after the review of the streaming rework

No requirement added or removed (145); no report changes. Section 14.2's sentence on this repository's checker says
exactly what it keeps (a proof between two checkpoints only while the pass is between them; a record line holding an
offloaded row read whole). Library: the writer judges and lists the bytes of one reading of each member, and never
takes a file's stat for what its bytes are (the stat-keyed record of 882fb9c is gone; a record now says only that
bytes with a given digest were checked); `Place.sign` writes manifest.sig under a temporary name first, and the next
writer puts it in its place after a stop between the two; `place.writer_lock`, held by every command that writes;
`commit_offloaded` and `drop` take `before_write`, refuse a stray temporary file before writing, and run again after a
stop.

## 2026-12-08 rc4, the recheck of the streaming rework

No requirement added or removed (145); no report changes. Section 14.2: a line of the record log is read whole
whatever its length (its reading of the offloaded rows). Library: `Place.signed_state()` reads the logs at each
call; the writer lock is a 0600 file in a 0700 folder of the writer's own (`place.lock_folder`), taken with a time
limit (`place.LOCK_WAIT`) and let go in a forked child; the drop carries over only whole rows this library wrote
during it, and otherwise refuses with nothing cut; `place.read_checked` and `write_checked` keep the checks that held
in the holder's own 0600 file.

## 2026-12-08 rc4, the writer lock is the place's own

No requirement added or removed (145); no report changes. MEM-6 reserves one name: a regular file `.writer-lock` at a
place's top, with one name, is the writers' lock, not a member; a checker passes over it and never reads it, and an
export leaves it out (no member path is that one under MEM-2 and SRUN-2, so no disc changes). Section 7's paragraph on
the tools: a place has one writer user, the owner of its folder; every command that writes holds an exclusive lock on
that file, refusing unless it runs as that user, the folder is not writable by its group or others, and the file is
that user's alone. Library: `place.writer_lock` takes it there (made 0600 with the place by `init` and `import`, or at
the first write, never in an archive; after the lock, the file and the folder are compared with their names, and taken
again if either was replaced), in this process one lock per place folder; `place.lock_folder` and
`$TRIGPOINT_LOCK_DIR` are gone. Only a command (and `Place.one_reading`) keeps one reading of each log;
`Place.writable()` called alone keeps none after it. A drop refused on a log after another was cut says the place is
half dropped; run again, it checkpoints each log it cut whose rows go above its last checkpoint before it signs.

## 2026-12-08 rc4, ML-DSA-44 witnesses reserved (owner's decision of 8 December)

No requirement added or removed (152); a report changes only for a disc that names such a witness. A disc may name
an ML-DSA-44 witness, a verifier key of type 0x06 (c2sp.org/tlog-checkpoint's ML-DSA-44 cosignature key), in its
`witnesses` list. PWIT-2 and NOTE-2 accept such an entry there only, and only well formed: `<name>+<8 lowercase hex
digits>+<canonical base64(0x06 || 1312-byte public key)>`, the name a key name and the key ID SHA-256(name || 0x0A ||
0x06 || key)[:4]; anything else is refused as before. This version neither trusts nor counts such a witness: its
cosignature lines are lines of a key the checker does not know, a `--witness` pin of one is a usage error, and no
witness level (*witnessed*, a newest cosigned checkpoint, OFF-4's cut cosignature) counts it. The checker names
each such witness, not as a failure: the report's `witnesses_not_checked` and a `witness:` line ("witness kind not
checked by this version"). Section 15 says what `trigpoint-witness` does with such a disc (takes it; holds no such
key as its own) and section 16 adds "Cosignatures by an ML-DSA-44 witness". The writer may name one (`trigpoint-disc
witnesses --witness`), and an offload asks no cosignature of it. Every disc that names none reads as before.

## 2026-12-10 rc4, preview labels (the drop audit's items 76 and 77)

No requirement added or removed (152); no report changes, and no check changes. The status note at the top marks,
as PREVIEW in v0.1, the parts that are in v0.1 with no promise about their format: rollover and archive discs
(sections 9.5 and 18.3), the sealed-run profile (section 18.2), the `es256` approval kind (section 3.3),
post-quantum approvals (section 3.3.1), and the two programs `trigpoint-witness` (section 15) and
`trigpoint-leakprobe` (section 20); each of those sections says so where it starts. The help of the commands and
options that make or read them (`trigpoint-disc offload`, `add-pq`, `keygen --kind`, `roles --pq-key` and
`--pq-required-for`, `trigpoint-verify --archive`, `trigpoint-witness` and `trigpoint-leakprobe`) says so too:
help text only, which is why `verify.py` changes with the format unchanged.

## 2026-12-10 rc4, pure-Python signing stated (the drop audit's item 78)

No requirement added or removed (152); no report changes. Section 16 adds "That a key was kept from timing side
channels": every signature this release makes (owner and approver approvals, the log key's checkpoints, manifests
and public exports, and `trigpoint-witness`'s cosignatures and refusal records) is made by pure-Python Ed25519 and
P-256 code that is not constant-time, and the checker, which uses no secret, is not affected.

## 2026-12-12 rc4, the checker's answer first

No requirement added or removed (152); no check changes, and no result word or exit status changes. VER-11's
wording changes, with no new obligation: `trigpoint-verify`'s default display and `--quiet` are its two reduced
displays, and a user reads the full report before relying on a result. `trigpoint-verify` now prints its answer
first by default: a reduced display (VER-11) whose first line is the result word, a colon and one plain sentence
for *witnessed*, *consistent-unwitnessed* and *unanchored*, or, for *fails* and *diverged*, the first `fails:` or
`diverged:` line, shown short past 200 characters; then the line `--quiet` gives for a `--known` checkpoint not
judged or a witness not checked, any `no conformance result:` line, a `more:` line naming `--detail`, and the
`result:` line, still the last and the only one that begins `result:` (VER-9). The full report, the earlier default,
is `--detail`, line for line as before. `--quiet` and `--json` are as before; two of `--detail`, `--json` and
`--quiet` together are arguments it cannot use (exit 2). Section 14's report text and section 16's "What a reduced
display leaves out" say so.

## 2026-12-16 rc4, what the answer keeps (the delta review's M-2 and L-6)

No requirement added or removed (152); no check changes, and no result word or exit status changes. VER-11 gains
one obligation for a checker's default display, where it is a reduced display: in every result, one line for each
kind of pin the user gave that did not count (a `--known` checkpoint not judged, one at size 0, one that matches an
archive whose link to the disc was not given, `--known` for some logs and not others, a refusal record only listed)
and the line PWIT-2 asks for, so that it is never more reassuring than the full report about them.
`trigpoint-verify`'s default display now keeps those lines, each the first of its kind with how many more, before
its `more:` line, whatever the result; before, it kept only a `--known` checkpoint not judged, or else the PWIT-2
line, and only when nothing failed or diverged. PWIT-2 says that a reduced display may give the first such witness
and how many more, and that `--quiet` gives it only when it gives no other line. Section 14's report text says what
the default display and `--quiet` keep (`--quiet`'s `witness:` line was already printed, and is now named);
section 16's reduced-display item and its "a log's own word" item (`--detail` prints the log lines) change with it.
`--detail`, `--quiet` and `--json` are as before, byte for byte. The help of `trigpoint-witness attach
--size` and `trigpoint-disc roles` names `--detail` as the display that prints the log and `key:` lines.

## 2026-12-16 rc4, the answer for offloaded rows not checked, and the *witnessed* sentence

No requirement added or removed (152); no check changes, and no result word or exit status changes. VER-11 gains
one obligation for a checker's default display, where it is a reduced display: where an archive that the disc's
offloaded rows name was not given (ARC-3), so that those rows were not checked, it gives, in every result, a line
saying so, and an answer it gives about the disc's rows speaks of the rows the disc holds, not of the whole record.
`trigpoint-verify`'s default display now opens its sentence, in that case, `the rows on this disc are intact (its
offloaded rows were not checked: give their archive with --archive)` in place of `the record is intact`, the rest
as before (for *consistent-unwitnessed*, `, and match what you pinned`), and keeps a `note:` line naming the first
archive not given, with how many more; before, it said "the record is intact" though the full report said
`archive: ... named, not given` and `cannot check: the offloaded rows, unless their archive is given`. Its
*witnessed* sentence now reads "the record is intact, and for each log with rows, a witness you trust signed it at
two sizes at two times: what it saw at the first had not changed by the second, by the witness's own clock" (it
said "each log", where an empty log has no result of its own, and "has not changed since", where a cosignature
shows only the two times, by the witness's clock: VER-4). On a sealed-run disc, when a `--witness` key is one of
its run signers, the default display keeps a `note:` line saying that its cosignatures add little (section 15, "A
run signer given as a witness", which now says so). Section 14's report text and section 16's reduced-display item
change with it. `--detail`, `--quiet` and `--json` are as before, byte for byte.

## 2026-12-20 rc4, the daemon and the door ship beside the format, as a preview

No requirement added or removed (152); no check changes, and no result word or exit status changes. The text said that
v0.1 includes no daemon and no gate, that nothing enforces the lock, and that this release includes no page that
registers a passkey. v0.1 ships the daemon and the door beside the format, as a preview, outside it: the daemon keeps
a running agent to its caps and approvals, the door is a gate, and the daemon's local page registers passkeys and asks
them to sign. Section 1's paragraph on what version 0 describes, the daemon and gate entries of section 1.1, section
9.2's last paragraph, and section 16's "That the lock was kept" and "That the Secure Enclave and passkey routes work
on a device" now say so. What a disc shows is as before: it does not show that any daemon kept the lock. The status
note says which file holds the changes made before rc3 without naming an internal candidate number.
