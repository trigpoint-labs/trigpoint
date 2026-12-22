# SPEC.md changes for v0.1-rc1 (25 Nov 2026)

SPDX-License-Identifier: CC-BY-4.0

**Later change (26 Nov 2026).** The second profile, which entries below mention, was taken out of v0.1 on 26 Nov
2026 and returned the same day under its final name, `sealed-run` (SRUN-1 to SRUN-13, SPEC.md section 18.2); the
requirements of its format converter left SPEC.md for good. The entries below use the profile's final names. This
file is kept as the record of what changed at the time.

This lists how `SPEC.md` now settles each of the 35 ambiguities in the second implementation's `AMBIGUITIES.md`,
numbered as there (A1 to A35). Each entry gives the section, the rule chosen, the requirement identifiers it
touches, and how it compares with the reading that implementation chose. After them come the changes that were not
on the list.

The general policy: where the list offered two readings, the stricter one was chosen, unless it would refuse
something that c2sp.org/signed-note or Go's `golang.org/x/mod/sumdb/note` package accepts from an honest signer. One
entry (A16) keeps the existing, less strict rule, for the reason given there.

Requirements: 98 before, 102 now. New: FIELD-1, KEY-2, MEM-6, VER-7. None was removed or renumbered.

## High

**A1. Continuity for *witnessed*.** Sections 14 (VER-4, VER-6), 14.1, 15.3 (WTN-5) and 15.4 (WTN-8).
A log is *witnessed* only if a trusted witness cosigned its largest checkpoint and the same witness cosigned a
checkpoint of the same log whose size is at least 1 and strictly smaller, with a timestamp strictly earlier than its
timestamp on the largest. Equal timestamps never show continuity. To match, a witness gives every cosignature and
every refusal on an origin a timestamp strictly later than every timestamp it gave before for that origin (its
clock, or one more than its last timestamp if its clock is not past it). A witness's later cosignature answers a
refusal record (VER-6) only if its timestamp is strictly later than the refusal's `time`.
Touches: VER-4, VER-6, WTN-5, WTN-8. *Against your reading:* changed (you followed the letter, with no timestamp
check).

**A2. A `--known` checkpoint that does not check out.** Section 14 (VER-3, new VER-7).
A `--known` that is not a signed note (NOTE-1) whose text is a checkpoint (CKPT-1) is a usage error: the checker gives
no result at all (`trigpoint-verify` exits 2). A well-formed one gives *diverged*, with the reason, when: its origin
is not `trigpoint/<this disc's id>/<log name>` (it is another disc's); it names a log the disc does not have; it has
extension lines; it carries no valid signature by `keys.log` (for example, the disc was re-keyed); its size is
larger than the log's row count; its root differs from the tree at its size; or two `--known` checkpoints of one log
at one size disagree. VER-7 treats a malformed `--owner` or `--witness` the same way (see A11).
Touches: VER-3, VER-7. *Against your reading:* the same, plus the extension-line case.

**A3. A `--known` checkpoint at size 0.** Section 14 (VER-4).
A checkpoint at size 0 binds nothing, so it never lifts a log that has rows above *unanchored*. It is still
reconciled, so one not signed by `keys.log` still gives *diverged*. The same holds for a trusted witness's
cosignature at size 0 on a log that has rows: only cosignatures on checkpoints of size 1 or more lift a log to
*consistent-unwitnessed*. (An empty log is A16.)
Touches: VER-4. *Against your reading:* changed (you let it count).

**A4. How far unknown-field refusal reaches.** Section 2 (new FIELD-1), with MAN-1, KEY-1, PWIT-1, MAN-5, SEAL-1.
Unknown fields are refused at every level where SPEC gives a table of an object's fields: the manifest; `keys`
(`owner`, `log`, and now the optional `custody`) and `keys.custody`; `growth`; `parts` (exactly `witness`, `lock`,
`reflection`) and each part; each `witness.logs.<L>`; each `members` entry; every row; the data of `change`,
`propose`, `accept`, `decline` and `seal` rows, and a seal's `harness` and `brain`; the `sealed_run` block and
its source field; the data of a sealed-run disc's `record` rows (exactly `event`); refusal records. They are not
refused in: objects whose names are free (`papers`, `growth.proposals`, `lock/caps.json`, `reflection.budget`,
`sealed_run.signers`, and the source field's own names); the data of rows of any other type; members kept byte for
byte (papers, proposal texts, every `sealed-run/` member, including the run's documents and the events inside
`record` rows, whose tables list only the fields the checks read); a witness's own state. An unknown field is refused under the identifier of the requirement
that holds the table, never under PART-1. `witness.witnesses` and `keys.custody` are the optional fields of their
tables.
Touches: FIELD-1, MAN-1, KEY-1, KEY-2, PWIT-1, MAN-5, SEAL-1. *Against your reading:* the same, with `keys.custody`
added and the byte-for-byte members said explicitly.

**A5. PART-1's exact sentences.** Section 9 (PART-1).
One failure per sentence, parts in the order `witness`, `lock`, `reflection`, fields in the order of the part's
table:
- `not a Trigpoint disc: <part> missing`: `parts` has no member `<part>`. A manifest with no `parts`, or whose
  `parts` is not an object (which MAN-1 also refuses), gives this for each of the three parts.
- `not a Trigpoint disc: <part> is not an object`: `parts.<part>` is present but not a JSON object, JSON null
  included.
- `not a Trigpoint disc: <part> lacks <field>`: a required field is absent, is empty (JSON null, `""`, `{}` or `[]`),
  or is not of its JSON type. The types: an object for `witness.logs` and `reflection.budget`; a string for
  `lock.caps`, `lock.ledger`, `reflection.schedule` and `reflection.lands_in`. A field of the right JSON type with a
  wrong value (a `caps` that is not a digest, a `ledger` other than `lock`, a bad schedule, a bad budget limit, a
  `lands_in` other than `growth`) fails PWIT-1, LOCK-1 or REFL-1 instead.
- `not a Trigpoint disc: witness lacks the <log> log`: for each of `record`, `lock`, `growth` that a non-empty
  `witness.logs` object does not name. When `witness.logs` is absent or empty, only `... witness lacks logs`.
Touches: PART-1. *Against your reading:* changed in two places. A part that is not an object has its own sentence
(you gave "missing"), and a required field of the wrong JSON type is "lacks" (you made it an ordinary failure). Your
definition of empty and your handling of an empty `witness.logs` are kept.

## Medium

**A6. Non-canonical base64 in signature lines.** Sections 1.2 and 3.1 (NOTE-1).
Every signature line's base64 must be canonical, whoever's key it names, as c2sp.org/signed-note requires of
decoders. A non-canonical line makes the whole note malformed. Go's note package is more lenient, but every
conforming encoder writes canonical base64, so this refuses nothing an honest signer writes.
Touches: NOTE-1. *Against your reading:* the same.

**A7. "Control character".** Section 3.1 (NOTE-1).
ASCII U+0000 to U+001F other than newline. DEL and the C1 controls are allowed, as C2SP and Go allow them; the
stricter Unicode-Cc reading would refuse notes C2SP accepts.
Touches: NOTE-1. *Against your reading:* the same.

**A8. Lines by a known key in `manifest.sig`.** Section 8.2 (MSIG-2).
There must be at least one line under the owner's key name and key ID, every such line must hold, and no two lines of
`manifest.sig` may share a key name and key ID (whatever the key, as WIT-5 says for checkpoints). Other well-formed
lines are ignored.
Touches: MSIG-2. *Against your reading:* the same, plus the ban on repeated lines.

**A9. Consistency from size 0, and between equal sizes.** Section 4 (TREE-4).
From size 0 to any size, accept only the empty proof, and only if the first root is SHA-256 of no bytes. Between equal
sizes, accept only the empty proof, and only if the two roots are equal.
Touches: TREE-4. *Against your reading:* the same.

**A10. Small-order and mixed-order public keys.** Section 3 (SIG-2), 8.1 (KEY-1), 3.1 (NOTE-2).
A public key must decode canonically and be of order L: the identity point is refused, and so is any point A for
which [L]A is not the identity (the eight small-order points and every mixed-order point). This applies to every key
the format reads: `keys.owner`, `keys.log`, run signers, verifier keys (pins and `witness.witnesses`). Verification
stays cofactorless. No honest key generation makes such a key; Go accepts them, so this is stricter than Go in the
same way the refusal of non-canonical keys already was.
Touches: SIG-2, KEY-1, NOTE-2, VER-7. *Against your reading:* changed (you accepted anything that decodes).

**A11. Which verifier-key types are allowed.** Sections 3.1 (NOTE-2), 9.1 (PWIT-2), 14 (VER-2, VER-7).
`--witness` takes a verifier key of type 0x04 only. `--owner` takes either exactly 44 characters of canonical base64
of 32 bytes (the raw key), or a verifier key of type 0x01; when it is a verifier key, its name must be
`trigpoint/<disc id>/owner` for the disc checked, and a different name gives *diverged* (the pin is for another
disc). Anything else, or a key SIG-2 refuses, is a usage error with no result (VER-7). Entries of
`witness.witnesses` must be verifier keys of type 0x04, and the list, if present, must be non-empty. A verifier key's
type byte must be 0x01 or 0x04.
Touches: NOTE-2, PWIT-2, VER-2, VER-7. *Against your reading:* changed in two places: `witness.witnesses` takes type
0x04 only (you allowed either), and the `--owner` key's name is checked (you compared the key bytes only). The
44-character rule is yours.

**A12. `left_out`.** Section 13.3 (PUB-1).
Sorted by bytes, no kind twice, and only the five kinds listed.
Touches: PUB-1. *Against your reading:* the same.

**A13. Stray `papers/` and `growth/` members.** Sections 8 (MAN-4) and 10.1 (GROW-4).
Every member `papers/N` must be a paper the manifest's `papers` names, and every member `growth/<id>` must be a
proposal of the `growth` log, beyond MEM-3's tie to the `members` list.
Touches: MAN-4, GROW-4. *Against your reading:* the same.

**A14. GROW-5 linkage.** Section 10.1 (GROW-5).
The proposal a `change` names must have been accepted by an `accept` row whose `time` is not later than the
`change` row's `time`, and the change's `target` must equal the proposal's `target`. The change's `to` is not
compared with the proposal's `sha256` (one is the new paper or caps, the other the proposal text). One accepted
proposal may be carried out by more than one change.
Touches: GROW-5. *Against your reading:* changed (you required no time order and no target match).

**A15. Which ledger states count for the papers fingerprint.** Sections 11.1 and 12 (SEAL-2).
The states that count are those after each change, a caps-only change included; the empty state before the first
change does not count. A removed paper is absent from the map, not null. Each state is reached at the `time` of the
change row that first produced its fingerprint, and a seal's `papers` must name a state reached at a time not later
than the seal row's `time`.
Touches: SEAL-2. *Against your reading:* changed (you had no time order); the rest is yours.

**A16. One-row logs, and the empty log.** Sections 14 (VER-4) and 14.1.
Kept as the letter had it, and now said outright. A log with exactly one row is never *witnessed* (it has no
checkpoint of size at least 1 below its largest). An empty log is *witnessed* by one trusted cosignature at size 0.
This is the one place the stricter reading was not taken: an empty tree has one root, so refusing it would bind
nothing more, and every disc with an empty log (every sealed-run disc, whose `growth` is empty) could never be
witnessed.
The prose after VER-4 now says a first sighting of a non-empty checkpoint gives *consistent-unwitnessed*, so it no
longer contradicts the rule. Once a log has rows, its cosignature at size 0 counts for nothing (A3).
Touches: VER-4. *Against your reading:* the same.

**A17. What a place may hold.** Section 7 (new MEM-6).
A place holds only `manifest.json`, `manifest.sig`, the members (each a regular file) and the directories holding
them. A link, a file that is not a regular file, an empty directory, and any other file (such as `.DS_Store`, which
also fails MEM-2 or MEM-3) are refused.
Touches: MEM-6, MEM-2, MEM-3. *Against your reading:* the same outcome; links, odd files and empty directories now
fail under MEM-6.

**A18. The import rules.** Section 13.2 (IMP-1).
An importer checks with its own user's pins (`--owner`, `--witness`, `--known`, `--refusal`, as a checker takes
them) and writes nothing unless the result is *witnessed*, *consistent-unwitnessed* or *unanchored*. *fails* and
*diverged* write nothing. A pin that VER-7 refuses stops the import before it reads further.
Touches: IMP-1, VER-7. *Against your reading:* new (you had no importer).

**A19. The second line of `manifest.sig`.** Section 8.2 (MSIG-1).
The text is exactly three lines: `trigpoint-disc/0 manifest`, the manifest's `disc`, and the digest of the bytes of
`manifest.json`.
Touches: MSIG-1. *Against your reading:* the same.

## Low

**A20. "v0" and "v0.1".** The document's heading and section 1.
The format is version 0 (`trigpoint-disc/0`); "v0" means the format. "v0.1" is the first release of the code,
which implements version 0; "not part of v0.1" means that release ships no such program.
Touches: none (wording).

**A21. The time range.** Sections 1.2 and 8 (MAN-3); ROW-1 through the type `time`.
A time names a real date of the proleptic Gregorian calendar, in the years 1970 to 9999. `as_of` must also be no
later than 8^11 - 1 seconds after 1970 (2242-03-16T12:56:31Z), the largest time an export's header can carry; this
is a MAN-3 failure, in a place as well as in an export.
Touches: MAN-3, ROW-1. *Against your reading:* changed (you allowed years from 0000, and caught a late `as_of` only
under EXP-2).

**A22. The byte order mark.** Section 2 (JCS-2).
U+FEFF is refused anywhere in JSON the format reads, at the start or inside a string. This is narrower than RFC 8785.
Touches: JCS-2. *Against your reading:* changed (you refused only a leading one).

**A23. Where JCS-3 applies.** Section 2 (JCS-3).
To rows, the manifest, `lock/caps.json` and refusal records. Not to papers, proposal texts or `sealed-run/` members,
whose bytes are opaque to it (the sealed-run checks read the numbers of the run's documents as JSON numbers). `-0` is refused.
Touches: JCS-3. *Against your reading:* the same, with refusal records added.

**A24. The shortest signature line.** Section 3.1 (NOTE-1).
At least 5 decoded bytes (key ID and one byte), as Go. A line by a key the checker knows must have that key type's
length: 64 bytes after the key ID for type 0x01, 72 for type 0x04.
Touches: NOTE-1. *Against your reading:* the same.

**A25. Verifier-key parsing.** Section 3.1 (NOTE-2).
Split at the first two `+` signs only; the base64 part is canonical.
Touches: NOTE-2. *Against your reading:* the same.

**A26. WIT-4's lowercase "may".** Section 6 (WIT-4).
Now "a checkpoint's size MUST NOT exceed the log's row count".
Touches: WIT-4. *Against your reading:* the same.

**A27. A checkpoint member for a log the disc does not have.** Sections 5.2 (LOG-2), 6 (WIT-3), 9.1 (PWIT-1).
A disc has log `L` if and only if it holds `logs/L.jsonl`. A member `witness/L/n.note` for a log the disc does not
have is refused under WIT-3, and `witness.logs` naming a log the disc does not have is refused under PWIT-1.
Touches: LOG-2, WIT-3, PWIT-1. *Against your reading:* the same, with the PWIT-1 case added.

**A28. What the scans cover.** Section 7 (MEM-5).
The private-key marker scan covers every member and also `manifest.json` and `manifest.sig`. The do-not-name check
covers a paper name or proposal id wherever the disc names it: member paths, the names in `papers` and
`growth.proposals`, `change` row targets and growth row `id`s. Both run even when the manifest cannot be read.
Touches: MEM-5, VER-1. *Against your reading:* changed (you did not scan `manifest.json`, `manifest.sig` or rows).

**A29. What the values in `lock/caps.json` may be.** Section 9.2 (LOCK-1).
Any JSON value but null, with numbers as JCS-3 allows. Nothing stricter: a sealed run's caps copy limits that are
strings and lists.
Touches: LOCK-1. *Against your reading:* changed (null is now refused).

**A30. REFL-1's ranges, and REFL-2.** Section 9.3 (REFL-1, REFL-2).
The schedule's five fields are minute 0-59, hour 0-23, day of month 1-31, month 1-12, day of week 0-7 (0 and 7 are
Sunday). Each field is a comma-separated list of items, each `*`, `N` or `N-M` with N not above M, optionally with
`/S` where S is 1 to the field's largest value; every number in range; no names and no `@` forms. Each budget limit
is a non-negative integer. REFL-2 is a writer's requirement; a checker checks only GROW-1's form of `via`, and
section 16 lists it as something a disc does not show.
Touches: REFL-1, REFL-2. *Against your reading:* changed (ranges are checked).

**A31. The form of the report.** Section 14 (VER-5).
VER-5 now requires the checker to name, for each kind of signature, the key used, whether it was pinned, and its
declared custody (KEY-2); to list by key name the cosignatures by keys the user did not trust, as things it could not
check; and to list each refusal record that did not count, with why. The only normative strings are the five result
words and PART-1's sentences; the rest of the wording is the checker's own. Two informative tables give the lines
`trigpoint-verify` prints and the fields of its `--json` report.
Touches: VER-5. *Against your reading:* your `cannot show:` and `listed:` lines are compatible.

**A32. Replay after a CHG-1 failure.** Section 11.1 (CHG-1).
The checker goes on with the replay: the target still takes `to`. A row whose data cannot be read, or whose target is
not valid, is skipped.
Touches: CHG-1. *Against your reading:* the same.

**A33. MAN-2 with a profile the checker does not implement.** Section 8 (MAN-2).
A conforming checker implements the `agent` profile and, at the time, might implement the second profile (now
`sealed-run`, which every conforming checker implements, MAN-2). A checker refusing a profile gives
*fails* under MAN-2, saying so, and may skip every other check except those VER-1 runs without a manifest.
Touches: MAN-2. *Against your reading:* the same.

**A34. VER-1 with an unreadable manifest.** Section 14 (VER-1).
When `manifest.json` is missing, cannot be parsed, is not an object or has no valid `disc`, the checker still runs
the checks that need no manifest (EXP-1 and EXP-2, MEM-1, MEM-6 for a place, MEM-5) and may stop there; the result is
*fails*.
Touches: VER-1. *Against your reading:* the same, with MEM-6 added for places.

**A35. The interface.** Section 19.
SPEC defines no programming interface. The tree vectors give each leaf's data (the bytes WIT-1 names), not its leaf
hash.
Touches: none.

## Changes not on the list

- **`keys.custody` (new KEY-2), from the reading of draft-maintainer-1f916-agent-record-01.** `keys` may hold an
  optional `custody` object naming `owner` and/or `log`, each one of `self_held`, `platform_held`, `kms`, `hsm`,
  `threshold` or `session_delegated`. A checker prints each key's declared custody on the line naming that key, says
  it is the owner's declaration and not checked, and says "custody: not declared" otherwise. Section 16 says a disc
  cannot show the declaration is true. The words follow the draft; their short glosses in KEY-2 are this document's.
- **Refusal records never lift a log.** The draft's VER-4 said a consistent checkpoint in a refusal record lifted a log
  to *consistent-unwitnessed*. Now it does not: a refusal record can only make the result *diverged* (VER-4, VER-6).
- **MAN-5 and SEAL-1 state their exact field sets**: a `members` entry holds exactly `path`, `sha256` and `size`;
  a seal's `harness` and `brain` each hold exactly `name` and `sha256`.
- **CHG-1** now states that `target` is `caps` or `paper:` and a paper name.
- **Section 16** adds: how the keys are held; key changes (version 0 has no rows that bind, rotate or revoke a key,
  which the 1f916 draft asks to be logged); that a fingerprint shows bytes unchanged since sealing, not that their
  content was true or in use; and which rows a reflection pass wrote.
- **Section 17, the mapping table**, now carries cells read from the three drafts' texts (1f916 -01, sharif -03 with
  -11 current per the datatracker, sahu -00), and new rows for the manifest's `disc`, other per-record fields,
  per-row signatures, `keys.custody` and key lifecycle. Cells the reading notes do not cover say "not in the reading
  notes; to confirm against the draft text". Every ISO/IEC 24970 cell stays "per public summary; to confirm against
  the published text".
