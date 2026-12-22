# SPEC.md changes for v0.1-rc2 (25 Nov 2026)

SPDX-License-Identifier: CC-BY-4.0

**Later change (26 Nov 2026).** The second profile, which entries below mention, was taken out of v0.1 on 26 Nov
2026 and returned the same day under its final name, `sealed-run` (SRUN-1 to SRUN-13, SPEC.md section 18.2), with
its documents' fields renamed; the requirements of its format converter left SPEC.md for good. The entries below
use the profile's final names (see the dated note before the first section). This file is kept as the record of what changed at
the time.

This lists how `SPEC.md` now settles each item in the second implementation's `AMBIGUITIES_RC1.md`, numbered as
there (R1 to R26), and how a checker cites the rules a disc breaks, which the disc-level agreement run left open
(the two checkers gave the same result and exit status in 201 of 201 runs, and cited different identifiers in 64).
Each entry gives the section, the rule chosen, the requirement identifiers it touches, and how it compares with the
reading that implementation chose.

The general policy is rc1's: where an item offered two readings, the stricter one was chosen, unless it would refuse
something that c2sp.org/signed-note or Go's `golang.org/x/mod/sumdb/note` package accepts from an honest signer.
Where the existing rule was already a reasonable reading and the question was only how to state it, it was kept and
stated. Where "stricter" could mean either refusing more input or letting less evidence go unread, the reading that
is harder on the disc was taken; R20 and R21 are the two such cases, and say why.

Requirements: 102 before, 106 now. New: VER-8 (exit status), VER-9 (the result line), SRUN-12 (a sealed run does
not grow or reflect), SRUN-13 (reading the run's documents). None was removed or renumbered.

## 2026-11-26 sealed-run profile

The second profile is back in SPEC.md under its final name, `sealed-run`: section 18.2, requirements SRUN-1 to
SRUN-13, for comparing candidate setups (for example an older harness and model against a newer one) on tasks under
a plan sealed before the run. Its words: the run's **operator** (whose key is the log key), **run signers**,
**candidates**, the **sealed plan** (tasks, budgets, penalties and scoring, committed to before the run),
**intake** (each candidate's fingerprints before the run), **task assignment** (from a public beacon) and the
**result sheet**. Its checks are C1 to C7: envelopes, plan, intake, assignment, chain, checkpoints, result-sheet.
Requirements: 98 before, 111 now (SRUN-1 to SRUN-13 added; none removed or renumbered). The format converter's
requirements, and its optional check of signatures kept in another scheme, stay out of SPEC.md.

- **Sections 1.2, 8 (MAN-1, MAN-2), 14 ("Conformance").** Version 0 defines two profiles, `agent` and
  `sealed-run`, and a conforming checker implements both. Any other profile is undefined and breaks MAN-2, a
  verdict, as before. MAN-1: `sealed_run` is present if and only if `profile` is `sealed-run`.
- **Sections 2 (FIELD-1, JCS-3), 3 (SIG-2), 8.1 (KEY-2), 9.2 (LOCK-1), 12 (SEAL-1), 14 (VER-4, VER-5, the report
  tables), 14.1 and 16.** The profile is named where it touches them: its block and its rows' data are under
  FIELD-1; its documents are kept byte for byte; run signers' keys are held to SIG-2; the operator's line carries
  the log key's custody; a sealed-run disc has no seal row and an empty growth log; the report has one line per
  check and `sealed_run` in `--json`; section 16 says what a passing sealed-run disc shows, and adds two limits
  (that its record was written honestly, and that its signers are different parties).
- **SRUN-1, `source`.** Optional, and when present a JSON object, free form, not checked beyond its type. A `source`
  that is null, or any other value that is not an object, breaks SRUN-1: it is not taken for an absent field
  (round 5 red team M8).
- **SRUN-7, task assignments.** The plan lists its task assignments in `assignments`, each with its own `label`,
  `pool_size` and `assigned`; a checker refuses more than 64 before it assigns (new bound, section 14.2).
- **SRUN-9.** A checker need check each record checkpoint's cosignatures only once, however many checkpoint
  statements point at it (round 5 red team L8).
- **SRUN-10, the scoring seed.** At most 1,024 bytes in UTF-8, refused before the bootstrap runs (new bound,
  section 14.2); the bootstrap's text says that every hash begins with the seed, so a checker can hash it once and
  its cost does not grow with the seed (round 5 red team M1). The decision's second type is `tie`.
- **SRUN-13, reading the documents.** A document the checks parse is at most 4 MiB, counted before it is parsed
  (new bound, section 14.2; round 5 red team L10, the profile half), and every integer in it is within
  -(2^53 - 1) to 2^53 - 1, refused before it is read as a number, so a long run of digits costs no more than its
  length (round 5 red team L9).
- **Section 14.2.** The table gains the profile's bounds (signers, task assignments, pool size, hidden tests,
  resamples, bootstrap work, seed, document size, integers in documents), and the prose says how the bootstrap, the
  documents and the checkpoint cosignatures stay in step with the disc.

## Conformance and the reasons a checker gives

**What conformance compares.** Sections 1.2, 14 (VER-1, VER-8, VER-9, the new "Conformance" paragraph) and 18.2.2
(SRUN-11).
Two conforming checkers, given the same disc and the same pins, give the same result word and the same exit status.
That pair is what conformance compares. The reasons are informative: two conforming checkers may give different sets
of reasons, and cite different identifiers for one fault. What VER-1 now requires of every reason:
- each identifier a checker cites MUST be one the disc breaks. Citing a requirement the disc meets, or a requirement
  on the checker itself, is not allowed;
- a checker MAY cite more than one requirement for one fault (a member missing from an export breaks MEM-3 and
  EXP-1, and MAN-4 as well if it is a paper), MAY report one fault more than once, and need not cite every
  requirement a fault breaks.

The only wording a checker must match is PART-1's sentences and the result line (VER-9). On a sealed-run disc the
seven checks' report follows from the reasons by SRUN-11's table, so two conforming checkers that cite differently can
differ in which checks fail and in `first_failing`; that report is informative to the same degree.
Touches: VER-1, VER-8, VER-9, SRUN-11. *Against your reading:* new; your reasons on the agreement run's discs are each
true citations, with the exception noted under kind 3 below, which was not yours.

**Which entries are members.** Section 7 (new paragraph).
Every entry of an export, and every file of a place, other than `manifest.json` and `manifest.sig` is a member,
including one a checker refuses for its type (a link) or its path (`../escape`, an absolute path). MEM-1 to MEM-4,
MAN-4 and GROW-4 apply to it as to any other member. A listed member that is refused for its type has no bytes to
read, so it fails MEM-4.
Touches: MEM-1, MEM-2, MEM-3, MEM-4, MAN-4, GROW-4. *Against your reading:* the same: it is how your citations on the
link and unsafe-path cases read.

**The four kinds of difference in the agreement run, settled.** In each, the identifiers named are ones the disc
breaks, so citing them is conformant, and leaving any one of them out is too.
1. *The member cases of the tamper set (a member removed, added or renamed; an entry with an unsafe path or of link
   type).* EXP-1: the archive holds exactly `manifest.json`, `manifest.sig` and the listed members, in order, so a
   removed, added, renamed or refused entry breaks it, not only an entry out of order. MEM-3: an unlisted entry,
   refused or not, is an extra member. MEM-2: an extra member whose path the profile does not allow. MAN-4: a
   listed paper that is not present (removed or renamed), and an unlisted `papers/` member, a link entry included.
   PWIT-1: see kind 2.
2. *PWIT-1 on an emptied `witness.logs`.* `{}` names none of the logs the disc has, so PWIT-1 is broken once for each
   log, as well as PART-1 (which still gives only `not a Trigpoint disc: witness lacks logs`). Separately, PWIT-1's
   `checkpoints` list is compared with the sizes of the checkpoint members the disc holds for that log, whether or
   not they hold: a list naming a size whose member is missing breaks it, and so does a manifest, signed by the
   owner, whose list leaves out a checkpoint member it holds.
3. *ROW-1 on a log with rows inserted, removed or swapped, the earlier rows kept.* Every row there still holds
   exactly the five members, of the right types, so ROW-1 holds; ROW-3, ROW-4 and WIT-3 are what break. ROW-1 is
   not a true citation for these discs. A checker that lists only the first few failures of a log one by one may
   give the rest as a count, citing the identifiers those failures break.
4. *The* diverged *reasons.* Each conflict with a pin now ends with its identifier, `[VER-2]`, `[VER-3]` or
   `[VER-6]`, in the informative report table. (Both checkers already cited the same identifiers here; the
   difference was in how one report wrote them.) A checker may also list a conflict with a pin on a disc that
   fails, citing VER-2 or VER-3 beside the failures; the result is *fails* either way (VER-2, VER-3), and listing
   the conflict or leaving it out both conform.

Touches: VER-1, EXP-1, MEM-2, MEM-3, MAN-4, PWIT-1, ROW-1. *Against your reading:* the same on kinds 1, 2 and 4; on
kind 3 your reading (no ROW-1) is the correct one.

## High

**R1. Exit status.** Section 14 (new VER-8; VER-7 now points to it).
A checker run as a command MUST exit 0 for *witnessed*, *consistent-unwitnessed* and *unanchored*; 1 for *fails*; 3
for *diverged*; and 2 when it gives no result (a pin VER-7 refuses, a disc it cannot open, arguments it cannot use).
It may not exit 0, 1 or 3 without a result. The exit status is half of what conformance compares.
Touches: VER-8, VER-7. *Against your reading:* the same.

**R2. A matching `--owner` lifts every log.** Sections 14 (VER-4, VER-5, and the paragraph after VER-6), 16.
Kept as the letter had it, and the reason stated. The owner signs the manifest (MSIG-2), the manifest names the log
key, and the log key signs every checkpoint, so the log key is bound by the pinned owner key through a signature the
checker checked. A matching `--owner` therefore makes every log *consistent-unwitnessed*: empty logs, logs no
witness has seen, and logs whose checkpoints only `keys.log` signed. *unanchored* is now defined to match: no key
used for the log is a key the user pinned, or bound by one through a signature the checker checked, and no checkpoint
the user holds binds it. VER-5 asks the report to say, for each key, whether it was pinned, bound by a pinned key, or
came from the disc. Section 16 and the paragraph after VER-6 now say what the owner pin does not do: it shows whose
disc it is, and binds no history; the holder of the owner key can still rewrite the disc whole and sign it again.
This removes the clash you noted with section 16 and with the old wording of *unanchored*.
Touches: VER-4, VER-5. *Against your reading:* the same verdicts; the per-log reading (owner pin covers only owner
signatures) is not conformant.

## Medium

**R3. The report's form.** Section 14 (new VER-9; the informative table and its introduction rewritten).
One rule is normative: the plain-text report holds exactly one line that begins `result:`, and it is `result: `
and the result word, nothing else. Where it stands is the checker's own (first or last both conform), and no other
line may begin `result:`, even when a file name holds a newline. Every other line's form is informative. The table
now gives every line `trigpoint-verify` prints, in order: the program and version, `file:`, `disc:`, `log L:`,
`key:`, `fails: <class>: <what failed> [<identifier>]`, `diverged: ... [<identifier>]`, `note:`, `cannot check:`,
the seven `sealed-run C1 ...` lines and `sealed-run first failing:` on a sealed-run disc, then `result:`; `--quiet` prints only the
result line, and `--json` prints an object and no result line. A harness comparing two checkers reads the result
line and the exit status, and treats the rest as text.
Touches: VER-9. *Against your reading:* your `result:` first, `fail: <ID> ...` format conforms.

**R4. Which file the sealed-run checks read.** Sections 18.2.1 (new SRUN-13) and 18.2.2 (SRUN-4).
The checks read each document of the documents table at its fixed path, and the intake records and the signer list at
`sealed-run/` plus the `file` the open envelope names (they have no fixed path). So that the two cannot differ, SRUN-4 now
requires the open envelope's `plan_commit.file` to be `plan.commit.json`, and the close envelope's `results.file`
and `result_sheet.file` to be `results/tests.json` and `result-sheet.json`; anything else fails C1, even if a copy at the
named path has the right digest.
Touches: SRUN-4, SRUN-13. *Against your reading:* the same reading of where documents are read; stricter, in that a
mismatch is now a failure.

**R5. The form of `file`.** Section 18.2.1.
Relative to `sealed-run/`: the member is `sealed-run/` followed by `file` (`plan.commit.json`, never
`sealed-run/plan.commit.json`),
and SRUN-4 requires that member to exist at a path MEM-1 allows.
Touches: SRUN-4, SRUN-13. *Against your reading:* the same.

**R6. Commitment versus sealed plan.** Section 18.2.1 (the table split in two; SRUN-13).
`commitment` and `committed_at` are read from `sealed-run/plan.commit.json` only; `plan` and `salt` from
`sealed-run/plan.sealed.json` only. A field absent from its document is not looked for in the other: the check reading it
cannot read its input, and fails (C2, or C4 and C7 for `plan`).
Touches: SRUN-13, SRUN-5. *Against your reading:* changed (you fell back to the other document).

**R7. Assigning failures to the seven checks.** Section 18.2.2 (SRUN-11's table).
The rows are now mechanical, by the identifier each failure cites:
- C5 (chain): SRUN-8; ROW-1 to ROW-5, LOG-1, TREE-1 to TREE-4; JCS-1 to JCS-3 for a row; WIT-3 for changed rows,
  meaning a checkpoint whose origin, size line, log-key signature and size (not above the row count) hold but whose
  root is not the tree's at its size; WIT-4 for a cut log, meaning a checkpoint signed by the log key whose size is
  above the row count.
- C6 (checkpoints): SRUN-9; WIT-2, WIT-5, CKPT-1, COSIG-1, COSIG-2; NOTE-1 to NOTE-3 for a checkpoint member; every
  other failure of WIT-3 (a size line that is not the member's size, a checkpoint of a log the disc lacks) and of
  WIT-4 (no checkpoint, or rows above the largest).
- SRUN-3 and SRUN-13 (and, at the time, the kept-signature check) go to the check that reads the document: C2 for
  `plan.commit.json` and `plan.sealed.json`; C6 for checkpoint statements and checkpoints of `record`; C7 for
  `results/tests.json` and `result-sheet.json`; C1 for the envelopes, the intake records, the signer list, any
  other member, and a statement on a member the disc lacks.
- Everything else goes to C1, including SRUN-12, and JCS and NOTE failures outside rows and checkpoints.

As said above, `first_failing` follows from the reasons and is informative to the same degree.
Touches: SRUN-11. *Against your reading:* the same, with intake-record statements under C1 as you had them.

**R8. Refusal records: form versus signature.** Sections 14 (VER-6) and 15.4 (WTN-8).
A checker reads a refusal record for its form: JCS bytes of an object with exactly the table's fields and types,
`format`, `status` and `reason` among the values listed, at most one newline after it (R20), and `held` and
`offered` each a signed note whose text is a checkpoint with the record's `origin`. Whether `held` and `offered`
carry the log key's signature is judged under VER-6 against `keys.log`: a record whose checkpoint the disc's log key
did not sign gives *diverged*, not a listing. WTN-8's clause on "the log key the witness trusts" binds the witness,
and now says so.
Touches: VER-6, WTN-8. *Against your reading:* the same.

**R9, R10. The optional check of kept signatures in another scheme.** Then section 18.3.
Both settled how a checker asked to check signatures kept in another scheme reads them. That check and its
requirements were later taken out of SPEC.md with the format converter (see the note at the top); nothing of them
remains in the format.
Touches: none now.

**R11. A sealed run does not grow or reflect.** Section 18.2 (new SRUN-12).
In the sealed-run profile the `growth` log MUST be empty, and every limit of `reflection.budget` MUST be 0 (it was a
SHOULD). Both fail C1.
Touches: SRUN-12. *Against your reading:* changed (you checked neither).

**R12. The identifier for unknown fields in `parts`.** Section 2 (FIELD-1).
An unknown name in `parts` is refused under MAN-1, the requirement of the manifest's table, which lists `parts` as
exactly the three standard parts. Unknown fields inside a part are refused under that part's requirement: PWIT-1,
LOCK-1, REFL-1. Since FIELD-1 is itself broken by any unknown field, citing FIELD-1 as well, or instead, is also a
true citation (VER-1).
Touches: FIELD-1, MAN-1, PWIT-1, LOCK-1, REFL-1. *Against your reading:* yours (FIELD-1 for `parts`) conforms.

**R13. A `--known` at size 0 on an empty log.** Section 14 (VER-4).
It lifts no log, empty or not. An empty log is lifted only by `--owner` (to *consistent-unwitnessed*) or by a trusted
cosignature at size 0 (to *witnessed*, rc1's A16). The sentence that implied otherwise is rewritten.
Touches: VER-4. *Against your reading:* the same.

**R14. A run signer's cosignature that does not hold.** Section 18.2.2 (SRUN-9).
On every checkpoint of `record` the disc holds, a signature line under a run signer's key name and that signer's
cosignature key ID (type 0x04) MUST be a valid cosignature/v1 on it. One that is not fails C6 under SRUN-9, whether or
not another run signer's cosignature holds.
Touches: SRUN-9. *Against your reading:* the same.

**R15. Which statements exist.** Sections 18.2 (the documents table) and 18.2.2 (SRUN-3).
Every `sealed-run/` member whose name ends in `.note` is a statement on the member named by the rest of its path,
and the disc MUST hold that member. Two signature lines of a statement MUST NOT share a key name and key ID (as
WIT-5 and MSIG-2). Every failure of a statement is a failure of the check that reads its member (R7).
Touches: SRUN-3. *Against your reading:* changed in one place: repeated signature lines are refused (you allowed
them).

**R16. The decision's interval.** Section 18.2.2 (SRUN-10).
The interval with the penalty adjustment, the one `margin.interval` gives.
Touches: SRUN-10. *Against your reading:* the same.

## Low

**R17. "The run id" in SRUN-7's task assignment.** Section 18.2.2 (SRUN-7).
The open envelope's `run_id`. SRUN-7 also now requires each `pool_size` to be at least 1, and each `assigned` an
array of one integer.
Touches: SRUN-7. *Against your reading:* the same.

**R18. Edge cases in SRUN-10.** Section 18.2.2 (SRUN-10).
Each fails C7: the candidates of `passing` that are not exactly the candidates the open envelope's `intake` names; a
result sheet `results` that does not name exactly those candidates; a leader equal to the trailer, or either not a
candidate of `passing`; `count` below 1; a `passing` string with a character other than `0` and `1`; a `penalty`
event naming a candidate not in `passing`, or a severity `points` does not give; `resamples` below 1, or
`level_permille` outside 0 to 1000.
Touches: SRUN-10. *Against your reading:* changed: you accepted a candidate with no intake record, extra result
sheet candidates and a leader equal to the trailer; your handling of `count` = 0 is kept.

**R19. JSON rules for the run's documents.** Section 18.2.1 (SRUN-13).
Each of the run's documents is parsed as JSON with the refusals of JCS-2: a duplicate name, NaN or Infinity, a lone
surrogate, bytes that are not UTF-8, or U+FEFF anywhere. It need not be in JCS, and JCS-3 does not apply, but a field
the tables give as an integer MUST be written without a fraction or an exponent (`3`, not `3.0` or `3e0`). A
document or field that breaks this is input its check cannot read: that check fails, cited under its own
identifier.
Touches: SRUN-13. *Against your reading:* changed in two places: U+FEFF is refused (you allowed it), and integers
written with a fraction or exponent are refused.

**R20. The trailing newline on a refusal record.** Sections 14 (VER-6) and 15.4 (WTN-8).
A witness writing a record to a file MUST follow it with exactly one newline. A checker reads a record whose JCS
bytes are followed by one newline or by none; anything else after them (a second newline, a carriage return) makes
it malformed, so it is listed and not counted. The stricter reading of the writer's rule (refuse a record with no
newline) was not taken for the checker: a malformed refusal record is ignored, so refusing more of them would let
evidence against a disc go unread, which is less strict on the disc.
Touches: VER-6, WTN-8. *Against your reading:* the same, plus a second newline now refused.

**R21. VER-6 and the record's own fields.** Section 14 (VER-6).
A checker MUST NOT judge a record by whether its `reason`, `status`, `old` or `proof` fit its two checkpoints. The
checkpoints, signed by the log key, are the evidence; a record whose label does not fit them (`rollback` over two
checkpoints of one size with different roots) is judged by its checkpoints alone. Refusing such a record as
malformed would be stricter on the record and less strict on the disc, for the reason given under R20.
Touches: VER-6. *Against your reading:* the same.

**R22. Hard links (MEM-6).** Section 7 (MEM-6).
A regular file in a place whose link count, as the file system reports it, is above 1 is a hard link, and refused.
Touches: MEM-6. *Against your reading:* the same.

**R23. The operator's custody.** Sections 8.1 (KEY-2) and 14 (VER-5).
The custody words name only `owner` and `log`. The operator's run-signer key is the log key (SRUN-1), so its line
carries the custody declared for `log`. Every other run signer's key and every `--witness` key are "custody: not
declared". VER-5 now names, among the kinds of signature a report covers, each run signer's statements and
cosignatures.
Touches: KEY-2, VER-5. *Against your reading:* the same.

**R24. Distinct run signer keys.** Section 18.2 (SRUN-1).
Two roles of `sealed_run.signers` MUST NOT share a key, so "another run signer" in SRUN-4 and SRUN-9 is always
another key: otherwise an operator could list its own key under a second role and meet the two-signer rule alone.
The owner key MAY be a signer's key.
Touches: SRUN-1. *Against your reading:* changed (you allowed repeated keys); the owner as signer is kept.

**R25. The converter's source field.** Then section 18.3.
Settled what a converted disc's source field held. The converter's requirements later left SPEC.md (see the note at
the top); the field stays only as an optional object, kept and not checked beyond its type (SRUN-1).
Touches: none now.

**R26. What a conforming checker need not build.** Section 1.2.
Each requirement binds the party it names: a checker, a writer, an importer, a witness or a leak probe (a converter
too, at the time). A conforming checker meets every requirement that binds a checker. It need not import (IMP-1,
IMP-2), act as a witness (WTN-1 to WTN-7) or probe (section 20). WTN-8 binds a witness that writes a record, and
says how a checker reads one. The `--json` fields remain informative.
Touches: none new (wording in 1.2). *Against your reading:* the same: a checker without them conforms.

## Changes not on the list

- **The report table (section 14) now matches `trigpoint-verify`**, as R3 says, including the header lines, the
  sealed-run lines, `--quiet` and the identifier on each `diverged:` line. Control characters inside a line are escaped,
  so each item stays one line.
- **VER-5 and section 16** now distinguish a key that was pinned, one bound by a pinned key, and one that came from
  the disc, and section 16 says that `--owner` binds no history (R2).
- **Section 7** says which entries are members (above), and MEM-6 says what a hard link is (R22).
- **The status line** reads v0.1-rc2, and points to this file and to `SPEC_CHANGES_v0.1-rc1.md`.

## 2026-11-26 round 5 red team

Changes made after this file's rc2 entries, for the round 5 red-team report's findings outside the second
profile (H1, M2 to M7, L1 to L3, L5 to L7 and the manifest half of L10). No requirement was added,
removed or renumbered by these: 98 before, 98 after (the sealed-run profile's own 13 are in its note above). Each entry gives what changed and the identifiers it touches.

- **H1. A key pin's form decides whether it is a key or a file.** Section 14 (VER-7), 13.2 (IMP-1). A checker that
  takes `--owner` or `--witness` either as the key or as a file holding it decides by the argument's form alone: an
  argument in the form of a key (44 characters of canonical base64 of 32 bytes, or `<name>+<8 hex>+<base64 of 33
  bytes>`) is that key and no file is looked up; any other argument is a file's path. A key-shaped argument that is
  not a good key is refused as a key. A file planted under a key's name is never read in place of the key typed.
  An importer reads its pins the same way. Touches: VER-7, IMP-1; the option list at the head of section 14.
- **M5. An empty pin is not well formed.** Section 14 (VER-7). An empty `--owner` or `--witness`, and an empty
  `--known` or `--refusal`, give no result (exit 2), never a run without the pin. Touches: VER-7.
- **M2. One more pass for wrong roots.** Section 14.2 (prose). This checker's claim now says that checkpoints signed
  over a wrong root cost one more pass over their log, once, never one per checkpoint. Touches: none (14.2's claim
  about this repository's checker).
- **M3. A reset after accept is through.** Section 20 (LEAK-5). A peer that accepts and then resets or aborts the
  connection gives the route through, even when the reset reaches the probe as the result of its connect call.
  Touches: LEAK-5 (LEAK-4 already said "accepted counts as through").
- **M4 and L6. The probe's arguments.** Section 20 (LEAK-8). An option given an empty value (`--hosts`, `--doh`,
  `--cafile`, `--user`, `--out`) and a `--out` the probe cannot open for writing are arguments it cannot use, checked
  before any route; a report it cannot write once the routes ran gives no verdict (exit 2). Touches: LEAK-8.
- **M6. A place the checker cannot read whole.** Section 7 (MEM-6), 14 (VER-8). A checker that cannot list a folder
  of a place, or read a file in it, gives no result (exit 2): it is a disc the checker cannot open, neither a
  failure of the disc nor a `checker-error`. Touches: MEM-6, VER-8.
- **M7. Refusal records across a log-key change.** Section 14 (VER-6), 14.1, 15.4 (WTN-8). The conflict between
  VER-6 (a record naming the disc's log key over a checkpoint that key did not sign was *diverged*) and 15.4 (a
  refusal anyone can cause never makes an honest disc *diverged*) is settled for 15.4: each checkpoint in a record
  is judged only if the disc's present log key signed it; one it did not sign was made under another key, is not
  judged, and never makes the result *diverged*. Two roots at one size count only when both checkpoints carry the
  present key. A record made under another log key than the one the disc now uses, or one whose proof did not
  check over checkpoints on the rows, is listed. *Against the earlier reading:* changed (a checkpoint by another key
  was *diverged*). Touches: VER-6, WTN-8; 14.1's refusal bullet.
- **L7. Walled compares routes.** Section 20 (LEAK-4, LEAK-7), section 16's probe paragraph. A host is *walled* only
  when the control got through on a route that was closed for the agent, the same route; a control that got through
  only on a route the agent did not try shows nothing. The code was changed to match (it compared hosts). Touches:
  LEAK-4, LEAK-7; section 16 (so README's copy too).
- **L10. The measured peak.** Section 14.2 (prose). The constant is per parsed value, not per byte; a manifest at its
  bound made of empty arrays peaks at about 950 MiB in this checker (it was about 1,200 MiB before the serializer
  stopped holding a pointer per token). No bound changed, so section 16 is unchanged by this. Touches: none.
- **L5. PART-1's order.** No text change: the code now gives the witness part's per-log sentences before the lock's
  and the reflection's, as PART-1 says.

## 2026-11-26 round 1 (rc7) reader and stranger

The fixes for review n1 of v0.1-rc7: the reader report (README.md and SPEC.md read alone; 0 high, 8 medium, 10 low)
and the stranger report (the release used from its README alone; 0 blockers, 2 medium, 6 low). No requirement was
added, removed or renumbered: 111 before, 111 after. Each entry gives what changed and the identifiers it touches.

- **Reader M1. What a digest is compared with.** Section 16, "That a fingerprint's content was true or ran". The
  sentence "unchanged since they were sealed" now says which bytes it covers: a member the disc holds (MEM-4), so a
  paper's text only in a disc that is not a public export; a seal's `papers` is compared with the ledger's states
  (SEAL-2); its `harness` and `brain` digests are compared with nothing, as section 12 says. Touches: section 16
  (and README's copy).
- **Reader M2. "Sealed" is a commitment by digest, not a time.** Sections 1 ("Names that sound like enforcement"),
  18.2 (intro and members table) and 16 (a new item, "When a sealed plan was committed or published"). A passing
  sealed-run disc does not show when the plan was committed or published, or when the open envelope was signed:
  the only timing check, SRUN-5, compares two times the operator wrote. One non-normative sentence says how a user
  could anchor the time outside the disc (a log whose checkpoint a witness cosigned before the start, read from the
  witness's own timestamp); version 0 asks for no such anchor. Touches: SRUN-5 (by reference only).
- **Reader M3. One history between log key replacements.** Section 15 ("follows section 15") and 16 ("That a
  witness kept its word"). The cosignatures of a witness that follows section 15 lie on one history between log key
  replacements (WTN-1); after one, its next cosignature is a first sighting that need not extend what it cosigned
  before. Touches: WTN-1 (by reference); section 16.
- **Reader M4. Only a `--known` at size 0 can give *diverged*.** VER-3 (item 2) and VER-4. A trusted cosignature that
  does not check is a failure of WIT-5 (*fails*), never *diverged*; the README result table says so too. Touches:
  VER-3, VER-4.
- **Reader M5. LEAK-2's routes can be switched off.** Section 20 (LEAK-2). The MUST now reads "unless the run's
  options switch a kind off, in which case LEAK-4 asks its sentence to name that kind", and names the options
  (`--max-addrs 0`, an empty `--ports`, `--no-ipv6`, a `--doh` file with no host); the `ip` kind tries "up to the
  number `--max-addrs` allows" of the host's IPv4 addresses. The verdict rule is unchanged, and the code already
  matched it. Touches: LEAK-2.
- **Reader M6. No `inconsistent` record at WTN-4 step 4 (reading A).** Section 15.5 (WTN-7) and 15.4 (the record's
  `status` row). A refusal at step 4 (an old size that is not the size held, 409) writes a record only for a
  `rollback` or a `fork`, which the two checkpoints show by themselves; never an `inconsistent` one, since the proof
  was not checked. 409 stays in the status table, because a `rollback` or `fork` refused at step 4 has it; the row
  now says which status each reason can carry. The witness already did this; a test now pins it. Touches: WTN-7,
  WTN-8 (table).
- **Reader M7. Checkpoint statement names.** Section 18.2 (SRUN-9, the members table, the statement table). A
  statement is `sealed-run/checkpoints/<n>.json`, `<n>` a decimal integer with no leading zero; any other name fails
  SRUN-9 (C6); the statements are taken in the numeric order of `<n>`, not by bytes (`10.json` after `9.json`). The
  example sealed run was written again with the statements named `0.json` to `2.json` (they were `cp-0000.json` to
  `cp-0002.json`). *Against the earlier reading:* changed (names were taken by bytes, of any form). Touches: SRUN-9.
- **Reader M8. Document times and hex fields have one form.** Section 18.2.1 (prose) and SRUN-13. A document time
  (`schedule.start`, `committed_at`) MUST be exactly `YYYY-MM-DDTHH:MM:SSZ`, ASCII digits, a real date and time in
  the years 1970 to 9999; a hex field (`beacon.randomness`, 64 digits; `beacon.signature` and `salt`) MUST be
  lowercase, two digits per byte, nothing else. Any other form is input its check cannot read: that check fails
  under its own identifier (SRUN-5 for C2, SRUN-7 for C4). *Against the earlier reading:* changed (an unchecked
  form compared as text; `bytes.fromhex` read upper case and white space). Touches: SRUN-13 (and SRUN-5, SRUN-7 by
  what they read).
- **Reader L1.** SRUN-13: the escape is written `﻿` again (it had become the character itself).
- **Reader L2.** assign() takes (beacon, run, label, size, count) and SRUN-7 calls it with `run_id`, so `r` names
  only the bootstrap's resample index. Touches: SRUN-7 (names only).
- **Reader L3.** Section 20: *could not run* is no verdict everywhere; LEAK-4's list says "three verdicts, and
  *could not run*", and the report's `verdict` field row says it holds it. Touches: LEAK-4.
- **Reader L4.** LEAK-4 status (5): its gloss now gives the full case (no control, or a control that got through on
  no route that was closed for the agent). Touches: LEAK-4.
- **Reader L5.** README only: a refusal record is kept per log, log key, size held, size refused and root refused.
- **Reader L6. The all-empty disc.** VER-3, VER-4, 14.1 and section 16 no longer state a live rule for a disc whose
  every log is empty: one plain sentence after VER-6 (outside any requirement) says such a disc cannot pass (MAN-4
  and LOCK-3; SEAL-1 or SRUN-9), and gives the result VER-3's third step would give for completeness only. No
  untestable MUST is left; a test pins that such a disc fails. Touches: VER-3, VER-4 (text removed); section 16.
- **Reader L7.** Section 1.2 names the requirements that bind conduct no check of a disc can see (REFL-2, WTN-2's
  second sentence, WTN-6, WTN-9): named by this repository's tests, assumed, not shown.
- **Reader L8.** VER-6 is split into five labelled steps (form, only listed, judged, judged but moving nothing, what
  it rests on), with no change of meaning; the aside "(JSON the format does not accept among them)" in VER-6 and
  VER-7 is written as examples. Touches: VER-6, VER-7 (wording).
- **Reader L9.** Section 16, "That a sealed run's signers are different parties": a run signer's cosignature key given
  as `--witness` counts as a witness on the record log like any other (VER-4); it lifts that log only, and only as
  far as the user got the key from its holder by another route.
- **Reader L10.** Section 16, "What a reduced display leaves out": `--quiet` also prints any `no conformance
  result:` line (as section 14 and VER-11 say).
- **Stranger findings.** No SPEC change beyond those above: M1 (the walk-through grows a disc, and each writing
  command says what must follow it), M2 (`trigpoint-witness attach` checks each line), L4 (`trigpoint-disc import`
  exits 3 for *diverged*, as `trigpoint-verify` does: IMP-1 fixes no status, so this is the importer's own) and L6
  (the harness and brain line only with a seal row, which VER-5's "the items of section 16 that apply" allows) are
  code and README; the rest are README.

## 2026-11-26 round 1 (rc7) red team

Blind review n1's red-team report on v0.1-rc7, fixed on branch `n1fix-b` (M1 to M7, L1 to L4, L6 to L8; M8 and
L5 are fixed beside it on another branch). No requirement was added, removed or renumbered: 111 before, 111 after.
Each entry gives what changed and the identifiers it touches.

- **M1. The open envelope's intake is bounded.** Sections 18.2.1, 18.2.2 (SRUN-4), 14.2 (the bounds table) and 16.
  `intake` is an array of at most 256 objects, refused before any is read; a checker need hash each member once,
  however many entries name it (this checker does). Section 16's sealed-run sentence names the bound. Touches:
  SRUN-4; the 14.2 table; section 16 (so README's copy too).
- **M2. Typed comparisons in the sealed-run checks.** Section 18.2.2 (SRUN-6), 18.2.1's intake table. The digests,
  model names, candidates and run ids the checks compare are JSON strings, compared as strings: `true` never equals
  `1`, nor `1` equals `1.0`; a value that is not a string fails the check that reads it. *Against the earlier
  reading:* changed (the code compared JSON values as Python values). Touches: SRUN-6 (and SRUN-4 and SRUN-5 for
  the run ids, by the same sentence).
- **M3. The leader is the best.** Section 18.2.2 (SRUN-10), section 16. The leader has the most points of every
  candidate of `passing`, the trailer the most of the rest; a sheet naming anyone else fails C7; equal points at
  the top are a tie, whatever the interval. *Against the earlier reading:* changed (any pair, leader not below
  trailer). The example generator follows; the example's bytes did not change. Touches: SRUN-10; section 16.
- **M4. A witness keeps notes as base64.** Sections 15.1 (the state table), 15.2 (WTN-3), 15.4 (the record table),
  14 (VER-6's form). The checkpoint a witness holds, the new `cosignature` field, and a record's `held` and
  `offered` are the canonical base64 of the note's bytes, so a checkpoint with any bytes the note parser accepts
  (U+FEFF in an extension line among them) reads back; an origin, log key or witness key name holding U+FEFF is
  refused. *Against the earlier reading:* changed, and records in the earlier form (the note as text) are not read:
  v0.1 is unreleased, so the break is clean. Touches: WTN-3, WTN-8, VER-6; 15.1 and 15.4 tables.
- **M5. A one-value pin given twice.** Section 14 (VER-7). `--owner` given more than once, even with one value
  twice, is arguments the checker cannot use (exit 2); `trigpoint-disc import` the same. Touches: VER-7.
- **M6. The writer.** No SPEC text: `place.py` now refuses, before writing, what the checker refuses in what it
  writes (MEM-5's key marks in rows, papers, caps, growth texts, checkpoints and the manifest; LOCK-1, LOCK-2,
  MEM-7). Touches: none.
- **M7. Refusal records and the clock.** Sections 15.4, 15.5 (WTN-7, WTN-10), 16. (a) A checkpoint smaller than
  the one held is refused with no record and no new timestamp: it may lie on the history held, which the witness
  cannot tell, so it is no evidence against the log; records are kept for `fork` and `inconsistent` only, once per
  origin, log key, size held, size refused and root refused, so only checkpoints off the history held, as far as
  the witness can tell, spend the 1,000. `rollback` leaves the list of reasons. A copy cut back shows against the
  witness's latest checkpoint given with `--known` (VER-10); the d3 fixture and the walk-through do that now. (b) A
  request for exactly the checkpoint held gets the cosignature already made, unchanged, with no new timestamp (the
  published c2sp.org/tlog-witness text answers such a request 200 with cosignature lines and asks for no new
  timestamp). *Against the earlier reading:* changed on both. Touches: WTN-7, WTN-8, WTN-10; 15.4's table and
  closing paragraph; section 16's *witnessed* item (so README's copy too). WTN-4 step 5 keeps 422 for one size with
  another root, as the published C2SP text gives.
- **L1. The newest line with two witnesses.** No SPEC text: the code now gives the pair of the witness whose
  cosignatures made the log *witnessed*, as VER-4 says. Touches: none.
- **L2 and L3. The probe's exit 0 and its stdout.** Section 20 (LEAK-5). `--list-hosts`, `--version` and `--help`
  exit 0 by convention, print no report, and that exit 0 is not *walled*; standard output holds the report alone
  whether or not standard error is open. `--out` refuses a symbolic link (the LEAK-8 open). Touches: LEAK-5.
- **L4. No Infinity by overflow.** Section 18.2.2 (SRUN-13). A number too large for a double (`1e400`) is refused
  as JCS-2 refuses Infinity, never read as one. Touches: SRUN-13.
- **L6. A stated cap on reported failures.** Section 14 (VER-1). Past a number it states, a checker may report the
  further failures of one requirement on one log's rows as one line with their count, citing the requirement (the
  simpler of the two fixes offered: the code already did this). Touches: VER-1.
- **L8. The reflection slot has no history.** Section 16 (so README's copy too): *witnessed* covers the logs, not
  `parts.reflection`, which lives only in the manifest. Touches: none (section 16).
- **Merged with the reader and stranger note above.** Where the two notes meet, this one holds for refusal
  records: the reader M6 entry's `rollback` record at WTN-4 step 4 is gone with `rollback` itself (M7). WTN-7 keeps
  that entry's rule that a refusal at step 4 writes no `inconsistent` record, since the proof was not checked, and
  the 15.4 `status` row gives the statuses per reason: `fork` 400, 409 or 422, `inconsistent` 422 only. IMP-1 and
  VER-8 now say that `trigpoint-disc import` exits as a checker does: 3 for *diverged* (the stranger L4 entry) and 2
  for an `--owner` given more than once (M5). Touches: WTN-7, WTN-8 (table), IMP-1, VER-8 (wording).

## 2026-11-26 round 2 (rc8) reader and stranger

Review n2 of v0.1-rc8: the reader's report (README.md and SPEC.md alone; 0 high, 7 medium, 10 low) and the
stranger's (the release file and its README alone; 0 blockers, 2 medium, 5 low), fixed on branch `n2fix-a`. No
requirement was added, removed or renumbered: 111 before, 111 after. Each entry gives what changed and the
identifiers it touches.

- **Reader M1. Import's exit statuses.** Sections 13.2 (IMP-1 to IMP-3) and 14 (VER-8). An importer run as a
  command exits with VER-8's statuses and their meanings: 0 imported, 1 only for *fails*, 3 for *diverged*, and 2
  for anything that is not a result about the disc (a pin or argument it cannot use, an export it cannot read, a
  target that is not empty, paths that collide, a place it cannot write, a write that stops part way, a disk that
  fills). *Against the earlier reading:* changed (a place it could not write was 1). Touches: IMP-1, IMP-2, IMP-3,
  VER-8.
- **Reader M2. Asking again for the checkpoint held.** Section 15.3 (WTN-4) and 15.5 (WTN-10), section 16. A
  request whose checkpoint has the origin, size and root of the checkpoint the witness holds, with a valid
  signature by a log key it trusts, gets the stored cosignature unchanged, with no new timestamp, whatever old size
  or proof it names; this check comes first, before WTN-4's steps. "The same" means origin, size and root, not the
  note's bytes; a checkpoint that differs from the one held only in extension lines (which a checkpoint of this
  format never has, WIT-2) is the same checkpoint and gets the cosignature made on the text held. *Against the
  earlier reading:* changed (a request for the checkpoint held with another old size than the size held got 409,
  and with a proof 422). Touches: WTN-4, WTN-10; section 16's *witnessed* item (so README's copy too).
- **Reader M3. When a record is written.** No SPEC text (README step 4 now matches WTN-7): an `inconsistent`
  record can come from a bad proof on a larger checkpoint that is on the history, so a record alone does not show
  that the log key signed off its history. Touches: none.
- **Reader M4. A run signer given as `--witness`.** Section 15 (new paragraph "A run signer given as a witness"),
  15.5 (WTN-6), section 16. Its cosignatures count toward *witnessed* in VER-4's narrow sense only; no rule asks a
  run signer to keep state, order its timestamps or refuse a fork, so what section 15 says *witnessed* assumes of a
  witness does not hold for it. WTN-6 binds the key of a witness that follows section 15, and so not a run
  signer's, which signs statements too (SRUN-3). Touches: WTN-6; section 16 (so README's copy too).
- **Reader M5. Which tests passed is the operator's word.** Sections 16 and 18.2.1. The checks recompute the result
  sheet from the run's documents, taking `passing` from `sealed-run/results/tests.json` as given; no check compares
  it with the record, the tasks or any test, and only the close envelope's digest binds it. A full report on a
  sealed-run disc says so (VER-5). Touches: section 16 (so README's copy too), VER-5.
- **Reader M6. Two documents, two tables.** Sections 18.2.1 and 18.2.2. The table that covered both
  `sealed-run/results/tests.json` and `sealed-run/result-sheet.json` is split, each field under the file that holds
  it; SRUN-8 names `inputs.events_head` in the result sheet, SRUN-10 names the file of `passing`, of `results` and
  of `margin`, and SRUN-13 reads each from its own file only. No field was renamed (the sheet's `results` and the
  close envelope's `results` are told apart by their tables, which now say so). Touches: SRUN-8, SRUN-10, SRUN-13.
- **Reader M7. No seal row in a sealed-run disc.** Sections 12 (SEAL-1, SEAL-2), 18.2 and 18.2.2 (SRUN-8), 2
  (FIELD-1), 16. SEAL-1 and SEAL-2 apply to the agent profile only; a row of type `seal` in a sealed-run disc's
  `record` fails SRUN-8, whatever its data, so section 16's "a sealed-run disc has no seal row" follows from a MUST.
  *Against the earlier reading:* changed (such a row passed). Touches: SEAL-1, SEAL-2, SRUN-8, FIELD-1.
- **Reader L1. VER-5's items.** Section 14 (VER-5). VER-5 lists the items of section 16 a full report must say,
  and when each applies; every other item holds for every disc whether or not it is said. Touches: VER-5.
- **Reader L2. First sighting as a copy shows it.** Section 14 (after VER-6). A checker sees only the cosignatures
  a copy carries, so it calls a log with one trusted cosignature of size 1 or more, and none smaller by that
  witness, a first sighting too, whether or not it was the witness's first. Touches: none (prose).
- **Reader L3. The same witness.** Section 14 (VER-4): the same verifier key, name and public key, so the same key
  ID. Touches: VER-4.
- **Reader L4.** No SPEC text (README now says which report lines SPEC asks for). Touches: none.
- **Reader L5. Conduct no check can see.** Section 1.2: the list now includes every rule on a witness's own conduct
  (WTN-1, WTN-2, WTN-4's order, WTN-5, WTN-6, WTN-7, WTN-9, WTN-10). Touches: none (prose).
- **Reader L6. Both MEM-5 scans without a manifest.** Sections 7 (MEM-5) and 14 (VER-1): VER-1's list of checks run
  without a manifest names the do-not-name scan of member paths beside the private-key scan. Touches: MEM-5, VER-1.
- **Reader L7. "v1".** Section 16: "left to a later version of the format". Touches: none.
- **Reader L8. A route of the agent's.** Section 20 (LEAK-4, run step 2): *could not run* is for a route of the
  agent's that failed at the probe's end; a control route's never is (LEAK-7). Touches: LEAK-4.
- **Reader L9. The bootstrap interval's ends.** Section 18.2.2: when the level is so small that t passes
  `resamples` - t - 1, the first margin is above the second; the interval is still those two, in that order, and
  its low end is the first. No result changes. Touches: none (the function's text).
- **Reader L10.** No SPEC text (README wording). Touches: none.
- **Stranger M1. The writer runs the checker's row rules.** No SPEC text. `trigpoint-disc` refuses before writing
  every row the checker would refuse (ROW-1, ROW-2, ROW-5, JCS-2, JCS-3, MAN-3; SEAL-1 and SEAL-2; GROW-5; LOCK-2
  and CHG-1 through `append`; SRUN-8, SRUN-12), and `append` writes no `seal`, lock or growth row. Touches: none.
- **Stranger M2, L1, L3, L4, L5.** No SPEC text (README). Stranger L2 is the checker's line, no SPEC text.
  Touches: none.

## 2026-11-26 round 2 (rc8) red team

Review n2's red-team report on v0.1-rc8 (1 high, 4 medium, 5 low), fixed on the same branch, `n2fix-a`, as the
reader's and stranger's findings above. No requirement was added, removed or renumbered: 111 before, 111 after.

- **H1. A doubled log-key line pushed the witness's clock.** Sections 15.1 (the state table), 15.2 (WTN-3), 15.5
  (WTN-10), 16. A witness that follows section 15 refuses (400) a request whose checkpoint note holds two signature
  lines under one key name and key ID, keeps the checkpoint it holds in one form (its text and the one line of the
  log key it trusts), and, by the reader M2 entry above, answers a request for the checkpoint held with the line it
  has, whatever its old size, proof or other lines. So no request made from public checkpoints, in any number, gets
  a second cosignature on the checkpoint held or a new timestamp. *Against the earlier reading:* changed. Touches:
  WTN-3, WTN-10; the 15.1 table; section 16's *witnessed* item (so README's copy too).
- **M1. attach and WIT-5.** No SPEC text: `trigpoint-witness attach` refuses a file of more than one line (every
  line must be by the `--witness` key, so two are two by one witness, which WIT-5 refuses), writing nothing.
  Touches: none.
- **M2. The probe with standard output closed.** Section 20 (LEAK-8): with standard output closed from the start
  the probe tries no route and gives no verdict (exit 2); a report it cannot write is no verdict even when `--out`
  was written first. Touches: LEAK-8.
- **M3. The writing commands.** No SPEC text: with the stranger M1 entry above, the writer refuses before it writes
  a reflection slot the checker refuses (PART-1, REFL-1, SRUN-12), a null cap (LOCK-1), the removal of a disc's only
  paper (MAN-4), and a change, caps change or decision signed with a key that is not the owner key (OWN-1).
  Touches: none.
- **M4. import of nothing.** Covered by the reader M1 entry above (exit 2). Touches: none beyond it.
- **L1. Signatures checked once.** Section 14.2: this repository's checker checks each signature of a disc once per
  check. Touches: none (a claim about this checker).
- **L2, L3, L4, L5.** No SPEC text (the witness's help texts; repeated one-value options are usage errors, exit 2;
  `--child` with no job exits 2; the public housekeeping test holds no other project's name). Touches: none.

## 2026-11-26 D13 and D14: approvals and key roles

A design change before the format freezes (PREREG D13 and D14, filed 26 Nov 2026 19:30, from the director's "Split
now": an offline root key registers the approvers and the daemon's sealing key; approvals live on the owner's
devices; the daemon seals but cannot approve; the checker refuses any change to the papers or limits without a
registered approval). Requirements before: 111. After: 133 (23 added, 1 removed).

**Added.**
- **APR-1 to APR-9** (new section 3.3, Approvals): the decision hash H; one fingerprint form for every key; the
  three kinds, `ed25519` (APR-3), `es256` (APR-4 to APR-7: the P-256 key, strict DER, the signature over SHA-256(H),
  the RFC 6979 and Wycheproof results) and `webauthn-es256` (APR-8: fifteen checks in a fixed order; APR-9: UP and
  UV set). Taken from the draft written with the primitives (review/APPROVALS_SPEC_DRAFT.md), with its encoding
  decided.
- **APR-10 to APR-16** (section 11, rewritten as Owner decisions): the decision object's fields (`v`, `agent`,
  `item`, `action`, `target`, `before_sha256`, `after_sha256`, `diff_sha256`, `issued_at`, `expires_at`, `nonce`;
  a decline adds `reason` and `line`); `agent` is the digest of the disc's first roles statement, so no decision
  can be used on another disc; the decision must say what its row does, `diff_sha256` binding the row's whole
  statement; its times; a nonce used once in the disc; the approval's fields by kind, by a key the roles in force
  authorise; and the writer's rule that it records an approval exactly as given and makes none with a key it holds
  for another role.
- **ROLE-1 to ROLE-7** (new section 9.4, Roles): the roles statement, a `roles` row of the lock log naming the log
  key, the owners and the approvers, each a key entry with kind and fingerprint (a WebAuthn registration's
  credential ID, RP ID and origin for `webauthn-es256`); row 0 is the first roles statement, the root; seq, disc and
  profile; 1 to 64 owners and approvers, no key twice, and the log key never an owner or approver; the first
  approved by its own owner and each later one by an owner of the one before; the roles in force at a row (by
  place in the lock log, by time for the growth log); `keys.log` is the last roles statement's log key.
- **Section 8.3, Who authorises each field**: a table of every manifest field, its authority (owner, log key,
  derived, fixed) and the requirements that bind it. It is fmt.MANIFEST_MAP, row for row.

**Removed.** OWN-1 (the owner statement signature, by `keys.owner`, with a purpose line): every decision now carries
a decision object and an approval (APR-10 to APR-15).

**Changed.**
- **The log key signs the manifest.** MSIG-2: `manifest.sig` holds one line, by `keys.log`, under the key name
  `trigpoint/D/manifest`. Its text cannot be a checkpoint's, so a log named `manifest` is no hazard. Section 8.2
  says what that signature shows (that the daemon assembled the manifest) and does not.
- **KEY-1, KEY-2.** `keys` holds exactly `log`, which must be the roles' log key. Custody moves from `keys.custody`
  into each key entry of a roles statement; a checker prints each key's custody on its `key:` line.
- **What the owner decides that lived only in the manifest now lives in approved rows.** The reflection slot
  (section 9.3), the witnesses named (PWIT-2) and the sealed_run block (SRUN-1) are each the `value` of an approved
  `change` row (CHG-1: new targets `reflection`, `witnesses` and, in the sealed-run profile, `sealed-run`; `value`
  present exactly for them), and LOCK-3 compares the manifest's copies with the ledger's. The disc id and profile
  are bound through the roles statement (ROLE-3), and `keys.log` through ROLE-7.
- **LOCK-2, LOCK-3, CHG-1, GROW-1, GROW-3, SEAL-2.** Lock rows are `roles` or `change`; change, accept and decline
  rows hold `decision` and `approval` in place of `sig`; GROW-3 gives a growth decision's item, action, target and
  digests; SEAL-2 reads "states the approved changes reached".
- **SIG-2, FIELD-1, section 3.** Signed notes stay Ed25519; approvals are in three kinds; FIELD-1 lists the new
  tables.
- **VER-2, VER-4, VER-5, VER-7.** `--owner` pins the root, the key that approved the first roles statement, in any
  kind; the key literal forms add `es256:<base64>`, `webauthn-es256:<base64>` and `<kind>:sha256:<hex>`, and the
  key-form rule (round 5's H1: a literal in key form is a key, anything else a file) covers them. A pinned root
  binds every log through the roles statements' approvals. VER-5's "Who holds the owner key" becomes "The roles
  statement's root", and the key lines name the log key, the root and each approving key.
- **VER-10, section 14 ("What the signatures bind"), 14.2.** A copy is signed again by its log key; approvals bind
  their decision, not their row's place, and a repeat fails on its nonce; the bounds of a roles statement (64 keys a
  list) and a credential ID (1,023 bytes); an approval's cost.
- **WTN-1.** A witness's trust on first use checks the log key's signature on the manifest and the roles that name
  that key. The witness protocol is unchanged.
- **Section 16.** New items: "The roles statement's root" (trusted on first sight unless pinned), "That the owner
  signed the manifest" (no longer shown), "What an approval shows" (that a registered key's holder approved that
  exact decision object; not who held the device, when, or what its screen showed; a WebAuthn assertion binds to a
  relying party's domain), "When a decision was made, or where its row stands" (no trusted time), "Rolling back the
  owner's decisions, or a decision never recorded" (the log key alone can cut the logs back and sign again; only
  outside checkpoints show it). Rewritten: the reflection slot's history (now in the lock log), how keys are held,
  key changes (now roles statements), history before anyone outside looked, the examples (the synthetic passkey
  approval). Removed: "Who holds the owner key" (into the root item) and "Where and when an owner statement was
  first written" (into the decision item: a repeat now fails).
- **Sections 1, 1.1, 1.2, 13.1, 18.2, 19.** The words owner, approver, log key, decision, approval and root; the
  writer's conduct APR-16 among what no check can see; `manifest.sig` holds the log key's line; a sealed run's owner
  approves its lock rows and its operator's key is the log key; the test vectors for P-256 and WebAuthn.

*Against the earlier reading:* changed throughout. A disc written by rc8's writer fails under this version (its lock
log holds no roles statement, its rows carry `sig`, and its manifest is signed by the owner key); the format is not
frozen, and no disc of the old layout was published.

## 2026-11-27 round 3 (rc9): decisions bind their place, and the reader's, stranger's and red team's findings

- **Section 11, APR-10, APR-12 (red team M1, M2; reader M2).** The decision object gains `after_row` (every
  decision: the digest of the row its row follows in its log, which must be the row's `prev`; the genesis value for
  row 0), `lock_row` (an `accept` or `decline` only: the digest of the lock row whose roles are in force for it) and
  `growth_row` (a roles statement only: the digest of the growth log's last row when it was approved, or the genesis
  value). A decision must be approved in order; one overtaken by another row is made again. Dropping, moving or
  recombining a decision row under the log key alone breaks every later decision of its log.
- **ROLE-6, ROLE-8 (new), section 9.4 (red team M2, reader M5).** The roles in force for a growth decision are those
  at its `lock_row` (the last roles row at or before that lock row), never those at a time. ROLE-8: a roles
  statement's `growth_row` names a growth row (or the genesis value), no earlier than the one before it names; a
  growth decision at growth row j whose lock_row has statement k in force stands after statement k's growth_row and
  not after statement k+1's. So a key removed by a roles statement approves no row recorded after it, in either log,
  whatever time the row carries. ROLE-6's gloss now says so. Section 9.4 gains "What the place binds".
- **ROLE-3, APR-11 (reader M3).** The first roles statement holds `genesis_nonce`, 128 random bits as 32 lowercase hex
  digits; no later one holds it; a writer draws it at random (conduct, listed in section 1.2). A disc begun again
  under the same id and keys has another agent value. ROLE-3 also cites a disc with no lock log (red team M3).
- **APR-16 (red team M4).** A writer refuses, before it signs, the log key, a witness's key (type 0x04) and a key not
  authorised at the decision's place, judging by the key; it refuses a decision whose `after_row` is no longer its
  log's last row, saying to make it again; and it prints, beside a decision for a signer elsewhere, the log key's
  fingerprint and the keys authorised to approve it. Section 15.1: `trigpoint-witness keygen` writes its signer key
  with type 0x04.
- **WTN-1 (red team M3).** A disc with no lock log, or none its own owner approved, is refused (ROLE-3, ROLE-5).
- **WTN-7, section 15.4 (red team M6).** At most one `inconsistent` record per origin, log key and size held; the two
  reasons are capped apart (1,000 each, MAY), so a stranger's flood never uses up the records a real fork needs.
- **WTN-2 (reader L6).** Dropping the held checkpoint at a log key replacement (WTN-1) is neither a loss nor a
  rollback.
- **Section 16 (reader H1, M2, M4; red team M1, M2, L1).** "What an approval shows": no attestation is checked; an
  es256 approval does not show a Secure Enclave; a webauthn-es256 approval shows only that the holder of a key
  registered as a passkey signed bytes in the shape of an assertion naming that origin with UP and UV set. New item
  "That the Secure Enclave and passkey routes work on a device" (no Apple device or real passkey used; a passkey
  approval needs a page or app this release does not include). "When a decision was made" (was "... or where its
  row stands"): a decision binds its place. "Rolling back the owner's decisions": the log key alone can only cut a
  log back to an earlier prefix (each later approval binds the row before it), and a witness or `--known` catches
  that. "Key changes" and "History before anyone outside looked" (`--owner` binds every log's key, no history) and
  "That this is the newest copy" (a log cut to size 0 can raise the word) follow.
- **APR-9 (reader H1).** The flags are the signer's bytes; the rule asks the assertion to claim UP and UV.
- **APR-1 (red team L2).** Every note and message this format signs with Ed25519 is longer than 32 bytes, so none can
  equal H; the stronger claim is dropped.
- **IMP-1, VER-8 (reader M1, L11).** Exit 1 means the word *fails*, which includes no conformance result; a file it
  cannot open or read is exit 2, bytes that are not a whole container are *fails* (EXP-1).
- **VER-2, VER-7, section 14 pins (reader M7).** An `--owner` verifier key not named `trigpoint/<disc id>/owner` is
  not a pin (exit 2); one of that form for another disc is *diverged*.
- **VER-4, VER-5 (reader M4).** `--owner` binds every log's key and no history; VER-5's "History before anyone
  outside looked" line is due whenever a log with rows is not *witnessed*, the `--owner`-only case included.
- **VER-6 (reader L5).** "MUST NOT raise the result" becomes "MUST NOT make the result *diverged*".
- **VER-10 (red team L1).** A log cut to size 0 is left out of the result and so can raise the word; `--known`
  catches it.
- **Section 1 (reader L7), 1.2, LEAK-2 (reader L8), LEAK-4 and the report table (reader L10), "What the signatures
  bind".** Key roles: owners approve roles statements, approvers every other decision, the sealed_run block among
  them, and the log key can still cut back; ROLE-3's nonce among the conduct no check sees; this repository's probe
  defaults (24 hosts; ports 80, 8080, 8443) named; `could not run` in `verdict` is no verdict; approvals bind their
  place.

*Against the earlier reading:* a disc written by rc9's writer fails under this version (its decisions hold no
`after_row`, its growth decisions no `lock_row`, its first roles statement no `genesis_nonce`). The format version
string is unchanged; the format is not frozen, and no disc of the rc9 layout was published.

## 2026-11-27 round 4 (rc10): what the log key alone can do, collisions, key forms, and the round's lows

- **Section 1.1 (reader L10).** New words: a checker's **result** is its one word; a **verdict** is a result that is
  a finding about the disc (every result but a *fails* that is no conformance result); a verdict need not say who is
  right. The leak probe's verdicts are *walled*, *open* and *closed-uncontrolled*. VER-1's "verdict word" and
  section 14.1's heading now say "result word" and "result words".
- **Section 1.2 (reader L10).** Conduct no check sees gains: a growth decision's `lock_row` being the lock log's last
  row when it was made, a roles statement's `growth_row` being the growth log's last row when it was approved, and
  APR-13's writer recording no decision after it expired.
- **Section 1, 9.4, APR-13, section 16 "Rolling back the owner's decisions" (reader M3).** The sentence "That is all
  the log key alone can do to the owner's decisions" is gone. The item now lists every power of the log key alone:
  cut a log back (each log, as far as the two stay consistent); record an approval after its expiry, at the place it
  binds, by giving its row an earlier time (expiry binds an honest writer only); choose which of two approvals for
  one place is recorded, or neither; choose each row's time (one before the decision's `issued_at` among them) and
  re-time a log's last row; write rows of its own at the end of a log. Checkpoints held outside catch a cut below
  their size and a rewritten row they cover; nothing catches the others. APR-13 says expiry binds only a writer that
  keeps to it. Section 1 and section 9.4's "What the place binds" point to the list.
- **Section 9.4, ROLE-6, ROLE-8, GROW-3, APR-15 (reader L4, L5).** Two names: the **roles in force at** a lock row
  (the last roles row before it) and the **roles as of** a lock row (the last roles row at or before it); a growth
  decision is judged by the roles as of its `lock_row`. ROLE-8 says a genesis `growth_row` names the place before
  growth row 0, so a growth decision whose next roles statement names it fails.
- **APR-16 (red team L2).** A signing tool that judges a key by the facts printed beside a decision refuses only as
  well as those facts are true; the recording writer and the checker refuse a log-key approval regardless.
- **SEAL-2 (reader M1, red team L1).** The note says a decision binds its place but not its row's time.
- **IMP-1, IMP-2 (reader M2).** A path twice (MAN-5, EXP-1) and a file where a member needs a folder (MEM-1) are
  faults of the disc: *fails*, exit 1. Two paths that differ only in case pass every check; an importer refuses to
  write them (exit 2, not a result about the disc); `trigpoint-disc import` refuses them on every system.
- **VER-2, VER-7, section 14 (stranger M1).** `--owner` also takes a bare fingerprint, `sha256:<64 hex digits>`,
  which pins the key with that fingerprint of whichever kind; VER-2 compares the kind only when the pin names one.
  The `key:` line names every key the roles in force name, each as `<kind>:sha256:<hex>`. `--json` and `--quiet`
  together are a usage error (exit 2).
- **Section 14.2 (red team note).** The ledger's quadratic bound is kept, with its measured cost at the bound: the
  fingerprints about 1.1 seconds, the whole check of a 5.1 MB lock log about 8 seconds. A roles statement's key
  checks are linear in its keys.
- **Section 15, WTN-3, 15.1 (reader L6, L7).** WTN-3 is among the requirements with Trigpoint's own sentences; its
  two refusals come before any check of section 15.3, in either order; a witness holds one log key per origin.
- **Section 16 (red team L4, L5; reader L2, L3, L8, L9).** A field of a run document no check reads (a checkpoint
  statement's `private_root`) is the operator's word unless another run signer's statement signs that document. A
  log key that a roles statement replaced keeps, for good, the power to make copies cut back to before the
  replacement that pass with `--owner`. The log key can rewrite whole a log that holds no owner decision. `no-address`
  is the lookup of whoever made it (`resolved_by`). A removed key's rule holds in a disc that holds the removal. The
  sentence on a paper's digest is rewritten.
- **LEAK-4, LEAK-6, section 16's leak-probe limits (reader L8; red team, from reading).** `no-address` names who
  resolved; another process of the agent's user can interfere with the probe's own process, and the report says so.
- **SRUN-10, section 18.2.1 (reader L10, red team L4).** A sealed run with one candidate never passes (no trailer);
  `private_root`'s row says what covers it.

*Against the earlier reading:* nothing a checker gives changes. `--owner sha256:<hex>`, which version rc10 refused
as a file name it could not read (exit 2), is now a pin.

## 2026-11-28 round 5 (rc11) reader and stranger

- **Section 16, VER-10 (reader M1).** Three sentences said a witness's cosignatures catch a cut. They do not: they
  travel inside the copy, and a cut drops those above it with the checkpoints they sign, so a copy cut back still
  checks as well as the cosignatures it keeps allow, *witnessed* included. What catches a cut is a checkpoint
  brought from outside the copy at a size above the cut: one given with `--known` (a witness's latest, as
  `trigpoint-witness latest` prints it, say), or one in a refusal record given with `--refusal`, judged by VER-6
  under the log key that signed it. "Rolling back the owner's decisions", "Key changes beyond what the roles rows
  say" and "History before anyone outside looked" now say so, and VER-10's "as it catches any cut" is "any cut below
  its size".
- **Section 16 (reader M3).** New items, so that every limit on what a result means is in one place: "That a change
  did what the proposal it names said" (GROW-5: not compared with the proposal's `sha256`; one proposal may be named
  by several changes; the accept-before-change order rests on row times the log key writes); "What a refusal
  record shows, or its absence" (WTN-7's caps, the `inconsistent` record anyone can cause, no record for a smaller
  checkpoint or while none is held); "Which side of a *diverged* is right"; "Anything about the disc, from a log's
  own word"; "That this checker conforms" (no one has yet shown it; version 0 is a draft). "That the lock held"
  says what the caps mean is the owner's; "That this is the newest copy" says a log given no `--known` is compared
  with nothing, and that `trigpoint-witness latest` prints a note with no witness signature on it; "What a
  cosignature binds beyond the log" says how a witness gets the log key it trusts; the leak probe's limits say
  *could not run* shows nothing and `--list-hosts`, `--version` and `--help` exit 0 without a result.
- **VER-5 (reader L7).** Whenever a log is *witnessed*, the full report says "History above the smaller checkpoint,
  for a *witnessed* log" (naming the logs), "That a witness kept its word" and "That a witness is someone else".
- **Section 1 (reader L1).** The lock's ledger approves every change to the papers, the caps, the reflection slot,
  the witnesses the disc names, the sealed_run block and the roles: the same list as "Key roles" and LOCK-3.
- **Section 8.1 (reader L4).** The open to-do on KEY-2's glosses is gone; MAPPING.md's custody row keeps it.
- **WTN-3 (reader L9).** "the one line of the log key it trusts for the origin (one: WTN-1)".
- **WTN-10 (reader L3).** A request whose checkpoint agrees in origin, size and root with the one held but has other
  text cannot arise for a disc's logs (WIT-2); for another log it would get the cosignature made on the text held,
  which signs that text (COSIG-2) and so would not hold on the text sent.
- **SRUN-11 (reader L5).** The table assigns by identifier whichever log a failure is in: the chain (C5) row covers
  the rows and checkpoints of every log, the lock log's included; the lock's own rules go to envelopes (C1).
- **LEAK-4, LEAK-5's report table (reader L8).** The report's field for how a run ended is `result`, not `verdict`:
  it holds *could not run* too, which is no verdict.

*Against the earlier reading:* a script that read the leak report's `verdict` field reads `result` now. Nothing a
checker gives for a disc changes (the result word and exit status are the same); the full report gains three
`cannot check:` lines on a *witnessed* log, and a removed approver's `key:` line says "since removed".

## 2026-11-28 round 5 (rc11) red team

- **ROLE-4, sections 1, 1.1 and 16 (red team M1).** ROLE-4 held within one roles statement only, so a later
  statement could name a former owner as the log key (or the old log key as an approver), and the holder of that
  key could then cut back to where it was an owner. It now holds across the whole roles history: a roles statement
  MUST NOT name as its log key a key that any earlier statement of the disc names as an owner or an approver, nor
  name as an owner or an approver a key that any earlier statement names as the log key. A writer refuses such a
  statement before it signs or records anything, whatever route its approval takes. Section 1's key roles and
  section 1.1's "log key" say so; section 16's "Key changes beyond what the roles rows say" says it, and states a
  limit that was only implied: an owner key that a roles statement removed keeps, for good, the power to make a copy
  cut back to before its removal, alone, which only a checkpoint brought from outside the copy catches.
- **WTN-7, section 16 (red team M2).** A witness kept at most one `inconsistent` record per origin, log key and size
  held, so a stranger's bad proof for one public checkpoint spent the record a real rewrite above that size needed.
  The per-size rule is gone: a witness keeps one record per origin, log key, size held, size refused and root
  refused, for either reason, and MUST drop an `inconsistent` record when it later cosigns the checkpoint that record
  refused, under the log key it then holds and with no replacement between (a record from an earlier trust of the
  same key is kept). A new paragraph, "What a stranger can spend", says exactly what a sender with no key can and
  cannot spend: one record per checkpoint the log key signed that it holds, above the size held, and one second of
  the witness's timestamps for each; never the record of a checkpoint it does not hold, and never a `fork` record;
  the 1,000 `inconsistent` records a witness may stop at, with that many such checkpoints. Section 16's "What a
  refusal record shows, or its absence" and "History above the smaller checkpoint" follow.
- **Section 18.2.1 (red team L5).** A paragraph names the fields that look like bindings and are read by no check:
  the result sheet's `run_id`, `inputs.plan_commitment` and `inputs.results`, and an intake record's own
  `candidate`, each the operator's word.

*Against the earlier reading:* a disc whose roles history moves a key between the log key and an owner or approver
*fails* now (ROLE-4), where it passed; no shipped example or test disc does so. A witness that follows section 15
keeps more `inconsistent` records than before (one per checkpoint refused, not one per size held) and drops those
that a later cosignature shows were only bad proofs; a checker reads every record as before (VER-6). The tools'
changes (a place imported from a public export is never written, no output inside a place, `sign` refuses stray
files, `export --force`, escaping) are in README and BUILD_NOTES step 29: they change no rule of the format.

## 2026-11-28 round 6 (rc12)

- **MEM-6, and a paragraph after it (red team H1, M1, L2).** A checker MUST refuse a link, and a file that is not a
  regular file, without reading through it or opening it, so that no check reads a file outside the place or waits
  on a FIFO. A new informative paragraph says how this repository's tools reach a place: one name at a time from the
  place's own folder, never through a link; a FIFO, socket or device refused before it is read; and every command
  that writes in a place refusing, before it reads a row or writes anything, a place holding a link, a file that is
  not regular or a hard link anywhere in it (exit 1, MEM-6).
- **Sections 1 and 16, APR-5 (red team L1).** Section 1 no longer says that section 16 lists every one of the log
  key's powers over the owner's decisions; "Rolling back the owner's decisions" says its list is what is known, and
  gains two items: *drop a whole log* (a log beyond the three standard ones, with its checkpoints: the result, the
  weakest of the logs held, leaves it out, and only a `--known` checkpoint of that log shows it was there) and
  *re-encode an ECDSA approval* (s replaced by n - s in a row no later decision binds: the approval holds, the log
  has another root at the same size, and a covering `--known` checkpoint gives *diverged*). "Key changes beyond what
  the roles rows say" drops the sentence that a witness's cosignatures made after a replacement are only in the
  newer copies: until its operator replaces the key, a witness still trusts the old one, so the holder of a former
  log key can get its cosignatures on a cut-back copy grown under the old key, which then reads *witnessed* with
  `--owner` and `--witness`. APR-5 keeps accepting both s and n - s and says why: 11 of the 19 real-device and suite
  assertions in this repository's vectors carry a high s, and an approval is recorded as it was made, never
  normalised; so no low-s rule is added, and the power is listed instead.
- **WTN-7, WTN-10, section 16 (reader M1).** "At most 1,000 seconds" is gone. A stranger who holds checkpoints the log
  key signed can push a witness's timestamps ahead of its clock by one second for each refusal record it causes, and
  one who holds an export by one second for each cosignature it then gets; a witness MAY cap its records, a record
  is dropped once its checkpoint is cosigned, nothing caps cosignatures, and nothing in this document bounds the
  total lead. The timestamps are the witness's own, in order, and never a measure of time that passed.
- **WTN-1's reach in the tools (red team M4).** No rule changes: `trigpoint-witness trust --disc` now also refuses a
  disc with a ROW-1 or MEM-6 failure, and one the checker set no agent value for. A checker fails ROLE-3 when the
  lock log's row 0 cannot be read as a row at all (it named only ROW-1 before).
- **Section 18.2.1, SRUN-4, SRUN-10 (reader M2, M3).** The plan's `penalties.points` is an object from each severity
  (a string) to its points, an integer in SRUN-13's integer form (`2`, never `2.0`, `2e0`, `"2"` or `true`); a
  `penalty` event's `severity` is a JSON string, and its `candidate` too; a value of another type fails C7. Two
  entries of the open envelope's `intake` MUST NOT name the same `candidate` (SRUN-4): one entry per candidate,
  which the table said and no rule did.
- **Section 1.1 (reader L1, L2).** "The owner's decisions" are defined: the decisions a disc records, each approved
  by a key the roles in force authorise (an approver, or for a roles statement an owner); an approver need not be an
  owner. "Daemon" is defined once: the program that, beside a running agent, holds the log key, writes and signs the
  disc and enforces the lock; v0.1 includes none, and "the daemon's word" means what the holder of the log key wrote.
- **Section 18.2 (reader L3).** The intake and the beacon are stated by the run's own account, as the plan is.
- **VER-5 (reader L4).** "History before anyone outside looked" is said whenever a log with rows is not *witnessed*,
  whatever binds it; the bracket names a witness's cosignatures on smaller checkpoints only among the cases and is no
  closed list.
- **KEY-2, VER-1, "Conformance" (reader L5).** A requirement that asks a checker to say something asks for what is
  said: a quoted phrase is `trigpoint-verify`'s wording, which another checker need not copy, and in a display with
  no lines (`--json`) a field meets it.
- **VER-8 (reader L6).** Asked only for `--help` or `--version`, a checker checks no disc, prints no result line and
  exits 0.
- **VER-6 (reader L7).** A refusal record's `sig` is a string as a matter of form; one that is not the canonical
  base64 of a valid signature leaves the record in form and badly signed, so it is listed.
- **Section 15 (reader L10).** Of the sentences that go further than c2sp.org/tlog-witness, one changes an answer
  (WTN-4: asked again for the checkpoint held with another old size).
- **EXP-3 (reader L11).** Reworded: a public export is checked as it will be written, after its manifest is signed
  afresh.

*Against the earlier reading:* a sealed-run disc with two intake entries for one candidate failed before at C7 (its
candidate lists differ) and fails now at C1, naming SRUN-4; one whose penalty severity is a list or an object gave
no conformance result and now *fails* as a verdict; one whose lock log's row 0 is unreadable fails ROLE-3 as well
as ROW-1. A manifest whose `profile` or `public` is of the wrong type gives the same *fails* in every display (the
full report exited 2 for an unhashable `public`). Every other result word and exit status is the same. The tools'
changes (one file layer, safeio, for every place, state folder, input and output; refused writes leave nothing; a
damaged log is exit 2 naming the row; `keygen --custody`, `decision --out`, `--time` only where a row is written)
are in README and BUILD_NOTES step 30.

## 2026-11-28 round 7 (rc13)

Review round 7 of rc13 (review/n7/REPORT_READER.md, REPORT_STRANGER.md, REPORT_REDTEAM.md), and a sweep after it.

- **VER-6, WTN-8, section 15.4 (reader M1).** The pairing of `reason` and `status` is part of a refusal record's
  form: `fork` takes 400, 409 or 422, `inconsistent` takes 422 only. A record with reason `inconsistent` and status
  400 or 409 is not in the form of section 15.4, so it is a pin that is not well formed (VER-7, exit 2). The table,
  WTN-8 and VER-6 say so in one wording.
- **Section 12, SEAL-1, SEAL-2, FIELD-1 (reader M2).** SEAL-1 and SEAL-2 apply to `seal` rows in an agent disc's
  `record` log only. In any other log, of either profile, `seal` is an ordinary row type whose data is free.
- **SRUN-10 (reader M3).** The leader and the trailer are fixed by the documents: the candidates of `passing` in
  order of points, most first, and of the UTF-8 bytes of their ids among equal points, lowest first; the leader is
  the first, the trailer the second. A tie at the top or for second no longer lets a sheet choose. Section 16 says
  the margin is between the first two in that order.
- **Section 16, "Rolling back" (reader L1).** A re-timed, re-encoded or rewritten row is caught by either kind of
  outside checkpoint; a dropped log only by a `--known` checkpoint of that log (a refusal record for it is listed).
- **WTN-7, WTN-10 (reader L2).** WTN-7 bounds the lead over the witness's clock (at most one second per record),
  WTN-10 the step from the last timestamp (at least one second). WTN-7 is split into labelled parts, and its
  "below" for the record cap now reads "above".
- **Section 9.4 (reader L3).** The list of the log key's powers is in section 16 only; 9.4 names two and points
  there.
- **COSIG-1 (reader L5).** The timestamp is unsigned, 0 to 2^64 - 1, as c2sp.org/tlog-cosignature gives; WTN-3
  bounds sizes, not timestamps.
- **Section 11, 1.1, APR-16 (reader L6).** `lock_row` names a lock row, and the decision is judged by the roles *as
  of* it; "the roles in force" is used only where it is exact (at a lock row, or at the end of the lock log).
- **LOCK-1 (reader L8).** The null rule is on each cap's value: a null inside a value is allowed.
- **Section 1.1 (reader L9).** *Gate*, *reflection pass* and the `witness` part are defined; "all three standard
  parts are present" says nothing about a witness's signature.
- **Section 16 (reader L11).** "Key changes beyond what the roles rows say" is split into labelled parts; the opening
  list of what a passing disc shows is a list; long sentences there that held a limit are split.
- **LEAK-8 (red team L1).** A probe never writes its report over a file at `--out` unless told to (`--force`), and
  never through or over a link, FIFO, socket, device or hard link: such a path gives no verdict, exit 2, before any
  route.
- **Section 20, route `id` (red team L2).** Two forms, as the probe makes them: `<kind> <host>:<port>/<proto>` for a
  route by name, `<kind> <host> <address>:<port>/<proto>` for one to an address, an IPv6 address in square
  brackets. The form is description, not a requirement.
- **Sweep: values the code enforced from a table.** MAN-1 (`growth.log` is `growth`), REFL-1 (budget names),
  ROLE-2 (`credential_id` is 1 to 1,023 bytes, canonical base64; `rp_id` and `origin` are only non-empty), SRUN-7
  (assignment labels match the role-name pattern) now say in a MUST what the checker already refused.
- **Sweep: choices among equals.** VER-10: when more than one trusted witness cosigned the largest checkpoint,
  naming any one of them meets the rule (the result does not depend on it).

*Against the earlier reading:* a refusal record with reason `inconsistent` and status 400 or 409 was listed or
judged and is now exit 2 (no rule-following witness writes one); a sealed-run sheet naming, among tied candidates,
one other than the first by its id's bytes passed and now fails C7. Every other result word and exit status is the
same: the sweep's MUSTs name what the checker already refused. The tools' changes (the leak probe's `--out` and
`--force`, `export --force` refusing a hard link, temporary folders removed, `make_fixture` and `--transcript`
writing new files only) are in README and BUILD_NOTES step 31.

## 2026-11-28 round 8 (rc14)

Review round 8 of rc14 (review/n8/REPORT_READER.md, REPORT_STRANGER.md, REPORT_REDTEAM.md), and a sweep after it.

- **FIELD-1, CHG-1 (reader M1).** Every `value` of a `change` row is held, as its row records it and whether or not
  a later change replaces it, to the rules of the manifest field it sets that read the value alone: REFL-1 (its
  fields exactly those of section 9.3's table) and, in the sealed-run profile, SRUN-12's budget of zeros, for
  `reflection`; PWIT-2, its bound of 256 included, for `witnesses`; SRUN-1, but for its comparison of the operator's
  key with `keys.log`, for `sealed-run`. FIELD-1 and CHG-1 say so in one sentence; CHG-1 adds that a writer MUST NOT
  record a value that fails these rules. The bounds table of section 14.2 names the change values beside the
  manifest's fields.
- **SRUN-10 (reader M2).** The result sheet's `decision` is compared field by field: `type`, and `winner` (the
  leader for `points`, null for `tie`). Any other member is a field no check reads, kept, as section 18.2.1 says of
  every document.
- **WTN-7, section 16 (red team M1, reader L2).** A witness keeps at most one record per origin, log key, reason,
  size refused and root refused in each trust of the log key, whatever size it held when it made the record (the
  record still carries that checkpoint, which VER-6 judges). So a stranger causes at most one record, and adds at
  most one second of clock lead, for each distinct checkpoint the log key signed that the witness has not cosigned
  when it is sent; to fill the 1,000 `inconsistent` records it needs that many such checkpoints, less the records
  already kept. The old key included the size held, so N checkpoints gave about N^2/4 records.
- **WTN-7 (red team M2).** The MUST for an `inconsistent` record applies while the checkpoint held is of size 1 or
  more. Holding a checkpoint of size 0, a witness refuses a failing proof (422) with no record: every log extends
  the empty tree, so such a record could never count. A `fork` record at size 0 (a size-0 checkpoint with another
  root than the empty tree's) is still written, as before: VER-6 judges it.
- **LEAK-1, LEAK-4 (reader L1).** The check of the child's report (every route given back, each with an outcome word
  the probe knows) comes before LEAK-4's order: an unknown word gives no verdict even when another route got
  through.
- **VER-6 (reader L3).** A record's checkpoint is judged by the two ways VER-3 reconciles a `--known` with the rows
  (larger than the row count, or another root at its size), and by no other of VER-3's cases.
- **SRUN-9 (reader L4).** With k checkpoint statements, their names are `0.json` to `<k - 1>.json`, with no gap.
- **Section 16 (reader L5).** The fingerprints item says that seals and changes are ordered by the writer's times
  only, the point SEAL-2 refers to.
- **ROLE-3, GROW-2, SRUN-8, REFL-1 (reader L6).** Each prohibition is written MUST NOT.
- **IMP-3 (reader L7).** The rule binds a stop on an error the importer sees; an import killed outright leaves
  nothing at the place, and can leave its `.import-` folder beside it.
- **APR-5 (reader L8).** The count of high-s assertions is hedged as the README hedges it ("their sources say").
- **Section 9.4, VER-2, ROLE-5 (reader L9).** Three sentences rewritten.
- **Section 14, printing; section 15.1 (red team L2, L3).** A character the output's encoding cannot hold is written
  as a backslash escape, never an error. A backslash in the text is printed as it is, so the escapes are for
  reading; where a printed name is given back to a tool (a witness's origins and key names), the tools refuse a
  name that holds a backslash or a character they escape, and a request for such an origin is one for an origin the
  witness does not witness (404).
- **TREE-4 (red team L4).** No text change: `merkle.verify_consistency(0, 0, ...)` now accepts only the empty
  tree's root, as TREE-4 already said.
- **Sweep: bounds on what a stranger, a log key or an operator can do.** Every stated count was derived again
  from the rules and the code. WTN-7's and section 16's were wrong (above); the clock-lead sentences of WTN-7 and
  section 16 now say "at most one second" for each record and cosignature, which is what they bound.
- **Sweep: values and objects in a MUST.** Section 1.2 says that a value a requirement gives is matched as a JSON
  value of its type, and that an object a requirement describes is matched field by field, a member it does not
  name refused only where a FIELD-1 table holds the object. SRUN-10's `decision` was the one object written as a
  literal.

*Against the earlier reading:* a disc whose ledger holds a replaced reflection slot, witness list or sealed_run
block that breaks its field's rules passed and now *fails* (REFL-1, PWIT-2, SRUN-1, citing the row); a sealed-run
sheet whose `decision` has a member beyond `type` and `winner` failed C7 and now passes; a sealed-run disc whose
checkpoint statements' names have a gap passed and now fails C6 (SRUN-9). Every other result word and exit status is
the same. The tools' changes (the witness's record key, its printable origins, `sign` and stray `~tmp-` files, any
output encoding, `trust --disc` exit 1 for a broken container, `keygen --entry-for`, the probe's `--cafile`
sentences) are in README and BUILD_NOTES step 32.

## 2026-11-28 round 9 (rc15)

Review round 9 of rc15 (review/n9/REPORT_READER.md, REPORT_STRANGER.md, REPORT_REDTEAM.md). No requirement was added,
removed or renumbered: 134 before and after.

- **SIG-1 (reader M1).** The cofactorless equation is normative: compute k = SHA-512(R || A || M), the point
  [S]B - [k]A and its encoding, and accept if and only if those 32 bytes equal R (RFC 8032 section 5.1.7 allows this
  check). A checker that uses the cofactored equation does not conform. The sentence after SIG-2 was wrong: the two
  equations also disagree for a key of order L and an R with a part of small order (R = [r]B + T), which has a
  canonical encoding. SIG-1 names a new vector, `tests/vectors/ed25519-torsion-r.json`, that this check refuses and
  the cofactored equation accepts; Go's `crypto/ed25519`, behind `golang.org/x/mod/sumdb/note`, gives the same
  answers (`tools/interop_go.py`).
- **Section 1.2, JCS-3, APR-8 step 4, SRUN-13 (reader M2).** An integer is defined by its token: a number token with
  no fraction and no exponent, `-0` among them (the integer 0). No number token is converted to a float. In the
  run documents every number MUST be such an integer, in any member, one no check reads included: `1e400`, `1e20`,
  `9007199254740993.0`, `3.0` are refused, and so is an integer beyond 2^53 - 1, before it is read. In clientDataJSON
  (a browser's text) integers beyond 2^53 - 1 are refused before they are read, and a token with a fraction or an
  exponent is kept as its text and not read: refused only where a check reads its member (`crossOrigin`, `type`). The
  section 14.2 table gives both bounds.
- **NOTE-1, NOTE-3 (reader M3).** NOTE-1's rules are of form only and depend on no key the checker knows. The rule on
  a known key's line length moved to NOTE-3: such a line of another length is a line that is not a valid signature
  by that key, never a note out of form. So a `--known` with one is not signed by `keys.log` (VER-3, *diverged*), and
  a refusal record's `held` or `offered` with one is in form and judged later (VER-6).
- **MEM-5, VER-1, section 1.1 (red team M1, reader L17).** The do-not-name mark is `do`, `not` and `name` joined by
  `_` or `-` in any mix, in any case, as the code reads it; it is looked for in paper names and proposal ids only
  (the `papers/` and `growth/` member paths, the manifest's names, change targets, growth rows' ids), never in other
  names: a log may be named `do-not-name`. VER-1 and section 1.1 say the same.
- **SRUN-8, section 18.2.1's event table, section 14.2 (red team M2).** `t_ms` MUST NOT be less than 0; both tables
  state the bound.
- **KEY-2 (reader L9).** A run signer whose key is also the Ed25519 key of an owner or approver of the roles in force
  carries the custody that key's roles entry declares.
- **EXP-2, section 14.2 (reader L16).** Eleven octal digits bound a member of an export at 8,589,934,591 bytes; a place
  is not so bounded and can pass, but cannot be exported. Section 13.1's paragraph on links, directories and `..`
  now follows EXP-2 and names the rules it follows from (reader L15).
- **SRUN-1 (reader L10).** A passing disc names at least two run signers (SRUN-4, SRUN-9); the bound of one stays.
- **Section 1.1, section 11, APR-15 (reader L11).** For a lock row, the roles that judge it are those in force before
  it, or, for the first roles row, its own owners (ROLE-5).
- **The decision table's `after_row` (reader L12).** The digest of the row before the decision's own row: that row's
  own `prev`.
- **Section 1.1 (reader L13).** A glossary entry for the four uses of "statement".
- **Section 19, APR-7 (reader L14).** Section 19 now says the Wycheproof file has no "acceptable" case, and names the
  torsion vector.
- **Section 16 (reader L18).** The re-time and re-encode items state one condition: a row that no later decision
  binds, when no decision of the other log names it or a row after it, with the rows after it written again.
- **Section 1.2, VER-5, section 11 and others (reader L19).** Section 16's items are cited by their full names.
- **WTN-4 and the refusal record table (reader L20).** WTN-4 step 5's 422 stands (c2sp.org/tlog-witness gives 422
  for a same-size checkpoint with another root, and 409 for an old size that does not match; checked 27 Nov). The
  table now says which status each `fork` case gives: 400 at step 3, 409 at step 4, 422 at step 5. VER-10 says how
  `trigpoint-verify` shows a timestamp past the year 9999; section 14.2 says that a witness's times are integers
  JCS-3 reads, as its sizes are; LOG-1 refuses a carriage return anywhere; the record's `format` and its signed
  header are said to be two different strings.

*Against the earlier reading:* a sealed-run document holding a number token with a fraction or an exponent in a
member no check reads (1e20, 2.5) passed and now *fails*; a WebAuthn approval whose clientDataJSON holds `1e400` in a
member no check reads failed and now passes. Every other result word and exit status of a disc is the same. The
tools' changes (the leak probe's *open* sentence names every route, and every sentence the route kinds switched
off; full option names only; the example builders' arguments; export's refusal of a member too large for EXP-2) are
in README and BUILD_NOTES step 33.

## 2026-11-28 round 10 (rc16)

Review round 10 of rc16 (review/n10/REPORT_REDTEAM.md, REPORT_STRANGER.md, REPORT_READER.md). No requirement was
added, removed or renumbered: 134 before and after.

- **SRUN-11 (red team M1).** No text change; the checker now follows the table row by row, by the identifier a
  failure cites. JCS-1 to JCS-3 for a row (a lone surrogate, nesting deeper than 64) go to the chain (C5), where they
  went to the envelopes (C1); NOTE-1 to NOTE-3 for a checkpoint member go to the checkpoints (C6); WIT-1, which the
  table does not list, goes to C1 (every `WIT-` went to C6); and a statement on a member the disc does not hold goes
  to C1, as the table's SRUN-3 row says (it went to the check of the missing member's path). The private D8 check
  gives the same first failing check in all 9 of its cases.
- **VER-5 (red team M2).** The history item is due "whatever the disc's result word (a disc that *fails* or is
  *diverged* among them)". The checker now prints it in every full report in which a log with rows is not
  *witnessed*, and names those logs in every case: `history before anyone outside looked: nothing outside the disc
  vouches for logs growth, lock, record (unanchored), ...` replaces `history: nothing outside the disc vouches for it,
  ...`, which named none.
- **ROLE-5 (red team L3).** ROLE-5 judges the approval's key: a roles row whose approval is by no owner of the right
  roles breaks it. An approval by such a key that fails another rule (its signature, APR-1 to APR-9; its decision's
  form, place, times or nonce, APR-10 to APR-14; ROLE-8) breaks that rule only, and is cited under it (VER-1). An
  expired or reused roles decision is no longer also cited as ROLE-5, class wrong-key.
- **WTN-1 (red team L3).** It names what a witness's first-use check asks: each roles row meets ROLE-1 to ROLE-5,
  ROLE-7 and ROLE-8, and its decision and approval APR-1 to APR-15, so an expired or reused roles decision is refused
  on APR-13 or APR-14; `trigpoint-witness trust --disc` also refuses MAN-1, MAN-2, JCS-2, NOTE-1, ROW-1, MEM-6, MEM-7
  and PWIT-1 failures; no other check of the disc is asked, and trust is not a pass.
- **MEM-1, SRUN-2 (red team L4).** No member path has a component named `.env` or beginning `.env.`, in any case, in
  any profile, `sealed-run/` included (`notes.env` is not such a component). The sealed-run members table and section
  16, "That nothing secret is present", say so.
- **Section 15.3 and section 16, "That a witness kept its word" (red team L1).** The consistency check (RFC 9162
  section 2.1.4.2) does not tie a checkpoint's stated size to its tree, so a witness can cosign a checkpoint the log
  key signed of a size no log has; a disc carrying it fails WIT-3 or WIT-4, and the honest checkpoint of that size
  is then refused with a `fork` record. Witness behaviour is unchanged.
- **VER-6 (reader L3, L4).** A record is by a trusted witness only when its `witness` is exactly a pinned verifier
  key (key name and public key, as VER-4 says of cosignatures). `old` and `time` are integers and nothing more is
  asked of them for form: a negative one is in form, and neither is judged.
- **WTN-4 (reader L2).** Step 5 quotes c2sp.org/tlog-witness, section "add-checkpoint" (read 27 November 2026), for
  its 422 statuses. No status changed.
- **NOTE-1 (reader L6).** The white space a key name may not hold is listed by code point (Go's `unicode.IsSpace`
  set, which the code already used), and the list is the rule.
- **WTN-9 (reader L8).** "Under the same witness key".
- **Section 1.2 (reader L7).** For a place, the same disc means the same files as the file system reports them.
- **Section 18.2.2 (reader L5).** The margins are sorted in ascending order.
- **Section 15 (reader L15).** The ML-DSA-44 sentence is quoted, with the day it was read.
- **Reader L16.** Section 18.2.1's event table is split into the row's data and the event's fields; the `--json`
  table says which name `conformance_result` is the older one of; WTN-3 and ROLE-5 are wrapped.

*Against the earlier reading:* a sealed-run disc holding a member such as `sealed-run/.env` passed and now *fails*
(MEM-1). Every other result word and exit status of a disc is the same. What changes in a report: the seven
checks' assignment for the failures above (the first failing check of a row's JCS failure is C5, not C1); the
history line in *fails* and *diverged* reports, and its log names; an expired or reused roles decision no longer
cites ROLE-5. The tools' changes (an output path through a symbolic link into a place is refused, exit 2; `trust
--disc` refuses on every failure of a roles row) are in README and BUILD_NOTES step 34.


## 2026-11-28 round 11 (rc17)

Review round 11 of rc17 (review/n11/REPORT_REDTEAM.md, REPORT_STRANGER.md, REPORT_READER.md). No requirement was
added, removed or renumbered: 134 before and after. Three requirements gain MUST sentences (ROLE-7, APR-16 and
NOTE-3), and MAN-3's is restated.

- **ROLE-7 (red team H1).** A writer signs with the log key only bytes it computed itself from state it has
  checked, never a text read from the place or a file as given: a checkpoint's text it formats from the log's
  origin, a size and the root of the log's tree at that size, computed from the place's rows; `manifest.sig`'s text
  over a manifest it builds. Before it signs again a checkpoint member (after a new log key) it checks that the
  member's text is a checkpoint (CKPT-1) of that log's origin, of the size its file name gives, no larger than the
  row count, with no extension lines, whose root is the tree root at that size; it then signs that checkpoint as it
  formats it. Any other member it would sign refuses the whole command, naming the member and the rule, with
  nothing signed or written; none is passed over. Section 1.2 lists ROLE-7's writer sentences among the writer's
  requirements and among the conduct no check can see.
- **Section 16, "What the log key signs in a place others can write" (red team H1).** New item: the rule above keeps
  a party who can write in the place but holds no key from getting the log key's signature on a text of its own;
  it does not keep that party from adding or changing rows no approval governs above a log's largest checkpoint,
  which the holder's next `checkpoint` and `sign` then sign. README's limits block regenerated.
- **APR-16 (red team H1, the audit of signing paths).** A signing tool given a decision file signs only H, computed
  by itself from the decision object, never an `h` the file gives; refuses a decision out of APR-10's form, and a
  file whose `h` or `challenge` is not H; and shows what it approves before it signs. Given the place
  (`trigpoint-disc approve --place`), it checks the decision against it first (APR-10, APR-11, APR-12 for its item,
  target, `before_sha256` and, for a growth decision, `after_sha256`, and its `after_row`; ROLE-6 and ROLE-8 for
  `lock_row` and `growth_row`; APR-13 by the signer's clock; APR-14), judges the key by the roles there, and refuses
  a file whose roles facts are not the place's. A change's or roles statement's `after_sha256`, and `diff_sha256`,
  are not checked there; the recording writer checks them. Section 1.2 names APR-16's signing tool.
- **NOTE-3 (reader L2).** A `--known` checkpoint, and a refusal record's `held` or `offered`, is signed by
  `keys.log` when at least one line under the log key's name and key ID is a valid signature by it; an invalid line
  beside it does not spoil it, and two or more such lines are allowed there; such a note is not out of form. Go's
  `note.Open` (read at golang.org/x/mod v0.32.0) judges only the first line by a known key and refuses the note
  when that line is not valid, so an implementer must not use it unchanged for these pins. The checker already
  read pins so; no result changes.
- **MAN-3 (reader L4).** The bound is written as a 24-character time, `2242-03-16T12:56:31.999Z`: the whole seconds
  of `as_of`, which the export's headers carry, are at most 8^11 - 1. The checker already compared whole seconds;
  no result changes.
- **APR-1 (reader L6).** The dead refusal ("an approval whose H is not 32 bytes") is gone: the checker judges the
  approval against the H it computes; an approval carries no H, and a file's `h` or `challenge` is never taken in
  its place.
- **Section 13.1 (reader L1).** A member of exactly 8,589,934,591 bytes can be put in an export; a larger one cannot.
- **SRUN-13 (reader L3).** The signer list is read for its digest only; its content is not parsed, and the
  document rules do not apply to it (the code already did not parse it).
- **SRUN-10 (reader L5).** A candidate's tests passed are defined (the number of `1` characters), and the three
  result-sheet fields are matched one to one.
- **Section 14.2 (reader L12).** The nesting bound's row names a `webauthn-es256` approval's clientDataJSON (APR-8
  step 4), as the code already applied it.
- **Section 15.3 (reader L12).** The `fork` record that refuses the honest checkpoint after an inflated size is 422
  when the request's old size is the size held, 409 or 400 when it is not.
- **Section 15.1 (reader L10).** `trigpoint-witness cosign` refuses a key file of any type but 0x04, citing WTN-6.
- **Section 1.2 (reader L12).** The writer's sentences of REFL-2, ROLE-3, ROLE-4, ROLE-7 and CHG-1 are listed among
  those that bind a writer.
- **Status line (reader L11).** Dated 28 November 2026, and says the code is in release candidates of v0.1, as the
  README's "Status" does.

*Against the earlier reading:* no result word or exit status of a disc changes. What the tools do differently:
`trigpoint-disc checkpoint` refuses (exit 1, ROLE-7 or NOTE-1) a place holding a checkpoint member with no line by
the log key that is not the checkpoint its rows give, where it signed it; `export --public` refuses a place holding a
file the checker refuses before it signs (it refused after); `approve` refuses a decision out of form or a file whose
`h` or `challenge` is not its decision's hash, prints what it approves, and takes `--place`; `init` refuses an owner
key named for another disc id (exit 1, VER-2); a witness refuses a state whose checkpoint is not one the log key it
trusts signed for that origin and size (exit 2), before it signs anything.

## 2026-11-28 round 12 (rc18)

Review round 12 of rc18 (review/n12/REPORT_REDTEAM.md, REPORT_READER.md, REPORT_STRANGER.md). No requirement was
added, removed or renumbered: 134 before and after. ROLE-7 and MEM-6 gain sentences.

- **ROLE-7 (red team M1, reader M1).** "State it has checked" is defined: the place judged against the manifest the
  log key last signed. Before any command that signs with the log key or writes a row (making a new disc and
  importing one aside), a writer MUST check that (1) `manifest.json` and `manifest.sig` are there and the signature
  holds, by the log key in force after the manifest's lock rows (the key the roles in force name, or the key a
  recorded roles statement replaced, until the new key signs a manifest); (2) every log the manifest lists begins
  with its listed bytes; (3) every checkpoint member it lists is there, byte for byte or with the same text and a
  valid log key line (signed again after a new log key, or given a cosignature since), and each log's first n rows
  give the root of the checkpoint listed at n; (4) every other member it lists is there with its listed digest,
  unless a `change` row recorded since changes it, and then it holds what the ledger gives; (5) every `roles` and
  `change` row recorded since carries a decision and an approval that hold. Anything else, or no manifest, MUST make
  it refuse the command, naming the rule, with nothing signed or written.
- **Section 16, "What the log key signs in a place others can write" (red team M1, reader M1).** Rewritten: a party
  with no key can no longer have the holder's routine commands sign a place in which it changed or cut signed
  rows, removed or replaced a listed checkpoint or member, or added a lock row whose approval does not hold. What it
  can still do is said: add rows no approval governs above a log's last signed rows (and change them again) before
  the holder's next `checkpoint` and `sign`; delete the place or part of it; put back an earlier signed state whole
  (a fork, caught by a witness or a later `--known`); and put in the place a disc of its own making, under another
  root, whose last roles statement names the disc's log key and whose manifest a log key of its own signed, which
  the holder's commands then sign (*diverged* with `--owner`). The false sentence "Rows under a checkpoint cannot be
  changed so without the place failing" is gone. README's limits block regenerated.
- **MEM-6 (red team M2).** A directory whose path in the place is longer than 100 bytes can hold no member (MEM-1):
  a checker MUST refuse it, citing MEM-1, MAY do so without listing it, and MUST NOT give no result for a place
  because its folders are nested deeper than it can follow. The tools' paragraph after MEM-6 says they walk a
  place in a loop and do not go into such a folder.
- **Section 14.2 (red team L1).** A place holding more files than MEM-7 allows members is refused before any of them
  is read; this repository's checker lists entries, opening none, and stops listing past the bound.
- **Section 16, "A removed owner key keeps the power to cut back" (reader L1).** Any checkpoint the disc's log key
  signed catches the copy, of any size, since the removed owner's copy names a log key of its own; the "only ... above
  the cut" is gone.
- **Section 16, "A witness not yet told" (reader L2).** Such a copy *can* read *witnessed*: only if the witness had
  cosigned two of its lock checkpoints, at rising times, at or below the cut, since the lock log grows only by
  approved rows; otherwise it reads *consistent-unwitnessed*.
- **Section 14, `--json` table, `custody` (reader L8).** Keyed by `<kind>:sha256:<hex>`, so one P-256 key named as
  `es256` and as `webauthn-es256` has an entry for each kind; a key of one kind named with two words gives the first,
  in the order log key, owners, approvers.
- **Section 5.1 table, `prev` (reader L11).** The digest of the previous row's line without its newline, as ROW-4
  says.
- **Section 15 (reader L10).** c2sp.org/tlog-witness read again on 28 November 2026 (its version 1.1.0, dated
  7 October 2026): it still gives 422 for a same-size checkpoint with another root, and still says witnesses SHOULD
  use ML-DSA-44. No status changes.
- **Status line (reader L9).** Names both SPEC_CHANGES files, and that the rc2 file holds every later candidate's
  changes, dated.

*Against the earlier reading:* no result word or exit status of a disc changes, except that a place with folders
nested 990 or more deep is *fails*, exit 1, where this checker gave no result (exit 2). What the tools do
differently: every command that signs with the log key or writes a row (`append`, `seal`, `change`, `caps`,
`reflection`, `witnesses`, `roles`, `propose`, `decide`, `checkpoint`, `sign`, `trigpoint-witness attach`, `export
--public`) refuses, exit 1 naming ROLE-7, a place that is not the one the log key last signed, where it wrote and
signed it; a place over MEM-7's bound is refused with none of its files read; `--json`'s `custody` keys carry the
key's kind.

## 2026-11-28 before round 13 (rc19)

The whole-place replacement that round 12 left open (review/n12, FIX_N12 "Not fixed"), closed as the director
decided: the first checkpoint and sign after a change of log key pin the former key. No requirement was added,
removed or renumbered: 134 before and after. ROLE-7 gains sentences.

- **ROLE-7.** When the key that signed the manifest (check (1)) is not the key the roles in force name (a change of
  log key that the new key has not yet finished by signing a manifest), a writer MUST NOT take that manifest as the
  state it has checked unless the key's holder names the log key the change replaced, from its own records and not
  from the place, and the manifest's key is that key. In that state it MUST run only the two commands that finish
  the change (the checkpoints signed again by the new key, then the manifest), each only with the former key named,
  and MUST refuse every other command that signs with the log key or writes a row, and either of the two with no
  former key or another one, naming ROLE-7, with nothing signed or written. Once the new key has signed a manifest,
  a writer given a former key MUST refuse it as an argument it cannot use, so that it is never given by habit. The
  reference tools take it as `trigpoint-disc checkpoint` and `sign` `--former-log-key`, and exit 2 when it is given
  and not needed.
- **Section 16, "What the log key signs in a place others can write".** A disc of a party's own making put in the
  place (its own root and owner key, its own log key signing its manifest, a last roles statement naming the disc's
  log key) is no longer listed as signed by the holder's commands: they refuse it. What stays open is said in three
  things: a holder who names as the former key a file that is not its own former key (or whose former key another
  party also holds, until the new key has signed a manifest); the rollback to an earlier signed state put back
  whole; and the rows above a log's last signed rows. README's limits block regenerated.

*Against the earlier reading:* no result word or exit status of a disc changes. What the tools do differently: after
a roles statement names a new log key, and until that key has signed a manifest, `checkpoint` and `sign` refuse,
exit 1 naming ROLE-7, unless given `--former-log-key` naming the key whose line the place's manifest carries, and
every other command that writes in the place (`append`, `seal`, `change`, `caps`, `reflection`, `witnesses`,
`roles`, `propose`, `decide`, `export --public`, `trigpoint-witness attach`, and `decision`, which runs the
recording command's checks) refuses, exit 1 naming ROLE-7, pointing to those two steps. `--former-log-key` given when
no change is waiting to be finished: exit 2. The README's "When the owner changes the log key" block runs the option.
