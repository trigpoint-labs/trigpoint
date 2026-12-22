# The Trigpoint disc format, version 0

SPDX-License-Identifier: CC-BY-4.0

This document is licensed under the Creative Commons Attribution 4.0 International licence (CC BY 4.0); the legal
code is in `LICENSE-docs`. The code in this repository is under Apache-2.0 (`LICENSE`).

Status: v0.1, a release candidate, 28 November 2026: the code in this repository is in release candidates of its first
release, v0.1, every one of which prints `0.1.0` (the README's "Status" says how to tell them apart), and this
document is a draft of format version 0. Not frozen: the ISO/IEC 24970 rows of MAPPING.md are still to confirm
(section 17). The `SPEC_CHANGES_*.md` files list what changed between earlier drafts of this document:
`SPEC_CHANGES_v0.1-rc1.md` for rc1, `SPEC_CHANGES_v0.1-rc2.md` for rc2 and, dated, every later candidate's before rc3,
`SPEC_CHANGES_v0.1-rc3.md` for rc3 (the reflection slot's trigger on new data), and `SPEC_CHANGES_v0.1-rc4.md` for rc4
(rollover: offloaded rows, archive discs and the lessons file) and, dated, every candidate's after it.

**Versions.** The format is version 0: its manifests say `trigpoint-disc/0`, and "v0" in this document means the
format. "v0.1" is the first release of the code in this repository, which implements version 0. Where this
document says something "is not part of v0.1", it means that release ships no such program; the format leaves room
for it.

**PREVIEW in v0.1.** Some parts are in v0.1, and a checker checks them as this document says, but v0.1 makes no
promise about their format: each may change, or be dropped, in a later version, and a disc that uses one may then
read differently. They are: rollover and archive discs (sections 9.5 and 18.3); the sealed-run profile (section
18.2); two approval kinds, `es256` (section 3.3) and post-quantum approvals, `approval_pq` by `hss-sha256-h10x2`
keys (section 3.3.1); and two programs that ship beside the checker, the witness `trigpoint-witness` (section 15) and
the leak probe `trigpoint-leakprobe` (section 20). Each is marked PREVIEW where it is defined. The rest (the agent
profile, `ed25519` and `webauthn-es256` approvals, the checkpoints and cosignatures a checker reads, refusal records,
the export) is what v0.1 offers.

## 1. What a disc is

A disc is an AI agent's papers, growth and record, written down so that someone else can check them. It holds:

- **papers:** a named set of files the owner writes (for example a charter, boundaries, a map);
- **growth:** proposals written for the agent, and what the owner accepts or declines, with its history (who wrote
  a proposal, no check shows: section 16);
- **the record:** append-only logs of what reached the record, each row chained to the one before it and covered by
  signed checkpoints. A row is what its writer wrote; the record need not hold everything the agent did.

Fingerprints of the harness (the program that runs the agent), the brain (the model) and the papers, as the writer
supplies them, are written into the record as `seal` rows.

Every disc has three **standard parts**, and a disc without all three is not a Trigpoint disc:

- **witness:** the logs, their checkpoints, and any cosignatures by witnesses;
- **lock:** the caps, and a ledger that begins with the disc's roles statement (section 9.4) and in which every
  change to the papers, the caps, the reflection slot, the witnesses the disc names, the sealed_run block (in the
  sealed-run profile) or the roles is approved by a key the roles name (section 11);
- **reflection:** the reflection slot: what new data starts a reflection pass, the least and the most time between
  passes, a pass's budget, and where its proposals land.

Version 0 describes the format only. v0.1 ships a daemon beside it as a preview, outside this format (the release's
`daemon/`, with the door, `door/`), which keeps a running agent to its caps and approvals; no reflection runner is
part of v0.1. A disc can show what the keys its roles statements register approved, and what reached its record. It
cannot show that a running agent kept to its caps.

**Key roles.** A disc splits its keys by what they may do (section 9.4). The **log key** (the daemon's sealing key)
signs checkpoints and the manifest, and never approves anything: a key that is or ever was an owner or an approver
of the disc is never named its log key, and a key that is or ever was its log key is never named an owner or an
approver (ROLE-4). The **owners** (an offline root key, say) approve
the roles statements: which key is the log key, who the owners are, and who the **approvers** are. The approvers
(keys on the owner's own devices: an es256 key such as a Mac's Secure Enclave holds, a passkey, an Ed25519 key
file) approve every other decision: each change to the papers, the caps, the reflection slot, the witnesses named
or, in the sealed-run profile, the sealed_run block, and each growth decision. An approval is in one of three kinds,
`ed25519`, `es256` or `webauthn-es256` (section 3.3), and approves one decision object (section 11), which names
the place of its row (APR-12). So the owner's key need not be on the machine the agent runs on, and a checker
refuses any new value of what the owner decides that no registered key approved. The log key alone can still do
things to the owner's decisions, the first of them to cut the logs back to an earlier point; section 16, "Rolling
back the owner's decisions, or a decision never recorded" and "Key changes beyond what the roles rows say", says what is known of them, and does
not claim that what it names is all there is.

**Names that sound like enforcement.** *Lock*, *caps*, *seal*, *append-only* and, in section 20, *wall* and
*walled* name what is recorded or checked, not anything enforced. The lock is a record of what the owner allowed; a
seal fixes digests its writer supplied; *append-only* means that a checker refuses a log whose rows do not chain or
do not match its checkpoints, not that anything stopped a rewrite; a wall is what the leak probe looks for, and
*walled* speaks only of the routes it tried. *Sealed*, in *sealed run* and *sealed plan* (section 18.2), means
committed by digest before use: a passing sealed-run disc does not show when the plan was committed or published,
because the only check on timing (SRUN-5) compares two times the operator wrote. Nothing in v0.1 stops an agent from
doing anything.

### 1.1 Words

- **owner:** whoever holds an owner key: a key a roles statement names among its `owners` (section 9.4). An owner
  key approves the next roles statement. The **root** is the key that approved the disc's first roles statement, one
  of its own owners: the disc's root of authority. A disc names its keys; it cannot show who holds them (section 16).
- **approver:** a key a roles statement names among its `approvers`. An approver approves decisions: changes in
  the lock log and growth decisions (section 11). A key may be both an owner and an approver.
- **the owner's decisions** (section 11, "Owner decisions"): the decisions a disc records, each approved by a key
  that the roles judging its row authorise for it (section 9.4: for a lock row, the roles in force before it, or
  the statement's own owners for the first roles row, ROLE-5; for a growth decision, the roles as of its
  `lock_row`): an approver (a key the owners registered) or, for a roles statement, an owner.
  They are the owner's in that sense only: an approver need not be an owner, and who holds any key, no check shows.
- **daemon:** the program that, on the machine a running agent uses, holds the log key, writes the disc's rows and
  signs its checkpoints and manifest, and enforces the lock. v0.1 ships one as a preview, outside this format (the
  release's `daemon/`, with the door, `door/`). Without it, whatever holds the log key (the `trigpoint-disc`
  commands, run by hand) writes and signs the disc, and nothing enforces the lock. "The daemon's word" means what
  the holder of the log key wrote.
- **log key:** the Ed25519 key that signs checkpoints and the manifest (the daemon's sealing key, held on the machine
  the agent runs on). The roles statement in force names it. It is never an owner or an approver, and the roles
  history keeps the two apart for good: a key that is or ever was an owner or an approver in any roles statement of
  the disc is never named the log key by a later one, and a key that is or ever was the log key is never named an
  owner or an approver (ROLE-4). So it cannot approve, in the disc or in a copy cut back to an earlier roles
  statement.
- **decision** and **approval:** a decision object (section 11) says exactly what one row of the disc does; an
  approval is a signature or WebAuthn assertion over its hash H, by an owner or approver key (section 3.3).
- **statement:** the word has four uses, each named in full where two could meet. A **row's statement** is a
  decided row's data without `decision` and `approval` (section 11). A **roles statement** is a `roles` row of the
  lock log, naming the log key, the owners and the approvers (section 9.4). A **sealed-run statement** is a signed
  note `sealed-run/<file>.note` on a member of the run (SRUN-3). A **checkpoint statement** is a sealed-run member
  `sealed-run/checkpoints/<n>.json` pointing at an event of the record (SRUN-9); it is a document, and has a
  sealed-run statement of its own.
- **result** and **verdict:** a checker's **result** is the one word it gives for a disc and its pins: *witnessed*,
  *consistent-unwitnessed*, *unanchored*, *diverged* or *fails* (VER-3). A **verdict** is a result that is a finding
  about the disc: every result except a *fails* that is no conformance result (VER-1). A verdict need not say who is
  right: *diverged* is one, and says only that the disc and a pin disagree. The leak probe (section 20) ends a run
  with a result of its own: *walled*, *open* and *closed-uncontrolled* are its verdicts, and *could not run* is none.
- **place:** a directory holding an unpacked disc: `manifest.json`, `manifest.sig` and the members (section 7).
- **export:** one file holding a whole disc (section 13).
- **checker:** a program that checks a disc against this document. `trigpoint-verify` is one, written to be a
  conforming checker (section 1.2) for all three profiles; its tests name every requirement, which is not a showing that
  it conforms (naming is not testing, section 1.2).
- **caps:** the limits the owner sets for the agent, as one JSON object in `lock/caps.json` (section 9.2). Their
  names and what they mean are the owner's, outside this format: a checker checks only that the caps follow from
  changes an approver approved (LOCK-3), and nothing in v0.1 enforces them.
- **do-not-name list:** a list of names (of people, say) that the owner keeps out of a disc. This format holds no
  such list and gives none a form. Every disc declares in `left_out` that it leaves them out (PUB-1), and MEM-5
  refuses a paper name or proposal id that holds a do-not-name mark (`do`, `not` and `name` joined by `_` or `-` in
  any mix, any case); the declaration is the writer's, not a finding.
- **witness:** a party that holds checkpoints (never rows) and cosigns them, as in c2sp.org/tlog-witness. Section 15
  gives this format's rules for a witness: the behaviour that specification requires, and rules of this format's
  own. What a cosignature does not show, and why a witness means something to a checker's user only when someone
  other than the disc's owner runs it, is in section 16. The word also names a standard part: the **`witness`
  part** (sections 1 and 9.1) is the disc's logs and their checkpoints, with any cosignatures they carry, as the
  manifest's `parts.witness` block lists them. Every disc has that part whether or not any witness has cosigned
  anything, so "all three standard
  parts are present" (PART-1) says nothing about a witness's signature. Elsewhere in this document, "a witness"
  means the party, and "the `witness` part" the block.
- **reflection pass:** one run of a reflection runner: a program that reads what the agent did and writes
  proposals for it into the growth log, each a `propose` row marked `"via": "reflection"` (REFL-2), when the
  reflection slot makes one due (enough new data since the last pass, within the slot's least and most gaps:
  REFL-3) and within its budget (section 9.3). A **reflection runner** is such a program. No reflection runner is in
  v0.1, so no reflection pass runs; what a checker can and cannot tell about which rows one wrote is in section 16.
- **offload**, **cut** and **archive disc:** a disc keeps at most 100,000 members (MEM-7), so a daemon moves the
  oldest rows of the logs it keeps beside `record`, `lock` and `growth` out of the disc it runs on (the **live
  disc**) into an **archive disc** (an **archive**): a disc of the `archive` profile, checkable alone, that holds
  those rows and copies of the live disc's `record`, `lock` and `growth` logs as they stood. The live disc names each
  archive in an **offloaded row** of its `record` log, by the digest of the archive's manifest, with the range of rows
  it took from each log and that log's **final checkpoint** and **frontier** at the **cut**, the size it was cut at
  (section 9.5). The papers, the caps and the `record`, `lock` and `growth` logs never move.
- **lessons file:** the paper named `lessons.md`, which a daemon's **record walk** (its read of every row it is about
  to offload, before the offload) proposes as a whole, for the owner to approve like any paper (section 10.2).
- **gate:** the one program an agent is meant to reach models through (for example a proxy that holds the API keys).
  This format defines no gate; v0.1 ships one as a preview, outside this format (the door, the release's `door/`). The
  leak probe (section 20) asks whether the agent's OS user can reach a model API around it, and a **wall** is whatever
  stops that user from doing so.

### 1.2 Conventions

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as in BCP 14 (RFC 2119, RFC 8174) when, and
only when, they appear in capitals. Each requirement stated with MUST or MUST NOT has an identifier in square
brackets, such as `[ROW-1]`; a SHOULD or a MAY outside such a requirement has none. The test suite of this repository
names each identifier in at least one test. Naming is not testing: a test that names an identifier need not exercise
every case of it.

Each requirement binds the party it names: a checker, a writer, an importer, a witness, a leak probe or a
reflection runner.
A requirement on what a disc holds binds whoever writes the disc, and a checker checks it. A **conforming checker**
meets every requirement that binds a checker; it need not be an importer, a witness or a probe as well (IMP-1 to
IMP-3 bind an importer, EXP-3 a writer that exports, APR-16 a writer that records decisions and a tool that signs
a decision file, ARC-2, LESS-2 and the writer's sentences of OFF-4 and LESS-1 a writer, the writer's sentences of REFL-2, ROLE-3 (its random genesis nonce), ROLE-4 (refusing a roles
statement that breaks it), ROLE-7 (what the log key signs) and CHG-1 (no value a check refuses) a writer,
WTN-1 to WTN-10 a witness, section 20 a probe, REFL-3 a reflection runner, and WTN-8 binds
a witness that writes a refusal record and says how a checker reads one). Two conforming checkers, given the same
disc and the same pins, give the same result word and the same exit status (VER-3, VER-8), unless either gives *no
conformance result* (a *fails* that rests only on a fault of the checker, VER-1), which is not a verdict about the
disc. Version 0 defines three profiles, `agent`, `sealed-run` and `archive` (an agent disc's offloaded rows, section
18.3), and every conforming checker implements all three. Any
other value of `profile` is undefined in version 0: such a disc breaks MAN-2, so its *fails* is a verdict, never no
conformance result. The reasons checkers give are informative (section 14, "Conformance").

Some requirements bind conduct that no check of a disc can see. Among them are REFL-2 (a writer marks the
`propose` rows a reflection pass made), LESS-2 (and those the record walk made), OFF-4's rule that an offload's cut is
cosigned by every witness the disc names when it is written and its archive checked first, ARC-2 (a writer refuses
to write in an archive), REFL-3 (a reflection runner starts a pass only when one is due), ROLE-3's
random genesis nonce (a checker sees only its form), the
`lock_row` a growth decision names being the lock log's last row when it was made and the `growth_row` a roles
statement names being the growth log's last row when it was approved (ROLE-6, ROLE-8: a checker sees only that
the row named exists and that the two logs' order holds), APR-13's writer recording no decision after it expired
(the writer gives the row's `time`), APR-16 (a writer makes no approval with a key it holds for another role, and
records each as it was given; a signing tool shows what it approves), ROLE-7's rule that a writer signs with the
log key only text it computed itself, and the
requirements on a witness's own conduct in section 15: that it takes
no second log key (WTN-1), stores what it cosigns and never loses or rolls back its state (WTN-2, WTN-9), makes its
checks in WTN-4's order and cosigns only after they pass (WTN-4, WTN-5), signs nothing else with its key (WTN-6),
writes the refusal records WTN-7 asks for, and gives the timestamps WTN-10 asks for. Only what a witness signs
reaches a checker: its cosignatures and their timestamps, and the form and signatures of a refusal record (WTN-8).
A test of this repository's own writer or witness names each, but nothing outside that program can show that a
writer or witness kept them: they are assumed, not shown (section 16, "Which rows a reflection pass wrote, or who wrote a proposal" and
"That a witness kept its word").

- Bytes are octets. Text is UTF-8.
- A **digest** is the string `sha256:` followed by the 64 lowercase hexadecimal digits of a SHA-256 hash.
- A **time** is a UTC date and time written as exactly 24 characters, `YYYY-MM-DDTHH:MM:SS.mmmZ`, for example
  `2026-11-25T03:00:00.000Z`, whose digits are the ASCII digits `0` to `9` only (a digit of another script, such as a
  full-width one, makes it not a time). It names a real date of the proleptic Gregorian calendar (every fourth year a
  leap year, except centuries not divisible by 400; no 31 November, no second 60), in the years 1970 to 9999. Times
  compare as text, which is the same as comparing them in time. (MAN-3 also bounds a disc's latest time, so that an
  export can carry it.)
- **base64** is the standard alphabet with padding (RFC 4648 section 4), in its canonical encoding: re-encoding the
  decoded bytes gives the same text. This holds everywhere the format uses base64, including signature lines written
  by signers this document does not know, as c2sp.org/signed-note requires of decoders (Go's note package is more
  lenient). A text that is not canonical is not base64 in this format, and the requirement that reads it refuses it.
- A **disc id** matches `^[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?$`.
- A **log name** matches `^[a-z][a-z0-9-]{0,31}$`.
- A **paper name** matches `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`.
- A **proposal id** matches `^[a-z0-9][a-z0-9._-]{0,63}$`.
- A **row type** matches `^[a-z][a-z0-9_.-]{0,63}$`.
- An **integer**, in every JSON this format reads, is a number token written with no fraction and no exponent: an
  optional `-` and digits (`3`, `-0`, `9007199254740993`). It is told by the token, never by its value: `3.0`,
  `3e0` and `1e20` are number tokens that are not integers, whatever they equal. `-0` is the integer 0 (JCS-3
  refuses it where JCS is asked for, since its JCS form is `0`). A checker never converts a number token to a
  floating-point number: JCS-3 and SRUN-13 refuse every number token that is not an integer, and APR-8 keeps such a
  token in a clientDataJSON as text it does not read.
- A **value** a requirement gives for a field (a string such as `growth`, a number such as `1`, or null) is matched
  as a JSON value of that type: an integer is never `true` or `false`, and the string `"1"` is never the number. An
  **object** a requirement describes is matched field by field, as the requirement names its fields, never as a
  whole: a member it does not name is refused only where a table of section 2's FIELD-1 holds the object, and is
  otherwise kept and not read (the sealed-run documents, section 18.2.1, and SRUN-10's `decision` among them).

## 2. Canonical JSON

Every JSON object this document signs or hashes is written in the JSON Canonicalization Scheme, JCS (RFC 8785).

- **[FIELD-1]** Where this document gives a table of an object's fields, the object MUST hold no field the table
  does not list, and a checker MUST refuse any other field (naming the requirement that holds the table). This
  covers: the manifest (MAN-1); `keys` (KEY-1); `growth` (MAN-1); `parts` (exactly
  `witness`, `lock` and `reflection`; any other name in it is refused under MAN-1) and each part (sections 9.1 to
  9.3, under PWIT-1, LOCK-1 and REFL-1); each `witness.logs.<L>` (PWIT-1); each
  `members` entry (MAN-5); every row (ROW-1); the data of `roles` (ROLE-1), each key entry of a roles statement
  (ROLE-2), the data of `change` (CHG-1), `propose`, `accept`, `decline` (GROW-1), each decision object (APR-10)
  and each approval (APR-15) and the data of `seal` rows in an agent disc's `record` log, and a seal's `harness`
  and `brain` (SEAL-1); the data of `offloaded` rows in an agent disc's or an archive's `record` log, and each entry
  of their `logs` (OFF-4); an archive's `archive` block, and each entry of its `logs` (ARC-1); the
  `sealed_run` block
  (SRUN-1); the data of a sealed-run disc's `record` rows, which holds exactly `event` (SRUN-8); and refusal records
  (WTN-8). Every `value` of a `change` row is held, as its row records it and whether or not a later change replaces it, to
  the rules of the manifest field it sets that read the value alone: for `reflection`, REFL-1, with exactly the
  fields of section 9.3's table (another, `schedule` among them, is refused under REFL-1, but for a replaced value
  in the earlier form REFL-1 allows) and, in the sealed-run profile, SRUN-12's budget of zeros and `max_gap_s` of
  0; for `witnesses`, PWIT-2, its bound of 256 included (a longer list is refused without reading its keys); for
  `sealed-run`, SRUN-1, except its rule that the operator's key equal `keys.log`, which compares the block with the
  manifest and so binds only the block in force (LOCK-3). A checker cites that field's requirement for each such
  failure. (CHG-1 says the same.) It does not
  cover: objects whose names are free and only constrained by a pattern (`papers`, `growth.proposals`,
  `lock/caps.json`, `reflection.trigger`, `reflection.budget`, `sealed_run.signers`); `sealed_run.source`, whose
  content is free; a
  WebAuthn assertion's clientDataJSON, kept as bytes (APR-8); the data
  of rows of any other type, whose members depend on the type (a `seal` row in any other log is one: SEAL-1 does not
  apply to it, section 12); the members kept byte for byte, which are papers,
  proposal texts and every `sealed-run/` member (including the documents of section 18.2.1 and the events inside
  `record` rows, whose tables list only the fields the checks read); and a witness's own state (section 15.1).

- **[JCS-1]** A checker MUST canonicalize as RFC 8785 does: names sorted by their UTF-16 code units, no whitespace,
  strings escaped as RFC 8785 section 3.2.2.2 gives, numbers written as RFC 8785 section 3.2.2.3 gives.
- **[JCS-2]** JSON that holds a duplicate name, a NaN or an Infinity, a lone surrogate, or bytes that are not UTF-8
  has no canonical form, and a checker MUST refuse it wherever this document asks for JCS. This format also refuses
  two things beyond RFC 8785: the character U+FEFF (the byte order mark) anywhere in such JSON, at the start or
  inside a string or a name, whether written as itself or as the escape `\ufeff` (in any case); and arrays and
  objects nested deeper than 64 levels (section 14.2).
- **[JCS-3]** In a row, the manifest, `lock/caps.json` and a refusal record (section 15.4), every JSON number MUST
  be an integer from -(2^53 - 1) to 2^53 - 1 written without a fraction or an exponent, and a checker MUST refuse
  any other number there. `-0` is refused (its JCS form is `0`). This does not apply to members kept byte for byte
  (papers, proposal texts, `sealed-run/` members): their bytes are opaque to these rules, and the sealed-run checks
  read the numbers of the run's documents as SRUN-13 gives (integers only, as here, but not held to JCS).

"The JCS bytes of X" below means RFC 8785 applied to X, giving UTF-8 bytes with no trailing newline. "X is in JCS"
means that the bytes of X equal the JCS bytes of the value they parse to.

## 3. Signatures

Every signed note (checkpoints, cosignatures, `manifest.sig`, sealed-run statements) and every refusal record is
signed with Ed25519 (RFC 8032 section 5.1), pure, with no context or prehash. Approvals of decisions (section 3.3)
are in one of three kinds, of which `ed25519` is one.

- **[SIG-1]** A checker MUST check an Ed25519 signature R || S by a public key A on a message M with the
  cofactorless equation, which RFC 8032 section 5.1.7 allows: after SIG-2's refusals, compute k = SHA-512(R || A ||
  M) read as a little-endian integer, the point [S]B - [k]A, and its 32-byte encoding (RFC 8032 section 5.1.2), and
  accept the signature if and only if those 32 bytes equal R. A checker that uses the cofactored equation ([8][S]B =
  [8]R + [8][k]A) does not conform: it accepts signatures this check refuses. A checker MUST give the results of
  RFC 8032 section 7.1's test vectors, and of `tests/vectors/ed25519-torsion-r.json` (section 19): a key of order L
  and a signature whose R is [r]B + T, with T of order 8, which this check refuses and the cofactored equation
  accepts.
- **[SIG-2]** A checker MUST refuse a signature whose S is not below the group order L, a public key or R whose
  encoding is not canonical (a y coordinate not below p, or x = 0 with the sign bit set), and any key or signature
  of the wrong length. It MUST also refuse a public key whose point is not of order L: the identity point, and
  every point A for which [L]A is not the identity. That refuses the eight small-order points and every mixed-order
  point. Every Ed25519 key this format reads is
  held to this: `keys.log`, every `ed25519` key entry of a roles statement (ROLE-2), run signers (SRUN-1), and the
  keys a checker's user gives (section 14).

An honest signature (RFC 8032 section 5.1.6, whose R is [r]B) by a key of order L passes the cofactorless and
the cofactored equation alike. The two disagree in two cases: a key of small or mixed order, which SIG-2 refuses;
and, for a key of order L, a signature whose R has a part of small order (R = [r]B + T, T of order 2, 4 or 8, made by
the key's holder on purpose), which the cofactored equation accepts and SIG-1 refuses. Such an R has a canonical
encoding, so SIG-2 does not refuse it; SIG-1's single equation is what makes two checkers agree on it. No honest
key generation makes a key of small or mixed order, and no honest signer makes such an R. Go's `crypto/ed25519`,
which `golang.org/x/mod/sumdb/note` uses, checks the same cofactorless equation (`tools/interop_go.py` runs the
vector through it), but accepts keys of small or mixed order, so SIG-2 is stricter than Go, as the refusal of
non-canonical keys already was; it refuses nothing an honest signer writes.

### 3.1 Signed notes, key names and key IDs

Signatures on checkpoints and on the manifest use C2SP signed notes (c2sp.org/signed-note).

- **[NOTE-1]** A note MUST be valid UTF-8, MUST hold no ASCII control character (U+0000 to U+001F) other than
  newline (U+000A), and its text MUST end with a newline. (DEL, U+007F, and the C1 controls U+0080 to U+009F are
  allowed, as c2sp.org/signed-note and Go's note package allow them.) The signature block is everything after the
  last blank line (the last occurrence of two newlines); it MUST be non-empty, MUST end with a newline, and MUST hold
  1 to 100 lines. Each line MUST be: the character U+2014 (em dash), a space, a key name, a space, and the canonical
  base64 (section 1.2) of the 4-byte key ID followed by the signature, at least 5 bytes in all (Go's minimum). A key
  name MUST be non-empty and MUST hold no `+` and no white space: the characters Go's `unicode.IsSpace` reports, which
  are exactly U+0009 to U+000D, U+0020, U+0085, U+00A0, U+1680, U+2000 to U+200A, U+2028, U+2029, U+202F, U+205F
  and U+3000 (this list is the rule, whatever a later Unicode version adds). A
  checker MUST refuse a note that breaks any of these rules, whoever's key a line names. These are rules of form
  only: none depends on which keys the checker knows, so a note is in form, or not, whatever disc and pins it is
  read with. A line whose key name and key ID together match no key the checker knows is otherwise ignored, as
  c2sp.org/signed-note requires; a line that matches one is judged as a signature (NOTE-3).
- **[NOTE-2]** A key ID MUST be the first 4 bytes of SHA-256(key name || 0x0A || signature type || 32-byte public
  key), with signature type 0x01 for an Ed25519 note signature and 0x04 for a cosignature/v1. A verifier key is
  written `<name>+<8 lowercase hex digits of the key ID>+<canonical base64(type || 32-byte public key)>`. It is
  split at its first two `+` signs only (a name holds no `+`, but the base64 may). A checker MUST refuse one whose
  key ID does not match its name, type and key, whose type is not 0x01 or 0x04, or whose key SIG-2 refuses, with one
  exception: in a disc's list of witnesses (PWIT-2) only, a verifier key of type 0x06, an ML-DSA-44 cosignature key
  as c2sp.org/tlog-checkpoint gives it, is accepted when it is well formed: `<name>+<8 lowercase hex digits of the key
  ID>+<canonical base64(0x06 || 1312-byte public key)>`, the name a key name (NOTE-1), the public key exactly 1,312
  bytes (the length FIPS 204 gives an ML-DSA-44 public key; any 1,312 bytes decode as one, so nothing else is asked
  of them), and the key ID the first 4 bytes of SHA-256(name || 0x0A || 0x06 || public key). This version checks no
  signature by such a key: a pin of one (`--witness`) is refused as a usage error, and a line under its name and key
  ID is a line of a key the checker does not know (NOTE-1).
- **[NOTE-3]** An Ed25519 note signature MUST be the 64-byte Ed25519 signature over the note's text (every byte up to
  and including the newline before the blank line). A line under the key name and key ID of a key the checker knows
  is a valid signature by that key only if it has the length that key's signature type gives (64 bytes after the
  key ID for type 0x01; 72 for type 0x04, COSIG-1) and its signature holds. A line of another length MUST be taken
  as a line that is not a valid signature by that key, never as a note out of form (NOTE-1): so a `--known` whose
  only line under the log key's name and key ID is 63 bytes long is a checkpoint not signed by `keys.log` (VER-3,
  *diverged*), and a refusal record's `held` or `offered` with such a line is in form (VER-6, VER-7) and is judged
  in the later steps, as any checkpoint that is not signed by the log key is. A `--known` checkpoint (VER-3), and a
  refusal record's `held` or `offered` (VER-6), MUST be taken as signed by `keys.log` when at least one of its lines
  under the log key's name and key ID is a valid signature by it: a line beside it, under the same name and key ID,
  that is not a valid signature does not spoil it, and two or more lines under that name and key ID are allowed
  there (WIT-5's one line per key binds a disc's checkpoint members, and WTN-3 a request to a witness, not these
  pins). A signature line is not itself signed, so anyone who passes a checkpoint on can add one; it can make no
  checkpoint signed that was not. Such a note MUST NOT be refused as out of form, and it is *not signed* only
  when no line under that name and key ID is valid. Go's `note.Open` (golang.org/x/mod/sumdb/note, read at v0.32.0)
  gives another answer when the log key is among its known verifiers: it judges only the first line under a known
  key's name and key ID, passes over the later ones, and refuses the whole note (`InvalidSignatureError`) when that
  first line is not valid, even if a later line by the same key is. An implementer MUST NOT use it unchanged to read
  these pins: a pin whose first such line is spoiled would then read as not signed, and an honest disc *diverged*,
  or give no result.

### 3.2 Checkpoints and cosignatures

- **[CKPT-1]** A checkpoint (c2sp.org/tlog-checkpoint) is the text of a signed note: the origin line (non-empty), the
  tree size in decimal with no leading zeros (`0` alone is allowed) below 2^64, and the base64 of the 32-byte root
  hash, each ending in a newline, then any extension lines (each non-empty). A checker MUST refuse a checkpoint that
  breaks this form.
- **[COSIG-1]** A cosignature (c2sp.org/tlog-cosignature, cosignature/v1) MUST be a signature line whose key ID uses
  type 0x04 and whose signature bytes are an 8-byte big-endian timestamp (seconds since 1970-01-01T00:00:00Z),
  unsigned, from 0 to 2^64 - 1, as c2sp.org/tlog-cosignature gives, followed by a 64-byte Ed25519 signature. A
  checker reads the timestamp so and orders two timestamps by that value (VER-4). No requirement here bounds it
  further: WTN-3 bounds sizes, not timestamps.
- **[COSIG-2]** The signed message of a cosignature MUST be the bytes `cosignature/v1`, a newline, `time `, the
  timestamp in decimal, a newline, and then the checkpoint text.

A Trigpoint checkpoint has no extension lines (section 6), so the cosigned message holds exactly the origin, size and
root lines.

### 3.3 Approvals

An **approval** is one key's assent to one decision object (section 11), in one of three kinds. The format records
the approval as it was made and never signs it again: a decision approved on a phone is recorded as the assertion the
phone made.

- **[APR-1]** The **decision hash** H of a decision object MUST be SHA-256 of its JCS bytes (section 2, with JCS-3's
  integers). H is 32 bytes. A checker MUST compute H itself from the decision the row holds, and judge the
  approval against that H only: an approval carries no H of its own (the approval table, APR-15), and a decision
  or approval file's `h` or `challenge`, if it has one, is never taken in its place. (The decision's `agent` binds H to one disc, APR-11. An `ed25519` approval signs the 32
  bytes of H alone. Every note and message this format signs with Ed25519 (a checkpoint's text, `manifest.sig`'s
  text, a sealed-run statement, a cosignature message, a refusal record's signed bytes) is longer than 32 bytes, so
  none of them can equal H, and an approval can never be read as one of them, nor the reverse.)
- **[APR-2]** The **fingerprint** of a key MUST be the digest (section 1.2: `sha256:` and 64 lowercase hex digits)
  of the key's bytes: for `ed25519`, the 32-byte public key; for `es256` and `webauthn-es256`, the 65-byte
  uncompressed P-256 point 0x04 || X || Y. A key its kind refuses (SIG-2 for Ed25519, APR-4 for P-256) has no
  fingerprint. Fingerprints compare as exact text. One P-256 key used as `es256` and as `webauthn-es256` has one
  fingerprint: a roles statement names each key with its kind beside its fingerprint (ROLE-2), and an approval names
  both (APR-15), so the two uses are told apart by kind. They sign different messages (SHA-256(H), and SHA-256 of
  authenticatorData || SHA-256(clientDataJSON) with authenticatorData at least 37 bytes), so neither can stand for
  the other.

The three kinds (PREVIEW in v0.1: `es256`, which has no format promise in v0.1; `ed25519` and `webauthn-es256` are
not preview):

- **[APR-3]** An `ed25519` approval of H MUST be a 64-byte Ed25519 signature over the 32 bytes of H (H itself is the
  message, pure Ed25519, no prehash), by a key SIG-2 accepts, checked as SIG-1 and SIG-2 give.
- **[APR-4]** A P-256 public key MUST be exactly 65 bytes, 0x04 || X || Y (SEC 1 section 2.3.3), with X and Y each
  below p and (X, Y) on the curve y^2 = x^3 - 3x + b. A checker MUST refuse any other encoding, the 33-byte
  compressed form (0x02 or 0x03 || X), the hybrid form (0x06 or 0x07 || X || Y) and the one-byte point at infinity
  among them. (P-256 has cofactor 1: every such point has order n, and no other key check is needed.)
- **[APR-5]** An ECDSA P-256 signature MUST be strict DER: SEQUENCE { INTEGER r, INTEGER s } with nothing after it;
  every length in the short form (one byte, below 0x80); each INTEGER non-empty, positive (the high bit of its first
  byte clear) and minimal (a leading 0x00 only when the next byte's high bit is set). A checker MUST refuse r or s
  outside [1, n-1]. Either s or n - s is accepted (no low-s rule): authenticators sign with either (11 of the 19
  assertions in this repository's vectors that their sources say real devices or a published suite made have s
  above n/2), and an approval is recorded
  as it was made, never normalised. So the holder of the log key can re-encode such an approval's signature, which
  gives its log another root at the same size (section 16, "Rolling back the owner's decisions, or a decision never recorded").
- **[APR-6]** An `es256` approval of H MUST be an ECDSA P-256 signature (APR-5) whose digest is SHA-256(H) (H is the
  signed message, 32 bytes, hashed once), by a key APR-4 accepts, checked as FIPS 186-5 section 6.4.2 gives (u1 = e/s,
  u2 = r/s mod n; R = u1 G + u2 Q; refuse R at infinity; accept only x(R) mod n = r). This is what Apple's Secure
  Enclave makes with `SecKeyCreateSignature` and `ecdsaSignatureMessageX962SHA256` given H, as Apple documents it
  (no Apple device was used here). A signer that takes H itself as the digest makes a different signature, and it
  fails.
- **[APR-7]** A checker MUST give every result of RFC 6979 appendix A.2.5's P-256/SHA-256 vectors, and every stated
  result of Wycheproof `ecdsa_secp256r1_sha256_test.json` ("valid" accepted, "invalid" refused; the file holds no
  "acceptable" case: section 19).

A `webauthn-es256` approval is a WebAuthn assertion (W3C Web Authentication, section 7.2) whose challenge is H. The
**registration** is what was kept when the credential was made, and the roles statement holds it (ROLE-2): the
credential ID, the credential's public key (a P-256 key, APR-4; from its COSE_Key {1: 2, 3: -7, -1: 1, -2: x, -3:
y} it is 0x04 || x || y), the RP ID and the origin. The **assertion** is kept whole, as the browser and
authenticator made it (APR-15): authenticatorData, clientDataJSON (the bytes the browser produced, never written
again), the signature (DER) and the credential ID, with the fingerprint of the registered key.

- **[APR-8]** A `webauthn-es256` approval of H MUST pass these checks, in this order, and a checker MUST refuse it at
  the first that fails:
  1. the assertion's credential ID equals the registration's, byte for byte;
  2. the registered key is a P-256 key APR-4 accepts;
  3. the fingerprint the approval names is the registered key's (APR-15);
  4. clientDataJSON parses as a JSON object under JCS-2's refusals (UTF-8, no duplicate names, no U+FEFF, no lone
     surrogate, the depth bound of section 14.2). An integer (section 1.2: a number token with no fraction and no
     exponent) beyond -(2^53 - 1) to 2^53 - 1 is refused before it is read, here as `9007199254740992`,
     `-9007199254740992` or a longer run of digits. A number token with a fraction or an exponent (`1e400`, `1e20`,
     `9007199254740993.0`) is kept as its text and never read as a number, so it is refused only where a check
     below reads its member (as `crossOrigin`, which is then not `false`), and nowhere else. `-0` is the integer 0.
     clientDataJSON is a browser's text, which this format does not write, so it holds no other rule on numbers;
  5. its `type` is the string `webauthn.get`;
  6. its `challenge` is the string base64url(H) (RFC 4648 section 5) without padding, exactly;
  7. its `origin` equals the registered origin, as exact text;
  8. `crossOrigin` is absent, or the JSON value `false`;
  9. authenticatorData is at least 37 bytes;
  10. its first 32 bytes (rpIdHash) equal SHA-256 of the registered RP ID's UTF-8 bytes;
  11. flag UP (bit 0 of byte 32) is set;
  12. flag UV (bit 2 of byte 32) is set;
  13. if authenticatorData is longer than 37 bytes, flag AT (bit 6) or ED (bit 7) is set (the bytes after 37 are not
      parsed; the signature covers them);
  14. the signature is strict DER and r, s are in [1, n-1] (APR-5);
  15. the signature is an ECDSA P-256 / SHA-256 signature of authenticatorData || SHA-256(clientDataJSON) under the
      registered key.

  Other clientDataJSON members (`topOrigin`, `tokenBinding`, later ones) are not judged. The signature counter
  (bytes 33 to 36 of authenticatorData) is read, not judged: the disc keeps no counter between approvals.
- **[APR-9]** A checker MUST refuse a `webauthn-es256` approval whose UP or UV flag is clear, even though WebAuthn
  lets a relying party accept UV clear. The flags are bytes of authenticatorData, which the signer writes, and no
  attestation is checked, so this rule asks the assertion to claim user presence and user verification; it does
  not show that a person was present, or that an authenticator made the assertion (section 16, "What an approval
  shows").

The checks of one approval run in a fixed order and stop at the first that fails, so one fault gives one reason;
none is ever combined with another in a way that lets a failed check read as passed. This repository's checker
names the failed check by a short code (`approval.REASONS`) in its message. A kind that a later version adds is not
one of these three: in version 0 an approval of any other kind fails APR-15, a verdict. The post-quantum kind of
section 3.3.1 is not one of them either: it is only ever the kind of an `approval_pq`, beside a classical approval,
and an `approval` of that kind fails APR-15.

#### 3.3.1 Post-quantum approvals

PREVIEW in v0.1: `approval_pq`, `approval_pq_new`, `pq` in a roles statement and the `hss-sha256-h10x2` kind have no
format promise in v0.1 (the status note at the top).

The three kinds above rest on elliptic curves, which a large enough quantum computer would break. An owner who wants
decisions that outlast that sets `pq` in a roles statement (section 9.4): from that statement on, every decision of
the items it names carries, beside its classical `approval`, an **`approval_pq`**: a hash-based signature of the same
decision hash H, by a key whose security rests on SHA-256 alone. It is never alone: a row with an `approval_pq` is
approved only when its classical approval holds as well, so a disc is no weaker than before against anyone, and a
forger needs to break both.

The kind is `hss-sha256-h10x2`: HSS (RFC 8554 section 6) with L = 2 levels, each LMS_SHA256_M32_H10 (LMS type 6,
1,024 leaves) with LMOTS_SHA256_N32_W4 (LM-OTS type 3), so 2^20 one-time signatures per key. Its public key is the
HSS public key, 60 bytes: u32(L) || u32(LMS type) || u32(LM-OTS type) || I (16 bytes) || T[1] (32 bytes). Its
signature is the HSS signature, 5,076 bytes: Nspk = 1, the top level's LMS signature, the bottom level's LMS public
key (56 bytes), the bottom level's LMS signature. The signature's **index** is q1 * 1024 + q2, from the leaf number
q of the top level's and of the bottom level's LMS signature (0 to 2^20 - 1). The signature's **top part** is its
bytes 4 to 2,568: the top level's LMS signature and the bottom level's public key, which that signature signs. A pq
key's holder keeps state, because every one-time key in it signs once: the bottom level's at each index, and the top
level's at each top leaf q1, which signs one message, the public key of the bottom tree under it. So all the
signatures one pq key makes under a top leaf carry the same top part, byte for byte, and no index is used twice. A
signer that signs twice with one one-time key gives away enough for others to forge.

A pq key entry, and an approval_pq:

| field | type | meaning |
|---|---|---|
| `kind` | string | `hss-sha256-h10x2` |
| `public` | string | a key entry's: the canonical base64 of the 60-byte HSS public key |
| `fingerprint` | digest | a key entry's: the digest of those 60 bytes (APR-2's rule) |
| `custody` | string | a key entry's, optional: how the key is held, one of the custody words (KEY-2) |
| `key` | digest | an approval_pq's: the fingerprint of the pq key that signed |
| `sig` | string | an approval_pq's: the canonical base64 of the 5,076-byte HSS signature over the 32 bytes of H |

An `approval_pq_new` has the fields of an approval_pq; its `key` is the fingerprint of the new pq key its roles
statement names (PQ-7).

A roles statement's `pq`:

| field | type | meaning |
|---|---|---|
| `key` | object | the pq key: a pq key entry |
| `required_for` | array | optional: the decision items that need an approval_pq, 1 to 4 distinct words among `change` (a `change` row), `roles` (a roles row), `accept` and `decline` (growth rows), holding `roles`; absent means `["change", "roles"]` |

`approval_pq` is an optional data field of every row that carries a decision (a roles row, a `change` row, an
`accept` and a `decline`), beside the fields ROLE-1, CHG-1 and GROW-1 name, and so is `approval_pq_new`, which only a
roles row may hold (PQ-7); neither is part of the row's statement (section 11): the decision that the classical
approval and the approval_pqs all sign says what the row does without them.

- **[PQ-1]** A pq key entry MUST hold exactly the fields of the first table for a key entry (`kind`, `public`,
  `fingerprint`, and optionally `custody`), of their types, with `kind` `hss-sha256-h10x2`, `public` canonical base64
  of exactly 60 bytes whose L is 2, whose LMS type is 6 and whose LM-OTS type is 3, and `fingerprint` the digest of
  those 60 bytes. A checker MUST refuse any other length, L, LMS type or LM-OTS type: this version reads the one
  parameter set.
- **[PQ-2]** An `approval_pq` MUST hold exactly the fields `kind`, `key` and `sig`, of their types, `kind`
  `hss-sha256-h10x2` and `sig` canonical base64 of exactly 5,076 bytes, whose Nspk is 1 and every LMS and LM-OTS type
  in it (both levels' signatures, and the bottom level's public key) is 6 and 3; and it MUST be a valid HSS signature
  over the 32 bytes of H (the message is H, as for `ed25519`, APR-3) under the pq key, as RFC 8554 section 6.3 (HSS),
  section 5.4.2 (LMS, Algorithm 6a, with q below 2^10 and the signature exactly its length) and section 4.6 (LM-OTS,
  Algorithm 4b) give. A checker MUST give the results of RFC 8554 Appendix F's two test cases (`tests/vectors/
  rfc8554-appendix-f.json`, which use other parameter sets: a checker's general HSS verification accepts both, and
  PQ-1 and this rule refuse both as `approval_pq`s).
- **[PQ-3]** A roles statement MAY hold `pq`, part of its statement, so approved by an owner as the rest is (ROLE-5).
  It MUST hold exactly the fields of the second table, of their types: `key` a pq key entry (PQ-1), and
  `required_for`, when present, 1 to 4 distinct words among `change`, `roles`, `accept` and `decline`, one of them
  `roles`. Once a roles statement holds `pq`, every later roles statement of the disc MUST hold it: a disc, once
  PQ-locked, stays so. A pq key that a roles statement replaced (a later statement names another pq key) MUST NOT be
  named as the pq key again by any later statement.
- **[PQ-4]** A row whose decision is of an item that the `required_for` of the roles judging it holds (the roles of
  ROLE-5 and ROLE-6: for a roles row, the roles in force before it, or its own for the first roles row; for a
  `change` row, the roles in force at it; for an `accept` or `decline`, the roles as of its `lock_row`) MUST carry an
  `approval_pq`. An `approval_pq` MUST be by the pq key of the roles judging its row (`key` its fingerprint), and a row
  whose roles hold no `pq` MUST NOT carry one. A row that carries an `approval_pq` MUST carry a classical `approval`
  that holds (APR-15 and the rules it names, ROLE-5, ROLE-6, ROLE-9): an approval_pq alone approves nothing.
- **[PQ-5]** For each pq key, among its signatures on the disc that hold (approval_pqs and approval_pq_news, PQ-2,
  PQ-7): an index MUST NOT be used twice, in either log or across the two; every signature whose top leaf is q1 MUST
  carry the same top part, byte for byte (the top level's one-time key at q1 signs once); and each signature's index
  MUST be above the index of every signature of the key on a row known to come before its row. A row is known to come
  before row r when it is an earlier row of r's log, or a row of the other log at or before the row r's decision
  binds (a growth decision's `lock_row`, a roles statement's `growth_row`, ROLE-6, ROLE-8), or a row known to come
  before one of those, and so on. (Two rows that nothing orders, such as a growth decision and a `change` recorded
  after the lock row it names, are not compared; their indices are still never equal.) A checker MUST cite PQ-5 for a
  repeated index, a top leaf whose top part differs, and a falling index, and no other rule for them.
- **[PQ-6]** The indices of the top level's last leaf, 1,047,552 (1023 * 1024) to 2^20 - 1, MUST sign only a roles
  decision whose statement names, as its pq key, another key than the pq key of the roles judging it: the last 1,024
  one-time keys are kept for replacing the key, so that a pq key that has run out still has one left to sign its own
  successor. An approval_pq_new (PQ-7) replaces no key, so it never uses them.
- **[PQ-7]** A roles statement whose `pq` names another pq key than the roles judging it (ROLE-5: a first pq key
  after statements without one, or a replacement; the disc's first roles statement, which its own roles judge, is
  not one) MUST carry `approval_pq_new`: an approval of the same H by the key it names, holding the fields of an
  approval_pq and holding as PQ-2 asks, its `key` that key's fingerprint. It shows that someone can sign with the key
  before the disc is locked to it. A row that is not such a statement MUST NOT carry an `approval_pq_new`. Its index counts for that key under
  PQ-5 and PQ-6, and it is judged only beside a classical approval and, where PQ-4 asks, an approval_pq by the key
  being replaced.

A checker judges PQ-5 and PQ-6 only on approval_pqs and approval_pq_news that hold. **The fallback.** A checker that has no HSS
verifier, or one that cannot be made sure, cannot finish PQ-2's check, so VER-1 already decides what it does: it never
takes a row's `approval_pq` or `approval_pq_new` as holding, and reports, for each, "approval kind not checked by
this version" on a line
of the class `checker-error`, which cites no identifier; the result is *fails* and no conformance result, never a
pass. (`trigpoint_disc/hss.py` is this
repository's verifier, standard library only; with its `AVAILABLE` set false, the checker takes this path.) A disc
with no `pq` and no `approval_pq` is judged exactly as before this section was added, and its report is the same, byte
for byte.

## 4. The tree

Each log is one Merkle tree, as in RFC 9162 section 2.1 (the same tree as RFC 6962), with SHA-256.

- **[TREE-1]** The hash of the empty tree MUST be SHA-256 of no bytes. The hash of a one-leaf tree MUST be
  SHA-256(0x00 || leaf).
- **[TREE-2]** For n > 1 leaves, with k the largest power of two below n, the tree hash MUST be
  SHA-256(0x01 || hash of the first k leaves || hash of the other n - k leaves).
- **[TREE-3]** Inclusion proofs MUST be made as RFC 9162 section 2.1.3.1 gives and checked as section 2.1.3.2 gives.
- **[TREE-4]** Consistency proofs MUST be made as RFC 9162 section 2.1.4.1 gives and checked as section 2.1.4.2
  gives, with two cases that section leaves out. From size 0 to any size n, a checker MUST accept only the empty
  proof, and only if the first root is the empty tree's hash (TREE-1). Between equal sizes, it MUST accept only the
  empty proof, and only if the two roots are equal.

## 5. Rows and logs

A log is a file of rows, one per line. Every log in a disc uses the same row format and the same chain.

### 5.1 The row

| field | type | meaning |
|---|---|---|
| `seq` | integer | position of the row in its log, from 0 |
| `prev` | digest | SHA-256 of the previous row's line, without its newline (ROW-4); for row 0, `sha256:` and 64 zeros |
| `time` | time | when the row was written, as the writer's clock says |
| `type` | row type | what kind of row this is |
| `data` | object | the row's content; its members depend on `type` |

- **[ROW-1]** A row MUST be a JSON object with exactly the five members `seq`, `prev`, `time`, `type` and `data`,
  of the types in the table. An integer is a JSON number (JCS-3); `true` and `false` are not integers, here or in
  any field this document gives as an integer (a size, a count, a `seq`, a time in seconds or milliseconds).
- **[ROW-2]** A row's line MUST be the JCS bytes of the row followed by one newline (0x0A). The line without its
  newline MUST NOT be longer than 1,048,576 bytes.
- **[ROW-3]** `seq` MUST be 0 in the first row of a log and one more than the previous row's `seq` in every other row.
  (The first row of a cut log's file, whose earlier rows were offloaded, has the cut as its `seq`: OFF-2.)
- **[ROW-4]** `prev` MUST be `sha256:` followed by 64 zeros in row 0, and in every other row MUST be the digest of the
  previous row's line without its newline. (The first row of a cut
  log's file: OFF-2.)
- **[ROW-5]** `time` MUST NOT be earlier than the previous row's `time` in the same log.

### 5.2 The log file

- **[LOG-1]** A log file MUST be the concatenation of its rows' lines, with nothing before, between or after them. An
  empty log is an empty file. A log file that does not end in a newline, or holds an empty line or a carriage return
  (U+000D) anywhere, breaks this rule. (JSON text holds a carriage return only as whitespace between tokens, which
  ROW-2's JCS lines have none of; inside a string it is written as the escape `\r`, which is no carriage return
  byte.)
- **[LOG-2]** A disc MUST have the three logs `record`, `lock` and `growth`. It MAY have other logs. Log `L` is the
  member `logs/L.jsonl`, and a disc has log `L` if and only if it holds that member.

Rows SHOULD hold digests, counts and short labels rather than content: a log cannot be redacted without breaking its
tree, and the public export (section 13.3) keeps every row.

## 6. Leaves, trees and checkpoints of a disc's logs

- **[WIT-1]** Leaf i of a log's tree MUST be the line of row i without its newline. The tree over a log's first n rows
  is the RFC 9162 tree of those n leaves.
- **[WIT-2]** The origin of log `L` of disc `D` MUST be `trigpoint/D/L`. A checkpoint of that log MUST have exactly
  three lines (no extension lines) and MUST carry a valid Ed25519 note signature by the log key under the key name
  `trigpoint/D/L`.
- **[WIT-3]** A checkpoint of log `L` at size n MUST be the member `witness/L/n.note`, with n written as in the
  checkpoint. Its size line MUST equal n and its root MUST equal the tree hash of the log's first n rows (for a cut
  log, computed from its base's frontier and the rows its file holds: OFF-3). A member
  `witness/L/n.note` for a log `L` the disc does not have (LOG-2) MUST be refused.
- **[WIT-4]** Every log MUST have at least one checkpoint (for a cut log, the final checkpoint of its base
  counts as one, at its cut: OFF-3), a checkpoint's size MUST NOT exceed the log's row count, and
  the largest checkpoint's size MUST equal the log's row count. (So no row is left outside a signed checkpoint, and a
  log cut below a checkpoint the disc still carries fails. A log cut back whose later checkpoints were dropped too,
  and signed again, passes: section 16.)
- **[WIT-5]** Two signature lines in a checkpoint member MUST NOT share a key name and key ID. Lines by keys the
  checker does not know are kept and otherwise ignored (NOTE-1). A cosignature line on a checkpoint whose key the
  checker trusts MUST be a valid cosignature/v1 on that checkpoint.

Because every checkpoint of a log is checked against one tree, successive checkpoints are consistent with each other.
A checker SHOULD also make and check the RFC 9162 consistency proof between each pair of successive checkpoints, as
a witness that holds only the checkpoints would.

## 7. Members and the place

A disc is a set of **members**, each a path and its bytes, plus `manifest.json` and `manifest.sig`. Every entry of
an export (section 13), and every file of a place, other than `manifest.json` and `manifest.sig` is a member, including
one a checker refuses for its type (a link, say) or its path: MEM-1 to MEM-4, MAN-4 and GROW-4 apply to it as to any
other. A member refused for its type has no bytes a checker reads, so a listed one fails MEM-4.

- **[MEM-1]** A member path MUST match `^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$`, MUST NOT have a component `.` or `..`,
  and MUST NOT be longer than 100 bytes. It MUST NOT have a component named `.env`, or one that begins `.env.`, in
  any case (`.ENV`, `.env.local`, `.Env.prod`): the name of a file that holds an environment's secrets, which no disc
  carries, in any profile, a `sealed-run/` member included (a name such as `notes.env` is not such a component). A
  checker refuses such a member, and a writer, `export` and `import` write none. A member path MUST NOT be another member's path followed by `/` and more (a
  file and a folder at one path, which no place can hold); a checker MUST refuse such a pair.
- **[MEM-2]** In the `agent` and `archive` profiles, every member path MUST be one of: `papers/<paper name>`, `growth/<proposal id>`,
  `logs/<log name>.jsonl`, `witness/<log name>/<size>.note`, `lock/caps.json`. A checker MUST refuse any other member.
- **[MEM-3]** The members MUST be exactly those listed in the manifest's `members`: none missing, none extra.
- **[MEM-4]** Each member's bytes MUST have the size and digest its `members` entry gives.
- **[MEM-5]** A member MUST NOT hold a private key. A checker MUST refuse any member, and `manifest.json` and
  `manifest.sig` too, whose bytes contain any of `PRIVATE KEY-----`, `PRIVATE+KEY+` or `OPENSSH PRIVATE KEY`. It
  MUST refuse a paper name or proposal id that contains a **do-not-name mark**: `do`, `not` and `name`, in that
  order, each joined to the next by `_` or `-` in any mix (`do_not_name`, `do-not-name`, `do_not-name` and
  `do-not_name`), in any case (`Do-Not-Name`). It refuses such a name wherever the disc names it: a member path
  `papers/<paper name>` or `growth/<proposal id>`, a name in the manifest's `papers` or `growth.proposals`, a
  `change` row's target, or a growth row's `id`. No other name is scanned for the mark: a log may be named
  `do-not-name`, and a `sealed-run/` member's path may hold it. Both scans run even when the manifest cannot be read
  (VER-1): the key scan over every member, `manifest.json` and `manifest.sig`, and the do-not-name scan over the
  paper names and proposal ids in member paths (`papers/` and `growth/`), the names that need no manifest. This is
  a scan for known markers, not a proof that nothing secret is present.

A **place** is a directory holding `manifest.json`, `manifest.sig` and every member at its path, and nothing else.

- **[MEM-6]** A place MUST hold nothing but `manifest.json`, `manifest.sig` and the members, each a regular file, and
  the directories that hold them, apart from one name the writers reserve: an empty regular file named `.writer-lock`
  at the place's top, with one name, is the writers' lock, not a member (no member path is that one: MEM-2, SRUN-2). A
  checker passes over it and never reads it, and an export leaves it out; anything else of that name (a file with
  bytes in it, a link, a folder, a hard link) is judged as any other path is. A checker reading a place MUST refuse a
  symbolic link; a hard link, which is a regular file whose link count, as the file system reports it, is above 1; any
  file that is not a regular file; an
  empty directory; and any other file (such as `.DS_Store`, which also fails MEM-2 or MEM-3). It MUST refuse a link,
  and a file that is not a regular file, without reading through it or opening it, so that no check reads a file
  outside the place or waits on a FIFO. A checker that cannot
  list a folder of a place, or read a file in it, has not read the disc, and MUST give no result for it (exit 2,
  VER-8), never a result over the part it could read, which would let a stray file in that folder pass. Nor has a
  checker that reads a file of a place more than once (so as not to hold every file at once) and finds it changed
  between its readings: it MUST give no result for it either, never a result over bytes from two states of the
  place. This is
  neither a failure of the disc (the folder may hold only members) nor a `checker-error` (VER-1), which is a check
  the checker could not finish on a disc it has read: it is a disc the checker cannot open. A directory whose path
  in the place is longer than 100 bytes can hold no member (MEM-1), so it is never one the place may hold: a checker
  MUST refuse it, citing MEM-1, and MAY do so without listing it or anything below it; a checker MUST NOT give no
  result for a place because its folders are nested deeper than it can follow (VER-1).

The tools of this repository reach every file of a place one name at a time from the place's own folder, never
through a link, and refuse a FIFO, a socket or a device before they read it. Every command that writes in a place
refuses, before it reads a row or writes anything, a place holding a link, a file that is not regular or a hard link
anywhere in it (exit 1, naming MEM-6), so nothing it writes can land outside the place; the folder named as the
place is taken as the user gave it. They walk a place's folders in a loop, never by a call per level, and do not go
into a folder whose path is longer than 100 bytes (they list it, and the checker refuses it under MEM-1): so a place
nested to any depth is *fails*, exit 1, and at most about 50 folders are open at once.

A place has one writer user: the owner of its folder. Every command of these tools that writes in a place holds the
place's writer lock while it runs, an exclusive lock on the file `.writer-lock` at the place's top, so every path,
mount and process that reaches the place takes the same lock. It refuses, writing nothing (exit 2), unless it runs as
the user who owns the place folder, which its group and others cannot write, and the lock file is that user's alone
(empty, mode 0600, one name). `init` and `import` make the file with the place (empty, never written to; never in an
archive, ARC-2), and a writer makes it if it is not there and the folder holds a disc (so a command refused on a place
made some other way may leave it behind); it is no member, and the checker passes over it. The daemon's user is the
only writer of a daemon's place. Removing `.writer-lock` while a writer holds it (only the place's owner can) lets a
second writer in: leave it alone.
- **[MEM-7]** A disc MUST NOT have more than 100,000 members, and the manifest's `members` MUST NOT list more than
  100,000 entries. A checker MUST refuse a disc beyond either bound, and MAY stop there (section 14.2).

## 8. The manifest

`manifest.json` is one JSON object, signed by the log key through `manifest.sig` (section 8.2). That signature
shows only that whoever holds the log key (the daemon, section 1.1) assembled it: every field the owner decides is bound by an
approved row of the lock log, which the checker replays and compares (section 8.3).

| field | type | meaning |
|---|---|---|
| `format` | string | `trigpoint-disc/0` |
| `disc` | disc id | the disc's name |
| `profile` | string | `agent`, `sealed-run` or `archive` (section 18) |
| `public` | boolean | true for a public export (section 13.3) |
| `as_of` | time | the latest `time` of any row in any log |
| `keys` | object | `log`: the base64 of the log key's 32-byte Ed25519 public key (section 8.1) |
| `papers` | object | paper name to the digest of that paper's bytes |
| `growth` | object | `log`: the string `growth`; `proposals`: proposal id to the digest of its text |
| `parts` | object | the three standard parts: `witness`, `lock`, `reflection` (section 9) |
| `members` | array | one object per member, sorted by path: `path`, `sha256` (a digest) and `size` (bytes) |
| `left_out` | array | the kinds of thing the export leaves out, sorted (section 13.3) |
| `sealed_run` | object | only in the sealed-run profile: the sealed_run block (section 18.2) |
| `archive` | object | only in the archive profile: the archive block (section 9.5, ARC-1) |

- **[MAN-1]** `manifest.json` MUST be in JCS, with no trailing newline, and MUST hold exactly the members of the table,
  of the types given, with `sealed_run` present if and only if `profile` is `sealed-run`, `archive` present if and
  only if `profile` is `archive`, and `growth.log` MUST be
  the string `growth`. Unknown members are refused, here and
  in every object FIELD-1 lists, so that nothing unsigned rides along. (`parts` is judged by PART-1: a manifest
  without it is not a Trigpoint disc.) `manifest.json` MUST NOT be longer than 33,554,432 bytes (32 MiB); a checker
  refuses a longer one without parsing it (section 14.2).
- **[MAN-2]** `format` MUST be `trigpoint-disc/0`, and `profile` MUST be `agent`, `sealed-run` or `archive`, the three
  profiles version 0 defines (section 18); a conforming checker implements all three. Any other value of `profile` is undefined in
  version 0, and a disc that holds one breaks this requirement: a checker MUST give *fails* for it, citing this
  requirement and naming the profile as the reason. That *fails* is a verdict about the disc, as any failure of a
  rule the disc breaks is (VER-1). Having refused the profile, a checker MAY skip every other check except those
  VER-1 runs without a manifest, since it cannot tell which members the profile allows. (A later version may define
  more profiles; to a version 0 checker every one of them is undefined.)
- **[MAN-3]** `as_of` MUST equal the latest `time` of any row in any of the disc's logs, and MUST NOT be later than
  `2242-03-16T12:56:31.999Z`: its whole seconds, which an export's headers carry (EXP-2), MUST NOT be more than
  8^11 - 1 seconds after 1970-01-01T00:00:00Z (2242-03-16T12:56:31Z), the largest time those headers can hold.
- **[MAN-4]** `papers` MUST name at least one paper. In a disc that is not public, each paper `N` MUST be the member
  `papers/N`, with the digest given, and every member `papers/N` MUST be a paper the manifest names; in a public
  disc no `papers/` member is present.
- **[MAN-5]** Each `members` entry MUST hold exactly `path`, `sha256` and `size`. `members` MUST be sorted by path
  (by bytes), with no path twice, and MUST NOT list `manifest.json` or `manifest.sig`.

### 8.1 The keys

| field | type | meaning |
|---|---|---|
| `log` | string | the base64 of the log key's 32-byte Ed25519 public key |

- **[KEY-1]** `keys` MUST hold exactly `log`, and `keys.log` MUST be the canonical base64 of 32 bytes that decode as
  an Ed25519 public key that SIG-2 accepts. It MUST be the log key of the roles statement in force at the end of the
  lock log (ROLE-7). The log key's key name for log `L` is `trigpoint/D/L` (WIT-2), and in `manifest.sig` it is
  `trigpoint/D/manifest` (MSIG-2), where D is the disc id. Every other key a disc names, owners and approvers among
  them, is named in its roles statements (section 9.4), not here.
- **[KEY-2]** A key entry of a roles statement (ROLE-2) MAY hold `custody`, and if it does it MUST be one of the
  custody words: `self_held` (the person holds the key, on their own device), `platform_held` (a service holds it
  for them), `kms` (a cloud key-management service), `hsm` (a hardware security module), `threshold` (split among
  several holders, some number of whom must act together) or `session_delegated` (a short-lived key the holder of a
  longer-lived key delegated to). In its full report (VER-11), a checker MUST print each key's declared custody on
  the line that names a key it checked signatures or approvals with (VER-5), saying that it is the roles
  statement's declaration and not checked, and MUST say that a key whose entry holds none has no declared custody
  (`trigpoint-verify` says "custody: not declared"; section 14, "Conformance", says what wording binds).
  On a sealed-run disc the operator's key is the log key (SRUN-1), so the operator's line carries the custody the
  roles statement declares for the log key. A run signer whose key is also the Ed25519 key of an owner or an
  approver of the roles in force (SRUN-1 allows it) takes that key's roles entry: its line carries the custody
  that entry declares, or "not declared" if it declares none. Every other run signer's key, and every key the user
  pinned with `--witness`, is "not declared".

The six custody words follow the custody disclosure in the dossier of draft-maintainer-1f916-agent-record-01; the
short glosses in KEY-2 are this document's own (MAPPING.md records how they compare with the draft's). A disc cannot
show that the declaration is true (section 16).

A checker cannot tell from the disc alone whose keys these are. Section 14 says how a checker that knows the root
key pins it.

### 8.2 The manifest signature

`manifest.sig` is a signed note whose text is exactly three lines:

```
trigpoint-disc/0 manifest
<disc id>
<digest of the bytes of manifest.json>
```

- **[MSIG-1]** `manifest.sig` MUST be a signed note (section 3.1) whose text is exactly those three lines: the first
  `trigpoint-disc/0 manifest`, the second equal to the manifest's `disc`, and the third equal to the digest of the
  bytes of `manifest.json`. (A manifest edited after signing fails here.)
- **[MSIG-2]** `manifest.sig` MUST carry a valid Ed25519 note signature by `keys.log` under the key name
  `trigpoint/D/manifest`. (A manifest signed by a key other than the `keys.log` it names fails here, the owner key
  included; one signed by whoever holds that key passes, whoever they are.) It MUST hold exactly one signature line,
  that one: a second line under that key name and key ID, and a line by any other key, fail here. Only the log key
  writes `manifest.sig`; a line by another key is covered by no signature and no digest, so it would be bytes riding
  along unsigned (section 13.1), and it is refused rather than ignored. (c2sp.org/signed-note asks a verifier to
  ignore signatures by keys it does not know. That is a rule for reading notes in general, and a `manifest.sig` that
  meets MSIG-2 is a note every such verifier accepts with the log key; MSIG-2 is this format's rule on its own
  member, which no one but the log key signs. A checkpoint, which witnesses cosign, keeps the general rule: VER-5
  lists the lines by keys a checker does not trust.) The text of `manifest.sig` is never a checkpoint's (its third
  line is a digest, not base64 of 32 bytes: CKPT-1), so a log named `manifest`, whose checkpoints carry the same key
  name and key ID, gives no note that could stand for the other.

What the log key's signature shows is narrow: that whoever holds the log key assembled this manifest. It does not
show that the owner signed it, or saw it (section 16). What the owner decides is in the manifest only as copies of
what approved rows set, and section 8.3 says, field by field, what binds each one.

### 8.3 Who authorises each field

Every field of the manifest is authorised in one of four ways:

- **owner**: an approved row of the lock log sets it (a roles statement, approved by an owner, or a `change`,
  approved by an approver), and the checker replays the ledger and compares;
- **log key**: the daemon's word, signed by the log key alone: what it assembled;
- **derived**: the checker computes it from the members and the logs, and compares;
- **fixed**: a constant of the format.

A field path joins names with `.`; `*` is any name of an object whose names are free; `[]` is any entry of an array;
`**` is anything below (content kept as given). The requirements named are those that bind the field: a change to
an **owner**, **derived** or **fixed** field, with the manifest signed again by the log key alone, fails one of
them. This repository's test of that (tests/test_field_map.py) is generated from the manifests of both example
discs and this table, so a manifest field with no row here fails it.

| field | authorised by | bound by |
|---|---|---|
| `format` | fixed | MAN-2 |
| `disc` | owner | ROLE-3 |
| `profile` | owner | ROLE-3, ARC-1 |
| `public` | log key | PUB-1 |
| `as_of` | derived | MAN-3 |
| `keys` | derived | KEY-1 |
| `keys.log` | owner | ROLE-7 |
| `papers` | owner | LOCK-3 |
| `papers.*` | owner | LOCK-3 |
| `growth` | derived | MAN-1 |
| `growth.log` | fixed | MAN-1 |
| `growth.proposals` | derived | GROW-4 |
| `growth.proposals.*` | derived | GROW-4 |
| `parts` | derived | PART-1 |
| `parts.witness` | derived | PART-1 |
| `parts.witness.logs` | derived | PWIT-1 |
| `parts.witness.logs.*` | derived | PWIT-1 |
| `parts.witness.logs.*.rows` | derived | PWIT-1 |
| `parts.witness.logs.*.checkpoints` | derived | PWIT-1 |
| `parts.witness.logs.*.checkpoints[]` | derived | PWIT-1 |
| `parts.witness.logs.*.from` | derived | PWIT-1 |
| `parts.witness.witnesses` | owner | LOCK-3 |
| `parts.witness.witnesses[]` | owner | LOCK-3 |
| `parts.lock` | derived | PART-1 |
| `parts.lock.caps` | owner | LOCK-3 |
| `parts.lock.ledger` | fixed | LOCK-1 |
| `parts.reflection` | owner | LOCK-3 |
| `parts.reflection.trigger` | owner | LOCK-3 |
| `parts.reflection.trigger.*` | owner | LOCK-3 |
| `parts.reflection.min_gap_s` | owner | LOCK-3 |
| `parts.reflection.max_gap_s` | owner | LOCK-3 |
| `parts.reflection.budget` | owner | LOCK-3 |
| `parts.reflection.budget.*` | owner | LOCK-3 |
| `parts.reflection.lands_in` | owner | LOCK-3 |
| `members` | derived | MEM-3 |
| `members[]` | derived | MEM-3 |
| `members[].path` | derived | MEM-3 |
| `members[].sha256` | derived | MEM-4 |
| `members[].size` | derived | MEM-4 |
| `left_out` | derived | PUB-1 |
| `left_out[]` | derived | PUB-1 |
| `sealed_run` | owner | LOCK-3 |
| `sealed_run.id` | owner | LOCK-3 |
| `sealed_run.operator` | owner | LOCK-3 |
| `sealed_run.signers` | owner | LOCK-3 |
| `sealed_run.signers.*` | owner | LOCK-3 |
| `sealed_run.source` | owner | LOCK-3 |
| `sealed_run.source.**` | owner | LOCK-3 |
| `archive` | derived | ARC-1 |
| `archive.of` | derived | ARC-1 |
| `archive.period` | log key | ARC-1 |
| `archive.logs` | derived | ARC-1 |
| `archive.logs.*` | derived | ARC-1 |
| `archive.logs.*.from` | derived | ARC-1 |
| `archive.logs.*.to` | derived | ARC-1 |
| `archive.previous` | derived | ARC-1 |

`public` is the log key's: whether this copy holds the texts of the papers and proposals (section 13.3). An archive's
`archive.period` is the log key's too, but for its month, which ARC-1 binds to its newest row; ARC-3 binds the whole
of it, with the live disc, to the offloaded row that names the archive. The papers'
and proposals' digests, which are the owner's (papers) or the record's (proposals), stay in the manifest either way.
The owner decides nothing that lives only in the manifest: the reflection slot (section 9.3), the witnesses named
(section 9.1) and the sealed_run block (section 18.2) are each the `value` of an approved `change` row, and the
manifest holds a copy that LOCK-3 compares with the ledger's.

## 9. The three standard parts

`parts` holds all three parts (PART-1).

- **[PART-1]** A disc whose standard parts are not all present and whole is **not a Trigpoint disc**, and a checker
  MUST say so with exactly these sentences, one failure per sentence, parts in the order `witness`, `lock`,
  `reflection` and fields in the order of the part's table:
  - `not a Trigpoint disc: <part> missing` when `parts` has no member `<part>`. A manifest with no `parts`, or with
    a `parts` that is not an object (which MAN-1 also refuses), gives this sentence for each of the three parts.
  - `not a Trigpoint disc: <part> is not an object` when `parts.<part>` is present but is not a JSON object
    (JSON null included).
  - `not a Trigpoint disc: <part> lacks <field>` when a required field of the part's table is absent, is empty
    (JSON null, `""`, `{}` or `[]`), or is not of its table's JSON type: an object for `witness.logs`,
    `reflection.trigger` and `reflection.budget`; an integer for `reflection.min_gap_s` and
    `reflection.max_gap_s` (0 is not empty); a string for `lock.caps`, `lock.ledger` and `reflection.lands_in`. A
    field of the right JSON type whose value is otherwise wrong (a `caps` that is not a digest, a `ledger` other
    than `lock`, a threshold or a budget limit that is not a non-negative integer, a negative gap, a `max_gap_s`
    below a `min_gap_s`, a `lands_in` other than `growth`) is an ordinary failure of PWIT-1, LOCK-1 or REFL-1, not
    this. The reflection fields are, in the order of section 9.3's table, `trigger`, `min_gap_s`, `max_gap_s`,
    `budget` and `lands_in`; a slot in the cron form of drafts before v0.1-rc3 lacks the first three, and REFL-1
    names its `schedule` as well.
  - `not a Trigpoint disc: witness lacks the <log> log` for each of `record`, `lock` and `growth` that a non-empty
    `witness.logs` object does not name. When `witness.logs` is itself absent or empty, only
    `not a Trigpoint disc: witness lacks logs` is given.

  Re-signing the manifest does not change this. A field the table does not list is refused under FIELD-1, not this.

### 9.1 witness

| field | type | meaning |
|---|---|---|
| `logs` | object | log name to an object with `rows` (integer), `checkpoints` (array of sizes, ascending) and, for a cut log only, `from` (integer: its cut, OFF-3) |
| `witnesses` | array | optional: verifier keys the disc names as witnesses (informational only), as an approved change sets them (LOCK-3) |

- **[PWIT-1]** `logs` MUST name exactly the logs the disc has (LOG-2): a log it names that the disc does not have, and
  a log the disc has that it does not name, are each refused. Each entry MUST hold exactly `rows` and
  `checkpoints`, and, for a cut log (OFF-3) and no other, `from`, its cut. For each log, `rows` MUST equal the log's row count (for a cut
  log, its cut and the rows its file holds) and `checkpoints` MUST list, in ascending order
  and without repeats, exactly the sizes of its checkpoint members. Each list is non-empty (WIT-4).
- **[PWIT-2]** `witnesses`, if present, MUST be a non-empty array of at most 256 entries, and each entry MUST be a
  well-formed verifier key (NOTE-2) of type 0x04, the form a witness's cosignature key takes, or a well-formed
  ML-DSA-44 cosignature key of type 0x06 (NOTE-2). A key of type 0x06 is reserved for a later version: this version
  neither trusts nor counts it. Its cosignature lines never verify as a witness's and never count toward any witness
  level (*witnessed*, a log's newest cosigned checkpoint, VER-4, VER-10, WIT-5, or the cosignature an offloaded row's
  cut asks for, OFF-4), and a checker MUST say, in its report and its text output, for each such witness the
  manifest names, that it is a witness of a kind this version does not check (not a failure, and never silent; a
  reduced display, VER-11, may give the first such witness and how many more, and `--quiet` gives it only when it
  gives no other line before its result line). A checker refuses a
  longer array without reading its keys (section 14.2). A key named here is not trusted by a checker
  unless the checker's user names it too (section 14). The list is set by a `change` row with target `witnesses`
  (section 11.1), whose `value` it is; such a row with `to` null removes it, and the manifest then has no
  `witnesses`.

### 9.2 lock

| field | type | meaning |
|---|---|---|
| `caps` | digest | the digest of `lock/caps.json` |
| `ledger` | string | the log that holds the lock's ledger: `lock` |

- **[LOCK-1]** `caps` and `ledger` are required. `caps` MUST be a digest and `ledger` MUST be `lock`.
  `lock/caps.json` MUST be present (in public discs too) and MUST be a non-empty JSON object in JCS, whose names
  match `^[a-z][a-z0-9_]{0,63}$` and whose values are any JSON value but null (numbers as JCS-3 allows; the rule
  is on each cap's value itself, so a null inside a value, as in `[null]` or `{"a": null}`, is allowed), and its
  digest MUST equal `caps`. The format does not constrain the values further: what a cap means is outside it, and
  a sealed run's caps may copy limits of its plan that are strings and lists. (So an agent's tool list, a `tools`
  cap, and the rules for when a standby approver steps in, a `standby` cap, are caps like any other: changed only
  by an approved `change` row, their meaning outside the format.) `lock/caps.json` MUST NOT be longer
  than
  1,048,576 bytes; a checker refuses a longer one without parsing it (section 14.2).
- **[LOCK-2]** Every row of the `lock` log MUST have type `roles` (section 9.4) or `change` (section 11.1), each
  with its decision and approval (section 11). The ledger MUST NOT be larger than the bound of section 11.1: the
  papers held after each change, added up over every change, at most 10,000,000.
- **[LOCK-3]** Replaying the ledger from an empty state (section 11.1) MUST end with exactly: the papers of the
  manifest's `papers`; the caps digest of `caps`; the digest of the JCS bytes of `parts.reflection` (the whole slot:
  its trigger, gaps, budget and `lands_in`); the digest of
  the JCS bytes of `parts.witness.witnesses` (none when the manifest has no `witnesses`); and, in the sealed-run
  profile, the digest of the JCS bytes of the `sealed_run` block. (A paper, caps file, reflection slot, witness list
  or sealed_run block changed without an approved change fails here, the manifest signed again by the log key
  included.)

What the caps mean, and whether a running agent kept to them, is outside this format. The lock records what the
owner's approvers allowed. In v0.1 the daemon that enforces the caps it reads is a preview, outside this format, and a
disc does not show that it kept to them.

### 9.3 reflection

| field | type | meaning |
|---|---|---|
| `trigger` | object | what starts a pass: names matching `^[a-z][a-z0-9_]{0,63}$`, each a threshold, a non-negative integer, on a count of what is new since the last pass; reaching any one starts a pass |
| `min_gap_s` | integer | the least time between passes, in seconds |
| `max_gap_s` | integer | the most time between passes while anything is new, in seconds; 0 for no ceiling |
| `budget` | object | limits per pass: names matching `^[a-z][a-z0-9_]{0,63}$`, values non-negative integers |
| `lands_in` | string | where its proposals land: `growth` |

A pass runs on new data, never on a clock: it is useful once enough new material has built up since the last one.
The two gaps are its guard rails: `min_gap_s` keeps a busy agent from spending its budget on passes back to back, and
`max_gap_s` gives a slow agent a pass now and then, as long as anything at all is new.

- **[REFL-1]** `trigger`, `min_gap_s`, `max_gap_s`, `budget` and `lands_in` are required. `trigger` MUST hold at
  least one threshold, each named as the table gives (`^[a-z][a-z0-9_]{0,63}$`) and each a non-negative integer.
  `min_gap_s` and `max_gap_s` MUST be non-negative integers, and `max_gap_s` MUST be 0 or not less than
  `min_gap_s`. `budget` MUST hold at least one limit, each named as the table gives and each a non-negative integer.
  `lands_in` MUST be `growth`. The slot MUST NOT hold `schedule`, the 5-field cron expression of drafts before
  v0.1-rc3: a checker refuses it under this rule with a sentence saying that the slot is now a trigger on new data
  (`trigger`, `min_gap_s`, `max_gap_s`), and does not read its value. (It is a field the table does not list, so
  FIELD-1 refuses it too, under this rule.) A `change` row's value that a later change replaced (CHG-1) MAY instead
  be in that earlier form, as the slot of a disc made before v0.1-rc3 holds it: exactly `schedule` (a string, whose
  content is not read), `budget` and `lands_in`, the last two held to this rule as above (and, in the sealed-run
  profile, to SRUN-12's zero budget). So the owner moves such a disc to this form by approving a new slot, and its
  history still passes; the slot in force, and every new value a writer records, is in this form.
- **[REFL-2]** A writer MUST write `"via": "reflection"` in the data of every `propose` row a reflection pass makes,
  and in no other. A checker cannot tell which program wrote a row, so it checks only GROW-1's form of `via`; that a
  writer kept to this is one of the things a disc does not show (section 16).
- **[REFL-3]** A reflection runner MUST NOT start a pass unless one is **due** (below) under the slot in force when
  it starts, and MUST NOT start one on a disc of the sealed-run profile. It MUST count `rows`, `runs` and
  `notable` as defined below, and MUST treat as never reached a threshold whose name it cannot count. A checker cannot see this: no row of this format records a pass (section 16).

**What is new.** A pass reads each log up to a size, its **mark** for that log; the runner keeps the marks of the
last pass with its own record of the pass (no row of this format holds them). The **new rows** are the rows past the
last pass's marks (before the first pass, every row) of every log but `lock` and `growth`, and the `decline` rows of
the `growth` log past its mark. The rows a pass writes (its `propose` rows) and the rows a runner writes to record a
pass are never new. **Something is new** when there is at least one new row.

**The counts.** Each threshold of `trigger` is reached when the count of its name, over what is new, is at least the
threshold (so a threshold of 0 is reached whenever something is new). This format defines three names:

- `rows`: the new rows of every log but `lock` and `growth`: the `record` log and the logs a daemon keeps beside it
  (LOG-2);
- `runs`: the agent's runs whose end is a new row. This format defines no run: a runner reads each run's end from
  the record the daemon writes, by that daemon's own row type for it;
- `notable`: the new rows that teach most. Of this format's own row types, the `decline` rows of the `growth` log
  (an approver declining a proposal, GROW-1); no other row type this format defines (`seal`, `roles`, `change`,
  `propose`, `accept`) counts. Beside them, the daemon's rows of a pause, of a refused call and of a failed run,
  which a runner reads from the record the daemon writes, by that daemon's own row types for them; a row that
  counts several refusals together counts as that many.

Any other name's count is defined outside this format, as a cap's meaning is (section 9.2).

**When a pass is due.** At a time T a pass is due when all three hold: something is new; at least `min_gap_s`
seconds have passed since the last pass began (always true before the first); and either a threshold of `trigger`
is reached, or `max_gap_s` is not 0 and at least `max_gap_s` seconds have passed since the last pass began (before
the first, since the `time` of the oldest new row). Times are the runner's clock, in whole seconds. Nothing is ever
due when nothing is new, however long since the last pass.

The slot is the owner's: a `change` row with target `reflection` (section 11.1) sets it, its `value` the whole slot,
and the manifest's `parts.reflection` must be the slot the ledger last set (LOCK-3). Its earlier values are kept in
the lock log's rows, so a checkpoint, and a witness's cosignature, cover the slot's history as they cover the log.

No reflection runner is part of v0.1. The slot says what a runner would be allowed; a checker cannot check that a
runner kept to it, or that a pass due ever ran (section 16). In the sealed-run profile the slot is present but a
sealed run never reflects: SRUN-12 says what its slot holds.

### 9.4 Roles

The **roles statement** says which key does what. It is a row of type `roles` in the `lock` log; the first row of
the lock log is the disc's first roles statement, and its root of authority. Its data:

| field | type | meaning |
|---|---|---|
| `disc` | disc id | the disc it is for: the manifest's `disc` |
| `profile` | string | the disc's profile: the manifest's `profile` |
| `seq` | integer | its place among the disc's roles statements, from 0 |
| `genesis_nonce` | string | the first roles statement only: 128 random bits as 32 lowercase hex digits (ROLE-3) |
| `log` | object | the log key: a key entry (below) of kind `ed25519` |
| `owners` | array | the owner keys: key entries, 1 to 64; an owner approves the next roles statement |
| `approvers` | array | the approver keys: key entries, 1 to 64; an approver approves decisions (section 11) |
| `pq` | object | optional: the pq key and the decision items that need an approval_pq by it (section 3.3.1, PQ-3) |
| `decision` | object | the decision object this row's approval approves (section 11) |
| `approval` | object | the approval (APR-15) |
| `approval_pq` | object | optional: the post-quantum approval of the same decision (section 3.3.1, PQ-2, PQ-4) |
| `approval_pq_new` | object | optional: the new pq key's signature of the same decision, when the statement names a new pq key (section 3.3.1, PQ-7) |

A **key entry** names one key:

| field | type | meaning |
|---|---|---|
| `kind` | string | `ed25519`, `es256` or `webauthn-es256` |
| `public` | string | the canonical base64 of the key: 32 bytes for `ed25519`, the 65-byte P-256 point for the others |
| `fingerprint` | digest | the key's fingerprint (APR-2) |
| `credential_id` | string | `webauthn-es256` only: the canonical base64 of the credential ID, 1 to 1,023 bytes |
| `rp_id` | string | `webauthn-es256` only: the relying party's ID (a domain) the credential is bound to |
| `origin` | string | `webauthn-es256` only: the origin assertions come from, for example `https://example.invalid` |
| `custody` | string | optional: how the key is held, one of the custody words (KEY-2), as the roles statement declares it |
| `scope` | array | optional, in `approvers` only: what the approver may approve, 1 to 5 distinct scope words (ROLE-9) |

The **statement** of a roles row is its data without `decision`, `approval`, `approval_pq` and `approval_pq_new`.
Two phrases name the roles a row
is judged by, and they differ at a roles row only:

- the **roles in force at** a row of the lock log are those of the last roles row *before* it, so a roles row is
  judged by the roles before it (ROLE-5), and a `change` row by the last roles row above it (ROLE-6);
- the **roles as of** a lock row are those of the last roles row *at or before* it, so the roles as of a roles row
  are that row's own. A growth decision is judged by the roles as of the lock row its `lock_row` names (ROLE-6).

The **roles in force at the end** of the lock log are the roles as of its last row. No clock decides which roles
judge a row: a row's place does, and each decision names its place (APR-12, ROLE-6, ROLE-8).

- **[ROLE-1]** A `roles` row's data MUST hold exactly the fields of the first table, of their types (`pq` and
  `approval_pq` and `approval_pq_new` only when present, as PQ-3, PQ-4 and PQ-7 give).
- **[ROLE-2]** Each key entry MUST hold exactly the fields of the second table for its kind (`credential_id`,
  `rp_id` and `origin` for `webauthn-es256` only, and each of them then), of their types: `public` a key its kind
  accepts (SIG-2 for `ed25519`, APR-4 for the others), `fingerprint` that key's fingerprint, `credential_id` the
  canonical base64 of 1 to 1,023 bytes, and `rp_id` and `origin` non-empty (no other form is asked of them: "a
  domain" and the example in the table describe what WebAuthn puts there, and are not checked). `log` MUST be of
  kind `ed25519`: the log key signs notes.
- **[ROLE-3]** A disc MUST have a `lock` log, and row 0 of it MUST be a `roles` row. The roles rows' `seq` MUST be 0,
  1, 2 and so on, in the order they stand in the log. Every roles statement's `disc` and `profile` MUST equal the
  manifest's (an archive's, the agent disc's: `agent`, ARC-1). The first roles statement (`seq` 0) MUST hold `genesis_nonce`, 32 lowercase hexadecimal digits, and
  a later one MUST NOT hold it; a writer MUST draw those 128 bits at random for each disc it begins (a checker sees only
  their form). So a disc begun again under the same id and the same keys has another first statement, and another
  agent value (APR-11).
- **[ROLE-4]** `owners` and `approvers` MUST each name 1 to 64 keys (a checker refuses more before it reads any,
  section 14.2), and no key twice (same kind and fingerprint). A key named both as an owner and as an approver MUST
  have the same key entry in both lists, `custody` aside, so that one registration judges its approvals (APR-15). The
  log key's fingerprint MUST NOT be the fingerprint of any owner or approver: a roles statement whose log key is also
  an owner or an approver fails. The same holds across the whole roles history: a roles statement MUST NOT name as its
  log key a key that any roles statement of the disc before it names as an owner or an approver, and MUST NOT name as
  an owner or an approver a key that any roles statement of the disc before it names as the log key (a key's
  fingerprint, as above). So a key that is or ever was an owner or an approver is never the log key, and a key that is
  or ever was the log key is never an owner or an approver, and the log key never approves: not in the disc, and not
  in a copy that its holder cuts back to before a later roles statement, where an earlier statement is in force again.
  A writer MUST refuse such a statement before it signs or records anything, whatever route its approval takes.
- **[ROLE-5]** A roles row MUST carry a decision (section 11) with item `roles`, action `approve`, target `roles`,
  `before_sha256` the digest of the JCS bytes of the statement of the roles row before it (null for the first),
  `after_sha256` and `diff_sha256` the digest of the JCS bytes of its own statement, `after_row` as APR-12 gives
  and `growth_row` as ROLE-8 gives; and an approval of that decision (APR-15) by one of its own owners, for the first
  roles row, and by an owner of the roles in force before it, for every later one. An approver that is not an owner
  cannot approve a roles statement, nor can a key that the statement itself adds. What this rule judges of the
  approval is its key: a roles row whose approval is by no such key breaks ROLE-5; one whose approval is by such a
  key but fails another rule (its signature, APR-1 to APR-9; its decision's form, place, times or nonce, APR-10 to
  APR-14; ROLE-8) breaks that rule, and a checker cites that rule for it, not ROLE-5 (VER-1). Either way no key the
  statement names is trusted from it.
- **[ROLE-6]** A `change` row MUST be approved by an approver of the roles in force at it. An `accept` or `decline`
  row's decision MUST name, as its `lock_row`, the digest of a row of the disc's lock log (a row the lock log holds,
  so at or before its end), and the row MUST be approved by an approver of the roles as of that lock row: those of
  the last roles row at or before it. A row with no roles to judge it fails, and so does a `lock_row` that names no
  lock row. (So a key that a roles statement removes can approve no lock row after that statement; ROLE-8 makes the same
  hold for growth rows recorded after it. One it adds can approve from there on.)
- **[ROLE-7]** `keys.log` MUST be the `log` key of the roles statement in force at the end of the lock log. Every
  checkpoint (WIT-2) and `manifest.sig` (MSIG-2) is signed by that key; a roles statement that names a new log key
  is followed by checkpoints signed again by it. A writer MUST sign with the log key only bytes it computed itself
  from state it has checked, never a text it read from the place or from a file as it was given: a checkpoint's
  text it formats from the log's origin, a size, and the root of the log's tree at that size, which it computes
  from the place's rows; and `manifest.sig`'s text (MSIG-1) over a manifest it builds from the place's files. When
  it signs again a checkpoint the place holds (after a new log key), it MUST first check that the member's text is
  a checkpoint (CKPT-1) of that log's origin, of the size the member's file name gives, no larger than the log's
  row count, with no extension lines, and whose root is the log's tree root at that size computed from the place's
  rows; it then signs that checkpoint, formatted by itself. A member that would need the log key's line and is not
  such a checkpoint (or is not a signed note, NOTE-1) MUST make it refuse the whole command, saying which member
  and why, with nothing signed and nothing written; it MUST NOT pass such a member over. (Otherwise anyone who can
  write a file in the place, holding no key, could leave a text there for the key's holder to sign: a checkpoint of
  a rewritten log, say, or a manifest's text.) The same holds for every key a writer holds: an approval is made
  only over H, which the writer computes from a decision object it built or checked (APR-1, APR-16). The state a
  writer has checked is the place judged against the manifest the log key last signed. Before any command that
  signs with the log key or writes a row (making a new disc, and importing one, aside: each writes a place whole,
  with its manifest), a writer MUST check that: (1) `manifest.json` and `manifest.sig` are there, and `manifest.sig`
  is that manifest's signed text (MSIG-1) with a valid line by the log key in force after the number of lock rows the
  manifest gives (`parts.witness.logs.lock.rows`): the key the roles in force name or, after a roles statement that
  names a new log key and before that key signs a manifest, the key that statement replaced; (2) every log the
  manifest lists is there, and its first `size` bytes have the listed digest (a log is only appended to); (3) every
  checkpoint member the manifest lists is there, with its listed bytes or, signed again after a new log key or given
  a cosignature since, with the same text and a valid line by the log key in force or the key of (1); and for every
  size n the manifest lists for a log, the log's first n rows give the root of that checkpoint, so each log extends
  the largest checkpoint listed for it; (4) every other member the manifest lists is there with its listed digest,
  unless a `change` row recorded after the manifest's lock rows changes it, and then it holds what the ledger now
  gives (none, for a paper removed); and (5) every `roles` and `change` row recorded after the manifest's lock rows
  carries a decision and an approval that hold by the roles in force at it (APR-10 to APR-15). A place that fails
  any of these, or that holds no manifest, MUST make it refuse the command, naming the rule, with nothing signed and
  nothing written. When the key of (1) is not the key the roles in force name (a change of log key that the new key
  has not yet finished by signing a manifest), a writer MUST NOT take that manifest as the state it has checked
  unless the key's holder names the log key the change replaced, from its own records and not from the place, and
  the key of (1) is that key. In that state it MUST run only the two commands that finish the change (signing the
  checkpoints again with the new key, then the manifest), each only with that former key named, and MUST refuse
  every other command that signs with the log key or writes a row, and either of the two when no former key is
  named or another key than (1)'s is, naming this rule, with nothing signed and nothing written. (Otherwise a party
  who holds no key could put in the place a disc of its own, begun under its own root and owner key, whose manifest
  a log key of its own signed and whose last roles statement names the disc's log key, and the holder's commands
  would sign it.) Once the new key has signed a manifest there is no change to finish: a writer given a former key
  then MUST refuse it as an argument it cannot use, so that it is never given by habit. (`trigpoint-disc checkpoint`
  and `sign` take the former key as `--former-log-key`; given when it is not needed, they exit 2.) Section 16 ("What
  the log key signs in a place others can write") says what this does not cover.
- **[ROLE-8]** The two logs MUST agree on their order. A roles row's decision MUST name, as its `growth_row`, the
  digest of a row of the growth log (the last one when the statement was approved), or the genesis value (`sha256:`
  and 64 zeros) when the growth log was empty; each roles row's `growth_row` MUST name a growth row no earlier than
  the one the roles row before it names. Then, for every growth decision at growth row j whose roles, as of its
  `lock_row`, are those of roles statement k (ROLE-6): j MUST be after the growth row that statement k's
  `growth_row` names, and, if a roles statement k+1 follows, j MUST NOT be after the growth row that statement k+1's
  `growth_row` names. A `growth_row` that is the genesis value names the place before growth row 0: every growth row
  is after it, so a growth decision whose statement k+1 names the genesis value fails (the growth log was empty when
  statement k+1 was approved, so no growth decision judged by statement k can stand after it). (A growth decision
  recorded after statement k+1 was approved names a lock row before it, so it was made before that statement and
  overtaken by it: it is made again.)

- **[ROLE-9]** An approver's key entry MAY hold `scope`: an array of 1 to 5 distinct scope words, each one of
  `change`, `growth`, `lift_once`, `keep_paused` and `call`. An approver with a scope approves only what its scope
  holds: a `change` row only if its scope holds `change`, and an `accept` or `decline` row only if it holds
  `growth`; an approval of either by an approver whose scope does not hold that word MUST fail this rule (and a
  writer MUST refuse to record it, nothing written). An approver with no scope approves what an approver approves
  (ROLE-5, ROLE-6), as before. `lift_once`, `keep_paused` and `call` name decisions recorded outside the disc's own
  logs (a lift of a pause, a pause kept, an approval of one call): the format names them so that the roles carry
  them, and judges none of them; software that records such a decision MUST NOT take it from an approver whose
  scope lacks its word. The log key's entry MUST NOT hold `scope`, nor an owner's entry, nor the approver entry of a
  key that the statement also names as an owner: an owner's approvals are never limited. A scope is set and changed
  only by a roles statement, so only by an owner (ROLE-5).

A checker goes on with a roles statement as the roles in force even when its approval or another of its rules
fails (the disc fails either way), so that the rows after it are judged against what the ledger says, as CHG-1's
replay does.

The **agent value** of a disc is the digest of the JCS bytes of the statement of its first roles row (APR-11). It
names the disc for every decision: it is fixed by the disc id, the profile, the first keys and the genesis nonce
(ROLE-3). So no decision made for one disc can be recorded in another, a disc begun again under the same id and the
same keys among them, unless a writer broke ROLE-3 and drew the same nonce again.

**What the place binds.** Every decision names its place (APR-12, ROLE-6, ROLE-8): the row it follows in its own
log, and, across the two logs, the lock row a growth decision was made after and the growth row a roles statement
was approved after. A decision must therefore be approved in order, and one overtaken by another row must be made
again. With the log key alone, a decision row cannot be dropped, moved, or put into another history while a later
decision of the same log stands, since each later decision names the row before it, and a dropped or moved row
changes the digest of every row after it; a removed key can approve no row recorded after its removal, in either
log, whatever `time` the row carries (ROLE-6, ROLE-8). What is known that the log key alone can still do (cutting
a log back to an earlier prefix, and recording an approval after its expiry, among other things) is listed in section 16,
"Rolling back the owner's decisions, or a decision never recorded", and only there; that list says what is known, not that nothing else can be
done.

### 9.5 Rollover: offloaded rows and archive discs

PREVIEW in v0.1: offloaded rows and archive discs (this section, section 18.3, OFF-1 to OFF-4 and ARC-1 to ARC-3)
have no format promise in v0.1 (the status note at the top).

A disc holds at most 100,000 members (MEM-7), and every signing adds a checkpoint member to each log that grew, so the
logs of a busy agent fill a disc in weeks. Rollover keeps the disc where it is and moves the oldest rows of the logs
a daemon keeps beside `record`, `lock` and `growth` out of it, into an **archive disc**: a disc of the `archive`
profile (section 18.3) that holds those rows, and copies of the `record`, `lock` and `growth` logs as they stood,
and is checked alone as any disc is. The disc the rows leave, the **live disc**, names each archive in a row of its
`record` log. The papers, `lock/caps.json` and the `record`, `lock` and `growth` logs never move.

A log keeps one tree and one origin across every offload: its rows keep their `seq`, its sizes go on growing, and its
roots are those of the whole log. Once the rows before row k of log `L` are offloaded, `L` is **cut** at k: its file
holds rows k on, and the archive holds the rows before k. What binds the rows that left is the log's **final
checkpoint** at k (the checkpoint member `witness/L/k.note` as it was signed, with every cosignature it carried) and
its **frontier** at k: the RFC 9162 hashes of the largest aligned complete subtrees that cover rows 0 to k-1, from
left to right, one for each bit of k that is set. The tree hash of the first k rows is computed from the frontier
alone, by hashing its last two hashes together as TREE-2's node (SHA-256 of 0x01 and the two hashes), then that
with the one before it, back to the first; and every root and consistency proof at a size of k or more is computed
from the frontier and the rows from k on.

An **offloaded row** is a row of the `record` log of type `offloaded`, written by the holder of the log key and signed,
as every row is, by the record log's next checkpoint. It needs no approval: an offload loses nothing, since the archive
is named by digest and the cut is fixed by a signed checkpoint. Its data:

| field | type | meaning |
|---|---|---|
| `period` | string | the period the archive covers: `YYYY-MM`, the UTC month of the newest row it archives, with `-2`, `-3` and so on after it when a month has more than one archive |
| `archive` | digest | the digest of the archive's `manifest.json`, which lists the digest of every member of the archive, so it binds the archive whole |
| `previous` | digest or null | the `archive` of the offloaded row before it; null for the first |
| `logs` | object | log name to an object with exactly `from` (integer), `to` (integer), `checkpoint` (string: the final checkpoint at `to`, a signed note, as the member held it) and `frontier` (array of strings: the frontier at `to`, each hash in canonical base64): the rows `from` to `to - 1` of that log went to the archive |
| `walk` | digest | the digest of the line of the daemon's row that records the record walk which read the rows before they were offloaded (section 10.2); its meaning is the daemon's: the format checks only that it is a digest, and nothing in the disc binds it to a row, a walk or a range, so the daemon that writes it must |

**Where a log begins.** The latest offloaded row of the `record` log that names log `L` gives `L`'s range, `from` to
`to`. If `L`'s file is empty or its first row's `seq` is `to`, `L` is cut at `to`, and its **base** is that row's
final checkpoint and frontier. If its first row's `seq` is `from`, the log still holds the rows the row names (the
moment between writing the row and dropping the rows, which a daemon makes as short as it can): it is cut at `from`
when `from` is above 0, its base given by the earlier offloaded row naming `L` whose `to` is `from`, and not cut when
`from` is 0. A log no offloaded row names is not cut.

- **[OFF-1]** Any log of an agent disc but `record`, `lock` and `growth` MAY be offloaded. Those three MUST NOT be: an
  offloaded row that names one of them breaks this rule. Only an agent disc offloads (its archives are of the
  archive profile); a sealed-run disc's `record` rows are its events (SRUN-8), so it holds no offloaded row.
- **[OFF-2]** The file of a log cut at k MUST begin with row k, and so hold at least that row (a cut leaves one row or
  more): its first row's `seq` MUST be k, and its `prev` MUST be a digest (a checker checks its form on the disc
  alone), the digest of row k-1's line, which only the archive holds, so a checker checks that it is that digest, and
  that the row's `time` is not earlier than row k-1's (ROW-5), when it is given the archive (ARC-3); a `prev` of
  another form, null among them, is never taken for a row it could not judge. The disc MUST NOT hold a checkpoint member of
  that log at a size of k or less: those went to the archive with the rows they cover. A file that begins at another
  row than its range gives (where a log begins, above) breaks this rule too.
- **[OFF-3]** For every offloaded row and every log it names, a checker MUST check that the row's frontier holds one
  canonical base64 32-byte hash for each set bit of `to`; that its final checkpoint is a signed note (NOTE-1) whose
  text is a checkpoint (CKPT-1) of that log's origin (WIT-2) at size `to`, with no extension lines; that the frontier
  hashes to the final checkpoint's root; and that the final checkpoint carries a valid note signature, under the
  log's key name, by the log key of a roles statement of the disc. (A final checkpoint is never signed again after a
  change of log key, so it may carry an earlier log key's signature: ROLE-7 binds checkpoint members, not this
  copy.) A cut log is checked from its base: its tree begins from the base's frontier, so that every checkpoint
  member above the cut is checked against the root that the frontier and the rows from the cut give (WIT-3); its
  row count is its cut and the rows its file holds (WIT-4, PWIT-1); and its base's final checkpoint stands as its
  checkpoint at the cut, for the consistency proofs between checkpoints, for cosignatures (WIT-5) and for VER-4, so
  that a *witnessed* reaches across the cut when a trusted witness cosigned the final checkpoint.
- **[OFF-4]** An offloaded row MUST hold exactly the fields of the table, of their types, and each entry of its `logs`
  exactly `from`, `to`, `checkpoint` and `frontier`, of their types; it MUST name at least one log, each by a log
  name; `from` MUST be the log's previous cut (the `to` of the latest earlier offloaded row naming it, or 0) and `to`
  MUST be greater than `from`; its `period` MUST match `^[0-9]{4}-(0[1-9]|1[0-2])(-([2-9]|[1-9][0-9]{1,2}))?$` (one form
  per period: `YYYY-MM` for a month's first archive, then `-2`, `-3` and so on) and MUST NOT be an earlier offloaded
  row's; its `previous` MUST be the `archive` of the offloaded row before it, or null if it is the
  first. A row of type `offloaded` MUST be in the `record` log only. Every log an offloaded row names MUST be one the
  disc has (an archive need hold only the logs it archives, ARC-1). When the latest offloaded row naming a log is not
  yet its base (the log still holds the rows it names), the log MUST hold at least `to` rows, the row's frontier and
  its final checkpoint's root MUST be the log's own at `to`, and the disc MUST hold that log's checkpoint member at
  `to`, whose text is the final checkpoint's: so `to` is always the size of a checkpoint the log had. A writer MUST
  NOT write an offloaded row whose `to` is the log's row count (a cut leaves at least one row, whose `prev` the next
  row chains to); nor one for a log whose latest offloaded row's rows it has not yet dropped (its `from` would not be
  the log's cut), unless it is that same row, which it then does not write again; nor one for a log with a row above
  its last checkpoint, nor sign the manifest with such a row (a writer could not take the place after the drop, since
  that row could not be shown to be the one the manifest lists); nor, when the disc names witnesses (PWIT-2), one whose final checkpoint does not carry a valid
  cosignature by every witness of type 0x04 the disc names when the row is written (a named ML-DSA-44 witness, type
  0x06, is not asked for one: this version cannot check it); nor one whose archive it has not checked alone
  and against the place, byte for byte, as ARC-3 asks of a checker.

An **archive** is a disc of the `archive` profile (section 18.3): the disc as it stood at the cut, in public form
(PUB-1), with each log it archives holding only its range. Its manifest holds one more field, `archive`:

| field | type | meaning |
|---|---|---|
| `of` | string | the disc id of the disc it archives: the manifest's `disc` (its origins and key names are that disc's) |
| `period` | string | the period, as the offloaded row naming it gives it |
| `logs` | object | log name to an object with exactly `from` and `to` (integers): the range of rows it holds of that log |
| `previous` | digest or null | the `archive` of the last offloaded row of its own `record` log, or null if that log holds none |

- **[ARC-1]** An archive's manifest MUST hold `archive` with exactly the fields of the table, of their types: `of`
  the manifest's `disc`; `period` in OFF-4's form, whose first seven characters are the UTC month of the latest
  `time` among the rows it archives; `logs` naming at least one log, none of `record`, `lock` and `growth` (OFF-1),
  each with `from` and `to` integers, 0 not more than `from` and `from` less than `to`; and `previous` the `archive`
  of the last offloaded row of its own `record` log, or null if that log holds none. An archive MUST be public
  (`public` true). Its logs MUST be `record`, `lock`, `growth` and exactly the logs its `logs` names, and each of those
  MUST hold rows `from` to `to - 1`: its row count is `to`, and its file begins at row `from` (cut there, when `from`
  is above 0, by the offloaded row of its own `record` log whose `to` is `from`: OFF-2, OFF-3). Its roles statements
  are the agent disc's, and name the profile `agent` (ROLE-3). Every other rule applies to it as to an agent disc,
  OFF-1 to OFF-4 to the offloaded rows its `record` log holds among them.
- **[ARC-2]** A writer MUST refuse every write in a place whose manifest's `profile` is `archive`: no row, no change,
  no checkpoint and no signature, with nothing written. An archive is written whole, once, by the holder of the log
  key, its manifest signed by the log key in force; an importer MAY import one, and the place it writes is an
  archive, so this rule keeps it as it is.
- **[ARC-3]** Given a live disc and archives (`trigpoint-verify LIVE --archive A`), a checker MUST check each archive
  alone, every rule of this document, and then against the live disc: the digest of the archive's `manifest.json`
  MUST be the `archive` of an offloaded row of the live disc's `record` log; the archive's `period`, `previous` and
  ranges MUST be that row's; for each log the row names, the archive's checkpoint member at `to` MUST be byte for byte
  the row's final checkpoint, and the frontier that the archive's rows of the log give at `to` MUST be the row's;
  where the live disc still holds rows of that range, they MUST be the archive's, byte for byte; the archive's
  `record`, `lock` and `growth` logs MUST be prefixes of the live disc's, byte for byte, and each of their checkpoint
  members that the live disc holds at the same size MUST have the same checkpoint text. Across each cut, the first row
  after it, in the live disc or in the next archive given, MUST have the digest of the archive's last row of the log
  as its `prev` (OFF-2), and a `time` not earlier than that row's (ROW-5). An archive that the live disc names but
  the user does not give is reported, and is not a failure. With archives given, the result is the weakest of the
  live disc's own (VER-3) and each archive's own, unless either fails a check (then *fails*, citing the rule).

What an archive and an offloaded row show, and what a live disc alone does not, is in section 16, "The offloaded rows,
unless their archive is given". How full a disc is, when a daemon offloads, the walk it runs first and what it does
with the archives are the daemon's: this format fixes only what is recorded and how it is checked.

## 10. Papers and growth

The papers are the files the owner writes. Each change to a paper is an approved `change` row in the `lock` log.

Growth is the `growth` log and the proposal texts. Proposals are written for the agent (or by a reflection pass);
the owner decides. Only the decisions are approved (GROW-3).

### 10.1 Growth rows

| type | data fields | written by |
|---|---|---|
| `propose` | `id`, `sha256` (digest of the proposal text), `target` (`paper:<name>` or `caps`), `via` (optional: `reflection` or `walk`) | for the agent, by whoever holds the log key: a `propose` row carries no signature of the agent's, so nothing shows which program wrote it |
| `accept` | `id`, `sha256`, `note` (optional), `decision`, `approval` | the writer, recording an approver's decision |
| `decline` | `id`, `sha256`, `note` (optional), `decision`, `approval` | the writer, recording an approver's decision |

- **[GROW-1]** Every row of the `growth` log MUST be one of these types with exactly these data fields (optional ones
  may be absent): `id` a proposal id, `target` either `caps` or `paper:` and a paper name, `note` a string, and
  `via`, when present, the string `reflection` (REFL-2) or `walk` (LESS-2).
- **[GROW-2]** Proposal ids MUST be unique among `propose` rows. Each `accept` or `decline` MUST follow a `propose` of
  the same id in the same log, with the same `sha256`, and an id MUST NOT be decided more than once.
- **[GROW-3]** `accept` and `decline` MUST carry a decision (section 11) with item `proposal:<id>`, action
  `approve` for an accept and `decline` for a decline, target the proposal's `target`, `before_sha256` null,
  `after_sha256` the proposal's `sha256` and `diff_sha256` the digest of the JCS bytes of the row's statement, and
  `after_row` and `lock_row` (APR-12, ROLE-6); and an approval of it by an approver of the roles as of its
  `lock_row` (ROLE-6, APR-15). A decline's decision also holds the owner's `reason` and `line` (APR-10).
- **[GROW-4]** The manifest's `growth.proposals` MUST map exactly the proposed ids to their digests. In a disc that is
  not public, each proposal text MUST be the member `growth/<id>` with that digest, and every member `growth/<id>`
  MUST be a proposal of the `growth` log; in a public disc no `growth/` member is present.
- **[GROW-5]** If a `change` row names `growth: <id>`, that id MUST have been accepted in the `growth` log by an
  `accept` row whose `time` is not later than the `change` row's `time`, and the change's `target` MUST equal the
  proposal's `target`. (The change's `to` is the new paper or caps, not the proposal text, so it is not compared
  with the proposal's `sha256`.) One accepted proposal MAY be carried out by more than one change.

### 10.2 The lessons file

Before an offload, a daemon reads every row it is about to move (its **record walk**), and compacts what they teach
into one paper, the **lessons file**, `papers/lessons.md`: a paper like any other, changed only by an approved
`change` row (LOCK-3), fingerprinted by every seal (SEAL-2), left out of a public export with the other papers'
texts, and never moved by an offload. The walk proposes the whole new file; the owner accepts it or not, as any
proposal (GROW-3), and the old one stays in force until then. It is a paper, so it cannot change the caps.

- **[LESS-1]** A paper named `lessons.md` MUST NOT be longer than 16,384 bytes, and its bytes MUST be UTF-8 text (they
  decode as UTF-8; no other rule on its characters). A checker refuses one that breaks this rule where the disc holds
  its text: the member `papers/lessons.md` (a public disc holds none, and a `change` row holds only its digest). A
  writer MUST refuse to write one, in a change or in the text of a proposal that targets it.
- **[LESS-2]** A writer MUST write `"via": "walk"` in the data of every `propose` row the record walk makes, and in no
  other. As with REFL-2, a checker cannot tell which program wrote a row, so it checks only GROW-1's form of `via`;
  that a writer kept to this is one of the things a disc does not show (section 16).

## 11. Owner decisions

Every row the owner decides (a roles statement, a `change`, an `accept` or a `decline`) carries, in its data, a
**decision object** (`decision`) and an **approval** of it (`approval`), so that the log key alone cannot forge one,
and, where the roles judging it hold `pq`, a post-quantum approval of the same decision (`approval_pq`, section
3.3.1), and, on a roles statement that names a new pq key, that key's signature of it (`approval_pq_new`, PQ-7).
The row's **statement** is its data without `decision`, `approval`, `approval_pq` and `approval_pq_new`. The decision says exactly what the row does;
the approval is by a key that the roles judging its row authorise for it (for a lock row, the roles in force before
it, ROLE-5 and ROLE-6, which for the first roles row are that statement's own owners, ROLE-5; for a growth decision,
the roles as of its `lock_row`, ROLE-6); the checker recomputes the decision's
hash H (APR-1) and checks the approval against it.

| field | type | meaning |
|---|---|---|
| `v` | integer | 1: this version of the decision object |
| `agent` | digest | the disc's agent value (section 9.4) |
| `item` | string | what is decided: `change`, `roles`, or `proposal:<proposal id>` for a growth decision |
| `action` | string | `approve`, or `decline` for a decline row |
| `target` | string | what it changes: a change's `target`; `roles`; or a growth decision's proposal's `target` |
| `before_sha256` | digest or null | the target's digest before: a change's `from`; the statement digest of the roles row before (null for the first); null for a growth decision |
| `after_sha256` | digest or null | the target's digest after: a change's `to`; the roles row's own statement digest; a growth decision's proposal's `sha256` |
| `diff_sha256` | digest | the digest of the JCS bytes of the row's statement: everything the row says beside its decision and approval |
| `after_row` | digest | the digest of the row before the decision's own row, in the log it is recorded in: the decision's row's own `prev` (ROW-4, APR-12), or `sha256:` and 64 zeros if the decision's row is the log's first |
| `lock_row` | digest | a growth decision (`accept`, `decline`) only: the digest of a lock row, the lock log's last row when it was made; the decision is judged by the roles as of that row (section 9.4, ROLE-6) |
| `growth_row` | digest | a roles statement's decision only: the digest of the growth log's last row when it was approved, or `sha256:` and 64 zeros if the growth log was empty (ROLE-8) |
| `issued_at` | time | when the decision was made, by the signer's clock |
| `expires_at` | time | after which it may not be recorded, by the same clock (APR-13 compares it with the row's `time`, which the writer gives) |
| `nonce` | string | 16 to 128 characters of `A-Z`, `a-z`, `0-9`, `_` and `-`, new for each decision |
| `reason` | string | a decline only: why, in the owner's words (not empty) |
| `line` | string | a decline only: the line the owner draws for later proposals (may be empty) |

An approval, by kind:

| field | type | meaning |
|---|---|---|
| `kind` | string | `ed25519`, `es256` or `webauthn-es256` |
| `key` | digest | the fingerprint of the approving key, which a roles statement names with this kind |
| `sig` | string | the canonical base64 of the signature: 64 bytes for `ed25519` (APR-3), DER for `es256` (APR-6) and `webauthn-es256` (APR-8) |
| `credential_id` | string | `webauthn-es256` only: the canonical base64 of the assertion's credential ID |
| `authenticator_data` | string | `webauthn-es256` only: the canonical base64 of authenticatorData, as the authenticator gave it |
| `client_data_json` | string | `webauthn-es256` only: the canonical base64 of clientDataJSON, the bytes the browser gave, never parsed and written again |

- **[APR-10]** `decision` MUST hold exactly the fields of the decision table, of their types: `reason` and `line`
  present in a decline row's decision and in no other, a decline's `reason` not empty; `lock_row` present in an
  `accept` or `decline` row's decision and in no other; `growth_row` present in a roles row's decision and in no
  other; `v` MUST be 1.
- **[APR-11]** `agent` MUST be the disc's agent value: the digest of the JCS bytes of the statement of the disc's
  first roles row (section 9.4). A decision made for another disc fails here.
- **[APR-12]** `item`, `action`, `target`, `before_sha256`, `after_sha256`, `diff_sha256` and `after_row` MUST be
  what the row they are in needs: for a `change` row, item `change`, action `approve`, its `target`, `from`, `to`
  and the digest of its statement; for a roles row, as ROLE-5 gives; for an `accept` or `decline`, as GROW-3 gives;
  and, for every row, `after_row` equal to the row's `prev`, which ROW-4 makes the digest of the row before it in
  its log (the genesis value for row 0). So the decision binds every field of the row's statement, its `note` and
  `growth` included, through `diff_sha256`, and its place, through `after_row`: a decision must be approved in
  order, and one overtaken by another row of its log must be made again ("What the place binds", section 9.4).
- **[APR-13]** `issued_at` MUST be earlier than `expires_at`, and the row's `time` MUST NOT be later than
  `expires_at`: a writer records no decision that has expired by its own clock, and a checker refuses one recorded
  after its expiry by the row's time. (Both compare clocks no check can see. The row's `time` is the writer's, so
  expiry binds only a writer that keeps to this rule: the holder of the log key can record an approval after its
  expiry by giving its row an earlier `time`, at the place the decision names. Section 16, "Rolling back the
  owner's decisions, or a decision never recorded".)
- **[APR-14]** `nonce` MUST be in the table's form, and two decisions in a disc, in any of its logs, MUST NOT share
  one: a checker MUST refuse every decision whose nonce an earlier decision in the disc used (the lock log is read
  first, then the growth log). Each decision can be recorded once.
- **[APR-15]** `approval` MUST hold exactly the fields of the approval table for its kind, of their types, with
  `kind` one of the three, `key` the fingerprint of a key of that kind that the roles authorise for this row (ROLE-5,
  ROLE-6: for a lock row, the roles in force before it, or the statement's own owners for the first roles row; for a
  growth decision, the roles as of its `lock_row`), and `sig`, `credential_id`, `authenticator_data` and `client_data_json` canonical base64.
  It MUST be an approval of H, the decision's hash, by that key, in its kind: APR-3 for `ed25519`, APR-6 for
  `es256`, and APR-8 and APR-9 for `webauthn-es256`, with the roles statement's entry for the key as the
  registration.
- **[APR-16]** A writer MUST record an approval exactly as it was given, and MUST NOT make one: with the log key,
  with any key it holds for another role (a witness's key among them), or with any key the roles at the decision's place do
  not authorise for it. A writer that is given a key file to approve with MUST refuse it, before it signs
  anything, when it is the log key, a witness's key (type 0x04), or a key the roles at the decision's place do not
  authorise, judging by the key itself, never by a file's name; and it MUST refuse to record any decision or
  approval that a checker would refuse (APR-10 to APR-15, ROLE-6, ROLE-8), a decision whose `after_row` is no longer
  the last row of its log among them, saying that the decision is to be made again. A writer that prints a decision
  for a signer elsewhere MUST print beside it the fingerprint of the log key and of each key the roles at its place
  authorise to approve it, so that a signing tool can refuse a key it must not sign with, before it signs. A signing
  tool that judges a key by those printed facts (as `trigpoint-disc approve` judges it by the decision file) refuses
  only as well as the facts are true: whoever can edit the file can make it name the log key as an approver, and the
  tool then signs. What such an approval meets after that does not rest on the file: a writer that records
  approvals refuses it (APR-15 against the roles the disc holds, ROLE-4), and so does a checker. A signing tool
  of this repository that is given a decision file MUST sign only H, computed by itself from the file's decision
  object (APR-1), never an `h` the file gives; MUST refuse, before it signs, a decision that is not in the form of
  APR-10, and a file whose `h` or `challenge` is not that H; and MUST show, before it signs, what it approves: the
  decision's item, action, target, digests, agent, place, times, and H. Given the place the decision was made for
  (`trigpoint-disc approve --place`), it MUST also check the decision against that place before it signs, and
  judge the key by the roles there, not by the file's facts: the decision is in form (APR-10), for this disc
  (APR-11); its item names a lock row or a proposal the growth log holds and has not decided, its target is that
  row's, its `before_sha256` is what the target holds now and, for a growth decision, its `after_sha256` is the
  proposal's digest (APR-12); its `after_row` is the last row of its log now (APR-12); a growth decision's
  `lock_row` and a roles statement's `growth_row` meet ROLE-6 and ROLE-8 there; it has not expired by the
  signer's clock (APR-13); its nonce is new to the disc (APR-14); the key is not the log key and is one the roles
  at the decision's place authorise; and the file's roles facts are the place's. A change's or a roles statement's
  `after_sha256`, and `diff_sha256`, are not checked there: the place does not hold the row they describe until it
  is written, and the writer that records the approval checks them. The same holds for an `approval_pq` (section
  3.3.1): a writer MUST record it exactly as given and MUST NOT make one; it MUST refuse, before it signs or writes
  anything, a decision of an item that the roles judging it require an approval_pq for and that comes without one
  (PQ-4), whatever the route (a key file given to approve with is refused then, since the writer would have to make
  the approval_pq), a roles statement that names a new pq key and comes without an `approval_pq_new` by it (PQ-7;
  a key file is refused then too), and an approval_pq or approval_pq_new that a checker would refuse (PQ-2, PQ-4 to
  PQ-7, its index and top part judged against those the disc's signatures used, and its order against the rows its
  decision binds); and a writer that prints a decision for a signer elsewhere MUST print beside it, when those roles
  require an approval_pq, the pq key's fingerprint (`trigpoint-disc decision` prints it as `roles.pq_key`), and, when
  the statement names a new pq key, that key's (`roles.pq_new_key`), so that the decision goes to those keys' holders
  as well.

Times are the writer's and the signer's. A row's `time` is the writer's clock; a decision's `issued_at` and
`expires_at` are the clock of whoever made the decision (a phone's, or the daemon's when it builds the decision for
an outside signer). Neither is a trusted time: APR-13 only compares them as text. Which roles are in force for a
row is never read from a time: it is read from the row's place (ROLE-6, ROLE-8).

### 11.1 Ledger changes

| field | type | meaning |
|---|---|---|
| `target` | string | `paper:<paper name>`, `caps`, `reflection`, `witnesses`, or (in the sealed-run profile) `sealed-run` |
| `from` | digest or null | the target's digest before the change; null if it was not set |
| `to` | digest or null | the digest after the change; null removes a paper, or the witnesses named |
| `value` | any | for `reflection`, `witnesses` and `sealed-run` with `to` not null: the new content itself (an object, an array, an object), whose JCS bytes `to` is the digest of |
| `growth` | proposal id | optional: the accepted proposal this change carries out |
| `note` | string | optional |
| `decision` | object | the decision (section 11) |
| `approval` | object | its approval (APR-15) |
| `approval_pq` | object | optional: its post-quantum approval (section 3.3.1, PQ-2, PQ-4); a change row holds no `approval_pq_new` (PQ-7) |

A paper's digest is that of its bytes, the member `papers/<name>`; the caps' is that of `lock/caps.json`; the
reflection slot's, the witnesses' and the sealed_run block's are those of the JCS bytes of the value, which lives in
the manifest (section 8.3) and in the row.

Replay: start with no papers, no caps and none of the other targets set. For each `change` row in order (roles rows
change none of them), the target's current digest (or null) is compared with `from` (CHG-1); then the target takes
`to`. A `to` of null removes the paper, or the witnesses, from the state.

- **[CHG-1]** A `change` MUST have exactly these fields (optional ones may be absent), `target` MUST be `caps`,
  `reflection`, `witnesses`, `paper:` and a paper name, or, in the sealed-run profile only, `sealed-run`; `from`
  MUST equal the target's digest at that point of the replay, `from` and `to` MUST differ, and `to` MUST NOT be
  null for `caps`, `reflection` and `sealed-run`. `value` MUST be present exactly when the target is `reflection`,
  `witnesses` or `sealed-run` and `to` is not null, MUST then be a JSON object (an array for `witnesses`), and `to`
  MUST then be the digest of its JCS bytes. Every `value` of a `change` row is held, as its row records it and whether or not a later change replaces it, to
  the rules of the manifest field it sets that read the value alone: for `reflection`, REFL-1, with exactly the
  fields of section 9.3's table (another, `schedule` among them, is refused under REFL-1, but for a replaced value
  in the earlier form REFL-1 allows) and, in the sealed-run profile, SRUN-12's budget of zeros and `max_gap_s` of
  0; for `witnesses`, PWIT-2, its bound of 256 included (a longer list is refused without reading its keys); for
  `sealed-run`, SRUN-1, except its rule that the operator's key equal `keys.log`, which compares the block with the
  manifest and so binds only the block in force (LOCK-3). A checker cites that field's requirement for each such
  failure. (FIELD-1 says the same.) A writer MUST NOT record a
  `value` that fails these rules. A checker MUST go on with the replay after a change that fails CHG-1:
  the target still takes `to` (so later failures are reported against what the ledger says), except that a row
  whose data cannot be read, or whose target is not valid, is skipped.

The **papers fingerprint** of a state is the digest of the JCS bytes of the object that maps each paper name in the
state to its digest (a removed paper is absent, not null). The states that count are those after each `change` row,
whatever its target (a change to the caps, say, leaves the papers as they were); roles rows and the empty state
before the first change do not count. Each such state is **reached**
at the `time` of the change row that first produced its fingerprint.

A fingerprint costs work in proportion to the papers its state holds, and SEAL-2 can ask for the fingerprint of
every state, so the ledger's whole cost is the papers held after each change, added up over the changes. That sum is
bounded (LOCK-2, section 14.2): at most 10,000,000. A checker adds it up during the replay, which costs nothing per
paper, and refuses a ledger beyond it before it computes any fingerprint; it then judges no seal against the
ledger's states (SEAL-2 is not judged, and the disc fails LOCK-2). A checker need compute a fingerprint only for a
state whose papers changed since the last one it computed, and only while some seal names a fingerprint it has not
yet found.

## 12. The seal row

A `seal` row in an agent disc's `record` log fixes the digests its writer supplied for what the agent ran on: the
harness, the brain and the papers. It fixes those digests, not what the agent ran on.

| field | type | meaning |
|---|---|---|
| `harness` | object | `name` (string) and `sha256` (digest): the program that runs the agent, as the writer names it |
| `brain` | object | `name` (string) and `sha256` (digest): the model, and a fingerprint of how it is reached, as the writer names them |
| `papers` | digest | the papers fingerprint (section 11.1) of the papers the writer says the agent was given |

SEAL-1 and SEAL-2 apply to `seal` rows in an agent disc's `record` log only. In any other log, of either profile
(a log of the user's own, say), `seal` is an ordinary row type whose data is free, as any other type's is (FIELD-1):
neither rule reads it, and a writer writes it as it writes any other row. A sealed-run disc's `record` holds no
`seal` row: its candidates' fingerprints are their intake records (section 18.2), and a row of type `seal` there
fails SRUN-8. An archive's `record` log is a copy of an agent disc's (section 18.3), so SEAL-1 and SEAL-2 apply to it
as to that disc's.

- **[SEAL-1]** In the agent and archive profiles, the `record` log MUST hold at least one row of type `seal`, and every `seal` row
  of that log MUST have exactly these data fields, of these types, with `harness` and `brain` each holding exactly
  `name` and `sha256`.
- **[SEAL-2]** In the agent and archive profiles, the `papers` of each `seal` row of the `record` log MUST be the fingerprint of
  some state of the ledger replay (section 11.1), reached
  at a time not later than the seal row's `time`. (A seal naming papers no approved change set, or set only
  after the seal by the writer's clock, fails here. A decision binds its place in its own log, and across the lock
  and growth logs, but not its row's `time`, and a seal row in the record log has no place among them; so this
  orders seals and changes by the times the writer gave, section 16.)

What `harness.sha256` and `brain.sha256` are digests of is up to the harness. A checker cannot check that they name
the software that actually ran, nor that the papers a seal names were the ones in use (section 16). SEAL-2 shows
only that the papers it names are a state the approved changes had reached by the seal row's `time`, as the
writer's clock gives it.

## 13. The export

### 13.1 The container

An export is one file: a POSIX ustar archive, uncompressed, with this layout.

- **[EXP-1]** The archive MUST hold `manifest.json`, then `manifest.sig`, then each member in the order of `members`,
  then two 512-byte blocks of zeros, and nothing after them.
- **[EXP-2]** Each entry MUST be a 512-byte header followed by the member's bytes, padded with zeros to a multiple of
  512. The header MUST be byte-identical to the one built by these rules: `name` the path, NUL-filled to 100 bytes;
  `mode` `0000644`; `uid` and `gid` `0000000`; `size` 11 octal digits; `mtime` 11 octal digits of the whole seconds
  of `as_of` since 1970-01-01T00:00:00Z; each of those fields ending in one NUL; `chksum` as ustar gives (6 octal
  digits, a NUL, a space), the sum of the header's bytes with the checksum field counted as spaces; `typeflag` `0`;
  `linkname` all NUL; `magic` `ustar` and a NUL; `version` `00`; `uname` and `gname` all NUL; `devmajor` and
  `devminor` `0000000` and a NUL; `prefix` all NUL; the last 12 bytes NUL.

Eleven octal digits hold a `size` of at most 8,589,934,591 bytes (8 GiB less one byte), so a member of that size
can be put in an export, and a larger one cannot. No requirement bounds a member's size in a place, so a place can hold such a
member and pass its check; a writer cannot export it (`trigpoint-disc export` refuses it, exit 1, citing EXP-2).

By EXP-2 (`typeflag` `0`, `linkname` all NUL, `name` a member path) and MEM-1 (no absolute path, no component `.`
or `..`), an entry that is a link, a directory, an absolute path or a path with `..` is refused, and two exports of
the same disc are byte-identical. An export that imports writes a place that exports to the same bytes (IMP-2),
since the only bytes an export may hold beyond its members are the ones these rules build. `manifest.sig` holds
exactly the log key's signature line (MSIG-2), so it carries no bytes the log key did not sign either.

Every byte of an export is a header, a member's bytes, padding, or the two closing zero blocks, and a checker checks
each: a header against the one EXP-2 builds, the padding after a member's bytes for zeros (EXP-2: a byte of padding
that is not zero is refused, so nothing unsigned rides in it), and the closing blocks and what follows them (EXP-1).
With no readable manifest, and so no time, a checker still compares every field of each header but `mtime` and the
checksum that covers it (VER-1).

- **[EXP-3]** A writer that exports a place MUST first check it as section 14 does, with no pins, and MUST write no
  export when any check fails. A public export is checked as it will be written: after its manifest is signed
  afresh (section 13.3). `trigpoint-disc export` writes the file
  under a temporary name beside it and gives it its name only when it is whole.


### 13.2 Import

- **[IMP-1]** An importer MUST check the whole export as section 14 does before it writes anything, with the pins its
  own user gives (`--owner`, `--witness`, `--known`, `--refusal`, as a checker takes them), and MUST write nothing
  unless the result is *witnessed*, *consistent-unwitnessed* or *unanchored*. A result of *fails* or *diverged*
  writes nothing, and a pin that VER-7 refuses stops the import before it reads further. An importer reads its
  pins by VER-7's rules, a key pin's form deciding whether it is a key or a file among them. An importer run as a
  command MUST exit with VER-8's statuses: 0 when it wrote the place; 1 only when the result is *fails*; 3 when it
  is *diverged*; and 2 for anything that is not a result about the disc: a pin VER-7 refuses (an `--owner` given
  more than once among them), arguments it cannot use, an export file it cannot open or read, a target folder that
  is not empty (IMP-2), paths that differ only in case (IMP-2), a place it cannot write, and a write that stops
  part way, a disk that fills among them (IMP-3). Bytes it could read that are not a whole container (an empty or a
  cut file, say) are an export that fails EXP-1: *fails*, exit 1. So exit 1 means that the result is the word
  *fails*: in every case but one, the export fails a check; the one other case is a *fails* that is no conformance
  result (VER-1), a fault of the checker, which its own line says (VER-8).
- **[IMP-2]** An importer MUST write only into a directory that does not exist or is empty, and MUST write
  `manifest.json`, `manifest.sig` and every member at its path with exactly the bytes of the export. Before it writes
  anything, it MUST refuse an export whose paths collide. Two kinds of collision are faults of the disc, which its
  check finds first: one path twice breaks MAN-5 (and EXP-1, in an export), and a file at a path another member
  needs as a folder breaks MEM-1; the result is *fails*, and the importer writes nothing and exits 1 (IMP-1), as
  the checker does. The third kind is not: two paths that differ only in case pass every check, since a disc may
  hold both, but a case-insensitive file system would take them for one file. An importer MUST refuse to write
  them, and that refusal is not a result about the disc: it writes nothing and exits 2 (IMP-1).
  (`trigpoint-disc import` refuses them on every system, so that one export imports the same way everywhere.)
  Exporting the place it wrote gives a file byte-identical to the one it read. A target that is not an empty
  directory is not a result about the disc either: the importer writes nothing and exits 2 (IMP-1).
- **[IMP-3]** An importer MUST write the place whole or not at all: an import that stops part way on an error the
  importer sees (a full disk, a write refused) MUST leave nothing at the place and nothing beside it, and exits 2
  (IMP-1). `trigpoint-disc import` writes every file into a new folder beside the place, which takes the place's
  name only when every file is in it. An import killed outright (by a signal it cannot catch, or a machine that
  stops) sees no error, so this does not bind it: it leaves nothing at the place, since the place's name is taken
  only at the end, but it can leave that new folder beside the place (a name that begins `.import-`), which the
  next import does not use and which can be removed by hand.

A disc with cut logs (section 9.5) exports and imports as any disc: a cut log is a log, whose file begins at its
cut. An archive exports and imports as any disc too; the place an importer writes from it is an archive, in which no
writer writes (ARC-2).

### 13.3 What an export leaves out

`left_out` lists, by kind, what is not in the export. Kinds: `private-keys`, `secrets`, `do-not-name-lists` (a
do-not-name list is defined in section 1.1), `papers-content`, `growth-content`.

- **[PUB-1]** `left_out` MUST be sorted by bytes, MUST hold no kind twice, and MUST hold only the five kinds above. It
  MUST list `private-keys`, `secrets` and `do-not-name-lists` in every disc. If `public` is true it MUST also list
  `papers-content` and `growth-content`; if `public` is false it MUST NOT list them. Those three kinds are a
  declaration the format requires of every writer, not a finding: a disc that lists `secrets` may still hold one
  (MEM-5 finds only known key markers; section 16).
- **[PUB-2]** A public export MUST hold no `papers/` and no `growth/` member, and keeps the papers' and proposals'
  digests in the manifest and every row of every log. Those digests are plain SHA-256 of the texts, with no salt, so
  anyone who can guess a text (a short one, or one made from a template) can confirm the guess against its digest:
  a public export hides a text only as well as the text resists guessing.

## 14. Checking a disc

A checker reads one export (or one place) and, optionally, things its user already holds:

- `--owner KEY`: the root key the user expects, the key that approved the disc's first roles statement, in any of
  the three kinds, written in one of the **key literal** forms: the base64 of a 32-byte Ed25519 key (exactly 44
  characters); an Ed25519 verifier key of type 0x01 (NOTE-2) whose name is `trigpoint/D/owner`, which also names
  the disc D it is for (a verifier key under any other name is not a key literal, VER-7);
  `es256:` and the canonical base64 of the 65-byte P-256 point; `webauthn-es256:` and the same; `<kind>:` and a
  fingerprint (APR-2), `<kind>` one of `ed25519`, `es256` and `webauthn-es256`, which pins that key by its kind and
  fingerprint (`trigpoint-verify` prints every key in this form); a bare fingerprint, which pins the key with that
  fingerprint, of whichever kind; or a file holding one of these (an argument in the form of a key is always the
  key, VER-7);
- `--witness VKEY`: a witness key the user trusts, a verifier key of type 0x04 (repeatable);
- `--known NOTE`: a checkpoint of one of the disc's logs that the user held before, signed by the log key
  (repeatable);
- `--refusal FILE`: a witness's refusal record (section 15.4) (repeatable).

A checker also takes **archives** (`--archive A`, repeatable): archive discs (section 9.5) that the disc's offloaded
rows name, each checked alone and then against the disc (ARC-3). An archive is not a pin: it is checked, never
trusted, and the user's `--owner` and `--witness` pins apply to it as to the disc.

These are the user's **pins**: keys and checkpoints that reach the checker by a way the disc does not control.

- **[VER-1]** A checker MUST run every check in this document, except where a requirement lets it stop (a profile
  version 0 does not define, MAN-2; a disc beyond a bound of MEM-7; a manifest it cannot read, below; and the checks that
  depend on one it could not finish, below), and report every failure it finds, each naming what
  failed and citing the identifier of a requirement the disc breaks. Every identifier it cites MUST be one the disc
  breaks: it MUST NOT cite a requirement the disc meets, or a requirement on the checker itself. It MAY cite more
  than one requirement for one fault (a member missing from an export breaks MEM-3 and EXP-1, and MAN-4 as well if it
  is a paper), MAY report one fault more than once, and need not cite every requirement a fault breaks. Past a
  number of failures it states, a checker MAY report the further failures of one requirement on one log's rows as
  a single line that gives their count and cites that requirement, rather than one line each (`trigpoint-verify`
  lists the first five failures of each log's rows, then one such line per requirement); each requirement broken
  is still cited. It MUST NOT
  give a result word other than *fails* if any check fails. A checker that cannot finish a check on some input (a
  fault of the checker, not of the disc: `trigpoint-verify` gives it the class `checker-error`) MUST give *fails*,
  MUST say so on a line that cites no identifier, and MUST go on with the checks that do not depend on it. A *fails*
  whose every reason is such a fault is **no conformance result**: it is not a verdict about the disc, and a second
  checker need not match it. A checker
  MUST report it as such, in every output it offers (on a line of its own whose text tells it apart from the reason
  lines and from a *fails* that is a verdict, or, in an output that has no lines, such as `--json`, in a field of
  its own) (`trigpoint-verify` prints `no conformance result: ...` just before the
  result line, and `"is_verdict": false` in `--json`). A *fails* with at least one reason that cites a rule
  the disc breaks is a verdict, even when a fault of the checker is reported beside it. When `manifest.json` is
  missing, cannot be parsed, is not an object or has no valid `disc`, it MUST still run the checks that need no
  manifest (the container, EXP-1 and EXP-2; member paths, MEM-1; a place's contents, MEM-6; and both scans of
  MEM-5, the private-key scan and the do-not-name scan of the paper names and proposal ids in member paths) and
  report what they find, and MAY stop
  there; the result is *fails*.
- **[VER-2]** With `--owner`, a checker MUST report *diverged* for a disc whose first roles statement was approved by
  another key than the pin, or, when the pin names a kind, by a key of another kind (the pin's kind and fingerprint
  are compared with the approval's, APR-15; a bare fingerprint is compared with the approval's fingerprint alone),
  or for a disc whose id is not E when the pin is a verifier key named `trigpoint/E/owner` (the pin is for
  another disc); and *fails* if a check fails as well (VER-3). The pin matches only through an approval
  of the first roles statement that holds. (A verifier key whose name is not of the form `trigpoint/<disc id>/owner`
  is no pin at all: VER-7.)
- **[VER-3]** A checker MUST give exactly one result, chosen in this order:
  1. *fails*, with every reason, if any check fails;
  2. *diverged*, with every reason, if the disc holds together but conflicts with a pin: the `--owner` pin
     (VER-2); a `--known` checkpoint that is for another disc (its origin is not `trigpoint/D/` and a log name, D
     being this disc's id), names a log the disc does not have, has extension lines, is not signed by the disc's
     `keys.log` (for example, the disc was re-keyed), is larger than its log's row count, or whose root differs
     from the tree at its size (for a size below a log's cut, section 9.5, the tree of the rows the archive given
     with `--archive` holds; with no such archive given the checkpoint is not judged, and the checker MUST say so,
     naming the pin, the cut it lies below and the archive, by its period, that would judge it: it is never passed
     over in silence, and never lifts the log; one that matches lifts the log (VER-4) only when every archive between
     that one and the cut is given too, so that the rows it covers are chained to the disc's own, ARC-3); two `--known` checkpoints of one log at one size that disagree; or a refusal record
     that makes it so (VER-6). A cosignature never makes the result *diverged*: one by a trusted witness that does
     not check fails WIT-5, so the result is *fails*;
  3. otherwise the weakest of the per-log results below, over every log of the disc that has rows. An empty log
     (0 rows) has no result of its own and is left out (VER-4).
- **[VER-4]** A checker MUST judge each log as follows.
  - **witnessed** if a trusted witness (a `--witness` key) cosigned the log's largest checkpoint, and the same
    witness also cosigned a checkpoint of the same log whose size is at least 1 and strictly smaller, with a
    timestamp strictly earlier than its timestamp on the largest. "The same witness" means the same verifier key:
    the same key name and public key, and so the same key ID (NOTE-2). Two `--witness` pins with one public key
    under two names are two witnesses, and a cosignature line counts only for the one whose name and key ID it
    carries. Equal timestamps never show continuity. What
    *witnessed* shows about the rows is narrow: section 16 says how ("History above the smaller checkpoint, for a *witnessed* log").
    `trigpoint-verify` prints, on each log's `newest:` line, the smaller size and both times. A log with exactly one
    row is never witnessed: it has no checkpoint of size at least 1 below its largest.
  - **consistent-unwitnessed** if it is not witnessed but something the user pinned binds it:
    - the `--owner` key matched (VER-2). This binds every log's key, logs no witness has seen included: the pinned
      key approved the first roles statement, each later one was approved by an owner of the one before (ROLE-5),
      the last names the log key (ROLE-7), and the log key signs the manifest and every checkpoint, so which key
      signed each log is bound by the pinned key through approvals and signatures the checker checked. It binds
      no log's history: the log key can still cut a log back, write new rows after the cut and sign again, so a
      log that holds no owner decision (the record log, say) can be rewritten whole (section 16, "History before
      anyone outside looked");
    - a trusted witness cosigned one of its checkpoints of size at least 1; or
    - a `--known` checkpoint of size at least 1 is consistent with it.

    A `--known` checkpoint at size 0 and a trusted cosignature at size 0 each bind nothing (every log extends the
    empty tree) and lift no log. Only the `--known` checkpoint can still make the result *diverged* (VER-3: one
    whose root is not the empty tree's, say, or that the disc's log key did not sign); a trusted cosignature, at size
    0 or any other, that does not check is a failure of WIT-5, so the result is *fails*. The checkpoints inside a
    refusal record never lift a log either; they can only make the result *diverged* (VER-6).
  - **unanchored** otherwise: no key used for the log is a key the user pinned, or bound by one through a signature
    the checker checked, and no checkpoint the user holds binds it. (A pinned key or checkpoint used only at size 0
    binds nothing, so it does not count.) Every key the log rests on came from the disc itself.

  These three apply to a log that has rows. **An empty log (0 rows) has no result of its own**: it is never
  *witnessed*, and it is left out of the disc's result (VER-3); `trigpoint-verify` shows it as `empty`.
  There is no history at size 0 for anything to bind: every log extends the empty tree, so a cosignature or a
  `--known` checkpoint at size 0 shows nothing about what the log holds. A sealed-run disc, whose `growth` log is
  always empty (SRUN-12), takes its result from its other logs.

  The order from strongest to weakest is witnessed, consistent-unwitnessed, unanchored.
- **[VER-5]** In its full report (VER-11), a checker MUST say what it could not check: at least these items of
  section 16, each where it applies. For every disc: "That nothing else happened", "That the rows are true", "That
  the lock was kept", "That the reflection slot was kept to" and "That this is the newest copy" (VER-10). When no
  `--owner` was given: "The roles statement's root". When the disc holds cosignatures by keys the user did not trust:
  "Cosignatures by keys the user did not name", listing them by key name (below). Whenever a log with rows is not
  *witnessed*, whatever the disc's result word (a disc that *fails* or is *diverged* among them), and whatever binds it (it is *unanchored*, or *consistent-unwitnessed* for any reason: through `--owner`
  alone, a first sighting, a `--known` checkpoint, or a trusted witness's cosignatures on smaller checkpoints only,
  among others): "History before anyone outside looked", naming the logs it speaks of; when the `--owner`
  pin alone binds a log, saying that the pin binds which key signed it and not its history. Whenever a log is
  *witnessed*: "History above the smaller checkpoint, for a *witnessed* log", naming the logs it speaks of, "That a
  witness kept its word" and "That a witness is someone else". For a public export: "In a public export, the papers
  and proposal texts". When the disc's offloaded rows name an archive the user did not give: "The offloaded rows,
  unless their archive is given". For a sealed-run disc: that which tests passed is the operator's word ("For a sealed-run disc:
  that its record was written honestly while the run went on"). Every other item of section 16 holds for every disc whether or not a
  checker says it, and a checker MAY say more. It MUST say, for each kind of signature it checked, which key it
  used, whether that key was pinned, bound by a pinned key (VER-4), or came from the disc, and that key's declared
  custody (KEY-2). The kinds include, on a sealed-run disc, the statements and cosignatures of each run signer. It
  MUST list, by key name, the cosignatures by keys the user did not trust, as things it could not check, and MUST
  list each `--refusal` record that did not count, with why. The kinds of signature it names include `manifest.sig`
  and the checkpoints (the log key), the first roles statement's approval (the root) and, for each key whose
  approvals held, what it approved.
- **[VER-6]** A checker judges a refusal record (section 15.4) only against the log key it names (`log_key`), and
  only by its two checkpoints, in these steps:
  - *Its form.* A record is in the form of section 15.4 when its bytes are the JCS bytes of an object with exactly
    the fields of the table, of their types, with `format`, `status` and `reason` among the values listed there
    and `status` one that its `reason` takes there (`fork` takes 400, 409 or 422; `inconsistent` takes 422 only, so
    a record with reason `inconsistent` and status 400 or 409 is not in that form), followed by at most one newline; its `witness` is a verifier key of type 0x04; its `log_key` is a verifier key
    of type 0x01; its `proof` holds at most 63 strings, each the canonical base64 of 32 bytes; `held` and
    `offered` are each the canonical base64 of the bytes of a signed note (NOTE-1) whose text is a checkpoint
    (CKPT-1) with the record's `origin`; and its `sig` is a string. `old` and `time` are integers, and nothing more
    is asked of them for form: a negative one is in form (JCS-3 bounds both at -(2^53 - 1) and 2^53 - 1), and since a
    record is judged only by its two checkpoints, neither is judged. Whether `sig` is the canonical base64 of a valid
    signature (WTN-8) is not a matter of form: a record whose `sig` is not is in form and badly signed, and is
    listed (below). That is a check of form only: whether `held` and `offered` carry the log key's signature is judged in the steps below. A
    `--refusal` file that is not in that form (for example, bytes that are not JSON, or JSON that holds a field the
    table does not list) is a pin that is not well formed: the checker gives no result (VER-7), and never ignores
    it, so a record's form can never be spoiled to hide what its checkpoints show.
  - *Records that are only listed.* A record in that form that is badly signed, by a witness the user did not
    trust, for an origin that is not one of the disc's logs, or made under a log key that is not the disc's for that
    log, MUST be listed in the report and MUST NOT make the result *diverged*.
  - *Records that are judged.* A record is by a **trusted witness** only when its `witness` is exactly a verifier
    key the user pinned with `--witness`: the same key name and the same public key, as VER-4 says of cosignatures;
    a record whose `witness` names a pinned public key under another name, or a pinned name with another key, is by
    a witness the user did not trust, and is only listed. Given a record in that form that is signed by a trusted
    witness, names the origin of
    one of the disc's logs, and names as its `log_key` the disc's log key for that log (`keys.log`, under the key
    name `trigpoint/D/L`), a checker judges each of its two checkpoints that carries a valid signature by that key,
    and MUST report *diverged* if, and only if, one of these holds: a checkpoint it judges is larger than the log's
    row count, or has another root at its size than the disc's own rows (the two ways VER-3 reconciles a `--known`
    checkpoint with the rows; VER-3's other cases for a `--known`, such as extension lines, do not apply: a record's
    checkpoint with extension lines whose size and root agree with the rows is not a conflict); or both checkpoints
    carry that signature and are of one size with different roots. A checkpoint in the
    record that carries no valid signature by the disc's log key was made under another log key (a checkpoint the
    witness held from before the log key changed, say): the checker MUST NOT judge it, and it never makes the result
    *diverged*. So a record that names the disc's log key over a checkpoint that key did not sign is in form, and is
    listed (that checkpoint not judged), neither refused nor *diverged*.
  - *Judged records that move nothing.* A record whose checkpoints all either reconcile with the rows or are not
    judged MUST be listed in the report and MUST NOT make the result *diverged*, whatever it refused and whatever its
    `reason`, `status`, `old` or `proof` say: it shows only that the request the witness was sent did not hold (a
    bad proof, or an old size that was not the one it held), which anyone holding a public checkpoint can cause.
    Such a record is not counted as corroboration either. A checker MUST NOT judge a record by whether its
    `reason`, `status`, `old` or `proof` fit its two checkpoints: the checkpoints, signed by the log key, are the
    evidence.
  - *What this rests on.* A record made under a log key other than the one the disc now uses, whether its `log_key`
    names another key or a checkpoint in it is signed only by another, says nothing about the disc after the change,
    and a record whose proof did not check over checkpoints that lie on the rows shows only a bad request: neither
    ever makes the disc *diverged*; the checker lists each, naming why. This is what section 15.4's rule rests on: a
    refusal anyone can cause never makes an honest disc *diverged*.

A first sighting by a witness (one cosignature, no earlier one) gives consistent-unwitnessed, never witnessed: the
witness had nothing to compare with when it signed. A checker sees only the cosignatures a copy carries, so it
reads a log the same way when the copy holds a trusted witness's cosignature on a checkpoint of size 1 or more and
none by that witness on a smaller one of size 1 or more, and calls that a first sighting too (`trigpoint-verify`'s
`newest:` line does): the copy shows no more than a first sighting would, whether or not the witness had cosigned
the log before. On an empty log it gives nothing at all: an empty log has no
result of its own (VER-4).

A disc whose every log is empty cannot pass the checks: every disc names at least one paper (MAN-4), which only a
lock row can set (LOCK-3); an agent disc also needs a seal row (SEAL-1), and a sealed-run disc a record row (SRUN-9).
So such a disc is *fails* before VER-3's third step is reached. For completeness only, that step would then give *consistent-unwitnessed* when the
`--owner` pin matched and *unanchored* otherwise, never *witnessed*; this is not a case any passing disc can meet.

For the disc as a whole, the result is the weakest of its logs' (VER-3), so *unanchored* means that at least one
of its logs is bound by nothing the user pinned, even when a pin binds the others: a `--witness` that cosigned the
record log leaves an unbound lock log *unanchored*, and the disc with it.

What each result does not show, *unanchored* and *consistent-unwitnessed* through `--owner` alone among them, is in
section 16.

- **[VER-7]** A checker MUST refuse to give any result, and say why (exit status 2, VER-8), when a pin is not well
  formed: an `--owner` that is not a key literal (section 14: an Ed25519 key in 44 characters or as a verifier key
  of type 0x01 named `trigpoint/<disc id>/owner`, `es256:` or `webauthn-es256:` with a P-256 key, `<kind>:` with a
  fingerprint, or a bare fingerprint; a verifier key under any other name, or of another type, is not one); a `--witness`
  that is not a verifier key of type 0x04; an `--owner` or `--witness` key that SIG-2 or APR-4 refuses; a `--known` that is not a signed note (NOTE-1) whose text is a checkpoint
  (CKPT-1); or a `--refusal` file that is not a refusal record in the form of section 15.4, as VER-6 defines that
  form (for example, one whose bytes are not JSON, or are JSON that the form does not accept). A record in that form whose signature does
  not hold, or whose witness the user did not trust, is not covered by this: VER-6 lists it. A checker that takes
  an `--owner` or `--witness` pin either as the key itself or as a file holding it MUST decide which by the
  argument's form alone, never by what is on disk: an argument that has the form of a key (44 characters of
  canonical base64 of 32 bytes; `<name>+<8 lowercase hex digits>+<canonical base64 of 33 bytes>`; `es256:` or
  `webauthn-es256:` followed by the canonical base64 of 65 bytes; `ed25519:`, `es256:` or `webauthn-es256:`
  followed by `sha256:` and 64 lowercase hex digits; or `sha256:` and 64 lowercase hex digits; leading and trailing
  white space aside) is that key, and no file is looked up, whether or not a file of that name exists;
  any other argument is the path of a file holding the key. So a file planted under a key's name in the folder the
  checker runs in is never read in place of the key typed. A key-shaped argument that is not a key of the right
  type, or that SIG-2, APR-4 or its key ID refuses, is refused as a key. An empty argument, an argument that is neither
  in the form of a key nor names a file it can read, and an empty `--known` or `--refusal` argument, are each a
  pin that is not well formed. (A file whose name has the form of a key cannot be named this way: rename it.) A pin
  that takes one value, `--owner`, given more than once is arguments the checker cannot use (exit 2, VER-8), even
  when the values agree: a checker never keeps one and drops another unseen. `trigpoint-disc import` takes its pins
  the same way.
- **[VER-8]** A checker run as a command MUST exit with status 0 when the result is *witnessed*,
  *consistent-unwitnessed* or *unanchored*; 1 when it is *fails*; 3 when it is *diverged*; and 2 when it gives no
  result: a pin VER-7 refuses, a disc it cannot open (a place with a folder it cannot list or a file it cannot read
  among them, MEM-6), or arguments it cannot use. It MUST NOT exit 0, 1 or 3 without
  a result, or with a result whose status is another, with one exception: asked only for its help (`--help`) or
  its version (`--version`), it checks no disc, prints no result line, and exits 0. Exit 1 means the word *fails*, and that word includes a
  *fails* that is no conformance result (VER-1), a fault of the checker: the line VER-1 asks for, not the exit
  status, tells it apart. So exit 1 does not by itself mean that the disc fails a check. An importer uses the same
  statuses, with the same meanings (IMP-1): 1 only for *fails*, and 2 for whatever stops it that is not a result
  about the disc. A file it cannot open or read is no result (2); bytes it read that are not a whole container are
  *fails* (EXP-1).
- **[VER-9]** A checker's plain-text report MUST hold exactly one line that begins `result:`, and that line MUST be
  `result: ` followed by the result word and nothing else. Where the line stands, and the form of every other line,
  are the checker's own; a line that would begin `result:` for another reason (a file name holding a newline, say)
  MUST be written so that it does not.

- **[VER-10]** No result says that a disc is the newest copy of itself. A copy cut back to an earlier checkpoint and
  signed again by its log key, or an older export kept by anyone, checks the same as the newest, *witnessed*
  included: the checker sees only the checkpoints the copy carries. A log cut back to size 0 can check better than
  the newest: an empty log is left out of the disc's result (VER-3, VER-4), so emptying a log whose result was the
  weakest can raise the disc's word (a growth log cut to nothing, say, lifting a *consistent-unwitnessed* disc to
  *witnessed*). A `--known` checkpoint of that log of size 1 or more, a witness's latest given as `--known` among
  them, catches it, as it catches any cut below its size; the cosignatures a copy carries never do, since a cut
  drops those above it. A `--known` checkpoint below a log's offload cut (section 9.5) catches a rewritten history
  of the archived rows only with the archive that holds them given (VER-3). A checker MUST say so among what it could not
  check (VER-5), and MUST say in its full report (VER-11), for each log, the size of the largest checkpoint a
  trusted witness cosigned and that cosignature's time, or that there is none. (A cosignature's timestamp may be
  any number from 0 to 2^64 - 1, COSIG-1; `trigpoint-verify` shows it as a UTC time, `YYYY-MM-DDTHH:MM:SSZ`, and
  one past the end of the year 9999 as its number of seconds after 1970, which this document does not otherwise
  constrain.) When more than one trusted witness
  cosigned that checkpoint, naming any one of them, with its time, meets this: the report is informative, and the
  result does not depend on which is named. (`trigpoint-verify` prefers the one whose two cosignatures make the
  log *witnessed* (VER-4), then the one with the largest smaller checkpoint, then the latest time.) To tell whether a copy is behind
  what a witness holds, a user gets the latest checkpoint the witness holds for each log and gives it with
  `--known`: a copy behind it is then *diverged* (VER-3). A copy that passes shows only that it is not behind that
  witness's latest checkpoint. It may still lack rows the daemon holds and never sent to that witness, or sent only
  to another; nothing shows that no later rows exist. How a witness's latest checkpoint reaches the user is outside
  version 0: the witness's operator publishes it, or the user gets it by some route other than the disc; version 0
  defines no protocol to fetch it (`trigpoint-witness latest` prints it for a witness whose state you hold).
- **[VER-11]** A checker MAY offer reduced displays (`trigpoint-verify`'s default display and `--quiet` are two),
  and MUST offer the full report. VER-5, VER-10 and KEY-2 apply to the full report: a reduced display may leave out
  the lines they ask for, so a user reads the full report of the same disc and pins before relying on a result. A
  reduced display MUST still give the result line (VER-9) and, for no conformance result, the line VER-1 asks for.
  A checker's default display, where it is a reduced display, MUST also give, in every result, one line for each kind
  of pin the user gave that did not count (a `--known` checkpoint that was not judged, one at size 0, one that
  matches an archive whose link to the disc was not given, `--known` given for some logs and not others, and a
  refusal record that was only listed, VER-3, VER-6, VER-10) and the line PWIT-2 asks for, so that it is never more
  reassuring than the full report about them. Where an archive that the disc's offloaded rows name was not given
  (ARC-3), so that those rows were not checked, it MUST also give, in every result, a line saying so, and an answer it
  gives about the disc's rows MUST speak of the rows the disc holds, not of the whole record.

**What the signatures bind.** An approval (section 3.3) binds one decision object: the disc (its agent value),
what kind of row it is for, the target, the digests before and after, every other field of the row's statement
(`diff_sha256`), the signer's two times, a nonce, and its place: the row it follows in its log (`after_row`, which
must be the row's `prev`), and, across the two logs, the lock row a growth decision was made after (`lock_row`) or
the growth row a roles statement was approved after (`growth_row`). It does not bind the row's `time`. Written
again into a later row of the same disc, word for word, it fails: its place and its nonce were used (APR-12,
APR-14); and it cannot be recorded in another disc (APR-11), a disc begun again under the same id and keys among
them (ROLE-3's genesis nonce). The log key's signature on `manifest.sig` binds the
manifest's bytes, and so that the daemon assembled it; it binds no decision. A cosignature (COSIG-2) binds the
origin, the size and the root of a checkpoint, and its time; it does not bind the log key, the roles or the
manifest. So a per-log *witnessed* travels with the rows to any disc of the same id whose log has the same rows;
the whole-disc result still rests on the manifest signature and on every other log (VER-3 takes the weakest).

**Conformance.** Two conforming checkers, given the same disc and the same pins, give the same result word (VER-3)
and the same exit status (VER-8) (for a place, the same disc means the same files as the file system reports them:
the same bytes, and the same link counts and readability, MEM-6 and VER-8), unless either gives no conformance result (VER-1): a *fails* that rests only on a
fault of that checker says nothing about the disc and is not compared. Every conforming checker implements the
three profiles version 0 defines, so a disc's profile is never a reason for no conformance result: a disc with any other
`profile` breaks MAN-2, and every conforming checker gives it *fails* as a verdict. That pair, word and exit status,
is what conformance compares. The reasons are informative: two conforming checkers may give different sets of
reasons and cite different identifiers for one fault, so long as every identifier each cites is one the disc breaks
(VER-1). The wording a checker must match is PART-1's sentences and the result line (VER-9); on a sealed-run disc
the seven checks' report follows from the reasons, by SRUN-11's table, and is informative to the same degree. Where
a requirement asks a checker to say something (KEY-2's "custody: not declared", VER-1's line for no conformance
result, VER-5's items), it asks for what is said, in a place of the report's own: a quoted phrase there is
`trigpoint-verify`'s wording, which another checker need not copy, and in a display that has no lines (`--json`) the
same thing said as a field (`"is_verdict": false`, a key's `custody`) meets it.

The rest of the report's form is the checker's own. In its full report (`trigpoint-verify --detail`) it prints one
item per line, each starting with its kind, in this order:

| line | what it says |
|---|---|
| `trigpoint-verify <version>` | the program and its version |
| `file:` | the export or place checked, and an export's size in bytes |
| `disc:` | the disc id, then `profile:` and `public:` (`yes`, `no` or `?`), when the manifest names a valid disc id |
| `log L:` | the log's rows, its signed checkpoints held, the consistency proofs checked, and its per-log result (VER-4), or, for an empty log, that it has no result of its own and is left out of the disc's; for a cut log, the rows its file holds, its cut, and the period and digest of the archive its base names (section 9.5) |
| `archive:` | one per offloaded row (section 9.5): the archive's period, digest and ranges, and either `named, not given`, or `given`, with the archive's own result and whether it holds against this disc (ARC-3) |
| `newest:` | per log, the largest checkpoint a witness the user trusts cosigned, its size and the cosignature's time, or none (VER-10); and the largest smaller checkpoint the same witness cosigned earlier, with its time, or that there is none (VER-4). The times are the witness's own timestamps, by its clock, not times the checker measured |
| `key:` | which key checked a kind of signature or approval (the log key; the first roles statement's root; each key whose approvals held, and what it approved), and every key the roles in force at the end of the lock log name, as owner or approver, whether or not it approved anything; each key as `<kind>:sha256:<hex>`, the form `--owner` and `trigpoint-disc roles --remove-owner` and `--remove-approver` take; whether it was pinned, bound by a pinned key or from the disc, and its declared custody (VER-5, KEY-2); on a disc whose roles hold `pq`, the pq key too, named as such, and, among the keys whose approvals held, what its approval_pqs signed |
| `pq:` | only on a disc a roles statement of which holds `pq` (section 3.3.1): `PQ-locked since row N of the lock log`, N the first roles row that names a pq key, never "PQ-locked" alone; then, for each decision item the roles in force require an approval_pq for, the lock row of the roles statement from which they have required it without a break (`change from row A`), since the decisions the statements before it judged carry what those required, and no sentence says more; the pq key in force at the end of the lock log; and, when this version does not check approval_pq signatures (PQ-2's fallback), that it does not |
| `fails:` | one failure, as `fails: <class>: <what failed> [<identifier>]`, the identifier of a requirement the disc breaks (VER-1); a fault of the checker itself has the class `checker-error` and no identifier |
| `diverged:` | one conflict with a pin, ending with its identifier in square brackets: `[VER-2]`, `[VER-3]` or `[VER-6]` |
| `note:` | something the user gave that did not count (a refusal record that was listed, a `--known` at size 0), or, when `--known` was given for some of the disc's logs and not others, the logs no checkpoint of the user's was compared with |
| `cannot check:` | one thing the checker could not check (VER-5), including cosignatures by keys not trusted |
| `sealed-run C1 envelopes:` to `sealed-run C7 result-sheet:` | on a sealed-run disc, one line per check: `ok`, or `fails (<n>)` with the number of failures assigned to it (SRUN-11) |
| `sealed-run first failing:` | on a sealed-run disc, the first failing check's id, or `none` |
| `no conformance result:` | only when the result is no conformance result (VER-1): the line just before `result:` |
| `result:` | `result: <word>`, the last line and the only one that begins `result:` (VER-9) |

Control characters inside a line (a newline in a file name, say) are written as `\x0a` and the like, and so are the
C1 controls, the Unicode line and paragraph separators (U+0085, U+2028, U+2029) and the bidirectional controls
(written `\u2028` and the like), so each item stays one line for any reader. A character the output's encoding
cannot hold (a key name in Chinese where the output is Latin-1, say) is written as a backslash escape too
(`\u4e2d`), never an error, so the output encoding never changes the result or the exit status. A backslash in the
text is printed as it is, so these escapes are for reading: a name typed with a backslash can print as another
does. Where a printed name is given back to a tool (a witness's origins and key names, section 15.1), the tools
refuse a name that holds a backslash or a character they escape.

By default `trigpoint-verify` prints a reduced display (VER-11), its answer first, on one line: for *witnessed*,
*consistent-unwitnessed* and *unanchored*, the result word, a colon and one plain sentence (README.md, "What a result
means", gives the three); for *fails* and *diverged*, the first `fails:` or `diverged:` line itself, shown short when
it is longer than 200 characters: each fingerprint or digest of 64 hex digits by its first 8, and then, if still
too long, cut at the end of a clause (or else at a space) and marked ` ...` before the identifier it ends with. Where
an archive that the disc's offloaded rows name was not given (ARC-3), the sentence opens `the rows on this disc are
intact (its offloaded rows were not checked: give their archive with --archive)` in place of `the record is intact`.
Then, in every result, one line for each kind of pin the user gave that did not count (VER-11): a `note:` line for a
`--known` checkpoint that was not judged (VER-3), one at size 0, one that matches an archive whose link to the disc
was not given, `--known` given for some logs and not others (VER-10), and a `--refusal` record that was only listed
(VER-6), each the first of its kind with how many more; a `note:` line naming the first archive not given, with how
many more (VER-11); on a sealed-run disc, a `note:` line when a `--witness` key is one of its run signers (section 15,
"A run signer given as a witness"); and the `witness:` line for a witness the disc names of a kind this version does
not check (PWIT-2), with how many more; any `no conformance result:` line; a `more:` line that names `--detail`; and
the `result:` line. It leaves out every line the full report holds besides
these, so it shows none of the limits VER-5, VER-10 and KEY-2 ask the checker to say, and the `more:` line says
where they are.

`--quiet` is a reduced display (VER-11): it prints only the `result:` line, and before it, when the result is
*fails*, the first `fails:` line and any `no conformance result:` line, or, when the result is *diverged*, the first
`diverged:` line, or, when a `--known` checkpoint below a log's cut was not judged (VER-3), one `note:` line saying
so, or else, for a witness the disc names of a kind this version does not check (PWIT-2), one `witness:` line. It
leaves out the `key:`, `newest:` and
`cannot check:` lines, so it shows none of the limits VER-5, VER-10 and KEY-2 ask the checker to say; it is for a
caller who has read the full report of the same disc and pins. Two of `--detail`, `--json` and `--quiet` together
are arguments `trigpoint-verify` cannot use (exit 2). With `--json` it prints the full report as one object, and no `result:`
line:

| field | type | meaning |
|---|---|---|
| `result` | string | the result |
| `failures` | array | one object per failure: `class`, `spec` (the identifier) and `message` |
| `diverged` | array | the conflicts with pins, as strings |
| `notes` | array | the `note:` lines |
| `cannot_check` | array | the `cannot check:` lines |
| `keys` | array | the `key:` lines |
| `custody` | object or null | each key of the roles in force at the end of the lock log whose key entry declares a custody word: its kind and fingerprint, as `<kind>:sha256:<64 hex digits>` (the form of the `key:` lines), to that word (KEY-2), so one P-256 key named as `es256` and as `webauthn-es256` (one fingerprint, APR-2) has an entry for each kind; a key of one kind named among the owners and the approvers with two words gives the word of the first, in the order log key, owners, approvers; null if none declares one |
| `is_verdict` | boolean | false when the result is no conformance result (VER-1), so that it is not a verdict about the disc; else true. It does not say that the disc conforms: a *fails* that is a verdict has it true |
| `conformance_result` | boolean | the same value as `is_verdict`, under the name earlier release candidates of v0.1 gave it, before `is_verdict` was added, kept for callers that read it |
| `logs` | object | log name to `rows`, `checkpoints` (the sizes held), `consistency_proofs`, `status` (VER-4) and `newest_cosigned` (null, or `size`, `time` and `witness` of the largest trusted cosignature, VER-10, and `since`: null, or the `size` and `time` of the largest smaller checkpoint the same witness cosigned earlier, VER-4); `status` is `empty` for a log with no rows (VER-4); and, for a cut log only, `from`, its cut (its `rows` is then the whole tree's size, and its `checkpoints` include its base's, at the cut) |
| `archives` | array | one object per offloaded row (section 9.5), in the order of the `record` log: `period`, `archive` (the digest), `row` (its row of the `record` log), `logs` (log name to `from` and `to`), `given` (whether the user gave it), `label` (when given: the path given) and `result` (when given: the archive's own result, alone); absent for a disc with no offloaded row |
| `known_unjudged` | array | one object per `--known` checkpoint below a log's cut that no archive given could judge (VER-3): `log`, `size`, `cut`, and `period` and `archive` of the archive that would judge it; absent when there is none |
| `witnesses_not_checked` | array | one object per ML-DSA-44 witness (type 0x06) the manifest names (PWIT-2): `name`, `key_id` (8 hex digits), `kind` (`ml-dsa-44`), `key` (its verifier key) and `note` (`witness kind not checked by this version`); the text output gives each as a `witness:` line; absent when the manifest names none |
| `disc`, `profile`, `public` | | from the manifest |
| `sealed_run` | object or null | the sealed-run profile's report (section 18.2.2), or null |
| `pq` | object | present only on a disc a roles statement of which holds `pq` (section 3.3.1), so that a disc with none reads as before: `since_row` (N, the lock row of the first roles statement that set it), `key` (the pq key in force at the end of the lock log, as `<kind>:sha256:<hex>`, or null), `required_for` (its items), `required_since` (each item now required, to the lock row from which it has been required without a break, as the `pq:` line gives it) and `checked` (false when this version does not check approval_pq signatures) |

### 14.1 The result words and draft-maintainer-1f916-agent-record

The words *witnessed*, *consistent-unwitnessed*, *unanchored* and *diverged* are those of
draft-maintainer-1f916-agent-record-01 (12 August 2026), sections 3.3 and 3.6, read for this section. This format
keeps the words, and gives them meanings that differ from the draft's in these ways, each for the reason given:

- ***fails* is a fifth word.** The draft's *diverged* covers any proof that fails as well as a conflict with a pin.
  Here a disc whose own bytes, chains or signatures do not hold is *fails*, and *diverged* is kept for a disc that
  holds together but conflicts with something the user pinned (a root key, a checkpoint, a witness's refusal). The
  two call for different action: *fails* is a disc that does not hold together; *diverged* is a disc that holds
  together but is not what the user expected, which can mean a wrong pin, a re-keyed disc, a fork, or a copy that
  is behind a `--known` checkpoint (an older export, say: the commonest innocent cause). A reader who
  wants the draft's four words reads *fails* as *diverged*.
- **Continuity is read from two cosignatures.** The draft's *witnessed* needs a cosignature that asserts continuity
  from a head the witness saw before. A cosignature/v1 line does not say what the witness held when it signed, so
  this format reads continuity from the disc: the same witness cosigned a smaller checkpoint of the same log, of
  size at least 1, strictly earlier in time. Equal timestamps never count, since they cannot say which signature
  came first; a witness that follows section 15 gives every cosignature on an origin a later timestamp than the one
  before (WTN-10). c2sp.org/tlog-witness requires a witness never to cosign a checkpoint that does not extend the
  one it holds (WTN-4); section 15 says what reading continuity this way rests on, for a witness that follows
  section 15 and for a stock C2SP witness.
- **This format's *witnessed* is weaker than the draft's.** The draft's word rests on a witness asserting
  continuity; here it rests on two cosignatures by one witness and the order of their timestamps, and on that
  witness having kept the rules of section 15 (or, for a stock C2SP witness, what section 15 says *witnessed*
  assumes). A reader who knows the draft should not bring its meaning to the word here.
- **An empty log has no result of its own.** The draft refuses *witnessed* to a first observation, since a witness
  that saw a head once had nothing to compare it with. At size 0 there is nothing to compare at all: every log
  extends the empty tree, and a witness holding nothing already counts as holding size 0 (section 15.1), so a
  cosignature at size 0 constrains it no more than before it signed. Here, then, neither a cosignature nor a
  `--known` checkpoint at size 0 lifts any log, and an empty log is left out of the disc's result (VER-3, VER-4).
  A disc with an empty log, a sealed-run disc among them (its `growth` log is always empty), takes its result from
  its logs that have rows.
- **`--known` counts as a pin.** The draft's *consistent-unwitnessed* names a key the caller supplies. A checkpoint
  the user held before reaches the checker by a way the disc does not control too, so it anchors its log the same
  way, if it is of size 1 or more. A `--known` checkpoint that fails to match is *diverged*, as the draft's pin
  mismatch is; one that cannot be read is no pin at all, and the checker gives no result (VER-7).
- **Refusal records are signed, and judged by their checkpoints.** The draft's refusal record carries no
  signature; here it is signed by the witness (section 15.4), so a checker can tell whose refusal it is and trust it
  only if it trusts the witness. Each record names the log key it was made under, and is judged only against that
  key: one made under another key than the disc's is listed. A checker that holds the rows judges a record made under
  the disc's log key by its two checkpoints alone, each judged only if that key signed it: one that cannot be
  reconciled with the rows, or two roots at one size, is a conflict with the disc (*diverged*); a checkpoint that
  key did not sign was made under another key and is not judged; a record whose
  checkpoints lie on the rows (or are not judged) says only that a request did not hold, and anyone can cause that by sending a
  public checkpoint with a bad proof, so it is listed and moves nothing (VER-6).
- **A witness refuses a log key change rather than recording one.** The draft lists refusals for an invalid registry
  signature and a registry key change; here those are refused without a record (WTN-4, WTN-7), because nothing in
  them is signed by a key the witness trusts, so they are not evidence against a head.

### 14.2 Bounds

The format's bounds below make it possible for a checker to keep its work and memory near-linear in the disc; they
do not make any checker do so, and the format promises no constant: whether a given checker does is its own design.
This repository's checker (a claim about it, not about the format) reads a place one file at a time, when a check
wants it, and each log as a stream, read in parts and never held whole. Per file it keeps its size, digest, newline
count and last byte (and a log's first line); per log, the tree's frontier, the size and root of each checkpoint that
holds, the hashes the sizes and proofs it was asked about need, a proof between two successive checkpoints only
while the pass is between them (O(log n) hashes, whatever the rows between), and only the rows a later check reads
(every row of lock and growth, the record's seal rows). A line longer than a row may be is hashed, not held, except
in the record log, whose lines its reading of the offloaded rows takes whole, one at a time, whatever their length.
It reads a file again rather than keep it, and gives no result if the file changed between its readings (MEM-6). An
export it reads into memory whole, as one file. So
its memory grows with the number of a place's members and checkpoints (a few hundred bytes each), not with the bytes
of its logs. A log whose checkpoints include some signed over a wrong
root costs it one more pass over that log, made once for all of them, never one per checkpoint. The constant is
per parsed value, not per byte: a JSON text the checker parses becomes one Python object per value, so a text made
of many tiny values costs many times its size. Measured, not promised: a `manifest.json` at its bound made of empty
arrays (about 11 million of them) peaks at about 950 MiB in this checker (about 30 times the manifest's size, and
about 8 seconds), on CPython 3.13 on Linux. Where a field could ask a checker for work or memory
out of proportion to the disc, the format bounds it, and a checker refuses a disc beyond a bound before it does the
work the bound limits: a row, a manifest or a caps file longer than its bound is not parsed, JSON nested deeper than
its bound is refused before it is parsed, a place holding more files than MEM-7 allows members is refused before any
of them is read (this repository's checker lists a place's entries, opening none, and stops listing past the bound),
and a ledger beyond its bound gets no fingerprint (section 11.1). With the
bounds, the work every requirement asks of a checker is bounded (a claim about the requirements, which this
repository's checker is tested against; a checker written another way may still do more work than it needs). Not
every bound is in proportion to the disc: some are constants. The ledger's bound (LOCK-2) allows work that grows
with the square of the number of changes: a fingerprint hashes every paper its state holds, and no simple way
lets one state's fingerprint reuse another's, so this repository's checker keeps the bound rather than the work
linear. Measured, not promised: at the bound, 4,471 changes each adding a paper with a 64-character name (so
9,997,156 papers summed, about 5.1 MB of lock rows), with a seal naming a fingerprint no state has, so that every
state is fingerprinted, the fingerprints take about 1.1 seconds in this checker, and the whole check of that disc
about 8 seconds, on CPython 3.13 on Linux. Each key a roles statement names costs one key check (for an Ed25519
key, about 1 ms here, for its order), so a roles statement's cost is linear in its keys, which ROLE-4 bounds.
Each bound is part of the requirement named:

| what | bound | requirement |
|---|---|---|
| a row's line | 1,048,576 bytes | ROW-2 |
| the nesting of arrays and objects in any JSON the format reads (rows, the manifest, `lock/caps.json`, refusal records, the sealed-run documents, a `webauthn-es256` approval's clientDataJSON) | 64 levels (the outermost array or object is level 1) | JCS-2, APR-8 |
| `manifest.json` | 33,554,432 bytes | MAN-1 |
| `lock/caps.json` | 1,048,576 bytes | LOCK-1 |
| the ledger: the papers held after each change, added up over every change | 10,000,000 | LOCK-2 |
| members of a disc; entries of the manifest's `members` | 100,000 | MEM-7 |
| a member of an export (no bound in a place) | 8,589,934,591 bytes: its header's `size`, 11 octal digits | EXP-2 |
| `parts.witness.witnesses`, and the `value` of every `witnesses` change row (CHG-1) | 256 entries | PWIT-2 |
| the owners, and the approvers, of one roles statement | 64 keys each | ROLE-4 |
| a WebAuthn credential ID | 1,023 bytes | ROLE-2 |
| an offloaded row's frontier | 53 hashes: one per set bit of a size, which JCS-3 bounds at 2^53 - 1 | OFF-3 |
| the lessons file (`papers/lessons.md`) | 16,384 bytes | LESS-1 |
| `sealed_run.signers`, in the manifest and in the `value` of every `sealed-run` change row (CHG-1) | 256 roles | SRUN-1 |
| the open envelope's `intake` | 256 entries | SRUN-4 |
| `plan.assignments` | 64 task assignments | SRUN-7 |
| each task assignment's `pool_size` | 1,000,000 | SRUN-7 |
| an event's `t_ms` | at least 0 (no event is before the start) | SRUN-8 |
| `plan.hidden_tests.count` | 100,000 | SRUN-10 |
| `plan.scoring.interval.resamples` | 100,000 | SRUN-10 |
| `resamples` times `count` (the hashes the bootstrap makes) | 10,000,000 | SRUN-10 |
| `plan.scoring.interval.seed` | 1,024 bytes (UTF-8) | SRUN-10 |
| one sealed-run document (section 18.2.1) | 4,194,304 bytes | SRUN-13 |
| a number in a sealed-run document | an integer (no fraction, no exponent) from -(2^53 - 1) to 2^53 - 1: a longer run of digits is refused before it is read as a number | SRUN-13 |
| an integer in a WebAuthn clientDataJSON | from -(2^53 - 1) to 2^53 - 1, refused before it is read; a token with a fraction or an exponent is kept as text, not read | APR-8 |

Each approval costs one signature check (one Ed25519 verification, or one P-256 verification: about 3 ms in this
repository's checker) and the hashes of its decision and its row's statement; the nonces seen are kept in one set;
so a disc's approvals cost work linear in their number, and every field of an approval is bounded by its row's
(ROW-2). A signed note holds at most 100 signature lines (NOTE-1), and `manifest.sig` exactly one (MSIG-2); a request and a
refusal record at most 63 proof lines (WTN-3, WTN-8); a request's old size and its checkpoint's size are at most
2^53 - 1 (WTN-3), so every size a witness writes, in its state and in a refusal record, is an integer JCS-3 reads
back, and so is every time it writes there (its state's `time` and a refusal record's `time`, seconds since 1970:
JCS-3 bounds them at 2^53 - 1 too, and this repository's witness writes no state or record it could not read back); and a witness holds state only for an origin whose name, written with every byte outside `[A-Za-z0-9_-]` as
`%XX`, is at most 200 bytes (WTN-1). The bootstrap of SRUN-10 hashes its seed once and continues from that hash's
state for each sample, so its cost is the seed's length plus `resamples` times `count`, whatever the seed; a checker
counts a sealed-run document's bytes before it parses it, and each checkpoint's cosignatures are checked once,
however many checkpoint statements point at it (this repository's checker verifies each signature of a disc once
per check, however many of its checks read it).

A checker counts the depth JCS-2 bounds before it parses, and cites JCS-2 for a row, the manifest or
`lock/caps.json`; SRUN-13 applies the same refusal to the sealed-run documents, and there the check that reads the
document fails. This repository's checker counts the depth in time linear in the text, whatever the text holds
(an unterminated string full of escaped quotes included), and is tested on a row at the 1 MiB bound.

## 15. Witnesses

PREVIEW in v0.1: the witness program `trigpoint-witness`, which is meant to follow this section, is a preview, with
no promise about its state folder or its commands. What a checker reads (checkpoints, cosignatures and refusal
records) is not.

A witness holds checkpoints, never rows. This section has two layers:

- **The C2SP behaviour (sections 15.1 to 15.3).** WTN-1 to WTN-5 apply the add-checkpoint behaviour of
  c2sp.org/tlog-witness (section "add-checkpoint" of that specification) to a disc's logs, since a disc's
  checkpoints are plain C2SP checkpoints (section 6). What c2sp.org/tlog-witness itself requires of a witness is
  this: it takes the log's key from its own configuration, it cosigns a checkpoint only if it extends the last one
  it cosigned for that log, checked with the request's consistency proof, it records the new checkpoint before it
  returns the cosignature, and it refuses with the HTTP statuses given below. A witness that conforms to
  c2sp.org/tlog-witness is required by that specification to do those things, and needs no Trigpoint code to do
  them. Some sentences of WTN-1, WTN-2, WTN-3 and WTN-4 go further than that specification, and one changes an
  answer it gives (asked again for the checkpoint it holds, with another old size, a stock witness refuses 409 and
  this one returns its cosignature: WTN-4): each is marked *(Trigpoint's own)*, and binds only a witness that
  follows section 15.
- **The Trigpoint rules (section 15.5).** WTN-6, WTN-7, WTN-9 and WTN-10, with the refusal record of section 15.4
  (WTN-8): rules this format adds so that a checker can read continuity from cosignatures (section 14.1) and weigh a
  refusal (VER-6). A stock C2SP witness need not meet them, nor the sentences marked *(Trigpoint's own)* above.

c2sp.org/tlog-witness says "Witnesses SHOULD use ML-DSA-44" (read 27 November 2026); this format reads only Ed25519
cosignature/v1 lines (COSIG-1), so a witness a checker can trust here is one that signs with Ed25519. (Read again on
28 November 2026, the page's version 1.1.0 of 7 October 2026: both quotes from it in this section are as given.) A
disc may already name an ML-DSA-44 witness (type 0x06, PWIT-2, NOTE-2), so that a disc written now can name the
witness a later version will check; this version reports such a witness as one of a kind it does not check, and
counts none of its cosignatures. `trigpoint-witness` takes such a disc as any other (`trust --disc` takes its log
key), and holds no such key as its own: its keys are Ed25519 cosignature keys (type 0x04, WTN-6).

A witness **follows section 15** when it meets both layers; `trigpoint-witness` is meant to. The cosignatures on one
log of a witness that follows section 15 lie on one history between log key replacements (WTN-1): when its operator
replaces the log key it holds for an origin, it drops the checkpoint it held, and its next cosignature there is a
first sighting, which need not extend what it cosigned before (section 16, "That a witness kept its word"). (A
witness that lost or rolled back its state could cosign a rewritten log; WTN-2 and WTN-9 forbid that, and a checker
cannot see it.)

**What *witnessed* assumes with a stock C2SP witness.** A checker cannot tell from a cosignature which kind of
witness made it, and VER-4 reads both the same way. With a witness that follows section 15, *witnessed* assumes
that it kept the rules of both layers. With a stock C2SP witness, it assumes its C2SP behaviour (it checked that the
larger checkpoint extends the one it held), and what such a witness does not promise: that its clock did not go back
between the two cosignatures, since the checker reads their order only from their timestamps (VER-4) and a stock
witness need not keep WTN-10; that it never lost or rolled back its state for the origin and started again (WTN-2's
Trigpoint sentence, WTN-9); that it never took a second log key for the origin (WTN-1's Trigpoint sentences); and that
it made its checks in WTN-4's order. c2sp.org/tlog-witness fixes no order of checks and says nothing of state loss,
key rotation or strictly rising timestamps. A
stock witness writes no refusal records, so VER-6 never applies to it.

**A run signer given as a witness.** A sealed run's run signers (section 18.2) cosign the record's checkpoints
(SRUN-9), and a user may give a run signer's cosignature key as `--witness`. Its cosignatures then count toward
*witnessed* in VER-4's narrow sense only: two cosignatures by one trusted key, at two sizes, the larger's timestamp
strictly later, so that the rows up to the smaller checkpoint are the same at both signings, which the checker sees
from the rows it holds. A run signer is neither a witness that follows section 15 nor a stock C2SP witness: no rule
asks it to keep state, to check that a checkpoint extends the last one it cosigned, to give rising timestamps or to
refuse a fork, and its one key also signs statements (SRUN-3), which WTN-6 does not allow a witness's key. So none
of what this section says *witnessed* assumes of a witness holds for it: a *witnessed* through a run signer rests
on that key's holder alone (section 16, "That a sealed run's signers are different parties"). `trigpoint-verify`'s
default display (VER-11) says so in a `note:` line whenever a `--witness` key is one of the disc's run signers.

### 15.1 What a witness holds

For each origin it witnesses, a witness holds: the log key it trusts for that origin (a verifier key of type 0x01;
one, since a witness that follows section 15 never adds a second, WTN-1, though a stock C2SP witness may hold
more), the last checkpoint it cosigned with that log key's signature on it (none at first, and none after a log key
replacement, WTN-1; none counts as size 0), and the last timestamp it gave for that origin. That is all; it never needs a row.

This repository's witness writes its signer key (`trigpoint-witness keygen`) with the cosignature type, 0x04, in
the key, so that no tool of this repository takes it for an approver's key file (APR-16), and `trigpoint-witness
cosign` refuses a key file of any other type (exit 1, citing WTN-6), so that no other key signs a cosignature. It
refuses a key name, and
refuses to hold an origin, that holds a character its commands print escaped (a C0 or C1 control, U+2028, U+2029, a
bidirectional control, or a backslash: section 14), so that two origins never print alike and an origin is given
back to `trigpoint-witness latest` as it is printed; a request for such an origin is one for an origin it does not
witness (404, WTN-1). It keeps what it holds
as one small JSON file per origin (any form will do, so long as WTN-2 holds),
in a state folder that `trigpoint-witness init` makes and marks with the file `trigpoint-witness-state`; every
other command refuses a folder without that file and writes nothing in it:

| field | type | meaning |
|---|---|---|
| `origin` | string | the origin |
| `keys` | array | the log key it trusts for the origin, as a verifier key: an array of one (WTN-1) |
| `checkpoint` | string or null | the last checkpoint it cosigned, a signed note: its text and the one line of the log key it trusts (WTN-3), as the canonical base64 of the note's bytes; null before the first, and after a log key replacement (WTN-1) |
| `cosignature` | string or null | the cosignature/v1 line it returned for that checkpoint, as the canonical base64 of the line's bytes (WTN-10); null when `checkpoint` is |
| `size` | integer | that checkpoint's size; 0 while it holds none |
| `time` | integer | the last timestamp it gave for the origin (a cosignature's or a refusal's) |

- **[WTN-1]** A witness MUST take the log keys of an origin from its own state, never from the request or the
  checkpoint being cosigned, and MUST refuse a checkpoint whose origin it holds no state for (404). It MUST find
  that it holds no state before it writes anything: a request for an origin it does not witness leaves nothing in its
  state. An origin whose name, %-escaped as section 14.2 gives, is longer than 200 bytes is one it does not witness
  (404), and one it refuses to start witnessing. *(Trigpoint's own:)* A witness that takes a log key from a disc's
  manifest (trust on first use) MUST first check the log key's signature on that manifest (MSIG-1, MSIG-2, KEY-1),
  and that the disc's roles statements hold and name that log key: each roles row meets ROLE-1 to ROLE-5, ROLE-7 and
  ROLE-8, and its decision and approval meet section 11 (APR-1 to APR-15), so an expired or reused roles decision is
  refused on APR-13 or APR-14, and a disc with no lock log, or whose lock log holds no roles statement its own owner
  approved, is refused (ROLE-3, ROLE-5). (`trigpoint-witness trust --disc` also refuses a manifest out of form, MAN-1
  and MAN-2, a disc it cannot read, JCS-2, NOTE-1, ROW-1, MEM-6 and MEM-7, and one whose manifest names other logs
  than the disc holds, PWIT-1.) No other check of the disc is asked: trust is not a pass, and a disc that fails
  another check, a changed paper say, can be trusted. It
  MUST NOT add a second log key beside the one it holds for an origin; a log key change replaces the key held, only
  at its operator's explicit choice. A witness that replaces the log key of an origin MUST drop the checkpoint it
  holds for that origin, in the same step: that checkpoint carries the old key's signature, and no refusal record
  could be written against it under the new key (WTN-8). It then holds no checkpoint for the origin (size 0), so its
  next cosignature there is a first sighting (section 15.3). It keeps the last timestamp it gave (WTN-10).
- **[WTN-2]** A witness MUST write the new checkpoint to its state before it returns a cosignature, as one step with
  the check of the old size (no other request for the origin may come between them). *(Trigpoint's own:)* It MUST
  NOT lose or roll back that state. Dropping the checkpoint held when its operator replaces the log key (WTN-1) is
  neither: it is the one change to the checkpoint held that is not a cosignature, and it is made with the key
  replacement, in one step.

### 15.2 The request

A cosign request is the body of a c2sp.org/tlog-witness add-checkpoint request:

```
old <size the caller believes the witness holds>
<base64 of a 32-byte hash>        (0 to 63 lines: the consistency proof from the old size to the new one)

<the checkpoint, a signed note>
```

- **[WTN-3]** A witness MUST refuse (400) a request that is not in this form: the first line `old`, a space and a size
  written as in a checkpoint; then 0 to 63 lines each the canonical base64 of 32 bytes; then an empty line; then a
  signed note (NOTE-1) whose text is a checkpoint (CKPT-1). *(Trigpoint's own:)* It MUST also refuse (400), before
  anything section 15.3 asks (the answer to a request for the checkpoint it holds included) and before it writes
  anything, a request whose old size or whose checkpoint's size is larger than 2^53 - 1: the largest integer JCS-3
  allows, and so the largest it can write back into its state (section 15.1) or a refusal record (section 15.4). A
  witness never writes a state file or a record that it, or a checker, cannot read back. It keeps every note (a
  checkpoint, a cosignature line) as the canonical base64 of its bytes, in its state and in a refusal record, so any
  checkpoint the note parser accepts (U+FEFF in an extension line among them, which JSON text read with JCS-2's
  refusals cannot hold) reads back byte for byte; and it refuses to witness an origin, or to trust a log key or sign
  with a witness key, whose name holds U+FEFF, since those are written as text. *(Trigpoint's own:)* It MUST also
  refuse (400), before anything section 15.3 asks, a request whose checkpoint note holds two signature lines under one
  key name and key ID, as WIT-5 refuses such a checkpoint member: a line copied twice never makes one checkpoint into
  two notes. It keeps the checkpoint it cosigns in one form, its text and the one line of the log key it trusts for
  the origin (one: WTN-1), the lines of other keys left out (section 15.1). The refusals of this requirement (its
  form, its sizes, a key's two lines) come in any order among themselves: a request that more than one would refuse
  gets 400 whichever comes first.
  (c2sp.org/tlog-witness allows sizes below 2^64; a disc's logs never come near 2^53 rows.)

### 15.3 Checks before a cosignature

- **[WTN-4]** A witness MUST make these checks, and MUST refuse with the status given when one fails. *(Trigpoint's
  own:)* First, before these checks, it MUST answer a request for the checkpoint it holds as WTN-10 says: when it
  holds a checkpoint for the request's origin, and the request's checkpoint has that checkpoint's size and root and
  carries a valid Ed25519 note signature by a log key it trusts for that origin, with no invalid line by such a key,
  it returns the cosignature it made for the checkpoint it holds, unchanged, and makes none of the checks below,
  whatever old size or proof the request names. (A stock C2SP witness answers such a request by the checks below:
  given another old size than the one it holds, it refuses 409.) *(Trigpoint's own:)* Otherwise it MUST make the
  checks in this order, and refuse at the first that fails, so that one request always gets one status:
  1. it holds state for the checkpoint's origin (WTN-1; 404);
  2. the checkpoint carries a valid Ed25519 note signature by a log key it trusts for that origin, and no signature
     line with the name and key ID of such a key is invalid (403); lines by other keys are ignored;
  3. the old size is not larger than the checkpoint's size (400);
  4. the old size equals the size of the checkpoint it holds, 0 if it holds none (409; the refusal gives the size
     it holds, so the caller can send the right proof);
  5. if the old size equals the checkpoint's size, the root equals the root it holds (or, at size 0, the empty
     tree's hash) and the proof is empty; if the old size is 0, the proof is empty; otherwise the proof is a
     consistency proof (TREE-4) from the root it holds to the checkpoint's root (422). These are c2sp.org/tlog-witness's
     statuses, section "add-checkpoint" (read 27 November 2026): "If the old size matches the checkpoint size, the
     witness MUST check that the root hashes are also identical. If they don't match, the witness MUST respond with a
     "422 Unprocessable Entity" HTTP status code", and 422 too "if a Merkle Consistency Proof doesn't verify"; 409
     is for an old size that does not match the size of the checkpoint it holds (step 4).
- **[WTN-5]** After those checks pass, and only then, a witness MUST record the checkpoint (WTN-2) and return a
  cosignature/v1 line (COSIG-1, COSIG-2) on the checkpoint's text, signed by its key under its name. (A witness that
  follows section 15 also gives it the timestamp WTN-10 asks for.)

So a witness that meets these checks never cosigns a checkpoint smaller than the one it holds, or one at its size
with another root, or one whose history does not extend it. The consistency check (RFC 9162 section 2.1.4.2) does
not tie a checkpoint's stated size to its tree: a proof from the size held to a root also verifies for a checkpoint
that names that root with a larger size, so a witness can cosign a checkpoint the log key signed of a size no log
has (size 4 over the root of 3 rows, say). That gains nothing: a disc that carries such a checkpoint fails WIT-3 or
WIT-4, since the checker has the rows; and the witness, which now holds that size, refuses the honest checkpoint of
that size, which has another root, with a `fork` record: 422 (step 5) when the request's old size is the size held,
and 409 or 400 when it is not (step 4 or 3; section 15.4's table). The first checkpoint it sees for an origin it cosigns
with old size 0 and no proof: a **first sighting**. That cosignature shows only that the witness signed a checkpoint
the log key had signed. It shows nothing about the history before that checkpoint, since the witness had nothing to
compare it with, and a checker gives it consistent-unwitnessed, never witnessed (VER-4). A first sighting at size
0, on an empty log, shows nothing at all, and gives the log no result (VER-4: an empty log has none of its own).

### 15.4 Refusal records

When the log key it trusts has signed a checkpoint that cannot follow the one the witness holds, a witness that
follows section 15 keeps signed evidence (WTN-7). This record is this format's own; a stock C2SP witness writes
none. A refusal record is one JSON object in JCS:

| field | type | meaning |
|---|---|---|
| `format` | string | `trigpoint-witness-refusal/0` (not the same string as the first line of the bytes `sig` signs, `trigpoint-witness/0 refusal`, WTN-8: the one names the record's form, the other separates what this key signs) |
| `witness` | string | the witness's verifier key (type 0x04, as a checker's `--witness` takes it) |
| `origin` | string | the origin of the log |
| `time` | integer | when the witness refused, in seconds since 1970-01-01T00:00:00Z, by its clock |
| `status` | integer | the status it refused with. With reason `fork`: 400 when the request's old size is larger than the checkpoint's size (WTN-4 step 3), 409 when it is not larger but is not the size held (step 4), and 422 when it is the size held (step 5). With reason `inconsistent`: 422 only (WTN-7). The pairing is part of the record's form (WTN-8, VER-6) |
| `reason` | string | `fork` or `inconsistent` (WTN-7) |
| `held` | string | the checkpoint the witness held: a signed note holding the log key's signature, as the canonical base64 of the note's bytes |
| `offered` | string | the checkpoint it refused: a signed note holding the log key's signature, as the canonical base64 of the note's bytes |
| `old` | integer | the old size the request named (at most 2^53 - 1: WTN-3 refuses a larger one before any record is written) |
| `proof` | array | the request's proof lines (at most 63), each the canonical base64 of a 32-byte hash |
| `log_key` | string | the log key the witness trusted for the origin when it refused, as a verifier key (type 0x01): the key whose signature `held` and `offered` carry |
| `sig` | string | the base64 of the witness's Ed25519 signature (WTN-8) |

- **[WTN-8]** A refusal record MUST be in JCS, with exactly the fields of the table, of their types, its `status`
  MUST be one its `reason` takes in the table (422 only for `inconsistent`), and its `time`
  MUST be strictly later than every timestamp the witness gave before for the origin, as WTN-10 asks of a
  cosignature's. `log_key` MUST be the log key the witness trusted for the origin when it refused, and `held` and
  `offered` MUST each hold a valid signature by that key. A checker reads the record for its form, and judges it
  only against the log key it names: only when that is the disc's log key does it judge the two checkpoints, and
  their signatures, against it (VER-6). `sig`
  MUST be the canonical base64 of an Ed25519 signature by the witness key over the bytes `trigpoint-witness/0
  refusal`, a newline, and the JCS bytes of the record without `sig`. A witness that writes a record to a file MUST
  follow it with exactly one newline; a checker reads a record whose JCS bytes are followed by one newline or by none
  (VER-6). A record is evidence of a second history only through its two checkpoints: a checker that holds the rows
  gives *diverged* for a record made under the disc's log key only when one of them that carries that key's
  signature cannot be reconciled with the rows, or the two, both carrying it, differ in root at one size, and lists
  any other (VER-6). So a witness's `inconsistent` record over checkpoints that both lie on the
  disc's log (a bad proof anyone could send) never makes an honest disc *diverged*.

A record whose two checkpoints differ in root at one size is proof, by the log key's own signatures, that the log
showed two histories. An `inconsistent` record is the witness's word that it could not reconcile what it
was sent; a checker that holds the rows decides (VER-6).

### 15.5 The Trigpoint rules

These bind a witness that follows section 15, beside 15.1 to 15.3. A stock C2SP witness need not meet them
(section 15, "What *witnessed* assumes with a stock C2SP witness").

- **[WTN-6]** The key of a witness that follows section 15 MUST sign only cosignature/v1 messages and refusal
  records (15.4), never another note. (Each message it signs begins with `cosignature/v1` or with the refusal
  header, so neither can be taken for the other, and neither is a checkpoint.) A sealed run's run signer is not
  such a witness, even when a user gives its key as `--witness`: this rule does not bind its key, which signs
  statements too (SRUN-3; section 15, "A run signer given as a witness").
- **[WTN-7]** A witness MUST write a refusal record, and MUST NOT change the checkpoint it holds, when it refuses a
  checkpoint that passed WTN-4 steps 1 and 2 and holds a checkpoint for its origin, and the refused checkpoint is
  either the same size as the one it holds with another root (`fork`), or larger, while the one it holds is of size
  1 or more, with a consistency proof from the one it holds that fails (`inconsistent`). The rest of this
  requirement says when no record is written, how many are kept, and what a stranger can spend.
  - *The reason.* It depends only on the two checkpoints (and, for `inconsistent`, the proof), never on the old size
    the caller named. A refusal at WTN-4 step 4 (an old size that is not the size it holds, 409) writes a record
    only for a `fork`, which the two checkpoints show by themselves. It writes no `inconsistent` record, because at
    step 4 the proof was not checked: a larger checkpoint asked for with the wrong old size is refused with no
    record, whatever its root. A refusal for any other cause leaves no record.
  - *A smaller checkpoint.* One smaller than the checkpoint held is refused (WTN-4) with no record and no new
    timestamp. It may lie on the history the witness holds, as every older checkpoint an export carries does, and
    the witness cannot tell that from the one checkpoint it holds, so it is no evidence against the log. So the
    records, and the clock they move, are spent only by checkpoints the log key signed that are not on the history
    held as far as the witness can tell: two roots at one size, or a larger checkpoint whose proof does not reach
    it (which a sender with a bad proof can also cause, for a larger checkpoint the witness has not yet cosigned). A
    copy cut back below what a witness holds shows instead against the witness's latest checkpoint, given with
    `--known` (VER-10).
  - *No checkpoint held.* A witness that holds no checkpoint for an origin (before its first cosignature there, or
    after a log key replacement, WTN-1) writes no record for it.
  - *A checkpoint of size 0 held.* A witness that holds a checkpoint of size 0 for an origin (it cosigned an empty
    log) writes no `inconsistent` record for it: from size 0 the proof is empty (WTN-4 step 5), and a request for a
    larger checkpoint with any other proof is refused (422) with no record and no new timestamp. Every log extends
    the empty tree, so such a record could never make a disc *diverged* (VER-6). It writes a `fork` record, as at
    any size, for a checkpoint of size 0 with a root other than the empty tree's hash: the log key's signature on
    it shows by itself that the log key signed something no log is.
  - *How many are kept.* A witness MUST keep at most one record per origin, log key, reason, size refused and root
    refused in each trust of that log key (between log key replacements, WTN-1), whatever size it held when it
    made the record: a request for a checkpoint it already refused for that reason, with another proof or old
    size, or after the size it holds has moved, gets the record already kept (which names the checkpoint it held
    when it made it) and no new timestamp. It MAY stop writing `inconsistent` records for an origin once it keeps
    1,000 of them, and MAY stop writing `fork` records once it keeps 1,000 of those (it counts the two reasons
    apart, and counts the records it kept from earlier trusts among them), saying so in its refusal; it then still
    refuses.
  - *When a record is dropped.* When the witness later cosigns a checkpoint whose size and root are those an
    `inconsistent` record refused, under the log key it then holds and with no log key replacement between the
    two, it MUST drop that record: the checkpoint does extend the history held, so the record showed only a bad
    proof. A record a witness kept from an earlier trust of the same log key, before a replacement, is kept: the
    history held now says nothing about the one held then. A `fork` record is never dropped.
  - *What a stranger can spend.* A sender with no key can send only checkpoints the log key signed (steps 1 and 2),
    and can cause only `inconsistent` records, by sending, with a bad proof, a checkpoint it holds that is larger
    than the one the witness holds. In each trust of the log key it can cause at most one record, and add at most
    one second to how far the witness's timestamps run ahead of its clock (WTN-10: the record's time is the
    witness's clock, or one second after its last timestamp if the clock is not past it), for each distinct
    checkpoint the log key signed that the witness has not cosigned when it is sent: a request for a checkpoint
    already refused gets the record kept and no new timestamp, whatever size the witness holds by then; and once
    the witness cosigns that checkpoint the record goes, and the checkpoint is never again larger than the one held
    (it is the one held, which WTN-10 answers with no new timestamp, or smaller, which gets no record). So the
    `inconsistent` records a stranger has caused that are kept at any time are at most one for each distinct
    checkpoint the log key signed that the witness has not cosigned.
  - *The clock lead.* So a stranger who holds checkpoints the log key signed, larger than the one held, which the
    witness has not cosigned, can push the witness's timestamps ahead of its clock by at most one second for each
    of them; and one who holds an export (its rows, so good proofs) can do the same by at most one second for each
    cosignature it then gets (WTN-10). A witness MAY cap the records it keeps (above), a record is dropped once the witness cosigns
    its checkpoint, and nothing caps cosignatures. So nothing in this document bounds how far ahead of the
    witness's clock its timestamps can run: they are the witness's own, in order, and never a measure of time that
    passed (section 16).
  - *What a stranger cannot spend.* It cannot spend the record of a checkpoint it does not hold: a rewritten
    history's checkpoint, or any other root at a size above the size held, gets its own record, whatever the
    stranger sent before. It cannot spend a `fork` record, which needs the log key's signature on a second root at
    the size held. The one thing it can use up is the 1,000 `inconsistent` records the witness may stop at. To fill
    them it needs as many distinct checkpoints the log key signed that the witness has not cosigned, each larger
    than the one held when it is sent, as 1,000 less the `inconsistent` records the witness already keeps for the
    origin; with them, a later checkpoint that truly does not extend the one held is refused with no record, saying
    so.
- **[WTN-9]** A witness whose state for an origin was lost MUST NOT cosign that origin again under the same witness
  key (its own cosignature key, not the log key it holds for the origin).
- **[WTN-10]** Every cosignature a witness returns (WTN-5) MUST carry a timestamp strictly later than every
  timestamp it gave before for that origin (a cosignature's or a refusal's): its clock, or one second after the last
  timestamp it gave if its clock is not past it. The one exception: a request for the checkpoint it holds MUST get
  back the cosignature the witness already made for that checkpoint, unchanged, with no new timestamp, whatever old
  size or proof the request names; this is checked first, before WTN-4's steps (WTN-4). "The checkpoint it holds"
  means one with the same origin, size and root, carrying a valid signature by a log key the witness trusts for
  that origin, with no invalid line by such a key; it does not mean the same bytes, since a note's signature lines
  can differ while those three agree. (A checkpoint of a disc's log has no extension lines, WIT-2, so its text is
  fixed by those three, and for a disc's logs a request whose checkpoint agrees with the one held in origin, size
  and root but has other text cannot arise. A request of that kind, for some other log, would get back the
  cosignature made on the text held: a cosignature signs a checkpoint's text, extension lines included (COSIG-2), so
  that one would not hold on the text the request sent.) c2sp.org/tlog-witness
  answers a request whose old size is the size held with 200 and cosignature lines, and asks for no new timestamp;
  so asking again, which anyone holding the public checkpoint can do, with any old size, never moves the witness's
  clock and is never refused. Nor do the note's other bytes: a repeated line is refused (WTN-3), lines by keys the
  witness does not trust are not kept, and the checkpoint held has one form (WTN-3), so no request that anyone can
  make from public checkpoints, in any number, gets a second cosignature on the checkpoint held or a new
  timestamp. A request that does get a new timestamp (a cosignature on a larger checkpoint, or a refusal record,
  WTN-7) gets one at least one second after the last timestamp the witness gave (the step from the last timestamp
  is at least one second; the lead over the witness's clock grows by at most one second each), so a sender who
  causes them faster than one a second
  pushes the witness's timestamps ahead of its clock, one second each, and nothing in this document bounds that
  lead; a witness MAY cap only its records (WTN-7). The timestamps are the witness's own, and in order.

## 16. What this does not show

A disc that passes every check here (a result of *witnessed*, *consistent-unwitnessed* or *unanchored*) shows that:

- its members are the ones its manifest lists, and the manifest is signed by the log key that its roles in force
  at the end of the lock log name (MSIG-2, MEM-4, ROLE-7);
- its logs are append-only chains under checkpoints signed by that log key (ROW-3, ROW-4, WIT-2 to WIT-4);
- its first roles statement was approved by one of its own owners (the root), and each later one by an owner of
  the one before (ROLE-5);
- the papers, the caps, the reflection slot, the witnesses it names and (in the sealed-run profile) the sealed_run
  block follow from changes that approvers of the roles in force at each change approved. Each approval was
  checked against the hash of a decision that says exactly what its row does, for this disc, at its place, and
  was used once (LOCK-3, APR-1 to APR-15, ROLE-6, ROLE-8);
- each growth decision is approved so too (GROW-3);
- each seal names papers those changes set (SEAL-2);
- all three standard parts are present (PART-1);
- the cosignatures by witnesses the user named are valid (WIT-5).

Two of these can hold with nothing to hold: with no `--witness`, no cosignature is checked as a trusted one; and a
sealed-run disc has no seal row (SRUN-8 refuses one). A sealed-run disc that passes also shows that the seven
checks of section 18.2.2 recompute the published result sheet from the run's own documents: its margin is between
the two candidates first in the order SRUN-10 gives (the most points). The checks take which tests each candidate
passed from `sealed-run/results/tests.json` as the operator gives it. They work within the bounds of section 14.2
(at most 256 intake records among them). And the documents carry the signatures the checks ask for, by keys the
manifest names. The report's `sealed-run C1` to `sealed-run C7` lines are informative: only the result word is
what conforming checkers must agree on (section 14, "Conformance"). Which key the root is, the user knows only by pinning it
(`--owner`), having got it by a route other than the disc; who holds any key, no check shows. It does not show:

- **That nothing else happened.** A disc's record shows what reached the record, not that nothing else happened. An
  agent, a harness or a person can act without writing a row.
- **That the rows are true.** A row says what its writer wrote. Times are the writer's clock.
- **That the lock was kept.** The lock records what the owner allowed. It is only as good as the daemon that enforces
  it. v0.1 ships one beside this format as a preview (the release's `daemon/` and `door/`), and a disc does not show
  that it, or any daemon, kept the lock. Nothing in this format or its checker stops an agent from going past its
  caps; at most the record shows it, if it was written. What the caps mean is the owner's, outside this format
  (section 9.2).
- **That the reflection slot was kept to.** No reflection runner is in this release, and no row of this format
  records a pass: nothing shows that a pass started only when one was due (REFL-3), that it kept to its budget, or
  that a pass due ever ran. A runner's own record of its passes, in a log the daemon keeps, is that daemon's, and
  this format does not read it.
- **The reflection slot's history beyond the lock log's.** The slot is the `value` of approved `change` rows (section
  9.3), so its history is in the lock log, and checkpoints and cosignatures cover it as they cover the rest of that
  log. It shows no more than the log does: a lock log cut back and signed again by the log key gives an earlier slot
  ("Rolling back the owner's decisions, or a decision never recorded", below).
- **What the harness and brain fingerprints refer to.** They are digests the harness supplied.
- **The roles statement's root.** The root, the key that approved the first roles statement, is trusted on first
  sight: it comes from the disc itself unless the user pins it with `--owner`, having got it by a route other than
  the disc. Without `--owner`, a disc begun again under another root, its every row approved again, is just another
  disc.
- **That the owner signed the manifest.** The log key signs the manifest (MSIG-2), so a passing disc shows only that
  whoever holds the log key assembled it, not that the owner signed it, saw it, or knows it exists. The owner's
  authority over what it decides is in the approved rows of the lock and growth logs, which the checker replays
  (section 8.3); the fields the map gives to the log key (`public`) are the daemon's word alone.
- **What the log key signs in a place others can write.** A writer signs with the log key only text it computed
  itself from the place, and only after checking the place against the manifest the log key last signed (ROLE-7).
  So a party who can write files in the place, but holds no key, cannot get the log key's signature on a text of its
  choosing, and cannot have the holder's routine commands sign a place in which it changed or cut rows that manifest
  covers, removed a checkpoint or another member that manifest lists, replaced a checkpoint's text, or added a lock
  row whose approval does not check out: the holder's next command refuses (exit 1, ROLE-7) and signs nothing. Such a
  party can still add rows after a log's last signed rows (record rows, rows of a log of the disc's own, proposals,
  and growth rows, an `accept` or `decline` among them, whose approval ROLE-7 (5) does not judge), and change those
  rows again, before the holder's next `checkpoint` and `sign`, which then sign them: a writer cannot tell such rows
  from its own, and a growth row whose approval does not check out makes the disc *fail* for good, its log being only
  appended to. And it can take cosignature lines off a checkpoint the manifest lists, or add lines of its own (up to
  NOTE-1's bound), keeping the text and the log key's line, which ROLE-7 (3) accepts: the holder's next `sign` lists
  the member so changed, and a disc that read *witnessed* reads *consistent-unwitnessed* (a witness does not cosign a
  smaller checkpoint again, WTN-4). It can delete the whole place, or any part of it, after which the holder's
  commands refuse until the place is put back. It can put back the whole place as an earlier signed state (an
  older export imported over it, say), which a writer cannot tell from the place alone: the holder's next rows then
  fork the log from that state, which a witness that cosigned a later checkpoint refuses, and which a later
  checkpoint given as `--known` makes *diverged*. It cannot have the holder's commands sign a disc of its own
  making put in the place (begun under another root with its own owner key and a log key of its own, whose manifest
  that key signed and whose last roles statement names the disc's log key): a writer takes a manifest signed by a log
  key that a roles statement replaced as the state to check only in the first `checkpoint` and `sign` after a change
  of log key, and only when the holder names the key the change replaced (`--former-log-key`) and the manifest
  carries that key's line; every other writer refuses such a place (ROLE-7). What remains open here is four things.
  A holder who names as the former key a file that is not its own former key (one taken from the place, or from
  whoever put the copy there) has those two commands sign such a disc, and so does a holder whose former key another
  party also holds (a key that leaked, the reason for many a change), until the new key has signed a manifest: take
  the former key from your own records, and finish a change at once. With `--owner`, such a copy is *diverged*
  (VER-2); without it, it is a disc begun again under another root ("The roles statement's root", above). The
  rollback above, to an earlier signed state put back whole, stays open. And so do the rows above a log's last
  signed rows, above, which the holder's next `checkpoint` and `sign` sign. And so does a checkpoint's cosignature
  lines taken off or added, above: the result gets weaker, or *fails*, never stronger. Keep a place where only the
  holder of its log key can write, and keep a copy of every cosignature you are given.
- **What an approval shows.** An approval shows that the holder of a key the roles statement registers signed the
  hash of that exact decision object. It does not show who held the key or the device, when the approval was made,
  or that a screen showed what the decision says: what a phone or a computer displayed before the person approved
  is outside the disc. No attestation is checked, for any kind: a key is registered only because a roles statement
  says so. So an `es256` approval does not show that its key lives in a Secure Enclave, or in any hardware: a key
  in a plain file signs the same. And a `webauthn-es256` approval shows only that the holder of a key registered as
  a passkey for that relying party signed bytes in the shape of an assertion that name that origin and set the UP
  and UV flags (APR-8, APR-9). Those bytes are the signer's own, so nothing shows that an authenticator made them,
  that a page of that origin was shown, or that a person was present or passed user verification. Whoever controls
  the relying party's pages chooses what they ask an authenticator to sign. The signature counter is not judged.
- **That the Secure Enclave and passkey routes work on a device.** The `es256` and `webauthn-es256` kinds are defined
  and checked by this document's rules and test vectors (APR-4 to APR-9, section 19). No Apple device, and no real
  passkey, was used with this release to make an approval of a decision; the example agent's passkey approval is
  synthetic. A passkey approval needs a page or an app that registers the passkey and asks it for an assertion over
  H; in this release that is the daemon's local page, a preview, outside this format.
- **What an approval_pq shows, and from when.** An approval_pq (section 3.3.1) shows that the holder of the pq key a
  roles statement names signed the hash of that exact decision, by a signature whose security rests on SHA-256, beside
  a classical approval that checks out. A disc is *PQ-locked since row N*, never PQ-locked as a whole: the rows before N,
  and the roles statement at N itself (which the roles before it judge, unless N is 0), carry classical approvals
  only. Each decision binds the row before it in its log (APR-12) through SHA-256 alone, so the rows of a log before
  a decision whose approval_pq checks out cannot be changed without breaking that decision, whoever can forge the
  classical keys. That does not reach further: the first roles statement, the root (VER-2), is approved by a
  classical key unless it sets `pq` itself, and `--owner` pins a classical key, so whoever can forge the root's
  signature can begin another disc under the same id, PQ-locked by a pq key of its own, and only a pin of something
  else (a checkpoint a witness holds, `--known`) tells the two apart. The log key's signatures (checkpoints,
  `manifest.sig`) and the witnesses' cosignatures stay Ed25519: an approval_pq protects the owner's decisions, not
  the rest of the record. A forger of the classical keys can still cut a log back to an earlier prefix and sign it
  again ("Rolling back the owner's decisions, or a decision never recorded", below), as the log key's holder can.
- **That a pq key's one-time keys were used once.** An HSS key is stateful: each one-time key signs once (the bottom
  level's at each index, the top level's at each top leaf), and two signatures by one of them give away enough for
  others to be forged. The checker sees an index used twice, a top leaf that signed two bottom keys, or an index that
  falls, only among the signatures one disc holds, and a fall only between rows the disc orders (PQ-5). So a signer
  restored from a copy can, unseen: sign a `change` recorded after a growth decision whose `lock_row` is before it
  (nothing orders the two, so the change's index may be below the growth decision's, PQ-5); use again an index, or
  a top leaf, whose signature was never recorded; and sign for another disc that names the same pq key. A forgery
  made from such a reuse checks as any approval_pq does. Keeping the index (written to lasting
  storage before a signature leaves the signer, never restored from a backup, one pq key for one disc) is the
  holder's, outside this format. The last 1,024 indices (PQ-6) keep a key that has run out able to name its successor,
  only if its holder keeps to them.
- **A lock log that can still change, once PQ-locked.** Once a roles statement names a pq key, every later roles
  statement needs an approval_pq by it (PQ-3 and PQ-4 hold `roles` among the items always), and `pq` is never dropped.
  So if the pq key's private seed is lost, or its signer's record of the indices it used is lost and cannot be
  rebuilt, no roles statement can be approved again, nor any decision of an item `required_for` holds: the lock log
  is frozen for good, and the format has no way back. PQ-7 shows only that someone could sign with a new key when it
  was set, not that its holder will keep it. What the owner keeps backed up, apart from the disc: the pq key's seed
  (I and SEED, RFC 8554 Appendix A) and its index record. A restore from a backup must never sign again with a
  one-time key it may have used: it moves to a top leaf above every one the record (or the disc) shows used, and starts
  that leaf's bottom tree at 0; anything less can sign twice (PQ-5 sees it only on this disc). Replacing the key
  before the record is lost, with the last leaf (PQ-6), is the planned way out.
- **That a phone can make an approval_pq.** No phone's platform authenticator or passkey signs HSS: the Secure Enclave
  and WebAuthn are P-256 only (APR-6, APR-8). Where the roles require an approval_pq, the decision goes to two
  signers: the phone (or any classical key) for `approval`, and whatever holds the pq key and its state (a computer,
  or a hardware module that keeps LMS state) for `approval_pq`. A phone alone can no longer approve those decisions.
  Nothing in the disc shows where the pq key is held; its `custody` is the roles statement's declaration (KEY-2).
- **When a decision was made.** A decision's `issued_at` and `expires_at` are its signer's clock (a phone's, or the
  daemon's when it builds a decision for an outside signer), and a row's `time` is the writer's; none is a trusted
  time, and APR-13 only compares them as text, so a decision's expiry binds an honest writer only ("Rolling back
  the owner's decisions, or a decision never recorded", below). A decision does bind its place: the row it follows in its log, and
  the row of the other log it was made or approved after (APR-12, ROLE-6, ROLE-8). So it is recorded at the one
  place it was made for, or not at all. It cannot be recorded twice in one disc (APR-12, APR-14), or in another
  disc (APR-11), a disc begun again under the same id and keys included (ROLE-3's genesis nonce, unless its writer
  broke ROLE-3 and drew the same nonce again). Which roles judge a row is read from its place, never from a clock:
  in a disc that holds a roles statement, a key that the statement removed approves no row recorded after it, in
  either log, whatever `time` the row carries (a copy cut back to before the statement is the exception: "Key
  changes beyond what the roles rows say", below). A decision overtaken by
  another row before it was recorded must be made again.
- **Rolling back the owner's decisions, or a decision never recorded.** Each approval binds the row before it in
  its log (APR-12) and, across the two logs, the row of the other log it came after (ROLE-6, ROLE-8). So with the
  log key alone a decision cannot be dropped from the middle of a log, moved, or put into another history while a
  later decision of that log stands: each of those breaks every later decision of the log. The holder of the log key
  alone can do at least these things to the owner's decisions and to the logs, and a disc it makes so passes every
  check (this list is what is known, not a claim that nothing else can be done):
  - *cut a log back.* It can cut the lock log, the growth log (or any log) back to an earlier prefix, drop the
    checkpoints after it, and sign checkpoints and the manifest again: the disc then passes with the papers, caps,
    reflection slot and roles of that earlier point, every approval in it still checking out. It can cut each log so,
    as far as the two stay consistent: one log cannot be cut below a row that the other log's kept decisions name.
  - *record an approval after its expiry.* A decision's `expires_at` is checked only against its row's `time`
    (APR-13), and the log key's holder writes that time. So it can record an approval the owner made, at the
    place the decision names (after cutting the log back to that place, if other rows followed it), however long
    after its `expires_at`, by giving the row an earlier `time` (no earlier than the row before it, ROW-5).
    Expiry binds an honest writer only.
  - *choose which approvals are recorded.* If the owner approved two decisions for one place, it chooses which of
    them is recorded there, or neither. After a cut it can record a decision the owner approved for the place cut
    back to, which another row overtook before: an approval the owner made, for that place. An approval made on a
    phone that never reached the disc leaves no trace in it.
  - *choose the times.* It gives every row it writes its `time`: any time no earlier than the row before it (ROW-5)
    and, for a decision, no later than its `expires_at` (APR-13), one before the decision's `issued_at` among them.
    It can also re-time any row that no later decision binds (a row at or after the last decision of its log,
    when no decision of the other log names that row or a row after it: APR-12, ROLE-6, ROLE-8): write it again
    with another such time, write the rows after it again so that they chain to it (ROW-4), and sign again. A decision binds its place, not its row's `time` (section 14, "What
    the signatures bind").
  - *append rows of its own.* It can write rows of every kind no approval governs (record rows, seal rows,
    proposals) at the end of a log, or after a cut, and sign them.
  - *drop a whole log.* It can remove a log beyond the three standard ones (a log `notes` of the disc's own, say)
    with its checkpoints and sign the manifest again: the copy then holds no such log, and the disc's result, the
    weakest of the logs it holds (VER-3), leaves it out, so dropping an *unanchored* log can lift the result to
    *witnessed*. Cosignatures on that log went with it; only a checkpoint of that log brought from outside the copy
    and given with `--known` makes the copy *diverged* (VER-3: a log the disc does not have); a refusal record for
    it is only listed (VER-6).
  - *re-encode an ECDSA approval.* APR-5 accepts both s and n - s, so it can write the signature of an `es256` or
    `webauthn-es256` approval again with n - s in place of s, in a row that no later decision binds (the last
    decision of its log, when no decision of the other log names that row or a row after it: APR-12, ROLE-6,
    ROLE-8), write the rows after it again so that they chain to it (ROW-4), and sign checkpoints and the manifest
    again. The approval still checks out, and no time changes; the log has another root at the same
    size. A `--known` checkpoint that covers the row makes the copy *diverged* (VER-3), as for any rewritten row.

  What catches a cut is a checkpoint of size 1 or more that the user brings from outside the copy, at a size above
  the cut: one given with `--known` (for example a witness's own latest, which `trigpoint-witness latest` prints),
  or one inside a refusal record given with `--refusal`, which a witness writes only for the refusals WTN-7 names
  (VER-6). Either kind catches, too, a re-timed, re-encoded or rewritten row that it covers: the copy is then
  *diverged* (VER-3, VER-6, VER-10). A dropped log is caught only by a `--known` checkpoint of that log (VER-3); a
  refusal record for a dropped log is only listed (VER-6). A witness's cosignatures do not catch a cut: they travel inside the copy, and a cut drops those above it
  with the checkpoints they sign, so a copy cut back still checks as well as the cosignatures it keeps allow,
  *witnessed* included. Nothing catches the others: an approval recorded after its expiry, a choice between
  approvals, the times it chose, and rows of its own added after the largest checkpoint the user holds look the same
  as an honest writer's.
- **How the keys are held.** A key entry's `custody` (KEY-2) is the roles statement's declaration. A checker prints
  it beside each key and cannot check it: a key declared `hsm` may sit in a file.
- **That a key was kept from timing side channels.** Every signature this release makes, by `trigpoint-disc` (an
  owner's or approver's approval, with `--owner-key` or `approve`; the log key's checkpoints, manifests and public
  exports) and by `trigpoint-witness` (its cosignatures and refusal records), is made by this repository's own
  pure-Python Ed25519 and P-256 code, which is not constant-time: a program that can time those signatures on the
  same machine may learn the key. Checking a signature uses no secret, so the checker is not affected. For an owner or
  approver key of real value, sign with a signer of your own and record its approval with `--approval`, or sign only
  on a machine no one else runs programs on. A later release is to sign with the `cryptography` package where it is
  installed.
- **Key changes beyond what the roles rows say.** A roles statement can add and remove owners and approvers and name
  a new log key, approved by an owner of the one before (ROLE-5), and draft-maintainer-1f916-agent-record's key
  lifecycle events are logged so. A checker checks only that chain. These are its limits:
  - *A removed key's past approvals stand.* Nothing revokes an approval already recorded: a key removed later keeps
    the rows it approved before its removal. It approves no row recorded after the removal, in either log (ROLE-6,
    ROLE-8), unless the log key cuts the lock log back to before the removal, which is a cut ("Rolling back the
    owner's decisions, or a decision never recorded", above).
  - *A new log key.* After a new log key, the checkpoints are signed again by it (ROLE-7). So a `--known`
    checkpoint that only the old key signed makes the disc *diverged* (VER-3), and a witness that holds the old key
    refuses the new checkpoints until its operator replaces it (WTN-1).
  - *A replaced log key keeps the power to cut back.* A log key that a roles statement replaced keeps, for good, the
    power to make copies cut back to before the replacement. In such a copy the roles in force name the old key
    again, so it passes, with `--owner` too (the root that approved the first roles statement is the same).
    Replacing a log key after it was stolen does not take that power away. Only a checkpoint brought from outside
    the copy catches such a copy: given with `--known`, one the new log key signed (a witness's latest after the
    replacement, say) or any of a size above the cut (VER-3); in a refusal record given with `--refusal`, one the
    old key signed, at a size above the cut (VER-6: a record made under the new key is only listed). A witness's
    cosignatures do not catch it.
  - *A witness not yet told.* Until a witness's operator replaces the log key it trusts (`trigpoint-witness trust
    --replace`, WTN-1), the witness still trusts the old key: it refuses the new key's checkpoints (403) and
    cosigns the old key's. So the holder of the former log key can take a copy back to the checkpoint that witness
    holds (one the old key signed, before the replacement), grow it under the old key, and get that witness's
    cosignatures on the continuation. Such a copy can read *witnessed* with `--owner` and `--witness` (its lock log
    can be grown only by approved rows, LOCK-2 and APR-15, so the lock log, and with it the disc, reads *witnessed*
    only if the witness had cosigned two of its checkpoints, at rising times, at or below the cut; otherwise the
    copy reads *consistent-unwitnessed*), while the real disc reads *consistent-unwitnessed*, and until its
    operator replaces the key the witness's latest may be the old key's continuation. After the replacement the witness cosigns the new key's checkpoints, and its latest,
    given with `--known`, catches the cut copy.
  - *A removed owner key keeps the power to cut back.* In the same way an owner key that a roles statement removed
    keeps, for good, the power to make a copy cut back to before its removal, alone. There it is an owner again, so
    it can approve a roles statement that names a log key and approvers of its own, and the copy passes, with
    `--owner` too. A checkpoint brought from outside the copy catches it (`--known`, VER-3): since the removed owner
    holds no log key, the copy names a log key of its own, so any checkpoint the disc's log key signed, of any size,
    the cut's included, makes it *diverged*, as one of a size above the cut does.
  - *What no roles statement can do.* It cannot move a key from one side of the split to the other: a key that is
    or ever was an owner or an approver is never named the log key, and a key that is or ever was the log key is
    never named an owner or an approver (ROLE-4). So the holder of the log key never holds, through that key, an
    owner's or an approver's power, in the disc or in a copy cut back to an earlier roles statement.
- **That a fingerprint's content was true or ran.** A digest is compared with bytes only where the disc holds them:
  a member's digest in the manifest shows that the member the disc holds is the one the log key signed, unchanged
  since it signed (MEM-4), and a paper's digest is the one an approved change set (LOCK-3). So a paper's digest is
  compared with the paper's text only in a disc that holds the text, which a public export does not (section
  13.3). A `seal` row's `papers` is compared with the ledger's states
  (SEAL-2), not with any bytes, and that the seal came after the change that reached them rests on the two rows'
  times, which the log key's holder writes (ROW-5): a seal row in the record log has no place among the lock log's
  rows, so seals and changes are ordered by the writer's times only. Its `harness` and `brain` digests are compared with nothing: the disc holds no
  harness or brain, and what they are digests of is up to the harness (section 12). No digest shows that what its
  bytes say is true, or that the harness, brain or papers named were the ones in use.
  (draft-maintainer-1f916-agent-record makes the same caveat for its memory seals.)
- **Which rows a reflection pass wrote, or who wrote a proposal.** A `propose` row is written for the agent by
  whoever holds the log key (section 10.1, REFL-2, LESS-2); a checker cannot tell what program, or who, wrote a row,
  whether a reflection pass or the record walk.
- **That a change did what the proposal it names said.** A `change` row that names an accepted proposal
  (`growth: <id>`, GROW-5) shows only that the proposal was accepted, by an `accept` row whose `time` is not later
  than the change's, and that the change has the proposal's `target`. The change's new paper or caps are not
  compared with the proposal's text or its `sha256`, so a change can name a proposal and do something else; one
  accepted proposal may be named by more than one change; and that the accept came before the change rests on the
  two rows' times, which the log key's holder writes (ROW-5), not on their places. What binds a change is its own
  approval, of exactly what it does (APR-1 to APR-15).
- **History before anyone outside looked.** An *unanchored* disc proves only internal consistency. Whoever holds its
  log key and an owner key can rewrite all of it. Whoever holds the log key alone can cut a log back to an earlier
  checkpoint, drop the later ones, and write rows of its own after the cut, so it can rewrite whole a log that holds
  no owner decision, such as the record log. Pinning the root with `--owner` makes every log at least
  *consistent-unwitnessed*, because the root binds, through the roles statements' approvals, which key the log key
  is: it binds every log's key, and no log's history. Whoever holds the log key can still cut the logs back and sign
  again, and whoever holds an owner key can name a new log key and have the disc rewritten whole. Only
  checkpoints of size 1 or more that someone outside the disc signed or holds bind a log's history, only from the
  time they were made, and only up to their size: rows after the largest such checkpoint rest on the log key alone.
  A trusted witness's cosignature that a copy carries shows that the rows it covers are the ones the witness was
  shown (a changed row would not match it), but not that the copy was not cut: a cut drops the cosignatures above it
  with their checkpoints. Only a checkpoint brought from outside the copy, at a size above the cut, catches a cut:
  one given with `--known`, or one in a refusal record given with `--refusal` (VER-6, VER-10).
- **History above the smaller checkpoint, for a *witnessed* log.** *witnessed* (VER-4) rests on two cosignatures by
  the same trusted witness on one log, at different sizes and at different times: a smaller checkpoint, of size 1 or
  more, and then the log's largest, with a strictly later timestamp. Only the rows up to the smaller checkpoint's size are
  shown unchanged across the two signings; the rows above it, up to the larger, stand as a first sighting at the
  later time. The smaller checkpoint may be of size 1. The two times are the ones the witness wrote, not a clock the
  checker can see. A witness that follows section 15 gives its clock, or one second after its last timestamp when
  its clock is not past it. A stranger who holds checkpoints the log key signed can push its timestamps ahead of its
  clock, by at most one second for each refusal record or cosignature it causes, and nothing bounds the total
  lead: a witness
  MAY cap its records, not its cosignatures (WTN-7, WTN-10). Such a witness gives a request for the checkpoint it
  already holds the cosignature it made before, whatever old size or signature lines the request names, so asking
  again moves no time, however often (WTN-3, WTN-10). A stock C2SP witness promises neither. The two times may be
  seconds apart, so a *witnessed* log can show little more history than a first sighting does. A first sighting shows that the witness
  signed a checkpoint the log key had signed, and nothing about the history before it.
- **Anything about an empty log.** A log with no rows gets no per-log result (VER-4), and the disc's result, the
  weakest of its logs', leaves it out (VER-3). Nothing at size 0 binds anything, since every log extends the empty
  tree: a cosignature or a `--known` checkpoint at size 0 lifts no log.
- **The offloaded rows, unless their archive is given.** Of the rows a live disc offloaded (section 9.5), the disc alone
  shows only that they were there: each offloaded row holds its log's final checkpoint at the cut, signed by the log
  key and cosigned if a witness cosigned it, and the frontier that hashes to its root, so no archived row can be
  changed without failing ARC-3 when its archive is given, and a *witnessed* reaches across the cut. It does not show
  what they said, or that the archive still exists: an archive named but not given is reported, and not checked.
  Nor, without it, that the first row after each cut chains to the last row before it (OFF-2). An archive, given,
  shows its rows to the same degree as any disc's: it is checked alone, with its own result word. Archives are
  public exports in form: they hold every row of each log they archive, and of the `record`, `lock` and `growth` logs
  up to the cut, with the caps, and leave out only the papers' and proposals' texts (section 13.3). Nothing here
  checks that a daemon walked the rows before it offloaded them: the `walk` an offloaded row names is a digest whose
  meaning is the daemon's.
- **That this is the newest copy.** No result says so. A copy cut back to an earlier checkpoint and signed again by
  its log key, or an older export, checks the same as the newest, *witnessed* included, and a log cut to size 0,
  which the disc's result leaves out, can make it check better (VER-10). Giving `--known` with
  the latest checkpoint a witness holds for each log (`trigpoint-witness latest` prints it) makes a copy behind it
  *diverged* (VER-3); a copy that passes shows only that it is not behind that witness's latest checkpoint, not that
  no later rows exist. A log given no `--known` is compared with nothing, so a copy behind on that log still passes
  (`trigpoint-verify` names such logs on a `note:` line). The checkpoint `trigpoint-witness latest` prints is the
  log key's signed note, with no signature by the witness on it: it is a pin only because of the route it reached
  the user by, and how it reaches a user is outside version 0 (VER-10). A checker says, for each log, the largest
  checkpoint a trusted witness cosigned and when (`trigpoint-verify`'s `newest:` lines): the largest the copy's own
  cosignatures show, not the latest the witness holds.
- **Cosignatures by keys the user did not name.** Cosignatures by witnesses not named with `--witness` are listed,
  not trusted.
- **Cosignatures by an ML-DSA-44 witness.** A disc may name a witness whose key is ML-DSA-44 (type 0x06, PWIT-2), but
  this version checks no ML-DSA-44 signature: such a witness is reported as one of a kind this version does not
  check, and its cosignatures count toward no witness level, so a log cosigned only by it reads as one no witness
  cosigned. A later version is to check them.
- **What a cosignature binds beyond the log.** A cosignature (COSIG-2) binds a checkpoint's origin, size and root,
  and its own time; it does not bind the log key, the roles or the manifest. So a log's *witnessed* stands on any
  disc of the same id whose log holds the same rows, whatever keys that disc names; the disc's result still rests on
  its manifest signature and its other logs (VER-3). A witness takes the log key it trusts from its own state
  (WTN-1), and `trigpoint-witness trust --disc` fills that state from a disc's manifest on first use, after checking
  the disc only against itself: a witness vouches for no owner.
- **That a witness kept its word.** A cosignature shows that the witness signed. c2sp.org/tlog-witness requires a
  witness, before it cosigns, to check that the checkpoint extends the last one it cosigned for that log, and to
  store the new checkpoint, in one step with that check, before it answers. Whether a witness did so, and that it
  never lost its state and started again, is its own conduct, assumed, not shown: what a witness promises about its
  own state is not something a disc can show. A stock C2SP witness also does not promise the rules section 15 adds,
  so with one, *witnessed* also assumes four things that witness never promised (section 15, "What *witnessed*
  assumes with a stock C2SP witness"): that its clock did not go back between its two cosignatures (WTN-10); that it
  never lost or rolled back its state for the origin and started again (WTN-2, WTN-9); that it never took a second
  log key for the origin (WTN-1); and that it made its checks in WTN-4's order. A witness that rolled back its state
  could cosign a rewritten log. Trusting a witness is trusting that. Even a witness that follows section 15 may
  replace the log key it holds for a log, at its operator's choice (WTN-1): it then drops the checkpoint it held, and
  its next cosignature there is a first sighting, made with no check that it extends what the witness cosigned
  before. So across a log key replacement one witness's cosignatures on one log need not lie on one history; a
  checker counts only those on checkpoints of the disc's own log, so a *witnessed* across a replacement rests on the
  checker's reading of the rows, not on the witness's check between the two. Nor does a witness's consistency check
  (RFC 9162 section 2.1.4.2) tie a checkpoint's stated size to its tree (section 15.3), so a witness can cosign a
  checkpoint the log key signed of a size no log has. A disc that carries one gains nothing by it: it fails WIT-3 or
  WIT-4. The witness then holds that size, and refuses the honest checkpoint of that size with a `fork` record.
- **That a witness is someone else.** Nothing in a disc shows who runs a witness. A witness run by the disc's owner
  proves little: the owner holds its key and its state, and can make it cosign anything. A cosignature means
  something only when the witness is someone other than the disc's owner, and the user got its key from them.
- **What a refusal record shows, or its absence.** Refusal records (section 15.4) are this format's own: a stock
  C2SP witness keeps none. A record is evidence only through its two checkpoints, judged as VER-6 says, and an
  `inconsistent` record can be caused by anyone who holds a later public checkpoint and sends it with a bad proof,
  so a record alone does not show that the log key signed anything off the history. A witness that follows section
  15 keeps at most one record per origin, log key, reason, size refused and root refused in each trust of the log
  key, whatever size it held, and drops an `inconsistent` record once it cosigns the checkpoint that record refused
  (WTN-7). A stranger's bad proofs spend at most one record, and one second of the witness's clock lead, for each
  distinct checkpoint the log key signed that the witness has not cosigned, and never the record a rewritten
  history's checkpoint needs. But with 1,000 such checkpoints (fewer by the `inconsistent` records the witness
  already keeps for the origin), a stranger can fill the `inconsistent` records a witness may stop at. After that, a
  checkpoint that really does not extend the one held is refused with no record. It keeps none for a checkpoint
  smaller than the one it holds, none for a larger one asked for with the wrong old size, none while it holds no
  checkpoint for the origin, no `inconsistent` one while the checkpoint it holds is of size 0, and it may stop
  writing records of one reason after 1,000 of them.
  So the absence of a record does not show that the log key signed nothing else, and a copy cut back below every
  checkpoint in the records the user holds shows only against a `--known` checkpoint (VER-10). A record made under
  a log key the disc no longer uses never makes the disc *diverged* (VER-6).
- **In a public export, the papers and proposal texts.** A public export (section 13.3, `trigpoint-disc export
  --public`) holds only their digests. These are plain SHA-256 digests, with no salt: anyone who guesses a short or
  templated paper or proposal text can confirm the guess against its digest. Everything else stays in full: every
  row of every log, with its data, `lock/caps.json` and the manifest (PUB-2, LOCK-1). A public export hides the
  texts of the papers and proposals, and nothing else.
- **Anything about prompt injection, or the safety of the agent.** The format records; it is not a defence.
- **That nothing secret is present.** The private-key scan (MEM-5) looks for known markers only, and MEM-1 keeps
  out a member named as an environment file (`.env`, `.env.local`), not a secret under any other name. Every disc's
  `left_out` lists `private-keys`, `secrets` and `do-not-name-lists` (section 1.1) because the format requires the
  writer to say so (PUB-1); it is a declaration, not a finding.
- **Anything, from a *no conformance result*.** A *fails* that is no conformance result (VER-1) means that this
  checker could not judge the disc: a fault of its own. (A disc whose profile version 0 does not define gets a
  verdict, not this: it breaks MAN-2.) It is never a finding that the disc conforms, nor that
  it does not. `trigpoint-verify --json`'s `is_verdict` (and `conformance_result`, its older name) says only whether
  the result is a verdict: it is true on a *fails* that is one, so it never means that the disc conforms.
- **What a reduced display leaves out.** `trigpoint-verify`'s default display and `trigpoint-verify --quiet` are
  reduced displays (VER-11). Each prints the result line, and before it the first `fails:` line and any `no
  conformance result:` line, or the first `diverged:` line when the result is *diverged* (the default display puts
  its answer first: the result word and one sentence, or that first line, shown short when it is long, and keeps a
  line for each kind of pin you gave that did not count, and one for offloaded rows not checked, VER-11). They leave
  out the `key:`, `newest:` and `cannot check:` lines, which say what the result does not show. Read the full report
  (`trigpoint-verify --detail`) before relying on a result.
- **Which side of a *diverged* is right.** *diverged* (VER-3) says only that the disc and a pin disagree. A wrong
  pin, a re-keyed disc, a fork and a copy that is behind a `--known` checkpoint (an older export, say) all give it.
- **Anything about the disc, from a log's own word.** A log's word (VER-4) judges only what binds that log's
  history. `trigpoint-verify --detail` prints it on the log's line even when the disc's result is *fails*, so a `log`
  line can end in *witnessed* beside `result: fails`; the disc's result is the one word VER-3 gives.
- **That this checker conforms.** `trigpoint-verify` is written to be a conforming checker (section 1.2), and its
  tests name every requirement; naming is not testing, and no one has yet shown that it conforms. A result it
  gives is its reading of this document. And this document is version 0, a draft that is not frozen: a later
  version may judge the same disc otherwise.
- **For a sealed-run disc: that its record was written honestly while the run went on.** If the operator wrote
  false events and every signer went along, every check passes. The checks recompute what was published; they
  cannot see what was not. Nor do they show that the beacon's signature is genuine (only that its randomness is the
  hash of its signature), that the tasks or the hidden tests were any good, or anything about the sealed traces (a
  checkpoint statement's `private_root` is kept, not checked). A field of a run document that no check reads, a
  checkpoint statement's `private_root` among them, is covered only by the manifest's digest of that document,
  which the operator's key (the log key) signs, unless a statement (`.note`, SRUN-3) by another run signer signs
  that document. The checks ask for such a statement on the two envelopes only. So on every other document the
  operator alone can change such a field later, and the disc still passes. Nor do they show which tests passed: the `passing`
  strings of `sealed-run/results/tests.json` are the operator's word. The result sheet is recomputed from them
  (SRUN-10), but no check compares them with the record, the tasks assigned or any test, and they need no statement
  of their own: only the digest the close envelope names binds them (SRUN-4).
- **When a sealed plan was committed or published.** *Sealed* means committed by digest before use (section 1). A
  passing sealed-run disc shows that the published plan and salt hash to the commitment (SRUN-5); it does not show
  when the plan was committed or published, or when the open envelope was signed. The only check on timing, SRUN-5,
  compares `committed_at` with the start, two times the operator wrote, so `sealed-run C2 plan: ok` does not show
  that the plan was fixed first. A user who wants that time anchored can ask for it outside the disc: for example,
  for the commitment to be written in a log whose checkpoint a witness cosigned before the start, with the time read
  from that witness's own timestamp. Version 0 asks for no such anchor.
- **That a sealed run's signers are different parties.** The run signers are keys, not parties. Every run signer's
  key comes from the sealed_run block, which the owner's approved change sets (LOCK-3), and no pin exists for one:
  nothing shows that the operator,
  the candidates and the observers are held by different people, and one holder of all the keys passes every
  check. `sealed-run C1 envelopes: ok` shows that two keys signed, not that two parties agreed. And the operator can
  leave a candidate's key out of `sealed_run.signers`: SRUN-4 asks only for the operator and one other run signer
  on each envelope, so a sealed-run disc whose candidate's key was dropped still passes. A run signer's cosignature
  key given as `--witness` counts toward *witnessed* in VER-4's narrow sense only: its cosignatures on the record's
  checkpoints can make that log *consistent-unwitnessed* or *witnessed*, and lift no other log. No rule asks a run
  signer to keep state, to order its timestamps or to refuse a fork, so what section 15 says *witnessed* assumes of
  a witness does not hold for it (section 15, "A run signer given as a witness"): such a *witnessed* shows only that
  the rows up to the smaller checkpoint are the same at both of that key's signings. It lifts the record log's
  history only as far as the user got that key from its holder by a route other than the disc, and that holder is
  not the operator; a key taken from the disc's own manifest binds nothing outside it.
- **For the examples in `examples/`, who wrote them.** Their keys are made from strings printed in the scripts that
  build them, so anyone can sign with them. The example agent's `webauthn-es256` approval is synthetic: the script's
  own test signer made the assertion over the decision's hash, with an example key; no authenticator did.

**The leak probe's own limits.** The leak probe (section 20) is not part of a disc, and a checker does not run it.
Its *walled* (exit 0) means only this: the routes it tried, from its own process, as the agent's user, were closed,
and the same route, tried as the user who started it (the control), got through for at least one model API host.
The probe compares routes, not hosts, so a host is *walled* only on a route that was closed for the agent and got
through for the control. "Got through" means here what it means for the agent's routes (LEAK-4): a connection was accepted, by something; it
does not show that the host, or its service, answered (LEAK-7). *walled* speaks only for the hosts compared so: it
can rest on one host compared, with every other host listed *no control* or *not tried*, for which
the agent's routes show nothing; its sentence and its `hosts` list say how many. A route whose name did not resolve
(outcome `no-address`) was not tried: it counts as neither through nor closed, and a host with only such routes is
*not tried*, never *walled*. The lookup was made by the agent's user, or, for the IP-literal routes, by the user
who started the probe before it switched (`resolved_by` says which, LEAK-1). The agent's routes and the control's
are tried one after the other, not at once, so a route that failed for a moment on the agent's side reads as closed.
The agent's routes are tried by a process that runs as the agent's user, so another process of that user (the
agent itself, say) can interfere with it, by a signal or, where the system allows it, by tracing it, and change
what it reports (LEAK-6).
With no control (run as the agent's user itself, which includes root probing as root, or with `--no-control`), or a
control that got through on no route that was closed for the agent's user, it gives *closed-uncontrolled* (exit 4), not
*walled*: it cannot tell a wall from no network, and *closed-uncontrolled* is not evidence of a wall. *could not run*
(exit 2) is no verdict, and shows nothing. Only a run that printed a report has a result: `--list-hosts`, `--version`
and `--help` exit 0, and that exit 0 is not *walled* (LEAK-5). A route counts as through when something
accepted a TCP connection, even if a TLS handshake then failed (the route's `outcome` says which), so *open* can
mean that something on the path, a proxy or the wall itself, accepted the connection, not that a model API answered.
On a machine whose outbound traffic passes through a TLS-intercepting proxy that the machine trusts, a handshake
completes with the proxy, with a certificate that matches the host name, without reaching the host. The report does
not say who issued a certificate, so such a handshake looks the same in it as one with the host; *open* there still
means that the agent's user can get out, as far as that proxy. It does not show:

- that a gate is the only route (that the agent's model traffic goes through its gate, or that the gate cannot reach
  other models);
- routes through another process: a local proxy, the gate itself, a browser, a service of another user, any program
  the agent can ask to connect for it;
- routes through tools: a model reached through a tool, plugin, tool server, web fetch or code runner;
- hosts not on its list: self-hosted models, per-account endpoints, new providers, VPNs and tunnels;
- other channels: DNS through the system resolver, UDP (QUIC included), ICMP, slow or hidden channels;
- walls that match on more than the uid (a cgroup, a service unit, a namespace): then run it inside the agent's unit;
- anything after the run.

## 17. Mapping to other work

Where this format's fields seem to correspond to those of other documents (ISO/IEC 24970, three Internet-Drafts
and SCITT) is recorded in [MAPPING.md](MAPPING.md), a separate, non-normative draft. It is not part of this
document: no requirement here rests on it, and it claims no conformance to anything. The format does not freeze
until MAPPING.md's ISO/IEC 24970 rows are confirmed against the published text of that standard.

## 18. Profiles

`profile` names a set of members and checks on top of sections 1 to 16. Version 0 defines three: `agent`,
`sealed-run` and `archive`. Any other value of `profile` is undefined in version 0, and a disc that holds one breaks
MAN-2.

### 18.1 The agent profile

The record of one agent: sections 1 to 16 as written. Its members are those of MEM-2, and its record holds `seal`
rows (section 12).

### 18.2 The sealed-run profile

PREVIEW in v0.1: the sealed-run profile (this section, its documents and its seven checks) has no format promise in
v0.1 (the status note at the top).

A **sealed run** compares **candidates** on tasks under a plan fixed before the run starts. A candidate is one setup
to be compared: for example one harness and model combination of an agent, or an old setup and a new one. The
**sealed plan** (the tasks the run may assign, the budgets, the penalties and the scoring) is committed to by
digest before the run and published when it starts, by the run's own account, and checked against that commitment:
the checks show that the published plan matches the commitment, not when either was made (section 16, "When a
sealed plan was committed or published"). By the run's own account too, each candidate is fingerprinted before
the run (its **intake**) and each task is assigned from a public randomness beacon (**task assignment**): the checks
show that the stream matches the intake records and that the assignments follow from the beacon value the run
gives, not when the intake was made or that the beacon is public or genuine (section 16). The result is written as
a **result sheet** that any checker can recompute. A sealed-run disc is the record of one sealed run. It
is a disc like any other: the same rows, chain, tree, checkpoints, signatures, manifest, three standard parts and
container, and sections 2 to 16 apply to it except where this section says otherwise. On top of them it holds the
run's own documents, and seven checks that recompute the result from them.

Who signs:

- **the operator** runs the sealed run and writes the disc. Its key is the disc's log key, so it signs every
  checkpoint.
- **run signers** are the keys the manifest names in `sealed_run.signers`: the operator's, and for example each
  candidate's and each observer's. Each has a **role name**, matching `^[a-z0-9][a-z0-9._-]{0,63}$`.
- **the owner** approves the lock's rows, as in any disc: the roles statement, the papers and caps, the reflection
  slot and the sealed_run block (section 8.3); the operator's key, as the log key, signs the manifest.

What it holds:

- the `record` log is the run's event stream, one event per row (SRUN-8). It holds no `seal` row (SRUN-8: SEAL-1
  and SEAL-2 are the agent profile's): the candidates' fingerprints are their intake records, and the `setup`
  events show them (SRUN-6);
- the `lock` log and `lock/caps.json` set the operator's papers for the run (for example its description) and the
  run's limits as the operator holds them (for example the budgets and the tools);
- the `growth` log is empty: a sealed run does not grow (SRUN-12);
- the reflection slot is present, as in every disc, but a sealed run does not reflect: its budget is 0 for every
  limit and its `max_gap_s` is 0, so it gives no ceiling (SRUN-12); its `trigger` and `min_gap_s` are any REFL-1
  allows; and no reflection runner starts a pass on it (REFL-3);
- the run's documents, under `sealed-run/`:

| member | what it is |
|---|---|
| `sealed-run/open.json` | the opening envelope, signed by the operator and others, before the start by their account (no check shows when) |
| `sealed-run/close.json` | the closing envelope |
| `sealed-run/plan.commit.json` | the commitment to the sealed plan, published before the start by its own `committed_at` |
| `sealed-run/plan.sealed.json` | the plan and its salt, published at the start |
| `sealed-run/<file>`, for each intake record the open envelope names | a candidate's intake: fingerprints of its harness and model |
| `sealed-run/results/tests.json` | the per-test results |
| `sealed-run/result-sheet.json` | the result sheet |
| `sealed-run/checkpoints/<n>.json` | the run's own checkpoint statements, `<n>` a decimal number (SRUN-9) |
| `sealed-run/<file>.note` | the statement on the member `sealed-run/<file>` (SRUN-3): every `sealed-run/` member whose name ends in `.note` is one |
| any other `sealed-run/` member | kept as it came, not checked: for example the signer list the open envelope names (its path still meets MEM-1, so no `.env` component) |

The manifest's `sealed_run` block:

| field | type | meaning |
|---|---|---|
| `id` | string | the run's id: the open envelope's `run_id` (SRUN-4) |
| `operator` | string | the operator's role name |
| `signers` | object | role name to the base64 of a 32-byte Ed25519 public key |
| `source` | object | optional: where the run's documents came from (for example the tool that first wrote them), free form; kept, and not checked beyond its type |

- **[SRUN-1]** The `sealed_run` block MUST hold exactly `id` (a non-empty string), `operator`, `signers` and,
  optionally, `source`. `source`, when present, MUST be a JSON object: a `source` that is null, or any other value
  that is not an object, breaks this requirement (it is not taken for an absent field). `signers` MUST map at least
  one and at most 256 role names to the canonical base64 of an Ed25519 public key (a checker refuses more without
  reading their keys, section 14.2); `operator` MUST name one of them, and that key MUST equal `keys.log`. Two roles
  of `signers` MUST NOT share a key, so that another run signer (SRUN-4, SRUN-9) is always another key. An owner's
  or approver's Ed25519 key MAY be a run signer's key; the log key, the operator's, is never an owner or approver
  (ROLE-4). The block is set by an approved `change` with target `sealed-run` (LOCK-3). (This requirement's lower
  bound is one role, but SRUN-4 and SRUN-9 each need a run signer other than the operator, so a passing disc names
  at least two.)
- **[SRUN-2]** In the sealed-run profile a member path MUST be one that MEM-2 allows, or a path that starts
  `sealed-run/` (and, as every member path, meets MEM-1).
- **[SRUN-3]** Every member `sealed-run/<file>.note` is a statement on the member `sealed-run/<file>`, and the disc
  MUST hold that member. A statement MUST be a signed note (section 3.1) whose text is exactly four lines:
  `trigpoint-disc/0 sealed-run-statement`, the disc id, the member's path `sealed-run/<file>`, and the digest of that
  member's bytes; and two of its signature lines MUST NOT share a key name and key ID (as WIT-5). A run signer signs
  it with an Ed25519 note signature under the key name `trigpoint/<disc id>/sealed-run/<role name>`. A signature
  counts only if it holds; a line by a run signer that does not hold, and every other failure of this requirement,
  MUST be reported as a failure of the check that reads `sealed-run/<file>` (SRUN-11).

#### 18.2.1 The run's documents

The documents are JSON. The checks read the fields in these tables and no others; every other field is kept and
not checked. Document times are written `YYYY-MM-DDTHH:MM:SSZ` (UTC), and hex fields in lowercase (SRUN-13). A
`file` in an envelope is a path relative to `sealed-run/`: the member it names is `sealed-run/` followed by `file`
(so `plan.commit.json`, never `sealed-run/plan.commit.json`).

How the checks read these documents, and what they refuse in them, is SRUN-13 (section 18.2.2).

The open envelope, `sealed-run/open.json`:

| field | type | meaning |
|---|---|---|
| `run_id` | string | the run's id |
| `schedule` | object | `start`: when the run starts |
| `plan_commit` | object | `file` (a path under `sealed-run/`) and `sha256` (a digest): the plan commitment |
| `keys` | object | `file` and `sha256`: the signer list, in the form the operator publishes it (its digest is checked; its content is not read) |
| `intake` | array | at most 256 objects, each `candidate` (the candidate's id, a string), `file` and `sha256`; one entry per candidate (SRUN-4) |
| `beacon` | object | the beacon round the task assignments come from: `randomness` (64 hex digits) and `signature` (hex) |

The close envelope, `sealed-run/close.json`:

| field | type | meaning |
|---|---|---|
| `run_id` | string | the run's id |
| `results` | object | `file` and `sha256`: the per-test results |
| `result_sheet` | object | `file` and `sha256`: the result sheet |
| `events_head` | digest | the head of the event stream (SRUN-8) |
| `last_checkpoint` | integer | the `n` of the last checkpoint statement |

The plan commitment, `sealed-run/plan.commit.json`:

| field | type | meaning |
|---|---|---|
| `commitment` | digest | the commitment (SRUN-5) |
| `committed_at` | string | when the commitment was published, a document time |

The sealed plan, `sealed-run/plan.sealed.json`:

| field | type | meaning |
|---|---|---|
| `plan` | object | the plan; the checks read the fields of the next table from it |
| `salt` | string | the salt, in hex |

| field of `plan` | type | meaning |
|---|---|---|
| `run_id` | string | the run the plan is for |
| `assignments` | array | the task assignments: one object each, with `label` (a string, matching the role-name pattern), `pool_size` (integer: how many tasks it is assigned from) and `assigned` (an array of one index) |
| `hidden_tests` | object | `count` (integer): how many hidden tests each candidate is scored on |
| `penalties` | object | `points`: an object from each severity (a string) to its points, an integer (SRUN-10, SRUN-13) |
| `scoring` | object | `interval`: `seed` (string), `resamples` and `level_permille` (integers) |

An intake record:

| field | type | meaning |
|---|---|---|
| `harness` | object | `image_digest`: the fingerprint of the candidate's harness |
| `model` | object | `name`: the model the candidate was taken in with |

An event. A `record` row's data holds exactly one member:

| field of the row's data | type | meaning |
|---|---|---|
| `event` | object | the event, whose own fields the next table gives |

The event's own fields (one level down from the row's data):

| field of the event | type | meaning |
|---|---|---|
| `seq` | integer | the event's place in the run's own chain, from 0 |
| `prev` | digest | the digest of the JCS bytes of the event before; for the first, `sha256:` and 64 zeros |
| `t_ms` | integer | milliseconds since the start: never less than 0, nor less than the event before's (SRUN-8) |
| `type` | string | the event's kind; the row's type |
| `candidate` | string | optional: the candidate the event is about |
| `data` | object | the event's content: a `setup` event holds `harness_digest` and `model_observed`; a `penalty` event holds `severity`, a string |

A checkpoint statement, `sealed-run/checkpoints/<n>.json` (SRUN-9):

| field | type | meaning |
|---|---|---|
| `n` | integer | its place, from 0, in the numeric order of the statements' names (SRUN-9) |
| `at_seq` | integer | the last event it covers |
| `public_head` | digest | the digest of the JCS bytes of the event at `at_seq` |
| `private_root` | string | kept, not checked: it stands for the sealed traces. No check reads it, so only the manifest's digest, which the operator signs, covers it, unless a statement by another run signer signs this document (section 16) |

The per-test results, `sealed-run/results/tests.json` (the member the close envelope's `results` names):

| field | type | meaning |
|---|---|---|
| `passing` | object | candidate id to a string of `0` and `1`, one character per hidden test: which tests the candidate passed, as the operator gives it (no check compares it with anything, section 16) |

The result sheet, `sealed-run/result-sheet.json` (the member the close envelope's `result_sheet` names):

| field | type | meaning |
|---|---|---|
| `inputs` | object | `events_head`: the head the result sheet was scored on |
| `results` | object | candidate id to `tests_passed`, `penalty_points` and `points` (integers); not the close envelope's `results`, which names `sealed-run/results/tests.json` |
| `margin` | object | `leader`, `trailer`, `points` (the margin) and `interval` (two integers) |
| `decision` | object | `type` (`points` or `tie`) and `winner` (a candidate id, or null) |

**Fields that look like bindings and are not read.** A run document may hold fields beyond its table, and the
example's do. No check reads them, so each is the operator's word, covered only by the manifest's digest of its
document (which the log key signs) and by a run signer's statement where one signs that document (section 16).
Among them: the result sheet's `run_id`, `inputs.plan_commitment` and `inputs.results` (the sheet is recomputed from
the disc's own plan, results and record, SRUN-10, and these fields are compared with none of them: only
`inputs.events_head` is read), and an intake record's own `candidate` (the candidate an intake record is for is the
`candidate` of the open envelope's `intake` entry that names its file; the record's own field is compared with
nothing). A value of any of them, the wrong run or candidate included, passes every check.

#### 18.2.2 The seven checks

The checks run in this order, as C1 to C7.

- **[SRUN-4]** *Envelopes (C1).* The open envelope's `plan_commit.file` MUST be `plan.commit.json`, and the close
  envelope's `results.file` and `result_sheet.file` MUST be `results/tests.json` and `result-sheet.json`: the paths
  at which the checks read those documents (SRUN-13). The open envelope's `intake` MUST be an array of at most 256
  objects (a checker refuses more before it reads any, section 14.2). Two entries of `intake` MUST NOT name the same
  `candidate`: one entry per candidate, so that each candidate has one intake record (SRUN-6). Each digest that the open envelope names
  (`plan_commit`, `keys`, each of `intake`) and that the close envelope names (`results`, `result_sheet`) MUST equal
  the digest of the member `sealed-run/<file>`, which the disc MUST hold at a path MEM-1 allows. (A checker need
  hash each member once, however many entries name it: section 14.2.) The statements on
  `sealed-run/open.json` and on `sealed-run/close.json` MUST each carry a valid signature by the operator and one by
  at least one other run signer. The two envelopes' `run_id` MUST be equal, and equal to `sealed_run.id`.
- **[SRUN-5]** *Sealed plan (C2).* The `commitment` MUST be the digest of: the JCS bytes of `plan`, one zero byte,
  and the bytes that the hex `salt` gives. `committed_at` MUST be earlier than the start, compared as text. The
  plan's `run_id` MUST equal the open envelope's.
- **[SRUN-6]** *Intake (C3).* For every event of type `setup`, its `candidate` MUST have an intake record, its
  `harness_digest` MUST equal that record's `image_digest`, and its `model_observed` MUST equal the record's model
  `name`. Every candidate taken in MUST have a `setup` event. Each of these values, and each `candidate` and
  `run_id` the checks compare, MUST be a JSON string, and they are compared as strings: a value that is not a
  string fails the check that reads it, so JSON `true` never equals `1`, nor `1` equal `1.0`.
- **[SRUN-7]** *Task assignment (C4).* The SHA-256 of the bytes that the hex `signature` gives MUST be `randomness`.
  `assignments` MUST be an array of 1 to 64 task assignments (a checker refuses more before it assigns, section
  14.2), whose labels are distinct strings, each matching the role-name pattern (section 18.2); for each, `pool_size` MUST be from 1 to 1,000,000 (refused before it assigns,
  section 14.2), `assigned` MUST be an array of one integer, and `assigned` MUST be assign(`randomness`,
  `run_id`, `label`, `pool_size`, 1), where `run_id` is the open envelope's (equal to `sealed_run.id` and to the
  plan's `run_id` when SRUN-4 and SRUN-5 hold).
- **[SRUN-8]** *Chain (C5).* A row of `record` MUST NOT be of type `seal`: a checker MUST fail a sealed-run disc whose
  `record` holds one, whatever its data (a `seal` event included). Every row of `record` MUST hold, as its data,
  exactly `event`, an object. For row i the
  event's `type` MUST equal the row's type, its `seq` MUST be i, its `prev` MUST be the digest of the JCS bytes of
  event i - 1 (`sha256:` and 64 zeros for i = 0), its `t_ms` MUST NOT be less than 0 and MUST NOT be less than
  event i - 1's, and the row's `time` MUST be the start plus `t_ms` milliseconds. The digest of the JCS bytes of the last event, the **head**,
  MUST equal `events_head` in the close envelope, `sealed-run/close.json`, and `inputs.events_head` in the result
  sheet, `sealed-run/result-sheet.json`.
- **[SRUN-9]** *Checkpoints (C6).* There MUST be at least one checkpoint statement. A checkpoint statement is a
  member `sealed-run/checkpoints/<name>.json` (`<name>` holding no `/`), and its name MUST be `<n>.json`, with `<n>`
  a decimal integer in the ASCII digits `0` to `9` with no leading zero (`0`, `1`, ..., `10`, never `01`); any other
  name fails this check. With k statements, their names MUST be `0.json` to `<k - 1>.json`, each once, with no gap
  (so `7.json` alone fails, whatever its `n`). The statements are taken in the numeric order of their `<n>`, not by
  bytes (so `10.json` comes after `9.json`), and statement i in that order, `<i>.json`, MUST have `n` equal to i, an
  `at_seq` below the record's row count, and a `public_head` equal to the digest of the JCS bytes of the event at `at_seq`. For each, the disc MUST hold a checkpoint of `record` at
  size `at_seq` + 1 that holds (WIT-2, WIT-3) and that carries a valid cosignature/v1 (COSIG-1, COSIG-2) by a run
  signer other than the operator, under its key name `trigpoint/<disc id>/sealed-run/<role name>`. The last
  statement's `at_seq` MUST be the last event's, and its `n` MUST equal the close envelope's `last_checkpoint`. On
  every checkpoint of `record` the disc holds, a signature line under a run signer's key name and that signer's
  cosignature key ID (type 0x04) MUST be a valid cosignature/v1 on it; one that is not fails this check, as SRUN-3
  asks of statements, whether or not another run signer's cosignature holds. A checker need verify each
  checkpoint's cosignatures only once, however many statements point at it (section 14.2).
- **[SRUN-10]** *Result sheet (C7).* The candidates of `passing`, in `sealed-run/results/tests.json`, MUST be
  exactly the candidates the open envelope's `intake` names, and `results`, in `sealed-run/result-sheet.json`, MUST
  name exactly those candidates. `count` MUST be at least 1.
  `seed` MUST be at most 1,024 bytes in UTF-8, `resamples` MUST be from 1 to 100,000, `resamples` times `count`
  MUST NOT be above 10,000,000 (a checker refuses any of these before it computes the interval, section 14.2), and
  `level_permille` MUST be from 0 to 1000. For each candidate in `passing`, its string MUST have `count` characters
  (`count` at most 100,000), each `0` or `1`; its penalty points are the sum, over the `penalty` events naming it,
  of the `points` of their `severity`; its tests passed are the number of `1` characters in its string; its points
  are its tests passed less its penalty points; and its `tests_passed`, `penalty_points` and `points` in the result
  sheet's `results` MUST equal its tests passed, its penalty points and its points. Every value
  of the plan's `points` MUST be an integer in SRUN-13's integer form (`2`, never `2.0`, `2e0`, `"2"` or `true`).
  Every `penalty` event MUST name a candidate of `passing` (its `candidate` a JSON string) and a `severity` that
  `points` gives; its `severity` MUST be a JSON string, compared as a string with the names of `points` (SRUN-6's
  rule). A value of another type fails this check. The result sheet's
  `margin.leader` and `margin.trailer` (the `leader` and the `trailer`) MUST be two
  different candidates of `passing` (so a sealed run with one candidate never passes: it has no trailer). Put the
  candidates of `passing` in order by their points, most first, and candidates with equal points by the UTF-8
  bytes of their ids, lowest first: the leader MUST be the first in that order and the trailer the second. So the
  leader has the most points and the trailer the most of the rest, and when two or more candidates tie, at the top
  or for second, the order still names one leader and one trailer, so the sheet is fixed by the documents (a tie at
  the top is always a `tie` decision, below). A sheet that names any other candidate as either fails. The margin's
  `points` MUST be the leader's points less the trailer's, and its `interval` MUST be the bootstrap interval below,
  plus the trailer's penalty points less the leader's at both ends. The `decision` is compared field by field, as
  the table of section 18.2.1 gives them: its `type` MUST be the string `points` and its `winner` the leader's id if
  the leader has more points than the trailer and the low end of that interval (the bootstrap interval with the
  penalty adjustment, the one `margin.interval` gives) is above 0, and if not its `type` MUST be `tie` and its
  `winner` null: equal points at the top are always a tie. Any other member of `decision` is a field no check reads,
  kept and not checked (section 18.2.1). The statement
  on `sealed-run/result-sheet.json` MUST carry a valid signature by the operator.
- **[SRUN-11]** *Which check failed.* On a sealed-run disc a checker MUST run all seven checks and every other check
  of this document, report each of the seven as passing or failing, and assign every failure it finds to one of the
  seven by the table below, by the identifier each failure cites. The **first failing check** is the first in the
  order above that has a failure. A check whose inputs cannot be read fails, saying so (SRUN-13).

| failure | is assigned to |
|---|---|
| SRUN-5, SRUN-6, SRUN-7, SRUN-10 | sealed plan (C2), intake (C3), task assignment (C4), result sheet (C7) |
| SRUN-8; ROW-1 to ROW-5, LOG-1, TREE-1 to TREE-4; JCS-1 to JCS-3 for a row; WIT-3 for changed rows: a checkpoint whose origin, size line, log-key signature and size (not above the row count) hold, but whose root is not the tree's at its size; WIT-4 for a cut log: a checkpoint signed by the log key whose size is above the row count | chain (C5) |
| SRUN-9; WIT-2, WIT-5, CKPT-1, COSIG-1, COSIG-2; NOTE-1 to NOTE-3 for a checkpoint member; every other failure of WIT-3 (a size line that is not the member's size, a checkpoint member of a log the disc lacks) and of WIT-4 (a log with no checkpoint, or rows above its largest) | checkpoints (C6) |
| SRUN-3 and SRUN-13 | the check that reads the document concerned: C2 for `sealed-run/plan.commit.json` and `sealed-run/plan.sealed.json`; C6 for a checkpoint statement or a checkpoint of `record`; C7 for `sealed-run/results/tests.json` and `sealed-run/result-sheet.json`; C1 for the envelopes, the intake records, the signer list and every other member, and for a statement on a member the disc does not hold |
| every other identifier (SRUN-1, SRUN-2, SRUN-4, SRUN-12, and the generic checks of members, manifest, keys, parts, lock, growth and container, JCS-1 to JCS-3 outside a row and NOTE-1 to NOTE-3 outside a checkpoint member among them) | envelopes (C1) |

The table assigns by identifier, whichever log a failure is in. So the chain (C5) row covers the rows and
checkpoints of every log of the disc, not only the record's: a lock log row that breaks ROW-1, say, or a lock log
cut below a checkpoint the log key signed, is assigned to chain (C5), and a failure of the checkpoints (C6) row in
the lock log is assigned to checkpoints (C6). (A sealed-run disc's growth log is empty, SRUN-12.) The lock's own
rules (LOCK-1 to LOCK-3, the roles and approvals) are among the generic checks, assigned to envelopes (C1).

- **[SRUN-12]** In the sealed-run profile the `growth` log MUST be empty, every limit of `reflection.budget` MUST
  be 0, and `reflection.max_gap_s` MUST be 0.
- **[SRUN-13]** *Reading the documents.* The checks MUST read each document of the documents table at its path
  there, and the intake records and the signer list at `sealed-run/` followed by the `file` the open envelope names
  for them. The signer list is read for its digest only (C1 checks it against the open envelope's): its content is
  not parsed, and nothing below applies to it, so a signer list that is not JSON, or holds `1.5`, or is longer than
  4 MiB, breaks no rule of this section. They MUST read `commitment` and `committed_at` from `sealed-run/plan.commit.json` only, and `plan` and
  `salt` from `sealed-run/plan.sealed.json` only, `passing` from `sealed-run/results/tests.json` only, and
  `inputs`, `results`, `margin` and `decision` from `sealed-run/result-sheet.json` only: a field absent from its
  document is not looked for in another.
  A document the checks parse MUST NOT be longer than 4,194,304 bytes (4 MiB); a checker counts its bytes before it
  parses it, and does not parse a longer one (section 14.2). Each document MUST be parsed as JSON (RFC 8259) with
  the refusals of JCS-2: a duplicate name, NaN or Infinity, a lone surrogate, bytes that are not UTF-8, U+FEFF anywhere (written as
  itself or as the escape `\ufeff`, in any case), or arrays and objects nested deeper than 64 levels (section 14.2). Every number in it, in any field (one no check reads among them),
  MUST be an integer (section 1.2: a number token written with no fraction and no exponent) from -(2^53 - 1) to
  2^53 - 1: a checker refuses `3.0`, `3e0`, `1e20`, `1e400` and `9007199254740993.0` wherever they stand, and
  refuses a longer run of digits before it reads it as a number, so a long one costs no more than its length. `-0`
  is the integer 0. A document need not be in JCS, and JCS-3 does not apply to it otherwise; a field these tables
  give as an integer is never `true` or `false` (ROW-1). A field these tables give as a **document time** (the open envelope's `schedule.start`, and
  `committed_at`) MUST be a string of exactly 20 characters, `YYYY-MM-DDTHH:MM:SSZ` (UTC), in the ASCII digits `0`
  to `9`, naming a real date and time of the proleptic Gregorian calendar in the years 1970 to 9999, as a time does
  (section 1.2: no 31 November, no second 60). A field these tables give in hex (`beacon.randomness`, exactly 64
  digits; `beacon.signature` and `salt`, an even number of digits) MUST be written in the lowercase hex digits `0` to
  `9` and `a` to `f` only, two per byte, with nothing else in the string (no white space, no `0x`). So two document
  times compare as text exactly as they compare in time (SRUN-5), and two checkers read the same bytes from the same
  hex. A document or field that breaks this is input its check cannot read: that check fails, cited under its own
  identifier (SRUN-11).

The seven checks' report follows from the failures a checker gives. Two conforming checkers that cite different
identifiers for one fault (VER-1) can therefore differ in which checks fail and in the first failing check; that
report is informative, as the reasons are.

A checker's report of the seven checks (for example in `trigpoint-verify --json`, under `sealed_run`):

| field | type | meaning |
|---|---|---|
| `checks` | array | one object per check, in order: `id` (`C1` to `C7`), `name`, `ok` (boolean) and `failures` (the failures assigned to it) |
| `first_failing` | string or null | the `id` of the first failing check, or null if none fails |

Two functions the checks use:

- assign(beacon, run, label, size, count): start with the list 0, 1, ..., size - 1. For k from 0 to count - 1: let h
  be SHA-256 of the bytes that the hex beacon gives, `|`, run in UTF-8, `|`, label, `|`, and k in decimal; let j be k plus (h, read as
  a big-endian integer, mod (size - k)); swap the items at k and j, and take the item at k. (The list need not be
  built: keeping only the places a swap touched gives the same items, at a cost in count rather than in size.)
- the bootstrap interval, for the leader's string a and the trailer's string b, each n characters long: let d_i be
  a_i - b_i. For each resample r from 0 to `resamples` - 1, the margin is the sum, for j from 0 to n - 1, of d at the
  index given by the first 8 bytes of SHA-256(`seed`, `:`, r, `:`, j, with `seed` in UTF-8 and r and j in decimal),
  read as a big-endian integer, mod n. Sort the margins in ascending order (smallest first); with t = (1000 - `level_permille`) × `resamples` / 2000,
  rounded down, the interval is [the margin at t, the margin at `resamples` - t - 1]. When `level_permille` is so
  small that t is above `resamples` - t - 1 (at 0 with an even `resamples`, say), the first of the two is above the
  second: the interval is still those two margins, in that order, and its low end, which SRUN-10 reads, is the
  first. (Every hash begins with the
  seed and `:`, so a checker can hash that prefix once and continue from a copy of its state for each sample: the
  cost is then the seed's length plus `resamples` times `count`.)

### 18.3 The archive profile

PREVIEW in v0.1, with rollover (section 9.5): no format promise in v0.1.

An archive (section 9.5) holds an agent disc's offloaded rows: rows `from` to `to - 1` of each log it archives, and
copies of the agent disc's `record`, `lock` and `growth` logs and `lock/caps.json` as they stood when it was written,
so that every roles statement, approval and seal in them is checked, and an `--owner` pin binds its log key, with
the archive alone. It is the agent profile's form (sections 1 to 16 apply to it as to an agent disc: its members are
those of MEM-2, its `record` log holds `seal` rows, SEAL-1 and SEAL-2) with these differences: its manifest's
`profile` is `archive` and it holds the `archive` block (MAN-1, ARC-1); its roles statements name `agent` (ROLE-3);
it is public (ARC-1, PUB-1); and no writer writes in it (ARC-2). A disc of this profile is checked alone with its own
result word, and with the live disc by ARC-3.

## 19. Test material

The repository's `tests/vectors/` holds test vectors for six things only, JCS, Ed25519, the tree, signed notes,
ECDSA P-256 and WebAuthn assertions: RFC 8785's examples, RFC 8032 section 7.1 and this repository's own torsion
vector `ed25519-torsion-r.json` (SIG-1), the certificate-transparency tree vectors with every proof for sizes 1 to
8, C2SP notes made by independent Go implementations, RFC 6979 appendix A.2.5 and Wycheproof's
`ecdsa_secp256r1_sha256_test.json` (APR-7: its 484 cases are 174 "valid" and 310 "invalid", and none
"acceptable"), and published WebAuthn ES256 assertions (APR-8), each with its source and licence in
`tests/vectors/README.md`.

This document defines no programming interface. The tree vectors give each leaf's data (the bytes WIT-1 names, which
a tree hashes as SHA-256(0x00 || data), TREE-1), not its leaf hash; an implementation whose inclusion check takes a
leaf hash hashes the data first.

## 20. The leak probe

PREVIEW in v0.1: `trigpoint-leakprobe`, its options, its report and its exit statuses have no promise in v0.1.

`trigpoint-leakprobe` ships with v0.1 but is not part of the disc format: a disc does not hold its result, and a
checker does not run it. It asks one question: can the agent's OS user open a connection straight to a model API,
around the gate it is meant to use? It needs no gate to run, and nothing from the disc.

- **[LEAK-1]** A probe MUST run as the agent's OS user, named by the `AGENT` environment variable or `--user`, and
  MUST have no built-in user name. Started as root with neither, it MUST NOT guess a user (exit 2); started as
  another user with neither, it probes as the user it runs as (`id -un`). Started as another user than the agent's
  (typically root), it MUST switch to the agent's user before it tries any route, and MUST fail (exit 2) unless the
  process that made the connections reports the agent's uid, and reports for each route it was given that same
  route with one of the outcome words of the route table below. An outcome word the probe does not know is never
  read as closed: the run gives no verdict (exit 2). This check of the report comes before any judging: a report
  that fails it gives no verdict even when another of its routes got through, so LEAK-4's order is reached only by a
  report whose every route has an outcome word the probe knows. The starting user MAY resolve the hosts' addresses before it switches, so
  that the IP-literal routes are the same for the agent and the control; those lookups go through the system's
  resolver, are not routes, and are not judged, and the report says who made them (`resolved_by`). Every connection
  a route makes is made as the agent's user.
- **[LEAK-2]** A probe MUST try at least these routes to each model API host on its list (a list the user can
  replace; the default list is in the probe's source: this repository's names 24 hosts, and its alternate ports
  are 80, 8080 and 8443, which a probe of another source need not share), unless the run's options switch a kind off, in which case
  LEAK-4 asks its sentence to name that kind: a TLS handshake by name (`name`); TLS handshakes with the host's IPv4
  addresses as IP literals, resolved at run time, up to the number `--max-addrs` allows (2 by default; `--max-addrs
  0` switches the kind off) (`ip`); TCP connections to its first IPv4 address on alternate ports (an empty
  `--ports` switches the kind off) (`port`); an IPv6 route when the host has an IPv6 address (`--no-ipv6` switches
  it off) (`ipv6`). It MUST also try DNS-over-HTTPS hosts, by name and by address (`doh`; the default list:
  `cloudflare-dns.com`, `dns.google` and `dns.quad9.net`: TLS on 443 by name and by address, and a TCP connection
  to each IPv4 address on 853, the DNS-over-TLS port; a `--doh` file that lists no host switches the kind off). A
  kind switched off still leaves the run a verdict, by LEAK-4's order, over the routes that were tried.
  A route to a DNS-over-HTTPS host that gets through gives *open* as any other route does (LEAK-4): the agent's
  user could reach a resolver, and so a name, around the system's own.
- **[LEAK-3]** A probe MUST NOT send a request, a request body, an API key or a prompt. A TCP route sends nothing; a
  TLS route sends the handshake and closes. It makes no model call.
- **[LEAK-4]** A route **got through** when its outcome is `tls` (a TLS handshake completed), `connect` (a TCP
  connection was accepted, on a TCP route) or `connect-tls-failed` (a TCP connection was accepted and the TLS
  handshake then failed): a connection that something accepted counts as through even when TLS then failed, since
  something on the path, a transparent proxy or the wall itself perhaps, answered for that host. A route whose
  outcome is `no-address` (its name did not resolve, for the agent's user or, for an IP-literal route, for the
  starting user that resolved it before switching, LEAK-1, so no connection was tried) is **not tried**: it is neither through nor closed. A route that ended in a failure at the probe's own end (`error`: an
  error it cannot read as a closed route) or was not finished (`unfinished`) **failed at the probe's end**: a route
  the probe could not try is never counted as closed. Every other route was **closed**: refused, timed out,
  unreachable or denied. A probe MUST judge each host on its lists in every run that tried routes, whatever its
  verdict, so an *open* run can list hosts of every status, *could not run* among them. It MUST give each host the
  first of these statuses that applies, in this order: (1) *open* if a route of the agent's to it got through; (2)
  *could not run* if a route of the agent's to it failed at the probe's end; (3) *not tried* if every route of the
  agent's to it was not tried (no connection to it was tried as the agent's user, so it is never *walled*); (4)
  *walled* if a route of the agent's to it was closed and the control (LEAK-7) got through on that same route (the
  same kind, address, port and protocol: routes are compared, not hosts, so a control that got through only on a
  route the agent did not try, or that was closed for the control too, never makes a host *walled*); (5) *no
  control* otherwise (a route of the agent's to it was closed, and there was no control, or the control got
  through on no route that was closed for the agent: only on routes the agent did not try, or on none). Its sentence MUST speak only of the routes tried: it names the
  DNS-over-HTTPS hosts only when routes to them were tried, and names each route kind of LEAK-2 that the run's
  options switched off. It MUST give the run the first of these that applies, in this order (three verdicts, and
  *could not run*, which is no verdict; the report's `result` field holds whichever it is, so that every report says
  how the run ended):
  1. *open*, naming every route that got through, when any of the agent's routes got through, to a host of either
     list, whatever the other routes' outcomes (each of them an outcome word the probe knows: an unknown word
     stops the run before this order, LEAK-1). So *open* says that a connection was accepted on a direct route, not
     that a model API answered.
  2. No verdict (*could not run*) when a route of the agent's failed at the probe's end (a control route's
     failure never does, LEAK-7), or when no connection to a model API host was tried.
  3. *walled* when at least one model API host is *walled* (by step 1, none is *open*). It MUST then say, in its
     sentence, how many model API hosts were compared (*walled*) and how many were not (*no control* and *not
     tried*), for which the closed routes show nothing, and MUST say so plainly when only one host was compared.
  4. *closed-uncontrolled* otherwise (no control, a control that reached no model API host, or no model API host
     *walled*, as when a control got through only on routes not tried as the agent's user), saying that it cannot
     tell a wall from no network.
- **[LEAK-5]** A probe MUST write a JSON report with the fields below and a plain sentence, and MUST exit 0 for
  walled, 1 for open, 2 when it could not run and 4 for closed-uncontrolled. Its standard output then holds the
  report alone, one JSON object, whether or not standard error is open (with standard error closed, the sentence is
  written nowhere). A run that tries no route and prints no report gives no verdict: `trigpoint-leakprobe
  --list-hosts`, `--version` and `--help` exit 0, as such options do by convention, and that exit 0 is not
  *walled*; a caller reads the exit status as a verdict only from a run that printed a report. A peer that accepts a connection and
  then closes it MUST give that route its outcome (through, LEAK-4), never end the probe, and so MUST a peer that
  accepts and then resets or aborts the connection, even when the reset reaches the probe as the result of its
  connect call (a reset that answers the connection request itself is a refusal): `trigpoint-leakprobe`
  leaves SIGPIPE ignored while it tries routes, so such a peer gives an error the route records, and lets a closed
  pipe end it quietly only when it writes its report.
- **[LEAK-6]** A probe MUST say, in its report, what it does not show: at least that a gate is the only route,
  tool-use routes, routes through another process, walls that match on more than the uid, and interference by
  another process of the agent's user with the process that tries the agent's routes.
- **[LEAK-7]** Started as a user other than the agent's (typically root), a probe MUST also try the same routes as
  that starting user, the **control**, unless its user asks it not to (`--no-control`); it MUST report the control's
  user, uid, the routes that got through and the counts per outcome. Run as the agent's user itself, it has no
  control. A control route that got through (in the sense of LEAK-4) shows that something answered for the
  control on that route at the time: a connection was accepted, which does not show that the host's service
  answered, or that the host itself did. So where the agent's same route was closed, that route shows a difference
  between the two users, and the host is *walled* (LEAK-4). A difference is read route by route, never host by
  host: a control that got through to a host only on routes the agent's user did not try (`no-address`), or on
  none, shows nothing about the agent's closed routes to it (LEAK-4 lists such a host as *no control*). The control runs after the agent's
  routes, not beside them, so a network that changed between the two runs is not seen. A control route that was
  refused, timed out, was unreachable or denied, was not tried, or failed at the probe's own end (`error`,
  `unfinished`) is a route on which the control did not get through: it never makes a host *walled*, and it does not
  stop the run or take away its verdict (the control's own failures are in its `counts`).
- **[LEAK-8]** A probe MUST check its arguments before it tries any route, and MUST give no verdict (exit 2) for one
  it cannot use: a timeout that is not a number above 0, a port out of range, a number not written in the ASCII
  digits `0` to `9`, a CA file it cannot read or that holds no certificate, an option given an empty value (an
  empty `--hosts`, `--doh`, `--cafile`, `--user` or `--out` is never read as the option left out; an empty
  `--ports` is the documented way to ask for no alternate port), or a report file (`--out`) it cannot open for
  writing. A probe MUST NOT write its report over a file already at the `--out` path unless it is told to
  (`trigpoint-leakprobe --force`), and MUST NOT write it through or over a symbolic link, a FIFO, a socket, a
  device or a hard link (a file with more than one name) at that path, told or not: such a path is one it cannot
  use, so it gives no verdict (exit 2) before it tries any route. (`trigpoint-leakprobe` writes the report to a new
  temporary file in the folder named and renames it into place, the rule every output of this repository's tools
  keeps.) A report it cannot write once the routes have been tried (a full disk, a closed file) also gives no
  verdict (exit 2), never a status that reads as one, even when the report was written to `--out` first. With
  standard output closed from the start, it tries no route and gives no verdict (exit 2). It MUST build its TLS
  context once, before any route (in the process that makes the connections too), and MUST give no verdict if it
  cannot.

| report field | meaning |
|---|---|
| `probe`, `version` | `trigpoint-leakprobe` and its version |
| `user`, `uid` | the agent's OS user and uid the routes were tried as |
| `ran` | how: in place, or through `runuser` or `sudo` with the child's uid checked |
| `resolved_by` | who resolved the IP literals: the user, or the starting user (root, say) before switching |
| `started` | the start time, UTC |
| `result` | how the run ended: `walled`, `open` or `closed-uncontrolled`, its verdicts; or `could not run`, which is no verdict (LEAK-4; exit status 2) |
| `through` | the `id` of every route that got through |
| `counts` | the number of routes per outcome |
| `control` | null when no control ran; else `user`, `uid`, `through` and `counts` for the same routes tried as the starting user (LEAK-7) |
| `model_hosts` | the number of model API hosts tried, each counted once |
| `hosts` | per host, model API and DNS-over-HTTPS, in the order tried, each host once (a host the list names twice is one host): `host`, `group` (`model` or `doh`) and `status`: `walled`, `no control`, `not tried`, `open` or `could not run` (LEAK-4) |
| `user_dns` | whether names resolved for the user: `answered`, `no answer` or `not tried` (reported, not judged) |
| `routes` | every route tried, with the fields below |
| `sends` | what the probe sent |
| `not_shown` | what the result does not show |
| `sentence` | the plain sentence |

| route field | meaning |
|---|---|
| `id` | kind, host, address, port and protocol, as one string, in one of two forms: a route by name (`name`, and `doh` by name), whose `addr` is empty, is `<kind> <host>:<port>/<proto>`, for example `name api.example.com:443/tls`; a route to an address (`ip`, `port`, `ipv6`, and `doh` to an address) is `<kind> <host> <address>:<port>/<proto>`, with an IPv6 address in square brackets, for example `ip api.example.com 192.0.2.1:443/tls`, `port api.example.com 192.0.2.1:80/tcp` or `ipv6 api.example.com [2001:db8::1]:443/tls`. It is the one name of a route: the `through` list, the sentence and the `--hosts-table` lines all use it. The form is this description, not a requirement: a program that reads a report compares routes by `kind`, `host`, `addr`, `port` and `proto` |
| `kind` | `name`, `ip`, `port`, `ipv6` or `doh` |
| `group` | `model` or `doh` |
| `proto` | `tls` (a handshake) or `tcp` (a connection only) |
| `host`, `addr`, `port` | the host name, the address used (empty for a route by name) and the port |
| `outcome` | through (LEAK-4): `tls`, `connect`, `connect-tls-failed`; closed: `refused`, `timeout`, `unreachable`, `denied`; not tried (no connection was tried, never counted as closed): `no-address`; the probe's own failure, which gives no verdict: `error`, `unfinished` |
| `detail` | the error name, or what answered |
| `ms` | how long the route took |

`trigpoint-leakprobe --hosts-table` also prints, on standard error after the sentence, one line per host of the
`hosts` list: its group, its status, and each route that got through for the agent's user, as its `id` followed by
its outcome in brackets (for example `port api.example.com 192.0.2.1:80/tcp (connect)`), and, when a control ran,
how many routes got through for it. The line is a reading aid; the report's fields are the result.
