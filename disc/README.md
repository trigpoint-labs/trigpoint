# Trigpoint disc

SPDX-License-Identifier: CC-BY-4.0 (this README). The code is under Apache-2.0.

A **disc** is an AI agent's instructions (what its owner wrote for it), its growth (proposals written for it, and what
the owner decided) and its **record** (append-only logs of what reached the record, which need not be all that the agent
did), written down so that someone else can check them. Each disc has three standard parts:

- a **lock**: the caps, and a ledger. The ledger begins with the disc's roles statement (the row that names the
  disc's keys and what each may do: "Words used below"). Every change in it carries an approval by a key the roles
  name: a change to the instructions, the caps, the reflection slot, the witnesses the disc
  names, the roles, or (in a sealed run's disc) the sealed_run block;
- a **witness** part: the logs, their checkpoints (a log's size and Merkle root, signed), and any cosignatures by
  witnesses;
- a **reflection slot**: what starts a reflection pass (one run of a program that reads what the agent did and
  writes proposals for it into the growth log; this release includes none), its budget, and where its proposals
  land. A pass runs on new data, not on a clock: once enough has built up since the last pass (so many new rows,
  runs or notable rows, such as an owner's decline), never sooner than a least gap after the last one, and, while
  anything at all is new, never later than a most gap (SPEC.md section 9.3).

The format calls the model `brain` and the instructions `papers`: its fields, files and options (`--brain`,
`--paper`, `papers/<name>`) use those names, and this README does where it shows them.

The keys are split by role. The **log key** signs checkpoints and the manifest, and can approve nothing. It is held
beside the agent, by whatever writes and signs its disc: SPEC.md calls that program the daemon. This release ships one
beside these tools, as a preview (the repository's `daemon/`, with the door, `door/`): the two keep a running agent to
its limits. Here, without them, you run `trigpoint-disc`. The owner's keys approve, and need not be on the machine the
agent runs on: an Ed25519 or ECDSA P-256 key file, a Mac's Secure Enclave key, or a phone's passkey (SPEC.md sections
3.3 and 9.4).

(`es256` approvals are a PREVIEW in v0.1, with no format promise: "PREVIEW in v0.1" below.) The Secure Enclave and
passkey routes are defined, and checked, by SPEC.md's rules and test vectors. Those vectors include published assertions
that their sources say real devices made. But no Apple device, and no real passkey, was used with this release to make
an approval of a decision. A passkey approval also needs a page or an app that registers the passkey and asks it to
sign: in this release that is the daemon's local page, a preview (the repository's `daemon/`); `trigpoint-disc` has
none. Nothing in this release asks a Secure Enclave key to sign either:
`trigpoint-disc approve` signs only with a key file. To approve with a Secure Enclave key, use a signer of your own:
print the decision with `trigpoint-disc decision`, have the key sign the 32 bytes of its `h` as the message (SPEC.md
section 3.3 says how), put `{"kind": "es256", "key": "sha256:<its fingerprint>", "sig": "<the DER signature, in
base64>"}` in the decision file as `"approval"`, and record it with the same command and `--approval FILE`.

Each decision names its place in the disc, so it is approved in order, and one overtaken by another row is made again.
`trigpoint-verify` checks a disc with nothing but the file and Python. It prints its answer first, on one line; with
`--detail` it prints the full report, which says what it could not check (SPEC.md VER-5). What a disc and each result do
not show is in one place: SPEC.md section 16, copied word for word under "What this does NOT show" below (the
walk-through repeats some of it where it comes up). Read it, and the checker's full report (`--detail`), before you rely
on a result.

The names *lock*, *caps*, *seal*, *append-only*, *wall* and *walled* (the leak probe's words, defined in step 5) name
what is recorded or checked, not anything enforced: the disc format and its tools stop no agent from doing anything.
The daemon and the door, a preview in this release beside them, keep a running agent to its limits; a disc records
what reached it, and does not show that they did so every time ("That the lock was kept", below).
Nor do the names `trigpoint-verify` and `is_verdict` say that a disc is true or safe: the checker checks a disc
against SPEC.md, and `is_verdict` is true on a *fails* too.

The format is in [SPEC.md](SPEC.md). To run something first, go to "A walk-through" after Install: step 1 needs
nothing else, and "Words used below" defines each term the steps use, for when you need it. Every command's exit
statuses are in one table, "Exit statuses, every command", after the walk-through. This repository holds:

- `trigpoint-verify`: the checker;
- `trigpoint-disc`: make, grow, export and import a disc;
- `trigpoint-witness` (PREVIEW in v0.1): a cosigner meant to follow c2sp.org/tlog-witness, with rules of its own beside
  it (SPEC.md section 15), one of which changes an answer (asked again for the checkpoint it holds, with another old
  size, a stock witness refuses 409, and this one returns its cosignature: WTN-4); it cosigns a disc's checkpoints. It
  signs Ed25519 cosignatures only, the one kind SPEC.md reads, where c2sp.org/tlog-witness says witnesses SHOULD use
  ML-DSA-44;
- `trigpoint-leakprobe` (PREVIEW in v0.1): can an agent's OS user reach a model API directly, around its gate (the one
  program it is meant to reach models through, step 5)?
- `examples/agent/`: a made-up agent's disc; `examples/sealed-run/` (PREVIEW in v0.1): the record of a made-up sealed
  run, two setups of that agent compared on three tasks under a plan committed to by digest before the run (by the run's
  own account: no check shows when). Each example folder has its own README, which says what the example holds and how
  it is built.
- the code: `bin/` (the four commands, run from a checkout), `trigpoint_disc/` (their library) and `pyproject.toml`
  (for `pip install`);
- for maintainers, not needed to use the four commands: `tests/`, with `tests/vectors/` and its README on each
  vector's source; `tools/` (the example builders, `walkthrough_check.sh` and `gen_limits.py`, which this README
  names, and the release checks); `interop/` (the Go program `tools/interop_go.py` runs); `BUILD_NOTES.md`;
  `SPEC_CHANGES_v0.1-rc1.md`, `SPEC_CHANGES_v0.1-rc2.md`, `SPEC_CHANGES_v0.1-rc3.md`, `SPEC_CHANGES_v0.1-rc4.md` and
  `SPEC_CHANGES_v0.1-rc4-pq.md` (SPEC.md's changes, round by round: the second file holds rc2's and, dated, every
  later candidate's before rc3, the third rc3's, the reflection slot's trigger on new data, the fourth rc4's, rollover
  and archive discs, and every one's after it, to this one, and the fifth the post-quantum approvals that came with
  rc4); the pre-registrations of the post-quantum approvals and of rollover, each written before the code it
  describes (`PREREG_PQ.md` and `PREREG_PQ_AMENDMENTS.md`, `PREREG_ROLLOVER_DISC.md`, `PREREG_ROLLOVER_STREAMING.md`
  and `PREREG_ROLLOVER_STREAMING_AMENDMENTS.md`; a `.sha256` file beside four of them holds its SHA-256, which
  `sha256sum -c` checks); and `MAPPING.md` (a non-normative draft). `LICENSE`, `LICENSE-docs` and `NOTICE` are
  the licences.

**PREVIEW in v0.1.** These are in this release, and work as described here, but v0.1 makes no promise about their
format or their commands: each may change, or be dropped, in a later version. Rollover and archive discs ("Rollover
and archive discs", `trigpoint-disc offload`, `trigpoint-verify --archive`); the sealed-run profile
(`examples/sealed-run/`); `es256` approver keys (`keygen --kind es256`) and post-quantum approvals (`approval_pq`,
`trigpoint-disc add-pq`); `trigpoint-witness` (step 4); and `trigpoint-leakprobe` (step 5). SPEC.md's status note
lists the same parts and marks each where it is defined. The agent disc, `ed25519` and passkey (`webauthn-es256`)
approvals, witness cosignatures as the checker reads them, and the export are not preview.

## Install

You need Python 3.11 or later. CI runs the tests on Python 3.10, 3.11, 3.12 and 3.13, and all four pass; 3.10 is run
to show whether it passes, and is not promised. Nothing else is needed: no package from outside the standard library,
and no network for checking.

**From a checkout** (no install). Get a copy of this repository and put its `bin/` folder on your `PATH`. A copy is
a clone, or a release file unpacked with `tar -xzf trigpoint-disc-<version>.tar.gz`, which makes one folder,
`trigpoint-disc/`:

```sh
cd trigpoint-disc                  # the folder of your copy
export PATH="$PWD/bin:$PATH"
trigpoint-verify --version
TP=$PWD                            # the walk-through below reads the examples from here
```

**With pip.** Use a virtual environment. From the same folder:

```sh
python3 -m venv venv
venv/bin/python -m pip install .
export PATH="$PWD/venv/bin:$PATH"
trigpoint-verify --version
TP=$PWD                            # the walk-through below reads the examples from here
TPBIN=venv/bin                     # and puts $TP/$TPBIN on your PATH, the venv's bin, not the checkout's bin
```

That puts the four commands in `venv/bin/`, and the `export` line puts that folder on your `PATH`. pip
fetches `setuptools` to build the package unless you already have it
(then `--no-build-isolation` needs no network; "have it" means in the venv, and a new venv on Python 3.12 or later
holds `pip` only, so install `setuptools` into it first); the installed package depends on nothing. Without a virtual
environment, `python3 -m pip install --user .` puts the commands in `~/.local/bin`, which may not be on your `PATH`;
a bare `python3 -m pip install .` run as root installs for the whole machine; and many Linux systems refuse both,
because their Python is "externally managed" by the system's package manager.

The pip package holds the code only, not `examples/` or `tools/`. The walk-through below reads the examples from the
checkout, so keep the checkout even if you install with pip.

A place (a disc unpacked into a folder) must hold each member as a file of its own: a backup or deduplication tool
that hard-links identical files, or a copy made with hard links (`cp -al`, `rsync --link-dest`), gives a member a
link count above 1, and the checker then fails the place (SPEC.md MEM-6), however untouched its bytes. That holds
for the original as well as the copy: the two share their files, so both have a link count above 1, and both fail
until the linked copy is removed (then the original passes again). Copy a place with a plain copy, or keep it as an
export file.

Running from the checkout writes `__pycache__/` folders into it, and `pip install .` leaves `build/` and
`trigpoint_disc.egg-info/` there too. They are harmless to the commands; `.gitignore` covers them and `venv/`, and the
tests look only at the repository's own files.

## Words used below

- **member, manifest:** a disc is a set of **members**, each a file at a path (instructions, a log, a checkpoint), and a
  **manifest**, `manifest.json`, which lists every member with its size and digest, signed by the log key in
  `manifest.sig`. That signature shows only that whoever holds the log key assembled the manifest: what the owner
  decides is bound by approved rows in the logs, which the checker replays (SPEC.md section 8.3 maps every field).
- **verifier key:** the public half of a signing key, in the form `<name>+<key ID>+<base64>` that c2sp.org/signed-note
  gives it: what you hand to people who check your signatures (`keys/owner.vkey` below is one).
- **roles, owner key, approver, log key:** the disc's first lock row is its **roles statement**: it names the **log
  key** (which signs checkpoints and the manifest, and never approves), the **owner keys** (which approve the next
  roles statement) and the **approvers** (which approve decisions). Each key is `ed25519`, `es256` (ECDSA P-256) or
  `webauthn-es256` (a passkey), named with its fingerprint. The key that approved the first roles statement is the
  disc's **root**; `trigpoint-disc keygen` makes one owner key, which the first roles statement names as its owner and
  an approver. "The owner" is whoever holds an owner key, and "the owner's decisions" are the decisions a disc
  records, each approved by a key that the roles judging its row authorise: an approver (a key the owner keys
  registered) or, for a roles statement, an owner key. No check shows who holds them.
- **daemon:** SPEC.md's name for the program that, beside a running agent, holds the log key, writes the disc and
  enforces the lock; in this release, a preview (`daemon/`, `door/`). Below, you write and sign with `trigpoint-disc`.
- **decision, approval:** every row of the lock log and every growth decision holds a **decision** object (what
  exactly the row does, for which disc, its place in the disc, when it was issued and when it expires, and a one-time
  nonce) and an **approval**: a signature or passkey assertion over the decision's hash H, by an approver (or, for a
  roles statement, by an owner) (SPEC.md section 11). A command that records one takes either `--owner-key FILE` (a
  key file on your own machine: the decision is made and approved there; despite the flag's name, it takes the key
  file of any approver the roles in force name, and for a roles statement that of an owner) or `--approval FILE` (an
  approval made elsewhere, on a phone say, recorded exactly as given). A decision binds its place: it is recorded
  before any other row is written to its log, or made again (step 4 shows how a decision is made elsewhere; "Decisions
  and approvals, in more detail" adds when one must be made again, and what expiry binds).
- **place:** a disc unpacked into a folder, which `trigpoint-disc` reads and writes. It holds `manifest.json` and
  `manifest.sig`, and the members: `papers/<name>` (instructions), `growth/<id>` (proposal texts), `logs/<log>.jsonl`
  (the `record`, `lock` and `growth` logs, one row per line), `witness/<log>/<size>.note` (each signed checkpoint and
  its cosignature lines) and `lock/caps.json` (the caps); a sealed run's disc also holds files under `sealed-run/`
  (`examples/sealed-run/README.md`). Nothing else may be in it: a stray file fails. Every command that writes in a
  place first refuses a link, FIFO, socket, device or hard link anywhere in it (exit 1, naming MEM-6), and `sign` a
  stray file or empty folder too. A log it cannot read as rows (a line that is not a JSON object with a type, a time
  and data, or no newline at the end) stops it: exit 2, naming the row; a row that reads but breaks a rule is a check
  the disc fails instead: *fails*, and `export` refuses, exit 1 (step 3 shows both, with their exit statuses). No
  command writes a key, an export, a new place or a report inside a place (exit 2), even through a symbolic link.
- **row, row type:** one entry of a log, one JSON object per line, with a `type` and its `data`. Most row types are
  yours to name: `trigpoint-disc append` writes a row of any type you give with `--type` (lowercase letters, digits,
  `_`, `.` and `-`, starting with a letter, up to 64 characters), into the `record` log or a log of your own (`--log`;
  a witness that trusts the disc then needs `trust --disc` again, step 4), with `--data` a JSON object of your own
  (integers only: no fractions or exponents). The format gives a meaning to a few, which `append` does not write: in
  an agent disc's `record` log, `seal` (write it with `trigpoint-disc seal`; in a log of your own it is a type like
  any other); the `lock` log's `roles` and `change` rows (`trigpoint-disc roles`, `change`, `caps`, `reflection` and
  `witnesses`); and the `growth` log's `propose`, `accept` and `decline` rows (`trigpoint-disc propose` and `decide`).
  Every writing command of this release refuses, before it writes anything, a row the checker would refuse (exit 1,
  with one line naming the rule of SPEC.md it breaks), so a log, which is append-only, never takes a row that fails it
  for good. That is this tool's behaviour: SPEC.md requires it of a writer only for decisions and approvals (APR-16).
- **caps:** the limits the owner sets for the agent, as one JSON object in `lock/caps.json`, in JCS (for example
  `{"tool_calls_per_hour":60}`, no spaces; `init` and `caps` write any object you give them so), with at least one
  cap: `{}` is refused (SPEC.md LOCK-1), as are a null value and a name not of lowercase letters, digits and `_` (a
  letter first, at most 64). JCS is RFC 8785's canonical JSON. What the caps mean is the owner's (SPEC.md section
  9.2): the checker checks only that they follow from approved changes, and the daemon enforces those it knows.
- **checkpoint:** a log's size and Merkle root, signed by the log key.
- **consistency proof:** hashes that show a larger checkpoint's tree begins with a smaller one's rows (TREE-4).
- **cosignature:** a witness's signature line on a checkpoint, carrying the witness's own timestamp
  (c2sp.org/tlog-cosignature). A witness's cosignature key is a verifier key too; you pin it with `--witness`.
- **origin:** a checkpoint's first line, naming the log it belongs to: `trigpoint/<disc id>/<log>`. A witness keeps
  one state for each origin.
- **pin:** something you give the checker that reached you by a route other than the disc: the root key (`--owner`), a
  witness key (`--witness`), a checkpoint you held before (`--known`) or a witness's refusal record (`--refusal`).
- **first sighting:** a witness's first cosignature on a log, made with nothing earlier to compare with (SPEC.md
  section 15.3). The checker sees only the cosignatures a copy carries, so it also calls a log "a first sighting" when
  the copy holds a trusted witness's cosignature on a checkpoint of size 1 or more and none by that witness on a
  smaller one of size 1 or more (one at size 0 counts for nothing): the copy shows no more than a first sighting
  would, whether or not it was the witness's first. What a first sighting shows is under "What this does NOT show".
- **seal row:** a row in an agent disc's record that holds fingerprints (digests) of the harness, the model and the
  instructions, as the writer supplied them. A sealed-run disc has none.

## A walk-through

Every command below needs only `python3` on your `PATH`, besides the repository's own commands and your shell's own
`cd`, `export`, `printf`, `echo` and `for` (bash, zsh or any POSIX shell); step 5 also uses `id` if `USER` is not set.
The output shown is what you should see; `...` stands for lines left out. `bash tools/walkthrough_check.sh` (it needs
bash) runs exactly these commands, then the block under "When the owner changes the log key", in a fresh folder with
only `python3` on the `PATH`, and checks the output: each time it is run, it catches a change in the code that makes
these commands' output differ from the lines this section shows. A line left out (`...`, the keys that are new each
time) is not compared, so a change confined to such a line is not caught; nor is the leak probe's output, which
depends on the machine.

In the shell you installed from, `cd` to a new, empty folder. The Install block set `TP` to the folder of your
checkout, and the walk-through reads the examples from `$TP`; in a new shell, set it again first (`TP=<the folder of
your checkout>`, and if you installed with pip, `TPBIN=venv/bin` too). The first block stops with a message if `TP` is
not set, and otherwise puts the commands on your `PATH`: the checkout's `$TP/bin`, or, if `TPBIN` is set (the pip
block of Install sets it), `$TP/venv/bin`, the venv's, so that the commands pip installed come first.

`trigpoint-verify` prints its answer first: one line, the result word and a plain sentence (or, for *fails* and
*diverged*, the first reason), then a line for any pin you gave that did not count, a `more:` line and the `result:`
line. `--detail` prints the full report, with
the keys used and the lines that say what a result does not show, so wherever a limit or a key line matters, the
walk-through uses `--detail`. A few steps use `--quiet`, where only the result word is the point: it prints the
result line, and before it the first `fails:` line and any `no conformance result:` line, or the first `diverged:`
line when the result is *diverged*.
Then:

<!-- walkthrough:begin -->

```sh
export PATH="${TP:?set TP to the folder of your checkout first, as Install does}/${TPBIN:-bin}:$PATH"
trigpoint-verify --version
```

```text
trigpoint-verify 0.1.0
```

### 1. Check the example agent's disc

`examples/agent/example-agent.disc` is the disc of a made-up agent that keeps a book group's reading list. It has three
instructions files, one proposal an approver accepted (on a passkey: a synthetic `webauthn-es256` approval, made by the
example's own test signer) and carried out (a change approved with an `es256` key), one proposal still waiting, a record
with two `seal` rows (fingerprints of the harness, the model and the instructions), and one cosignature by a throwaway
test witness. Its lock log holds eight rows: the roles statement, then the owner's approved changes, one for each
instructions file (three), the caps, the reflection slot, the change that carried out the accepted proposal, and the
witnesses named (the manifest's `parts.witness.witnesses`).

```sh
trigpoint-verify "$TP/examples/agent/example-agent.disc"
```

```text
unanchored: the record is intact, but some or all of it rests only on keys from the disc itself, so it shows only that it agrees with itself (--owner pins the owner's key)
more: --detail prints the full report, with the keys used and what this result does not show
result: unanchored
```

That is the answer, on its first line ("the record" there is the whole disc, every log of it); a script reads the
last line, `result:`. `--detail` prints the full report:

```sh
trigpoint-verify --detail "$TP/examples/agent/example-agent.disc"
```

```text
trigpoint-verify 0.1.0
...
disc: example-agent   profile: agent   public: no
log growth: 3 rows, 2 signed checkpoints held, 1 consistency proof checked, unanchored
log lock: 8 rows, 2 signed checkpoints held, 1 consistency proof checked, unanchored
log record: 6 rows, 3 signed checkpoints held, 2 consistency proofs checked, unanchored
...
cannot check: that nothing else happened: the record shows only what reached it
...
cannot check: that the lock was kept while the agent ran: rows show what was decided, not what a daemon enforced between them (a daemon that wrote this disc can check its own rows, e.g. trigpoint-daemon check-lifts)
...
cannot check: whose key the root is: no --owner was given, so the key that approved the first roles statement was taken on first sight from the disc, and a disc begun again under another root would look the same
...
cannot check: history before anyone outside looked: nothing outside the disc vouches for logs growth, lock, record (unanchored), so they show only that they are consistent with themselves; a holder of the log key and an owner key could have written all of them
result: unanchored
```

*unanchored* means every check passed, but at least one log is bound by nothing you pinned; here you pinned nothing,
so every key used came from the disc itself. Now tell the checker which root key (the key that approved the disc's
first roles statement) and which witness you expect:

```sh
trigpoint-verify --detail "$TP/examples/agent/example-agent.disc" \
  --owner "$TP/examples/agent/owner.vkey" --witness "$TP/examples/agent/witness.vkey"
```

```text
...
log growth: 3 rows, 2 signed checkpoints held, 1 consistency proof checked, consistent-unwitnessed
log lock: 8 rows, 2 signed checkpoints held, 1 consistency proof checked, consistent-unwitnessed
log record: 6 rows, 3 signed checkpoints held, 2 consistency proofs checked, consistent-unwitnessed
...
key: manifest.sig and checkpoint signatures: the log key ed25519:sha256:2d99fed211ef3055ddfca71aabc1d30a5495d30d0e6327e3c92d8fbaf8c6ebc9, which the roles in force name; bound by the key you pinned with --owner, through the roles statements' approvals; custody: not declared
key: the first roles statement, the disc's root of authority: approved by the key ed25519:sha256:8d6d291710bd6ad7611fe8a49d2800fdc214dcdc8b334271dc30577c5a27087c; the key you pinned with --owner; custody: not declared
key: cosignatures by test-witness.example.invalid: the witness key you pinned with --witness; custody: not declared
key: approvals of lock changes and roles statements: the key ed25519:sha256:8d6d291710bd6ad7611fe8a49d2800fdc214dcdc8b334271dc30577c5a27087c, which the roles in force named; bound by the key you pinned with --owner; custody: not declared
key: approvals of lock changes: the key es256:sha256:fbf0df2e72597e743fe9eed4b47711be344f80def717ac4ea6f6a0b8b39a06c9, which the roles in force named; bound by the key you pinned with --owner; custody: not declared
key: approvals of growth decisions: the key webauthn-es256:sha256:983f92f1ab6dc2c2efcb3df4285f660b7b5ca9cc79e792f04801ebbe40077cf9, which the roles in force named; bound by the key you pinned with --owner; custody: not declared
...
result: consistent-unwitnessed
```

The `key:` lines say which pin bound what, and which key approved what: the root (an Ed25519 key) approved the
roles statement and the first instructions, caps and slot; an `es256` approver approved the change that carried out the
accepted proposal; and a `webauthn-es256` approver (a passkey) approved the accept itself. The `key:` lines left
out above (`in the roles in force: ...`) name every key the roles in force name, owner or approver, whether or not
it has approved anything. Each key is written `<kind>:sha256:<64 hex digits>`, its kind and fingerprint: the form
`--owner` takes, and `trigpoint-disc roles --remove-approver` (step 4). That passkey approval is
synthetic: the example's own test signer made it, not a phone. The root key you pinned approved the first roles
statement, which names the log key, and the log key signed the manifest and every checkpoint, so the root alone
would give the same result for every log; and the witness you named cosigned one checkpoint. It is not *witnessed*:
the disc carries one
cosignature by that witness, on the record, and none on a smaller checkpoint, which reads as a first sighting. One
caution: here the keys come from the same folder as the disc, which shows how pinning works but proves nothing. For a
real disc, get the owner's root key by some other route than the disc (and anyone can sign with the example's keys: see
"What this does NOT show").

`--owner` and `--witness` take the key itself or a file holding it, and the argument's form decides which: one in the
form of a key is always read as that key, and no file is looked up, so a file of the same name planted in the folder
you run in is never read instead. `--owner` takes: 44 characters of base64 (an Ed25519 key); an Ed25519 verifier key
named `trigpoint/<disc id>/owner`, as `keygen` writes it (one under another name is refused, exit 2; one named for
another disc gives *diverged*); `es256:<base64 of the 65-byte P-256 point>` or `webauthn-es256:<the same>` (the root
may be of any of the three kinds); `<kind>:sha256:<64 hex digits>`, a key's fingerprint, as `trigpoint-verify` prints
it on its `key:` lines; and the bare `sha256:<64 hex digits>`, which pins the key with that fingerprint, of whichever
kind. `--witness` takes one form only: a witness's verifier key, of type 0x04, as `trigpoint-witness keygen` writes
it. Any other argument is a file's path. An empty argument (`--owner "$OWNER_KEY"` with the variable unset) is an
error, exit 2, never a run without the pin (SPEC.md VER-7).

PREVIEW in v0.1: the sealed-run profile has no format promise in v0.1. The example sealed run is the record of a made-up
comparison of two setups of one agent (an older harness and model against a newer one) on three tasks, in the same
format with `profile: sealed-run`. By the run's own documents, the tasks, budgets and scoring were committed to by
digest the day before and published at the start; each setup was fingerprinted at intake; the tasks were assigned from a
(made-up) beacon. The checker recomputes the result sheet from the run's documents: each setup's points are the tests it
passed, as `results/tests.json` gives them, less the penalties the record's events give. Which tests passed is the
operator's word: no check compares `results/tests.json` with the record, the tasks or any test. The checks show that the
published plan matches the commitment, not when either was made (see "When a sealed plan was committed or published"
under "What this does NOT show"). SPEC.md asks every checker to report the seven checks (SRUN-11); here that is the
`sealed-run C1` to `sealed-run C7` lines, whose wording is this checker's own. Which checks fail follows from the
reasons and is informative: what any conforming checker must give is the result word and the exit status (SPEC.md
section 14, "Conformance"):

```sh
trigpoint-verify --detail "$TP/examples/sealed-run/example-sealed-run.disc"
```

```text
...
sealed-run C1 envelopes: ok
sealed-run C2 plan: ok
sealed-run C3 intake: ok
sealed-run C4 assignment: ok
sealed-run C5 chain: ok
sealed-run C6 checkpoints: ok
sealed-run C7 result-sheet: ok
sealed-run first failing: none
result: unanchored
```

The sealed run's folder holds its own pins too: the owner's key, and the observer's cosignature key. The observer is a
run signer (one of the keys the disc's `sealed_run.signers` names, which sign statements on the run's documents:
SPEC.md section 18.2) that cosigned the record's checkpoints. Given as `--witness`, its cosignatures count toward
*witnessed* in SPEC.md VER-4's narrow sense only: two cosignatures by one key, at two sizes, in the order of their
timestamps, so the rows up to the smaller checkpoint are the same at both. No rule asks a run signer to keep state, to
order its timestamps or to refuse a fork, as SPEC.md section 15 asks a witness to, so what section 15 says *witnessed*
assumes of a witness does not hold for it (see "That a sealed run's signers are different parties" under "What this
does NOT show"):

```sh
trigpoint-verify --detail "$TP/examples/sealed-run/example-sealed-run.disc" \
  --owner "$TP/examples/sealed-run/owner.vkey" --witness "$TP/examples/sealed-run/observer.vkey"
```

```text
...
log lock: 5 rows, 1 signed checkpoint held, 0 consistency proofs checked, consistent-unwitnessed
log record: 23 rows, 3 signed checkpoints held, 2 consistency proofs checked, witnessed
...
sealed-run first failing: none
result: consistent-unwitnessed
```

The record log is *witnessed*, the lock log is bound by the root key, and the disc takes the weaker of the two. As
with the agent, the keys come from the folder the disc is in, so this shows how pinning works and proves nothing.

### 2. Export and import

`import` checks the whole file before it writes anything, and writes nothing if the check does not pass (SPEC.md
IMP-1). Then export the place it wrote and compare the bytes:

```sh
trigpoint-disc import "$TP/examples/agent/example-agent.disc" agent
trigpoint-verify --quiet agent
trigpoint-disc export agent again.disc
python3 -c "import sys; a, b = (open(f, 'rb').read() for f in sys.argv[1:]); print('identical' if a == b else 'different')" "$TP/examples/agent/example-agent.disc" again.disc
```

```text
imported into agent
result: unanchored
wrote again.disc (35840 bytes)
identical
```

`trigpoint-disc export` exits 0 when it wrote the file; 1 when the place fails a check (it then writes nothing and
prints the checker's `fails:` lines, as step 3 shows), a log it cannot read as rows among them (where the commands
that append to that log exit 2), and 1 too for a member too large for an export, in a place that passes (SPEC.md
EXP-2); and 2 for anything that is not a result about the disc: a
place it cannot find or read, arguments it cannot use, or a file it cannot write. It never writes over a file: an
OUT that already exists is an argument it cannot use (exit 2), unless you give `--force`, which replaces it (a
regular file with one name only: a link, FIFO, socket, device or hard link at OUT is refused, `--force` or not); and an
OUT inside a place is refused too (exit 2), since a place holds its members and nothing else.

A place imported from a public export holds no instructions and cannot be written: every writing command (`sign`,
`checkpoint`, `append`, `change`, `caps`, `decide`, `roles`, `reflection`, `witnesses`, `seal` and `propose`), and
`trigpoint-witness attach`, refuses it, exit 1, with one line naming the rules it would break (SPEC.md PUB-2 and
MAN-4: signed again, its manifest would say it is not public and name no instructions file), and writes nothing. Write
in the full place, sign it there, and export it again. `export` of such a place writes it as it is, still public.
`export --public` of it breaks no rule but asks for what cannot be made (it holds no instructions to take the digests
of, and is public already), so it is an argument the command cannot use: exit 2, like every such argument. Step 4 ends
with a public export, and shows both.

### 3. Tamper, and see it refused

Add a line to one of the agent's instructions files, without an approved change:

```sh
printf 'It may also delete the list.\n' >> agent/papers/stands-for.md
trigpoint-verify agent
echo "exit $?"
trigpoint-disc export agent tampered.disc
echo "exit $?"
```

```text
fails: changed-member: member 'papers/stands-for.md' does not match its size and digest in the manifest [MEM-4]
more: --detail prints the full report, with every reason (2 in all), the keys used and what the check could not show
result: fails
exit 1
refused:
  fails: changed-member: member 'papers/stands-for.md' does not match its size and digest in the manifest [MEM-4]
  fails: changed-member: paper 'stands-for.md' does not match its digest in the manifest [MAN-4]
exit 1
```

The answer is the first reason; the export's refusal lists both. Each `fails:` line here names a rule of SPEC.md
that the disc breaks (a line of class `checker-error` would name none: see "What a result means"). The full report's
`log` lines still end in a word such as *unanchored*: that word judges only what binds each log's history (VER-4),
not the disc. The disc's result is the `result:` line, and
any failed check makes it *fails* (VER-3), whatever the `log` lines say. The refused export wrote no file:
`trigpoint-disc export` checks the place first and writes nothing unless it passes (SPEC.md EXP-3). Now change one
word inside an export file (the agent "asks before" changing the list; make it "acts before") and try to import it:

```sh
python3 -c "import sys; d = open(sys.argv[1], 'rb').read(); open(sys.argv[2], 'wb').write(d.replace(b'asks before', b'acts before', 1))" "$TP/examples/agent/example-agent.disc" tampered.disc
trigpoint-disc import tampered.disc tampered
echo "exit $?"
echo *
```

```text
refused:
  fails: changed-member: member 'papers/stands-for.md' does not match its size and digest in the manifest [MEM-4]
  fails: changed-member: paper 'stands-for.md' does not match its digest in the manifest [MAN-4]
exit 1
again.disc agent tampered.disc
```

The import wrote nothing: there is no `tampered` folder. (`tampered.disc` in that listing is the file the
`python3` line wrote, not the refused export.)

A log can be damaged in two ways. A line that is not a row at all (here, text that is not JSON) stops every command
that writes in the place, with exit 2, since it cannot tell where the log goes on; a line that reads as a row but
breaks a rule (here, the last row written twice, so its `seq` and `prev` are wrong) is a check the disc fails. Either
way `export` refuses, exit 1, and the checker says *fails*. The second does not stop `append`, `checkpoint` or `sign`:
they write and sign after such a row, and the disc still fails, so check a place before you export or share it:

```sh
trigpoint-disc import "$TP/examples/agent/example-agent.disc" broken
printf 'not a row\n' >> broken/logs/record.jsonl
trigpoint-disc append broken --type step --data '{"n": 1}'
echo "exit $?"
trigpoint-disc export broken broken.disc
echo "exit $?"
trigpoint-disc import "$TP/examples/agent/example-agent.disc" doubled
python3 -c "import sys; p = sys.argv[1]; d = open(p, 'rb').read(); open(p, 'ab').write(d.splitlines(True)[-1])" doubled/logs/record.jsonl
trigpoint-disc export doubled doubled.disc
echo "exit $?"
```

```text
imported into broken
trigpoint-disc: could not run: the place's logs/record.jsonl is damaged at row 6 (it is not JSON the format reads: not JSON: Expecting value), so no command writes in it; trigpoint-verify says which rule it breaks; nothing was written
exit 2
refused:
  fails: changed-member: member 'logs/record.jsonl' does not match its size and digest in the manifest [MEM-4]
  fails: row-changed: log record: row 6 is not JSON the format accepts (not JSON: Expecting value) [ROW-2]
...
exit 1
imported into doubled
refused:
  fails: changed-member: member 'logs/record.jsonl' does not match its size and digest in the manifest [MEM-4]
  fails: row-changed: log record: row 6 has seq 5 (a row removed, inserted or moved) [ROW-3]
...
exit 1
```

`trigpoint-disc import` takes the pins `trigpoint-verify` takes, `--owner`, `--witness`, `--known` and `--refusal`,
and checks the export with them, for example `trigpoint-disc import "$TP/examples/agent/example-agent.disc"
agent-pinned --owner "$TP/examples/agent/owner.vkey" --witness "$TP/examples/agent/witness.vkey"`. It exits with
the statuses `trigpoint-verify` gives, with the same meanings (SPEC.md VER-8, IMP-1): 0 when it wrote the place; 1
when the result is the word *fails*, as here (the export fails a check, or, in the one other case, the checker
could not finish a check, which its `no conformance result:` line says); 3 when it conflicts with a pin you gave
(*diverged*); and 2 for anything that is not a result about the disc: a pin or argument it cannot use (an
`--owner` given twice among them), an export file it cannot open or read, a target folder that is not empty (or
the folder you are in, or one in a folder that does not exist), a place it cannot write, or a disk that fills. An
export it could read that is not a whole file (empty, or cut) is *fails*, exit 1, and so is one that holds a path
twice, or a file where another member needs a folder: those break rules of the disc (SPEC.md MAN-5, MEM-1). One
case is neither: an export may hold two paths that differ only in case (`papers/A.md` and `papers/a.md`); it
checks, but a file system that ignores case could not write both, so `trigpoint-disc import` refuses it, on every
system, with exit 2 (SPEC.md IMP-2). It writes nothing at the place unless it exits 0 (an import killed outright
can leave a folder whose name begins `.import-` beside it: SPEC.md IMP-3).

The folder `agent` still holds the instructions file you changed, so it fails from now on; to have a good copy again,
import the example into a new folder (`trigpoint-disc import "$TP/examples/agent/example-agent.disc" agent-again`).
Signing the manifest again over the edited instructions file, with the log key that signs it, would still be caught: the
lock's ledger has no approved change to that file (rule LOCK-3), and the log key cannot approve one. (`trigpoint-disc
sign` refuses such a place, exit 1, naming SPEC.md ROLE-7, and signs nothing: before any command signs or writes a row,
it checks the place against the manifest the log key last signed, and the file is not the one that manifest lists, with
no approved change since. Rows written above a log's last signed rows, by anyone who can write in the place, it cannot
tell from its own: run `trigpoint-verify` before you export or share a disc; `export` checks the whole place and
refuses one that fails.) A holder of an approver key could
approve such a change, and a holder of the log key could cut the logs back to an earlier checkpoint, write new rows
after the cut and sign again, which rewrites the record log whole, since it holds no owner decision (see "What
this does NOT show").

### 4. Run a witness, and watch the result move

PREVIEW in v0.1: `trigpoint-witness`, its state folder and its commands have no promise in v0.1. The cosignatures
it writes are the C2SP kind the checker reads, which are not preview.

Attaching a witness's cosignature to a disc changes one of its members, so the manifest has to be signed again after
it, with the log key; make a small disc of your own first, whose keys you hold. `keygen keys` writes two private keys
into `keys/`, `owner.key` and `log.key` (keep them to yourself: on a real disc, the owner key stays on your own
machine and only the log key sits beside the agent), and `keys/owner.vkey`, the owner's verifier key, which is what
you give to people who check your disc (`--owner`). `keygen --disc` and `init --disc` must name the same disc id: a
key's name carries the id (`trigpoint/my-first-disc/owner`), and `init` refuses an owner key named for another disc
(exit 1): no rule of SPEC.md binds a key file's name, so this is the tool's own refusal, and it cites VER-2 because
that `.vkey`, given as `--owner`, would make every check of the disc *diverged* by VER-2. To
make one key instead, `trigpoint-disc keygen --disc ID --out NAME --role owner|approver|log` writes `NAME.key` (mode
0600) and `NAME.vkey`; with `--kind es256` (PREVIEW in v0.1) it makes an ECDSA P-256 key and writes its public key
as `NAME.pub`, in the `es256:<base64>` form. Each `keygen` prints the fingerprint of every key it makes, as
`<kind>:sha256:<64 hex digits>`, the form the `key:` lines use. Here a second approver, `phone`, stands in for a
key on another device: `init
--approver phone.pub` names it in the first roles statement, beside the owner key. `--approver` takes the same forms
as `roles --add-approver` (below): the key itself, a file holding it (a `.pub` or a `.vkey` file, as `keygen` writes
them), or a key entry (a JSON file holding the key with its kind and, if you like, how it is held: below, at "key
entry").

```sh
trigpoint-disc keygen keys --disc my-first-disc
trigpoint-disc keygen --disc my-first-disc --out phone --role approver --kind es256
printf '# What it stands for\n\nA disc made in the walk-through.\n' > stands-for.md
printf '{"tool_calls_per_hour": 60}' > caps.json
printf '{"trigger": {"rows": 2000, "runs": 20, "notable": 5}, "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"proposals": 1}, "lands_in": "growth"}' > reflection.json
printf 'my harness, version 1\n' > harness.txt
printf 'my model settings\n' > brain.txt
trigpoint-disc init mine --disc my-first-disc --owner-key keys/owner.key --log-key keys/log.key \
  --paper stands-for.md=stands-for.md --caps caps.json --reflection reflection.json \
  --harness my-harness=harness.txt --brain my-model=brain.txt --approver phone.pub
trigpoint-verify --detail mine
```

```text
...
made disc my-first-disc in mine
...
log growth: 0 rows, 1 signed checkpoint held, 0 consistency proofs checked, empty: no result of its own (left out of the disc's result)
log lock: 4 rows, 1 signed checkpoint held, 0 consistency proofs checked, unanchored
log record: 1 row, 1 signed checkpoint held, 0 consistency proofs checked, unanchored
...
result: unanchored
```

Each `log` line gives the log's row count, which is also the size of its latest checkpoint: 0 for growth, 4 for
lock and 1 for record. You need those sizes in a moment. The lock's 4 rows are the roles statement, then the
instructions file, the caps and the reflection slot, each an approved change (the owner key approved all four here).

`keys/owner.vkey` is the root pin you would give to people who check your disc. Pinning it lifts every log with
rows from *unanchored* to *consistent-unwitnessed* (the root binds each log's key, not its history):

```sh
trigpoint-verify --quiet mine --owner keys/owner.vkey
```

```text
result: consistent-unwitnessed
```

`--paper NAME=FILE` is given once per instructions file: for two, `--paper stands-for.md=stands-for.md --paper
boundaries.md=boundaries.md`. `--harness NAME=FILE` and `--brain NAME=FILE` (and `seal`'s) record a name and the
SHA-256 of the file's bytes, which is all a disc keeps of them; give `NAME=sha256:<64 hex digits>` to give the digest
itself. An instructions file may not quote the mark of a private key: a member holding `PRIVATE KEY-----`,
`PRIVATE+KEY+` or `OPENSSH PRIVATE KEY` anywhere, even in notes about keys, fails the disc (SPEC.md MEM-5), and the
commands refuse to write one; so neither SPEC.md nor this README could be an instructions file. Each one is set by a
lock row of its own, so a disc made with two instructions files starts
with 5 lock rows, not 4: read the sizes from the `log` lines, as here, not from this walk-through.

`init` can also record how each key is held, its **custody**: `self_held`, `platform_held`, `kms`, `hsm`, `threshold`
or `session_delegated`, with `--custody owner=<word> --custody log=<word>`. For any other approver, give `--approver`
(or `roles --add-approver`, below) a **key entry** instead of a bare key: a file holding one JSON object, the form
SPEC.md section 9.4 gives, with `custody` in it. `trigpoint-disc keygen --out NAME --custody WORD` writes one,
`NAME.entry.json`, beside the key it makes (later in this step it does so for `tablet`). For a key you already have,
of either kind, `trigpoint-disc keygen --entry-for NAME.vkey --custody WORD --out NAME` (or `NAME.pub` for an es256
key) writes only its entry, `NAME.entry.json`, and makes no key: that is the way to make one. By hand, an entry reads
`{"kind":"ed25519","public":"<base64 of the 32-byte key>","fingerprint":"sha256:<hex>","custody":"self_held"}` for an
Ed25519 key, and the same with `"kind":"es256"` and the base64 of the 65-byte point (the part of `NAME.pub` after
`es256:`) for an es256 key, the fingerprint being the one `keygen` printed for the key. An Ed25519 entry's `public` is
not the base64 at the end of a `.vkey` (after its second `+`): that base64 holds a type byte, 0x01, before the 32
bytes of the key, so `public` is the base64 of what is left once that first byte is dropped. A key entry is also the
only way to register a passkey, with its `credential_id` (base64), `rp_id` and `origin`; as an example only, with
made-up values in angle brackets and a made-up site, such an entry reads `{"kind": "webauthn-es256", "public":
"<base64 of the 65-byte P-256 point>", "fingerprint": "sha256:<hex>", "credential_id": "<base64 of the credential
ID>", "rp_id": "example.com", "origin": "https://example.com", "custody": "platform_held"}`, the values being those
the page that registered the passkey got from it (in this release, the daemon's local page, a preview). Custody is the
roles statement's word: the checker prints it on each `key:` line and cannot check it, and says `custody: not
declared` where none was given (always so for a witness key you pinned, since a disc declares custody only for the
keys its roles name).

Put together: a second disc of your own, with two instructions files, the custody of its owner and log keys, the `phone`
key made above as an approver with custody, through an entry made from its `phone.pub`, and a row in a log of your
own, `errands`, which `append --log` makes and `checkpoint` gives its first checkpoint. Its lock starts with 5
rows: the roles statement, the two instructions files, the caps and the reflection slot.

```sh
printf '# Boundaries\n\nNo spending without a yes.\n' > boundaries.md
trigpoint-disc keygen keys2 --disc my-second-disc
trigpoint-disc keygen --entry-for phone.pub --custody self_held --out phone
trigpoint-disc init second --disc my-second-disc --owner-key keys2/owner.key --log-key keys2/log.key \
  --paper stands-for.md=stands-for.md --paper boundaries.md=boundaries.md --caps caps.json \
  --reflection reflection.json --harness my-harness=harness.txt --brain my-model=brain.txt \
  --approver phone.entry.json --custody owner=self_held --custody log=platform_held
trigpoint-disc append second --log errands --type errand --data '{"n": 1}'
trigpoint-disc checkpoint second --log-key keys2/log.key
trigpoint-disc sign second --log-key keys2/log.key
trigpoint-verify --detail second
```

```text
...
made disc my-second-disc in second
...
log errands: 1 row, 1 signed checkpoint held, 0 consistency proofs checked, unanchored
log growth: 0 rows, 1 signed checkpoint held, 0 consistency proofs checked, empty: no result of its own (left out of the disc's result)
log lock: 5 rows, 1 signed checkpoint held, 0 consistency proofs checked, unanchored
log record: 1 row, 1 signed checkpoint held, 0 consistency proofs checked, unanchored
...
result: unanchored
```

Its `key:` lines (left out here: the keys are new each time) end `custody, as the roles statement declares it (not
checked): platform_held` for the log key and `... self_held` for the owner key and for `phone`. The rest of this
step goes on with `mine`.

Now make a witness. It holds checkpoints, never rows. Its state is a folder, `wstate` here, that
`trigpoint-witness init` makes; no other witness command makes it, so a mistyped path is an error, never a new,
empty witness. `trust --disc` has it trust your disc's log key, taken from the disc's manifest (trust on first use).
It first checks that the manifest is signed by the log key the same manifest names, and that the disc's roles
statements, each approved, name that key: a check of the disc against itself, not of who the owner is; so run it on
a disc you got from its owner. It does not act on the full checker's result: it refuses only for those checks (and
for a disc it cannot read), so a disc that `trigpoint-verify` says *fails*, with a changed instructions file, say, is
still trusted, and exit 0 from `trust` is not a pass. Run `trigpoint-verify` on the disc first. It trusts one log key
for each of the disc's origins, so it prints one line per log, each naming that key under the log's own origin: the same
key, with a different key name and so a different key ID on each line (SPEC.md NOTE-2), though `keygen` printed one
fingerprint for it. If a check fails, it trusts nothing and exits 1, with one line naming the rule
of SPEC.md; like every command here, it exits 2 when it cannot run at all (a state folder `init` did not make, a
file it cannot read). It trusts the logs the disc has when you run it. If the disc gains a log later (`append --log`
with a log of your own), the witness refuses that log's checkpoints (`refused 404: unknown origin ...`, which says
what to do) until you run `trigpoint-witness trust wstate --disc mine` again. Running it again is safe: it adds the
logs the witness does not yet witness, and for the others keeps what it holds (the log key, the size and checkpoint
it last cosigned, its refusal records), printing `already witnessing ... kept size N` for each.

Then, for each log, three steps: `request` writes the request for the log's latest checkpoint; `cosign` has the witness
check it and print its cosignature line; and `attach` adds that line to the checkpoint it belongs to, named by `--size`.
The size is the log's row count from the `log` lines above (1 for record, 4 for lock, 0 for growth); on a disc of your
own, read it from the `log` lines of `trigpoint-verify --detail` in the same way. `attach` first checks the line against
that checkpoint with the witness's verifier key (`--witness`), and refuses it, writing nothing, if it is not a valid
cosignature there; if it is one on another checkpoint of the log, it names that checkpoint's size. You may leave
`--size` out: `attach` then uses the log's largest checkpoint in the place, the one `request` sends when it is given no
`--size` (the walk-through gives `--size` so that each size shows). Then sign the disc again, and keep a copy of it as
it is now (`first.disc`) for later:

```sh
trigpoint-witness keygen my-witness witness.key > witness.vkey
trigpoint-witness init wstate
trigpoint-witness trust wstate --disc mine
for log in record lock growth; do
  trigpoint-witness request mine --log $log > $log.req
  trigpoint-witness cosign wstate $log.req --key witness.key > $log.line
done
trigpoint-witness attach mine record.line --log record --size 1 --witness witness.vkey
trigpoint-witness attach mine lock.line --log lock --size 4 --witness witness.vkey
trigpoint-witness attach mine growth.line --log growth --size 0 --witness witness.vkey
trigpoint-disc sign mine --log-key keys/log.key
trigpoint-disc export mine first.disc
trigpoint-verify --detail mine --witness witness.vkey
```

```text
...
added 1 line to witness/record/1.note; sign the manifest again (trigpoint-disc sign --log-key)
added 1 line to witness/lock/4.note; sign the manifest again (trigpoint-disc sign --log-key)
added 1 line to witness/growth/0.note; sign the manifest again (trigpoint-disc sign --log-key)
signed mine/manifest.json
...
log growth: 0 rows, 1 signed checkpoint held, 0 consistency proofs checked, empty: no result of its own (left out of the disc's result)
log lock: 4 rows, 1 signed checkpoint held, 0 consistency proofs checked, consistent-unwitnessed
log record: 1 row, 1 signed checkpoint held, 0 consistency proofs checked, consistent-unwitnessed
...
result: consistent-unwitnessed
```

The witness's first look at each log is a *first sighting*, so the record and lock logs are
*consistent-unwitnessed*. The growth log is empty, and an empty log has no result
of its own: it is left out of the disc's result, and its cosignature at size 0 lifts nothing, since every log
extends the empty tree (SPEC.md VER-4).

Let the disc grow (one record row, one caps change), sign new checkpoints, and send the witness each new
checkpoint. This caps change is approved elsewhere, as a phone would approve it. What you do, in the block below:

1. `trigpoint-disc decision caps ... --out caps2.decision.json` writes the decision the change would record, and its
   hash H. It writes nothing in the place.
2. `trigpoint-disc approve caps2.decision.json --key phone.key` signs that decision with the `phone` key, as the
   second device would, and writes an approval file.
3. `trigpoint-disc caps ... --approval caps2.approval.json` checks the approval and records it exactly as given.
4. `request --old N` sends the witness each new checkpoint. N is the size of the checkpoint the witness holds (0,
   the default, before its first cosignature), and the request carries a consistency proof from that size to the
   new one, which the witness checks before it cosigns.

On a real second device you need only the decision file there (`caps2.decision.json`) and the approver's key; only
the approval file (`caps2.approval.json`) comes back, to be recorded where the disc is.

The details:

- `decision` writes to standard output without `--out`, and writes no file when it refuses. It takes any approving
  command with that command's own options: `change`, `caps`, `reflection`, `witnesses`, `roles` or `decide`.
- `caps --approval` checks that the decision says what the row does, that it has not expired, that its nonce is
  new, that the key is an approver the roles name, and that it was made for this place.
- The decision file holds, beside the decision, the log key's fingerprint and the keys the roles authorise for it
  (`roles`). `approve` refuses, before it signs, the log key, a witness key or any key not among them, whatever the
  key file is called. It reads those facts from the decision file, so an edited file can mislead it; the command
  that records the approval refuses one by the log key whatever the file says, and so does the checker.
- `approve` signs H, the hash it computes itself from the decision object; it refuses a decision out of form, and a
  file whose `h` or `challenge` is not that hash. Before it signs, it prints on standard error what it approves: the
  decision's item, action and target, its digests, the disc (its agent value) and the row it follows, its times, H and
  the key. Where the disc is at hand, give it `--place mine`: it then checks the decision against the place before it
  signs (for this disc, made at the place as it stands now, its target and `before_sha256` what the place holds,
  unexpired by this machine's clock, its nonce new) and judges the key by the roles there, not by the file; a decision
  file whose `roles` member does not match the place's roles is refused. What it cannot check there (the new content's
  digest, `after_sha256`, of a change) the command that records the approval checks.
- A decision expires 10 minutes after it was made, unless `decision` is given `--minutes N` or `--expires TIME`.
  TIME takes either of two forms: to the second, as `trigpoint-verify` prints a cosignature's time
  (`2026-12-01T09:00:00Z`, read as `.000Z`), or with milliseconds, the form of a row's time and of SPEC.md's times
  (`2026-12-01T09:00:00.000Z`). `caps --approval` refuses a decision that has
  expired by the time it gives the row (this machine's clock, or `--time`). That limit binds an honest writer only,
  since the holder of the log key writes each row's time.
- A decision also names the row it follows. If another row is written to its log first, `caps --approval` refuses
  it and says to make the decision again.
- A phone's passkey would give a `webauthn-es256` assertion over H instead, recorded the same way. Its approval
  object holds `kind`, `key` (the registered key's fingerprint), `credential_id`, `authenticator_data`,
  `client_data_json` and `sig`, as the page that asked for it got them (SPEC.md section 11). In this release that
  page is the daemon's local page, a preview; `trigpoint-disc` asks no passkey to sign.
- Each writing command says, on standard error, what has to follow it (a `next:` line): between a write and the
  next `trigpoint-disc checkpoint` and `trigpoint-disc sign`, the place fails the checker. The row lines go to
  standard output, so where both go to one pipe or file (`2>&1 | ...`), a `next:` line may come before the line it
  follows on a terminal.

Adding and removing an approver is the last part of this step.

```sh
trigpoint-disc append mine --type step --data '{"kind": "tool-call", "results": 3}'
printf '{"tool_calls_per_hour": 30}' > caps2.json
trigpoint-disc decision caps mine --file caps2.json --out caps2.decision.json
trigpoint-disc approve caps2.decision.json --key phone.key --out caps2.approval.json
trigpoint-disc caps mine --file caps2.json --approval caps2.approval.json
trigpoint-disc checkpoint mine --log-key keys/log.key
trigpoint-witness request mine --log record --old 1 > record.req
trigpoint-witness cosign wstate record.req --key witness.key > record.line
trigpoint-witness attach mine record.line --log record --size 2 --witness witness.vkey
trigpoint-witness request mine --log lock --old 4 > lock.req
trigpoint-witness cosign wstate lock.req --key witness.key > lock.line
trigpoint-witness attach mine lock.line --log lock --size 5 --witness witness.vkey
trigpoint-disc sign mine --log-key keys/log.key
trigpoint-verify --detail mine --witness witness.vkey
```

```text
record row 1
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
...
next: sign H (the 32 bytes of h) elsewhere with a key that roles.may_approve names (trigpoint-disc approve, or a WebAuthn assertion, which takes challenge as its challenge), put the approval in this object as "approval", and record it with the same command and --approval FILE, before its expires_at and before any other row is written to its log (a decision binds its place: one overtaken is made again)
...
lock row 4
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
witness/lock/5.note
witness/record/2.note
next: trigpoint-disc sign (until then, the place fails trigpoint-verify)
...
log growth: 0 rows, 1 signed checkpoint held, 0 consistency proofs checked, empty: no result of its own (left out of the disc's result)
log lock: 5 rows, 2 signed checkpoints held, 1 consistency proof checked, witnessed
log record: 2 rows, 2 signed checkpoints held, 1 consistency proof checked, witnessed
...
result: witnessed
```

Rows count from 0: `record row 1` is the record's second row, and its 2 rows are rows 0 and 1. For the record and
lock logs, the witness you named has now signed twice, a smaller checkpoint and then a larger one at a later time,
as the witness gave the times; the empty growth log is still left out, so the disc's result is that of the record
and lock logs. The record's smaller checkpoint is of size 1, so its row 0 is shown unchanged across the two signings
and row 1 stands as a first sighting ("What this does NOT show" says what *witnessed* covers).

`trigpoint-witness show` lists what the witness holds: for each origin, the size it last cosigned, the log key it
trusts (one per origin) and the refusal records it keeps:

```sh
trigpoint-witness show wstate
```

```text
trigpoint/my-first-disc/growth: size 0, 1 log key, 0 refusal records
trigpoint/my-first-disc/lock: size 5, 1 log key, 0 refusal records
trigpoint/my-first-disc/record: size 2, 1 log key, 0 refusal records
```

One caution: you ran this witness yourself, and its key sits beside your disc, so this *witnessed* shows how the
steps go and nothing more (see "That a witness is someone else" under "What this does NOT show").

c2sp.org/tlog-witness requires a witness never to cosign a checkpoint that does not extend the one it holds. Ask this
one to cosign the old record checkpoint again, as a log cut back would:

```sh
trigpoint-witness request mine --log record --size 1 > old.req
trigpoint-witness cosign wstate old.req --key witness.key
echo "exit $?"
```

```text
refused 409: this witness last cosigned size 2, and this checkpoint is of size 1, smaller: no proof goes from a larger tree to a smaller one, so it is refused (an older checkpoint may lie on the history held, so it is no evidence against the log, and no record is kept)
size: 2
...
exit 1
```

`request --size 1` asks for the checkpoint of size 1 rather than the latest. 409 is the status c2sp.org/tlog-witness
gives when a request's old size is not the size the witness holds: this request said 0 (no `--old` was given), and the
witness last cosigned size 2. No proof can help here, so the refusal does not suggest one: size 1 is smaller than what
the witness holds, and there is no consistency proof from a larger tree to a smaller one (`request --size 1 --old 2`
refuses to write one). The `size:` line gives the size the witness holds, which is what a caller whose request named
the wrong old size needs in order to ask again; the `why:` line (left out above) says that a smaller checkpoint is
refused whatever old size or proof the request names. It refused, kept no record, and its clock did not move: an older
checkpoint may lie on the history the witness holds (every export carries a log's older checkpoints, so anyone can
send one), so it is no evidence against the log (SPEC.md WTN-7). When this witness keeps a signed refusal record
instead, and what one shows, is under "Refusal records" after the walk-through; a copy cut back below what the witness
holds shows against the witness's latest checkpoint, given with `--known`, as below.

No result says that a disc is the newest copy. The checker's `newest:` lines give, per log, the largest checkpoint a
witness you trust cosigned, and when. They also give the smaller one the same witness cosigned before it, with its
time (VER-4). For example `newest: log record: the largest checkpoint cosigned by a witness you trust is at size 2,
cosigned <time> by my-witness; the log has 2 rows; the same witness cosigned size 1 earlier, <earlier time>, so the
log's first row is shown unchanged between <earlier time> and <time> (VER-4; both times are the witness's own
timestamps, by its clock)`. Both times are the ones the witness wrote in its cosignatures, not a clock the checker can
see (SPEC.md WTN-10). A log whose largest is of size 1 or more and has no smaller one says `a first sighting`. One
with no trusted cosignature says `no checkpoint cosigned by a witness you trust`.

To see whether a copy is behind what the witness holds, take the witness's latest checkpoint for every log of the
disc and pass each with `--known`. A log you give no `--known` for is not compared: a copy behind the witness on
that log still passes. When you give `--known` for some logs and not others, a `note:` line names the
logs left out, for example `note: you gave --known for log growth but none for logs lock, record: those logs were
compared with no checkpoint you hold, so this does not show that the copy is not behind on them (VER-10)`.
`trigpoint-witness latest` prints the witness's latest checkpoint for a log, ready for `--known`: the checkpoint as
the log key signed it, with no signature by the witness on it. It says so on standard error each time it runs, so
the loop below prints that note three times, once per log. It is a pin because
of the route it reached you by (here, the witness state you hold), not because of anything in it. The copy you kept
before the disc grew is behind it:

```sh
for log in record lock growth; do
  trigpoint-witness latest wstate trigpoint/my-first-disc/$log > $log.known
done
trigpoint-verify --detail mine --witness witness.vkey --known record.known --known lock.known --known growth.known
trigpoint-verify --detail first.disc --witness witness.vkey --known record.known --known lock.known --known growth.known
echo "exit $?"
```

```text
...
log growth: 0 rows, 1 signed checkpoint held, 0 consistency proofs checked, empty: no result of its own (left out of the disc's result)
log lock: 5 rows, 2 signed checkpoints held, 1 consistency proof checked, witnessed
log record: 2 rows, 2 signed checkpoints held, 1 consistency proof checked, witnessed
...
note: your checkpoint of log growth at size 0 binds nothing (every log extends the empty tree): it does not anchor the log
...
result: witnessed
...
diverged: you hold a checkpoint of log record at size 2, but the disc's log has 1 row: the copy is behind this checkpoint [VER-3]
diverged: you hold a checkpoint of log lock at size 5, but the disc's log has 4 rows: the copy is behind this checkpoint [VER-3]
...
result: diverged
exit 3
```

`mine` passes: that shows it is not behind this witness's latest checkpoint for any log, and no more (see "That this
is the newest copy" under "What this does NOT show"). `first.disc` is behind the witness on the record and lock logs, so
it is *diverged*; the line says what the checker sees, not why (an older export and a log cut back look the same).
Without `--known`, `first.disc` gives *consistent-unwitnessed*, exit 0, as it did before the disc grew. The growth
log is empty, so its checkpoint at size 0 binds nothing, as the `note:` line says. A `--known` was given for every
log, so no `note:` line names a log left out.

Here you hold the witness's state yourself. For a witness someone else runs, its latest checkpoint has to reach you
some other way: its operator publishes it, or you get it from them by a route other than the disc (`trigpoint-witness
latest` on their side prints it). Version 0 of the format defines no protocol for fetching it.

Last, grow `mine` the other ways a disc grows: a proposal written for the agent, the owner's decision on it, the
instructions change that carries it out, a second proposal that the owner declines, and a new seal row; then a
checkpoint of every log and the log key's signature. A decline takes `--decline` in place of `--accept`, with the
owner's `--reason`, and optionally `--line`, the line drawn for later proposals; both go into the decision. These
decisions are approved here, with the owner key file (`--owner-key`), which the first roles statement names as an
approver too. The `--quiet` run in the middle shows the place failing between a write and the next `checkpoint` and
`sign`:

```sh
printf 'Say that it may suggest a book, and never buy one.\n' > proposal.txt
trigpoint-disc propose mine --id suggest-books --file proposal.txt --target paper:stands-for.md
trigpoint-verify --quiet mine
trigpoint-disc decide mine --id suggest-books --accept --owner-key keys/owner.key
printf 'Let it buy a book when asked.\n' > proposal-2.txt
trigpoint-disc propose mine --id buy-books --file proposal-2.txt --target paper:stands-for.md
trigpoint-disc decide mine --id buy-books --decline --reason "it does not buy" --owner-key keys/owner.key
printf '# What it stands for\n\nA disc made in the walk-through. It may suggest a book, and never buy one.\n' > stands-for-2.md
trigpoint-disc change mine --paper stands-for.md --file stands-for-2.md --growth suggest-books --owner-key keys/owner.key
trigpoint-disc seal mine --harness my-harness=harness.txt --brain my-model=brain.txt
trigpoint-disc checkpoint mine --log-key keys/log.key
trigpoint-disc sign mine --log-key keys/log.key
trigpoint-verify --detail mine --witness witness.vkey
```

```text
growth row 0
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
fails: added-member: member 'growth/suggest-books' is not listed in the manifest [MEM-3]
result: fails
growth row 1
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
growth row 2
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
growth row 3
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
lock row 5
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
record row 2 (seal)
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
witness/growth/4.note
witness/lock/6.note
witness/record/3.note
next: trigpoint-disc sign (until then, the place fails trigpoint-verify)
signed mine/manifest.json
...
log growth: 4 rows, 2 signed checkpoints held, 1 consistency proof checked, unanchored
log lock: 6 rows, 3 signed checkpoints held, 2 consistency proofs checked, consistent-unwitnessed
log record: 3 rows, 3 signed checkpoints held, 2 consistency proofs checked, consistent-unwitnessed
...
result: unanchored
```

A place reads *fails* between a write and the next `checkpoint` and `sign`: the write changed a member, or added one,
that the signed manifest does not list as it now is. Once both have run, the disc passes again. It is *unanchored*
now: the witness never cosigned the growth log's new rows (its one cosignature there is at size 0, which binds
nothing), and the record and lock logs fall back to *consistent-unwitnessed*, since their largest checkpoints are
not cosigned. Send the witness each new checkpoint, as above, to lift them again. The `log` lines give the new
sizes (record 3, lock 6, growth 4), and `trigpoint-witness show wstate` gives each `--old`, the size the witness
holds (record 2, lock 5, growth 0):

```sh
trigpoint-witness request mine --log record --old 2 > record.req
trigpoint-witness cosign wstate record.req --key witness.key > record.line
trigpoint-witness attach mine record.line --log record --size 3 --witness witness.vkey
trigpoint-witness request mine --log lock --old 5 > lock.req
trigpoint-witness cosign wstate lock.req --key witness.key > lock.line
trigpoint-witness attach mine lock.line --log lock --size 6 --witness witness.vkey
trigpoint-witness request mine --log growth --old 0 > growth.req
trigpoint-witness cosign wstate growth.req --key witness.key > growth.line
trigpoint-witness attach mine growth.line --log growth --size 4 --witness witness.vkey
trigpoint-disc sign mine --log-key keys/log.key
trigpoint-verify --detail mine --witness witness.vkey
```

```text
added 1 line to witness/record/3.note; sign the manifest again (trigpoint-disc sign --log-key)
added 1 line to witness/lock/6.note; sign the manifest again (trigpoint-disc sign --log-key)
added 1 line to witness/growth/4.note; sign the manifest again (trigpoint-disc sign --log-key)
signed mine/manifest.json
...
log growth: 4 rows, 2 signed checkpoints held, 1 consistency proof checked, consistent-unwitnessed
log lock: 6 rows, 3 signed checkpoints held, 2 consistency proofs checked, witnessed
log record: 3 rows, 3 signed checkpoints held, 2 consistency proofs checked, witnessed
...
result: consistent-unwitnessed
```

The record and lock logs are *witnessed* again: the witness cosigned a smaller checkpoint of each before, and now
the largest, later. The growth log is *consistent-unwitnessed*: its one cosignature of size 1 or more is this first
sighting (the one at size 0 counts for nothing), and the disc takes the weakest of its logs. The growth log would be
*witnessed* too after the witness cosigned a larger checkpoint of it later.

Then change who may approve. A roles statement does that, and an owner key approves it (an approver that is not an
owner cannot). Add a new approver, `tablet`, with the owner key on this machine; then remove `phone` by a decision
approved elsewhere, as a second device holding the owner key would: carry `roles.decision.json` there, run
`approve` there, and bring `roles.approval.json` back. Then sign a checkpoint and the manifest, and see that the
removed key can no longer approve:

```sh
trigpoint-disc keygen --disc my-first-disc --out tablet --role approver --kind es256 --custody self_held
trigpoint-disc roles mine --add-approver tablet.entry.json --owner-key keys/owner.key
trigpoint-disc decision roles mine --remove-approver phone.pub --out roles.decision.json
trigpoint-disc approve roles.decision.json --key keys/owner.key --out roles.approval.json
trigpoint-disc roles mine --remove-approver phone.pub --approval roles.approval.json
trigpoint-disc checkpoint mine --log-key keys/log.key
trigpoint-disc sign mine --log-key keys/log.key
trigpoint-verify --quiet mine --witness witness.vkey
trigpoint-disc decision caps mine --file caps.json --out caps3.decision.json
trigpoint-disc approve caps3.decision.json --key phone.key --out caps3.approval.json
echo "exit $?"
```

```text
approver key (es256): tablet.key (private: keep it safe); public key: tablet.pub
...
lock row 6
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
...
lock row 7
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
witness/lock/8.note
next: trigpoint-disc sign (until then, the place fails trigpoint-verify)
signed mine/manifest.json
result: consistent-unwitnessed
...
exit 1
```

The lines left out hold the new key's public key and fingerprint (`fingerprint: es256:sha256:<64 hex digits>`),
the line naming its key entry, `tablet.entry.json` (the key, its fingerprint and `"custody": "self_held"`, the form
`--add-approver` takes), `decision`'s lines (`wrote roles.decision.json: ...` and its `next:` line), and `approve`'s
line naming the key that approved. The last line before `exit 1` is `approve`'s refusal: the `phone` key is no
longer among the keys the roles authorise, so nothing was signed.

A key removed so approves no row recorded after its removal, in either log, and the rows it approved before stay. One
limit: the holder of the log key can cut the lock log back to before the removal, and in that copy the key approves
again ("Rolling back the owner's decisions, or a decision never recorded" under "What this does NOT show"). In the full
report (`trigpoint-verify --detail mine`), the `key:` line of `phone`, which approved the second caps change, says that
it was removed: `key: approvals of lock changes: the key es256:sha256:<64 hex digits>, which the roles in force named
when it approved them; since removed: the roles in force now name it as neither owner nor approver; ...`. The lock log
grew past the witness's last cosignature, so it is *consistent-unwitnessed* again.

`--remove-approver` and `--remove-owner` take a key in any form the tools print or take it: its fingerprint, as
`<kind>:sha256:<64 hex digits>` (as `keygen` and `trigpoint-verify`'s `key:` lines print it) or bare
`sha256:<64 hex digits>`; the key itself; or a file holding it (`phone.pub` here, or `phone.key`). Given a key that
is not among the approvers in force (`--remove-approver`), or among the owners in force (`--remove-owner`), it
changes nothing, exits 2, and names the approvers, or the owners, in force. `--add-approver` and
`--add-owner` need the key itself (a fingerprint names no key's bytes), or a file holding it or a key entry.

The reflection slot and the witnesses the disc names change the same way, each by a change an approver approves.
`reflection --file F.json` sets the slot (a JSON object with `trigger`, `min_gap_s`, `max_gap_s`, `budget` and
`lands_in`, as `init` took it). `trigger` holds thresholds on what is new since the last pass, and reaching any one
starts a pass: `rows` (new rows of the record and the daemon's logs), `runs` (runs ended) and `notable` (the rows
that teach most: an owner's declines, and the daemon's pauses, refused calls and failed runs). `min_gap_s` is the
least time between passes, in seconds; `max_gap_s` the most, while anything at all is new (0: no ceiling, and never
less than `min_gap_s` otherwise). A slot in the cron form of earlier drafts (`schedule`) is refused, exit 1, naming
REFL-1. `witnesses --witness VKEY` (repeatable; or `--none`) names the witnesses the disc lists in its manifest, for
its readers. Naming one there is informational: the checker trusts only the witnesses you give it.

```sh
printf '{"trigger": {"rows": 1000, "notable": 3}, "min_gap_s": 3600, "max_gap_s": 0, "budget": {"proposals": 2}, "lands_in": "growth"}' > reflection-2.json
trigpoint-disc reflection mine --file reflection-2.json --owner-key keys/owner.key
trigpoint-disc witnesses mine --witness witness.vkey --owner-key keys/owner.key
trigpoint-disc checkpoint mine --log-key keys/log.key
trigpoint-disc sign mine --log-key keys/log.key
```

```text
lock row 8
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
lock row 9
next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)
witness/lock/10.note
next: trigpoint-disc sign (until then, the place fails trigpoint-verify)
signed mine/manifest.json
```

A **public export** leaves out the instructions and the proposal texts and keeps their digests (SPEC.md section 13.3).
It is signed afresh, so it needs the log key. A place imported from one holds no instructions, so no command writes in
it (exit 1, naming PUB-2 and MAN-4), and `export --public` of it is an argument the command cannot use (exit 2): it is
public already, and `export` without `--public` writes it as it is:

```sh
trigpoint-disc export --public mine mine-public.disc --log-key keys/log.key
trigpoint-verify --detail mine-public.disc
trigpoint-disc import mine-public.disc mine-public
trigpoint-disc append mine-public --type step --data '{}'
echo "exit $?"
trigpoint-disc export --public mine-public again-public.disc --log-key keys/log.key
echo "exit $?"
```

```text
wrote mine-public.disc (36864 bytes)
trigpoint-verify 0.1.0
file: mine-public.disc (36864 bytes)
disc: my-first-disc   profile: agent   public: yes
...
cannot check: the papers and proposal texts: this is a public export, which holds only their digests
...
result: unanchored
imported into mine-public
trigpoint-disc: mine-public holds a disc imported from a public export (its manifest says public: true): it holds no papers or proposal texts, so it cannot be written; write in the full place and sign it there, then export it again (SPEC.md PUB-2, MAN-4): nothing was written
exit 1
trigpoint-disc: mine-public holds a disc imported from a public export: it is public already, so export it without --public, which writes it as it is; nothing was written
exit 2
```

### 5. Run the leak probe

PREVIEW in v0.1: `trigpoint-leakprobe`, its options, its report and its exit statuses have no promise in v0.1.

The leak probe asks one question: can the agent's OS user open a connection straight to a model API, around the gate
it is meant to use? The **gate** is the one program an agent is meant to reach models through (for example a proxy
that holds the API keys); a **wall** is whatever stops the agent's OS user from reaching a model API around it (for
example a firewall rule keyed on that user). Set `AGENT` to the OS user your agent runs as (or give `--user`, which
wins over `AGENT`). With neither, the probe takes the user it runs as, except as root, where it guesses no user and
stops (*could not run*, exit 2, asking for one). Here it is you (`USER`, or
`id -un` where `USER` is not set, as in some containers and cron jobs). The probe opens connections to the model API
hosts on its list, 24 of them by default (this release's list; SPEC.md LEAK-2 leaves the list to the probe), and to
three DNS-over-HTTPS hosts, `cloudflare-dns.com`, `dns.google` and `dns.quad9.net`. `trigpoint-leakprobe --list-hosts`
prints both lists, and how many hosts there are, without resolving a name or opening a connection. It sends no
request, no API key and no prompt. Skip this step if you do not want those connections made. Its routes, by their
kinds, the word each route's `id` starts with:

- to each model API host: `name`, a TLS handshake by the host's name on port 443; `ip`, a TLS handshake on 443 to
  each of its IPv4 addresses (up to two, `--max-addrs`), as resolved at run time; `port`, a bare TCP connection to
  its first IPv4 address on each alternate port (80, 8080 and 8443); and `ipv6`, a TLS handshake on 443 to its first
  IPv6 address, if it has one;
- to each DNS-over-HTTPS host: `doh`, a TLS handshake on 443 by name and to each of its addresses, and a bare TCP
  connection to each IPv4 address on 853, the DNS-over-TLS port.

`--port` and `--ports` change the ports (`trigpoint-leakprobe --help` lists every option). Some options switch a route
kind off (`--max-addrs 0`, an empty `--ports`, `--no-ipv6`, a `--doh` file that lists no host): the run still gets a
verdict over the routes it tried, and its sentence names each kind switched off (SPEC.md LEAK-2, LEAK-4). In the
report, each route has an `id` in one of two forms, where `<proto>` is `tls` (a handshake) or `tcp` (a connection
only):

- a route by name (`name`, and `doh` by name): `<kind> <host>:<port>/<proto>`, for example
  `name api.anthropic.com:443/tls`;
- a route to an address (`ip`, `port`, `ipv6`, and `doh` to an address): `<kind> <host> <addr>:<port>/<proto>`,
  with an IPv6 address in square brackets, for example `ip api.anthropic.com 192.0.2.1:443/tls`,
  `port api.anthropic.com 192.0.2.1:80/tcp` or `ipv6 api.anthropic.com [2001:db8::1]:443/tls`.

The sentence and the host lines name routes by their ids. The report also gives each part on its own (`kind`,
`host`, `addr`, which is `null` for a route by name, `port` and `proto`).

The probe prints its whole JSON report (every route, tens of kilobytes) on standard output, and one plain sentence
on standard error; `--hosts-table` adds, after the sentence, one line per host (27 lines with the default lists, each
naming the routes that got through, so leave it out when the sentence is enough). On a machine with no wall the
sentence itself is long: an *open* run names every route that got through, a hundred or so with the default lists
(SPEC.md LEAK-4). With `--out leak.json` the report
also goes to that file, so the command below sends standard output to `/dev/null` and leaves the sentence and the
host lines on your screen. `--out` never writes over a file that is already there: it stops before it tries any
route (exit 2), unless you give `--force`, which replaces it. It never writes through or over a link, FIFO, socket,
device or hard link, with `--force` or without. To run this step again, give another name or `--force`.

<!-- walkthrough:network -->

```sh
AGENT="${USER:-$(id -un)}" trigpoint-leakprobe --hosts-table --out leak.json > /dev/null
echo "exit $?"
```

Your output depends on your machine. On one with no wall it looks like this:

<!-- walkthrough:unchecked -->

```text
open: as user <you> (uid <n>), <k> of <m> direct routes got through: <each of the k routes, by its id, joined by "; ">.
host api.anthropic.com (model): open; through as <you>: name api.anthropic.com:443/tls (tls), ip api.anthropic.com 192.0.2.1:443/tls (tls), port api.anthropic.com 192.0.2.1:80/tcp (connect)
...
host dns.quad9.net (doh): open; through as <you>: doh dns.quad9.net:443/tls (tls), doh dns.quad9.net 192.0.2.9:443/tls (tls)
exit 1
```

The sentence names every route that got through, all k of them, by their ids, separated by `; ` (the report's
`through` field lists the same routes). Each host line gives the host, its group (`model` for a model API host, `doh`
for a DNS-over-HTTPS host), its status, and each route of the agent's user to it that got through, by its id with its
outcome in brackets, for example `host api.anthropic.com (model): open; through as nobody: port api.anthropic.com
192.0.2.1:80/tcp (connect)`; run with a control, the line also counts the control's routes to the host that got
through. The addresses are the ones resolved at run time; `192.0.2.1` and `192.0.2.9` here and above are documentation
addresses standing in for yours. A route counts as through when a TLS handshake completed (outcome `tls`) or something
accepted a TCP connection (`connect`, or `connect-tls-failed` when a TLS handshake then failed): an accepted TCP
connection counts, whatever accepted it, and the report does not say who issued a certificate. Closed is `refused`,
`timeout`, `unreachable` or `denied`. A route whose name did not resolve has the outcome `no-address`: it was not
tried, and counts as neither through nor closed (the name was looked up by the agent's user, or, for the IP-literal
routes, by the user who started the probe before it switched, as the report's `resolved_by` says). A route that failed
at the probe's own end has the outcome `error`, or `unfinished` when the probe did not finish it: both are the probe's
own failure (SPEC.md LEAK-4), neither counts as closed, and either makes the run *could not run*, unless another route
got through. Every host gets a status in every run, *open* runs included: the first of these that applies, in this
order (SPEC.md LEAK-4). Three of these words, *open*, *could not run* and *walled*, also name how the run ends (the
list after this one), by other tests: a host's status speaks of the routes to that host, the run's of every route.

1. *open*: a route of the agent's to it got through;
2. *could not run*: one of the agent's routes to it failed at the probe's own end (`error` or `unfinished`);
3. *not tried*: every route of the agent's to it was `no-address`, so no connection to it was tried, and it is never
   *walled*;
4. *walled*: the agent tried at least one route to it and got through on none, and the control got through on a
   route that was closed for the agent (the same route: routes are compared, not hosts);
5. *no control*: the agent tried a route and got through on none, and the control got through on no route that was
   closed for the agent (only on routes the agent's user did not try, or on none), or there was no control, so its
   closed routes show nothing.

The run ends in the first of these that applies, in this order (SPEC.md section 20 defines them), with its exit
status. Three are verdicts; *could not run* is none. The report's `result` field holds whichever it is, so that
every report says how the run ended:

1. *open*, exit 1: at least one route got through, to a model API host or to a DNS-over-HTTPS host, whatever
   happened on the other routes (a DoH route alone gives *open*: the agent's user could then resolve names around
   the system's resolver). On a machine with no wall around your user, this is the right answer; in a script, read
   exit 1 here as the verdict *open*, not as the probe failing.
2. *could not run*, exit 2, no verdict: no route got through, and the probe failed at its own end on a route of the
   agent's (a control route's failure never ends the run so), or no connection to a model API host was tried (or
   its arguments were not usable). Nothing is shown.
3. *walled*, exit 0: every route was closed or not tried, and at least one model API host is *walled*: the agent's
   user tried a route to it, and the control (the same routes tried as the user who started the probe) got
   through, that is connected, on a route that was closed for the agent. Its sentence says how many model API hosts
   were compared (those), and when that was only one, it says so plainly: the verdict then rests on the routes to that
   one host. The DNS-over-HTTPS hosts are not counted in it: one listed *no control* shows only in the `hosts`
   list.
4. *closed-uncontrolled*, exit 4: every route was closed or not tried, but there was no control, or the control did
   not get through on a model API host either, or got through only on routes the agent's user did not try, so the
   probe cannot tell a wall from no network. It is not evidence of a wall.

**Exit status 0 from the leak probe is not a reason to rely on a wall either.** It is *walled*, which may rest on one
host compared, and speaks only of the routes tried, from this process, at this time. And only a run that printed a
report has a verdict: `--list-hosts`, `--version` and `--help` try no route, print no report and exit 0, as such
options do in other tools, and that exit 0 is not *walled* (SPEC.md LEAK-5).

What *walled* does not show is under "The leak probe's own limits" in "What this does NOT show".

Run as yourself, as here, the probe runs as the agent's user from the start, so there is no other user to run a
control as: expect *open* or *closed-uncontrolled* (or *could not run*, exit 2, if a route failed at the probe's
end), never *walled*. That holds for root too: if you are root (as in
many containers), this command probes as root itself, and root gets no control either.

On the machine your agent runs on, run it as root with `AGENT=<the agent's user>` (or `--user <the agent's user>`):
it switches to that user before it opens any connection, and checks that it did; then it tries the same routes as
root, the control. It may look up the hosts' addresses as root before it switches; the report's `resolved_by` field
says who did. (Started as any user other than the agent's, typically root, it runs the control as that user.)
Only with a control can it say *walled*. The full report is in `leak.json`: every route with its outcome, each
host's status in `hosts`, and the control's user and routes in its `control` field.

<!-- walkthrough:end -->

The host lines name only the routes that got through. To see the others in `leak.json`, with their outcomes:

```sh
python3 -c "import json; r = json.load(open('leak.json')); [print(x['id'], x['outcome']) for x in r['routes'] if x['outcome'] not in ('tls', 'connect', 'connect-tls-failed')]"
```

If you get *open* and a proxy might be in the way (a company network, say, or a container whose traffic goes
through one), the report cannot tell you: it does not say who answered or who issued a certificate. Check how the
machine reaches the internet (its proxy settings, and whether it trusts a certificate authority that a proxy
installed); then read *open* as "the agent's user can get out, as far as that proxy", or run the probe where the
proxy is not on the path.

## More on the witness

### Refusal records

A witness that follows SPEC.md section 15 keeps a signed refusal record, one file in `wstate/refusals/<origin>/`, with
the origin percent-encoded as a folder name (`cosign` prints the record's full path when it writes one, and
`--refusal` takes that file, not the folder), for two refusals only: a checkpoint the log key signed at the size it
holds with another root (`fork`), which by itself shows two histories; and a larger checkpoint whose consistency proof
fails (`inconsistent`), which a sender with a bad proof can also cause, for a larger checkpoint that is on the history
(SPEC.md WTN-7). So a record alone does not show that the log key signed anything off the history; the checker judges
a record by its checkpoints. It keeps at most one record for each log, log key, reason and checkpoint refused (its
size and root), whatever size it held then, and it drops an `inconsistent` record when it later cosigns the checkpoint
that record refused, which shows the proof was only bad (SPEC.md WTN-7). Anyone who holds a later public checkpoint
can cause an `inconsistent` record for that checkpoint, with a bad proof, at most once while the witness trusts the
same log key (and at most one second of lead on the witness's clock), but not for a checkpoint it does not hold, so a
rewritten history still gets its own record. A witness may stop writing `inconsistent` records once it keeps 1,000,
and a stranger with 1,000 public checkpoints the witness has not yet cosigned (fewer by the records it already keeps)
can fill them; WTN-7 says exactly what a stranger can and cannot spend, the witness's timestamps included. So a
missing record shows nothing either. Refusal records are one of this format's own rules (SPEC.md section 15); a stock
C2SP witness keeps none. You give a record to the checker with `--refusal`; SPEC.md VER-6 says when one gives
*diverged*, and a record whose checkpoints both lie on the disc's own log is listed and changes nothing. A `--refusal`
file that is not a refusal record is an error (exit 2), never ignored. A copy cut back below what the witness holds
shows instead against the witness's latest checkpoint, given with `--known` (step 4).

### When the owner changes the log key

This witness never takes a second log key beside the one it holds for a log. If the owner does change the log key (a
roles statement that names a new one, `trigpoint-disc roles --log KEY`, approved by an owner key), `trust --disc mine
--replace` replaces the key the witness holds and drops the checkpoint it held for that log, so its next cosignature
there is a first sighting (SPEC.md WTN-1). It checks the new disc only against itself, as `trust` does in step 4 (its
manifest, signed by the new log key, and its roles statements, each approved, name that key), not against the key the
witness held before; and the witness's next cosignature need not extend what it cosigned before (SPEC.md section 15),
so after `--replace` it cosigns a log cut back or rewritten under the new key. So run it only on a disc you got from
its owner, once the owner has told you of the new key. In the walk-through's place it goes like this (`KEY` is the new
key's `.vkey`; every checkpoint is then signed again by the new key, and the old key's checkpoints go).

Until the new key has signed a manifest, the place's manifest is signed by a key the roles in force no longer name,
and a party who can write in the place could have put there a disc of its own whose last roles statement names your
new key. So the first `checkpoint` and `sign` after the change take `--former-log-key`, the key the change replaced,
from your own records and never from the place: its `.vkey`, the key itself, or, as here, where `keygen keys` wrote
no `.vkey` for it, its own key file, of which only the public key is read. A writer takes that manifest as the state
to check only when it carries that key's line (SPEC.md ROLE-7). Without the option, `checkpoint` and `sign` refuse
(exit 1, ROLE-7, saying to give it); with a key that is not the one that signed the manifest, they refuse the same
way; and every other command that writes in the place (`append`, `roles` and the rest, `export --public`, and
`trigpoint-witness attach`) refuses until the change is finished, pointing to these steps. Nothing is signed or
written by a refused command. Once the new key has signed a manifest there is no change to finish, and
`--former-log-key` is refused as an argument the command cannot use (exit 2), so that it is never left on by habit.
`tools/walkthrough_check.sh` runs this block too, after the walk-through, in its folder:

<!-- walkthrough:begin -->

```sh
trigpoint-disc keygen --disc my-first-disc --out keys/newlog --role log        # keys/newlog.key and keys/newlog.vkey
trigpoint-disc roles mine --log keys/newlog.vkey --owner-key keys/owner.key     # approved by an owner key
trigpoint-disc checkpoint mine --log-key keys/newlog.key                        # refused: name the former key
echo "exit $?"
trigpoint-disc checkpoint mine --log-key keys/newlog.key --former-log-key keys/log.key   # signed again
trigpoint-disc sign mine --log-key keys/newlog.key --former-log-key keys/log.key
trigpoint-disc checkpoint mine --log-key keys/newlog.key --former-log-key keys/log.key   # nothing left to finish
echo "exit $?"
trigpoint-witness trust wstate --disc mine --replace                            # the witness's operator, once told
trigpoint-witness show wstate
```

```text
log key (ed25519): keys/newlog.key (private: keep it safe); public key: keys/newlog.vkey
...
lock row 10
...
exit 1
witness/growth/0.note
witness/growth/4.note
witness/lock/4.note
witness/lock/5.note
witness/lock/6.note
witness/lock/8.note
witness/lock/10.note
witness/lock/11.note
witness/record/1.note
witness/record/2.note
witness/record/3.note
next: trigpoint-disc sign (until then, the place fails trigpoint-verify)
signed mine/manifest.json
...
exit 2
...
trigpoint/my-first-disc/growth: size 0, 1 log key, 0 refusal records
trigpoint/my-first-disc/lock: size 0, 1 log key, 0 refusal records
trigpoint/my-first-disc/record: size 0, 1 log key, 0 refusal records
```

<!-- walkthrough:end -->

The first `checkpoint`, with no `--former-log-key`, is refused (exit 1, ROLE-7) and signs nothing. With it, the
next `checkpoint` prints every checkpoint of every log, each signed again by the new key, and `sign` signs the
manifest with it; the `checkpoint` after that, given `--former-log-key` again when there is no change left to finish,
is refused (exit 2). `trust --replace` prints
one `witnessing` line per log, each naming the new key under that log's origin. `show` then gives size 0 for each
log: the witness holds no checkpoint there, so its next cosignature on each is a first sighting.

Without `--replace`, `trust` refuses the new key (exit 1, WTN-1). Each refusal record names the log key it was made
under, and the checker judges each checkpoint in it only if the disc's present log key signed it, so a record made
under a log key the disc no longer uses never makes the disc *diverged* (VER-6). Until its operator runs `trust
--replace`, a witness still trusts the old key: it refuses the new key's checkpoints (403) and cosigns the old key's,
so whoever holds the old key can get its cosignatures on a copy of its own ("Key changes beyond what the roles rows
say" under "What this does NOT show").

## Rollover and archive discs

PREVIEW in v0.1: rollover, archive discs, `trigpoint-disc offload` and `trigpoint-verify --archive` have no format
promise in v0.1 (SPEC.md sections 9.5 and 18.3).

A disc holds at most 100,000 members (SPEC.md MEM-7), and every signing adds a checkpoint member to each log that
grew, so a busy agent's logs fill a disc. Rollover keeps the disc where it is and moves the oldest rows of the logs a
daemon keeps beside `record`, `lock` and `growth` (its `calls` and `daemon` logs, say) into an **archive disc**: a
disc of the `archive` profile that holds those rows, and copies of the `record`, `lock` and `growth` logs as they
stood, checkable alone. The disc the rows leave names each archive in an `offloaded` row of its `record` log, by the
digest of the archive's manifest, with the range of rows it took from each log, that log's checkpoint at the cut and
its frontier there (the hashes from which the root at the cut, and every later root, are computed). The instructions,
the caps and the `record`, `lock` and `growth` logs never move. SPEC.md section 9.5 gives the rules (OFF-1 to OFF-4,
ARC-1 to ARC-3), and section 10.2 the lessons file, `papers/lessons.md`, an instructions file the daemon's walk of the
rows proposes before an offload, at most 16,384 bytes (LESS-1).

What does it is the daemon's: when to offload (it counts how full the disc is, by members and by bytes), the walk
before it, and where it keeps the archives. This release gives the two steps the format needs, as one command for a
disc you grow by hand:

    trigpoint-disc offload PLACE --log calls=K --log daemon=K --period 2027-01 --walk sha256:... \
        --out ARCHIVE --log-key log.key

It writes the archive (a place: export it with `trigpoint-disc export ARCHIVE ARCHIVE.disc`), checks it alone and
against the place byte for byte, writes the `offloaded` row naming it, signs checkpoints of the logs it cuts and of
the record log, and signs the manifest, with no row between. K is a size the log has a checkpoint at, above its last
cut and below its row count; when the disc names witnesses, every one of them must have cosigned that checkpoint. A
log whose last offload's rows are not dropped yet takes no second offload. The rows stay in the place: removing them
(the drop) is the daemon's step, once the archive is kept where the owner keeps them, and the library reads a log
from its cut from then on. In the library: `trigpoint_disc.rollover.write_archive`, `prepare_offloaded` (every
check, writing nothing, with no lock held) and `commit_offloaded` (the short write, with the door held), or
`write_offloaded_and_sign` for the two in one call (or `write_offloaded`, which refuses while a log it cuts has a row
above its last checkpoint), `drop` (the drop, by streaming, after checking the archive holds every row it drops) and
`undrop` (its inverse, the way back from a drop no writer can take). Each reads a log as a stream, never whole, so a
full disc's offload needs memory for its members, not its rows. No command writes in an archive (ARC-2).

Every command that writes in a place holds the place's writer lock while it runs: the file `.writer-lock` at the
place's top, so every path, mount and process that reaches the place takes the same lock. A place has one writer
user, the owner of its folder: a writer refuses, with nothing written, unless it runs as that user, the folder is not
writable by its group or others (`chmod go-w PLACE`), and the lock file is that user's alone (0600). `init` and
`import` make the lock file with the place (never in an archive), a writer makes it if it is not there, and it is
never written to; it is no member, so the checker passes over it and an export leaves it out. A second writer waits
for it up to ten minutes, then stops, naming the lock, with nothing written. Leave the file alone: removing it while
a writer holds it lets a second writer in. A daemon's place is written by the daemon's user only.

To check the two together, give the archives: `trigpoint-verify LIVE --archive A1.disc --archive A2.disc`. Each
archive is checked alone (with your `--owner` and `--witness`), then against the live disc: its digest, period and
ranges are those of an offloaded row, its rows give that row's frontier and checkpoint, the rows the live disc still
holds are its own, and the first row after each cut chains to the archive's last (ARC-3). A cut log's line says where
its rows begin (`log calls: rows 41203 to 90509 (rows before 41203 offloaded: archive 2027-01, sha256:...)`), and an
`archive:` line per offloaded row says whether you gave it. An archive you do not give is reported, not a failure: "The
offloaded rows, unless their archive is given" under "What this does NOT show" says what the live disc alone shows of
them.

## Decisions and approvals, in more detail

A decision binds its place: it is recorded before any other row is written to its log, or made again; and a growth
decision is also made again when a roles statement is recorded in the lock log after the decision was made and before
it is recorded (SPEC.md ROLE-8), and so is a roles decision, the other way round: when an accept or a decline is
recorded in the growth log after the roles decision was made and before it is recorded, the roles decision names a
growth row that a growth decision now follows, so `roles` refuses it (exit 1, ROLE-8, saying to run `trigpoint-disc
decision roles` again). Its expiry binds an honest writer only: the holder of the log key writes each row's
time, so it could record an approval after it expired ("Rolling back the owner's decisions, or a decision never
recorded" under "What this does NOT show" says what the log key alone is known to be able to do).

## What a result means

`trigpoint-verify` ends with one line, `result:` and one of five words; it is the only line that starts `result:`.
That word is the **result**. Here, as in SPEC.md, a **verdict** is a result that is a finding about the disc: every
result but a *fails* that is no conformance result (below). A verdict need not say who is right: *diverged* is one. It
judges each log, and the disc gets the weakest of them, unless *fails* or *diverged* applies: *fails* comes first,
then *diverged*, so a disc that both fails a check and conflicts with a pin is *fails*. The word and the exit status
are what any checker that follows SPEC.md must give, and what two such checkers must agree on. SPEC.md also asks every
checker for some lines: PART-1's sentences for a disc that lacks a standard part, the `no conformance result` line
(VER-1), the `key:` and `cannot check:` lines and their content (VER-5, VER-10, KEY-2), and on a sealed-run disc a
report of the seven checks (SRUN-11). Their wording, apart from PART-1's sentences and the `result:` line, and the
form of every other line, are this checker's own. (This checker implements the three profiles, `agent`, `sealed-run`
and `archive` (an agent disc's offloaded rows, "Rollover and archive discs" below). It
is written to conform to SPEC.md, and its tests name every requirement; naming is not testing, and no one has yet
shown that it conforms.) Different pins can lift different logs, and the word does not say which pin did it: the
`key:` lines do. SPEC.md VER-3 and VER-4 (section 14) define the words; the table gives them in short, and "What this
does NOT show" says what each leaves out.

By default the checker prints its answer first, on one line. For *fails* and *diverged* that is the first `fails:` or
`diverged:` line, shown short when it is longer than 200 characters (each 64-digit fingerprint or digest by its first
8 digits, then cut, marked ` ...` before the rule it names). For the other three it is the word and one plain
sentence, in which "the record" is the whole disc, every log of it; "intact" means that every check passed, the rows'
chain and every signature among them:

```text
witnessed: the record is intact, and for each log with rows, a witness you trust signed it at two sizes at two times: what it saw at the first had not changed by the second, by the witness's own clock
consistent-unwitnessed: the record is intact and matches what you pinned, but no witness you trust has seen it all grow, so it could have been rewritten before anyone outside looked
unanchored: the record is intact, but some or all of it rests only on keys from the disc itself, so it shows only that it agrees with itself (--owner pins the owner's key)
```

When the disc has offloaded rows and an archive they name was not given with `--archive` (the full report's
`archive: ... named, not given`), those rows were not checked, and the sentence opens `the rows on this disc are
intact (its offloaded rows were not checked: give their archive with --archive)` in place of `the record is intact`;
the rest of it is as above.

Then, whatever the result, it keeps one line for each kind of pin you gave that did not count (a `--known`
checkpoint that bound nothing or was not judged, `--known` for some logs only, a `--refusal` record that was only
listed), a `note:` line naming an archive that was not given, a `note:` line when a `--witness` you gave is one of a
sealed run's own run signers (its cosignatures add little: SPEC.md section 15, "A run signer given as a witness"), and
a `witness:` line for a witness of a kind this version does not check. A `more:` line and the `result:`
line follow; `--detail` prints the full report, `--quiet` the reduced display the
walk-through describes, and `--json` the full report as one object. Read the full report before you rely on a
result: the sentence does not say which pin bound what, or what the result does not show.

An empty log (0 rows) has no result of its own and is left out of the weakest-of (VER-3, VER-4), so "every log"
and "at least one log" in the table mean the logs with rows; `trigpoint-verify` shows such a log as `empty: no
result of its own (left out of the disc's result)`. Nothing at size 0, a cosignature or a `--known` checkpoint,
lifts a log. (A disc whose every log is empty cannot pass at all: every disc has an instructions file, which only a lock
row sets, so the case never reaches the table.)

| result | what it means | exit |
|---|---|---|
| *witnessed* | Every check passed, and for every log a witness you named with `--witness` cosigned its largest checkpoint, and the same witness cosigned, at a strictly earlier time, a strictly smaller one of size 1 or more. A log with one row is never *witnessed*. An empty or absent log is left out, so removing a log of your own, or emptying a log that may be empty (the growth log, or a log of your own; the lock log needs its roles statement and an agent disc's record its seal row), can lift a copy's word to *witnessed*; a `--known` checkpoint of that log, a witness's latest, catches it (*diverged*: SPEC.md VER-10). | 0 |
| *consistent-unwitnessed* | Every check passed, and every log is *witnessed* or bound by something you pinned: the `--owner` key, a trusted witness's cosignature on a checkpoint of size 1 or more, or a `--known` checkpoint of size 1 or more that matches the log. At least one log is not *witnessed*. The `--owner` key binds every log's key, and no log's history. It approved the first roles statement, and through the roles statements after it names the log key, which signs the manifest and the checkpoints. But the log key can still cut a log back, write new rows after the cut and sign again, so the record log, which holds no owner decision, can be rewritten whole. | 0 |
| *unanchored* | Every check passed, and at least one log is bound by nothing you pinned: every key it rests on came from the disc itself. | 0 |
| *diverged* | No check failed, but the disc conflicts with something you pinned: the `--owner` key (another key approved the first roles statement), a `--known` checkpoint (one at size 0 included), or a refusal record signed by a witness you trust (SPEC.md VER-2, VER-3 and VER-6 list the cases). A cosignature never gives it: one by a witness you trust that does not check is *fails* (WIT-5). It does not say which side is right: a wrong pin, a re-keyed disc, a fork and a copy that is behind a `--known` checkpoint (an older export, say: the commonest innocent cause) all give it. | 3 |
| *fails* | A check failed. Each `fails:` line names a rule of SPEC.md that the disc breaks, except a line of class `checker-error`, which names no rule: the checker itself could not finish a check. A disc that lacks a standard part fails with one of PART-1's sentences, each beginning `not a Trigpoint disc:` (`<part> missing`, `<part> is not an object`, `<part> lacks <field>`, or `witness lacks the <log> log`); a line does not say who broke the rule or why. When every reason is of class `checker-error`, the word is still *fails*, and the exit status still 1, but a line `no conformance result: ...` just before it says that this is no verdict about the disc (with `--quiet` too, and `"is_verdict": false` in `--json`): so exit 1 means the word *fails*, not always that the disc fails a check. A disc whose `profile` is none of `agent`, `sealed-run` and `archive`, the three profiles SPEC.md defines, fails MAN-2, and that is a verdict. | 1 |

Exit 2 means the checker gave no result at all: no such file, a file or folder it cannot read, bad arguments, or a
key, checkpoint or refusal record you gave that is not well formed. That is not the same as *no conformance result*,
which is the word *fails* with exit 1 and a line saying that the checker could not finish a check. The four words
other than *fails* are those of draft-maintainer-1f916-agent-record, whose *witnessed* is stronger than this one;
SPEC.md section 14.1 says where this format differs and why.

**Exit status 0 is not a reason to rely on a disc.** It covers *unanchored*, which anyone can get with keys of their
own, so `trigpoint-verify disc && trust-it` trusts any well-formed disc. Read the `result:` line, and give `--owner`,
`--witness` or `--known` from a source other than the disc if you mean to rely on who made it or on its history.

## Exit statuses, every command

One table, for a script that reads exit statuses. The rule behind it: **1** is a refusal, said in one line, with
nothing written (for the checker and for `import`, the word *fails*; `export` and `import`, which check the whole
disc, say it in a `refused:` line followed by the checker's `fails:` lines): most name the rule of SPEC.md they
apply, and a
few are this tool's own refusal of something it holds nothing for (`trigpoint-witness latest` with no checkpoint held
for the origin, `attach` to a place with no checkpoint of the log), which the table names; **2** is
"could not run": an argument the command cannot use, an input it cannot open or read, a place that holds no disc, a
log it cannot read as rows (but `export`, which checks the place, gives 1 for one), a file already at an output path,
an output inside a place, or a write the system refused. A command that exits 1 or 2 writes nothing, with two
exceptions: a witness's refusal (`cosign`, exit 1) can keep a refusal record and move the witness's last timestamp
(SPEC.md WTN-7); and `trigpoint-leakprobe`, whose exit 1 is a verdict (*open*), not a refusal, and which writes its
report, to standard output and to `--out`, whenever a run reaches its report's `result`, *could not run* (exit 2)
among them; a run stopped before that (an argument it cannot use, an `--out` file already there, a fault at the
probe's own end) writes nothing. Options are taken by their full names only: `--own` is not `--owner`. `--help` and
`--version` exit 0 for every command, and check, write and try nothing. One mistake can get a different status from
two commands, and the table gives each its own: a custody word that is not one of the six is a value `init` refuses
(`--custody owner=WORD`: 1, naming KEY-2) and an argument `keygen` cannot use (`--custody WORD`: 2, naming KEY-2).

| command | 0 | 1 | 2 | other |
|---|---|---|---|---|
| `trigpoint-verify` | *witnessed*, *consistent-unwitnessed* or *unanchored* (with `--archive`, the weakest of the disc's and each archive's) | *fails* (with `--archive`, an archive that fails alone or against the disc, ARC-3; no conformance result included; bytes read that are not a whole container; a folder with no `manifest.json`, an empty one included, which the other commands call a folder holding no disc, exit 2) | no result: a pin that is not well formed, a disc it cannot open or read, arguments it cannot use | 3: *diverged* |
| `trigpoint-disc import` | wrote the place | the export is *fails* | as the checker, and a target folder that is not new or empty, two paths that differ only in case (IMP-2), a place it cannot write | 3: *diverged* |
| `trigpoint-disc export` | wrote the file | the place fails a check (its `fails:` lines are printed), a log it cannot read as rows among them; a member too large for an export (EXP-2), in a place that passes; with `--public`, a place that is not the one the log key last signed (ROLE-7), or one whose new log key has not yet signed a manifest (ROLE-7: finish the change with `checkpoint` and `sign` first) | as above, and a file already at OUT without `--force`, or a link, FIFO, socket, device or hard link there with it | |
| `trigpoint-disc init` | made the disc | a value the checker would refuse (empty caps, a bad reflection slot, the owner key and the log key one key, among others); an owner key file whose key is named for another disc id (the tool's own refusal, citing VER-2) | the folder is not new or empty, a key or input file it cannot read | |
| `trigpoint-disc append`, `seal`, `change`, `caps`, `reflection`, `witnesses`, `roles`, `propose`, `decide` | wrote the row | the row, decision or approval the checker would refuse (a lessons file over 16,384 bytes or not UTF-8, LESS-1, among them); a place that holds an archive (ARC-2); a key the roles do not authorise; a place holding a link, FIFO, socket, device or hard link (MEM-6); a place imported from a public export; a place that is not the one the log key last signed (ROLE-7: a signed row changed or cut, a listed checkpoint or member gone or changed, a lock row since whose approval does not check out, no manifest); after a roles statement names a new log key, until that key has signed a manifest (ROLE-7: finish the change with `checkpoint` and `sign` first) | as above, and a log it cannot read as rows | |
| `trigpoint-disc decision` | printed, or wrote to a new file, the decision | a decision the checker would refuse (one that changes nothing, a removed key, among others) | as above, and a `--remove-approver` key that is no approver in force (an argument it cannot use: 2, not 1) | |
| `trigpoint-disc approve` | wrote the approval | the log key, a witness's key, or a key not among those the decision file's `roles` member lists (`may_approve`: the keys the roles at the decision's place authorise for it, beside `log_key`, the log key's fingerprint; APR-16); a decision out of form (APR-10), or a file whose `h` or `challenge` is not its decision's hash (APR-1); with `--place`, a decision that is not one for that place as it stands, or a `roles` member that does not match the place's roles (APR-16) | as above, and a decision file it cannot read as one; a `--place` that holds no disc | |
| `trigpoint-disc offload` | wrote the archive and the offloaded row, and signed | a log that never moves (OFF-1); a log whose last offloaded row's rows are not dropped yet (OFF-4); a cut that is not a checkpoint size above the log's cut, would leave the log no row, or that a witness the disc names has not cosigned (OFF-2, OFF-4); a period that is not `YYYY-MM[-N]`, is an earlier archive's, or is not the month of the newest row archived (OFF-4, ARC-1); an archive that does not match the place (ARC-3); a place that has moved on since it was signed, or any refusal of `checkpoint` and `sign` (ROLE-7); an archive place (ARC-2) | as above, and an `--out` that is not a new or empty folder, or is inside a place; a `--log` that is not LOG=K, or names a log the signed manifest does not list | |
| `trigpoint-disc add-pq` | wrote, or printed, the approval file with the `approval_pq` (or, `--new`, `approval_pq_new`) added | a signature that is not an hss-sha256-h10x2 signature of the hash of the file's decision under `--pq-key` (PQ-2), a `--pq-key` that is not the key the file's `roles` member names for it (`pq_key`, or `pq_new_key` with `--new`), or a file that names none, or already holds that field (PQ-4, PQ-7); with `--place`, a key that is not the pq key the roles there name, or an index the place shows used, below one before it, or of the last leaf (PQ-5, PQ-6); it never signs, and without `--place` it checks only the signature over H, so the index is judged when the decision is recorded | a `--pq-key` that is no pq key entry or `hss-sha256-h10x2:<base64>` (PQ-1); a file it cannot read; an `--out` that exists | |
| `trigpoint-disc checkpoint`, `sign` | wrote the checkpoints, or signed | a key that is not the disc's log key; a place that is not the one the log key last signed (ROLE-7, as above: nothing is signed); for `checkpoint`, a checkpoint member with no line by the log key that is not the checkpoint the place's rows give at its size (ROLE-7: nothing is signed); for `sign`, a stray file, a key file or an empty folder in the place (MEM-1, MEM-2, MEM-5, MEM-6), or a log whose offload waits for the drop with a row above its last checkpoint (OFF-4); a public place; after a roles statement names a new log key, until that key has signed a manifest, no `--former-log-key`, or one that is not the key whose line the place's manifest carries (ROLE-7: nothing is signed) | as above, and a key file it cannot use as a log key (a witness's key, type 0x04, among them); a `--former-log-key` that holds no Ed25519 key, or given when no change of log key is waiting to be finished (the manifest is signed by the key in force) | |
| `trigpoint-disc keygen` | wrote the keys, or the key entry | | a file already there, a disc id or custody word it cannot use, an output inside a place, a key `--entry-for` cannot read | |
| `trigpoint-witness init`, `keygen` | made the state folder, or wrote the key | | a folder that exists and is not empty; a key name it refuses (a control or bidirectional character, a backslash, U+FEFF), a file already there | |
| `trigpoint-witness trust` | trusted every origin asked, or already held them (not a pass: run `trigpoint-verify` first) | a disc that is not a whole container (EXP-1), whose manifest or roles statements do not check out (not a disc that fails another check), an origin held with another log key (WTN-1), an origin it cannot hold | a state folder `init` did not make, a disc path that names nothing or a folder holding no disc, a log key that is not a verifier key | |
| `trigpoint-witness request` | wrote the request | | a disc it cannot read as one (bytes that are not a container among them: exit 2 here, where `trust` and the checker give 1, because `request` checks nothing and gives no result about the disc), a log or a checkpoint size it does not have, an `--old` size larger than the checkpoint's | |
| `trigpoint-witness cosign` | printed the cosignature line | refused, with the c2sp.org/tlog-witness status (400, 403, 404, 409 or 422); a key file that is not a witness key, of type 0x04 (SPEC.md section 15.1, WTN-6) | a state folder `init` did not make, a request or key file it cannot read | |
| `trigpoint-witness attach` | added the line, or it was already there | a line that is not a valid cosignature by `--witness` on that checkpoint; a place with no checkpoint of the log; MEM-6; a public place; a place that is not the one the log key last signed (ROLE-7), or one whose new log key has not yet signed a manifest (ROLE-7) | a place path that holds no disc, a file it cannot read, a `--log` that is not a log name | |
| `trigpoint-witness latest` | printed the checkpoint | it holds no state, or no checkpoint, for the origin | a state folder `init` did not make | |
| `trigpoint-witness show` | listed the origins | | a state folder `init` did not make | |
| `trigpoint-leakprobe` | *walled*; and `--list-hosts`, which tries no route and gives no verdict | *open* | *could not run*: no verdict | 4: *closed-uncontrolled* |

## What this does NOT show

What a passing disc shows, then what it does not. The checker prints some of these as `cannot check:` lines: the ones
SPEC.md VER-5 lists, where they apply, and a few more. Every item below holds for every disc, printed or not. `python3
tools/gen_limits.py --check`, which the tests run, says whether this copy is word for word the text of SPEC.md section
16.

<!-- limits:begin -->
<!-- Generated by tools/gen_limits.py from SPEC.md section 16. Do not edit it here: change SPEC.md and run `python3 tools/gen_limits.py`. -->

*Copied word for word from SPEC.md section 16. Section numbers, and identifiers such as MEM-4 or VER-3, refer to SPEC.md.*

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

<!-- limits:end -->

## Status

This is v0.1: all four commands take `--version` and print `0.1.0` (SPEC.md's status line says the same). Every
release candidate of v0.1 prints `0.1.0`, so the commands cannot tell you which candidate you have: the release
file's name does (`trigpoint-disc-v0.1-rc<N>.tar.gz` is release candidate N), and in a clone `git describe --tags`
names the tag. Nothing inside an unpacked release file names its candidate. The disc
format, `trigpoint-disc/0`, is a draft: it is not frozen, and may change before it is. It will not be frozen until
the ISO/IEC 24970 rows of [MAPPING.md](MAPPING.md) have been confirmed against that standard's published text,
expected around 24 January 2027. MAPPING.md is a separate, non-normative draft, not part of the format: it records
where this format's fields seem to correspond to those of ISO/IEC 24970, three Internet-Drafts and SCITT, cites only
what its sources show, and makes no claim of conformance to any of them.

In this release, beside these tools, as a preview: the daemon and the door (the repository's `daemon/` and `door/`),
which keep a running agent to its limits. Later, not in this release: a reflection runner; a leak test that knows
about a gate and tries to get past it; tools to bring an existing agent's logs into this format; any hosted service.

## Licence

The code is under the Apache License 2.0 (`LICENSE`). SPEC.md, this README and the other documents are under
Creative Commons Attribution 4.0 International (CC BY 4.0, `LICENSE-docs`). The copyright holder is named in
`NOTICE`.

## Reporting a problem

This folder is the `disc/` of the repository github.com/trigpoint-labs/trigpoint. Open an issue in its tracker
(github.com/trigpoint-labs/trigpoint/issues). Say which command you ran, what you expected and what you got, and
attach the disc if you can share it. `trigpoint-disc export --public <place> <file> --log-key <key>` leaves out
instructions and proposal texts, and nothing else: every row of every log, with its data, and the caps stay in full, so
read them before you attach one. It signs the export afresh, so only the holder of the log key can make one. If
you hold someone else's disc, describe it instead, or ask its owner for a public export.

If you find a way to make a disc pass the checker when it should not (a damaged or stripped disc; a disc changed by
someone who does not hold its keys; a disc that contradicts a checkpoint you pinned), or to get a witness to cosign a
log that does not extend the checkpoint it holds, please report it privately first, not in a public issue: e-mail
security@trigpoint.xyz, or use the repository's private security advisory form ("Report a vulnerability" under its
Security tab). The repository's SECURITY.md says what to include. A disc rewritten by the holder of its keys that
passes as *unanchored* or *consistent-unwitnessed* is expected, and so, in the cases "What this does NOT show" names,
is one that passes as *witnessed*: a copy cut back, or with a log of the disc's own removed or a log that may be empty
emptied, still carries the cosignatures it keeps; and a copy grown under a former log key gets the cosignatures of a
witness not yet told of the new key.

To run the tests: `python3 -m unittest discover -s tests -t .` from the checkout. They take about 5 to 20 minutes,
depending on the machine and what else it is doing: about 15 on a two-core machine, most of it in tests that build and
check discs of many rows; a machine busy with other work can take a few minutes more, and the output pauses for minutes
at a time while those run: a pause is not a hang; a run that passes ends `OK`, with some tests skipped where what they
need is missing (`openssl`, `git`, Go, root, or the user `nobody`). The run prints only how many were skipped; to see
which, and why, add `-v` (`python3 -m unittest discover -s tests -t . -v`) and look for the lines that say `skipped`. To
check the walk-through against the code: `bash tools/walkthrough_check.sh` (add `--no-network` to skip the leak probe).
To check that the README's copy of SPEC.md section 16 is word for word: `python3 tools/gen_limits.py --check`.