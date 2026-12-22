# SPDX-License-Identifier: Apache-2.0
"""The sealed-run profile (SPEC.md section 18.2): the record of one sealed run, as a disc.

A sealed run compares candidates (each a setup: a harness and a model) on tasks under a plan that was sealed before
the run started: the tasks, the budgets and the scoring are committed to first, and published at the start. A
sealed-run disc is an ordinary disc (same rows, tree, checkpoints, signatures, manifest, standard parts and
container) that also holds the run's own documents under `sealed-run/` and its event stream as the `record` log.
This module holds the profile's seven checks:

    C1 envelopes     the digests the open and close envelopes name, and who signed the envelopes
    C2 plan          the sealed plan and salt hash to the commitment made before the start
    C3 intake        every setup event shows the harness and model its candidate was fingerprinted with at intake
    C4 assignment    each task assignment follows from the beacon
    C5 chain         the run's own event chain, kept inside the disc's rows
    C6 checkpoints   each checkpoint statement has a signed disc checkpoint, cosigned by a signer other than the
                     operator
    C7 result-sheet  the points, the interval and the decision recompute, and the operator signed the result sheet

and the mapping of every generic failure onto one of them (assign), so a checker can say which of the seven failed
first. Standard library only. It runs no program and opens no network connection.
"""
import calendar
import datetime
import hashlib
import re

from .. import ed25519, fmt, jcs, note

PROFILE = "sealed-run"
BLOCK = "sealed_run"               # the manifest's block (SRUN-1) and the report's field
FOLDER = "sealed-run/"             # the profile's own members (SRUN-2)
CHECKS = (("C1", "envelopes"), ("C2", "plan"), ("C3", "intake"), ("C4", "assignment"), ("C5", "chain"),
          ("C6", "checkpoints"), ("C7", "result-sheet"))
NAMES = dict(CHECKS)
CLASS = {cid: "sealed-run-" + name for cid, name in CHECKS}
BY_CLASS = {v: k for k, v in CLASS.items()}

STATEMENT = "trigpoint-disc/0 sealed-run-statement"
OPEN, CLOSE = FOLDER + "open.json", FOLDER + "close.json"
COMMIT, SEALED = FOLDER + "plan.commit.json", FOLDER + "plan.sealed.json"
RESULTS, SHEET = FOLDER + "results/tests.json", FOLDER + "result-sheet.json"
CHECKPOINTS = FOLDER + "checkpoints/"
STATEMENTS = (OPEN, CLOSE, SHEET)
SETUP, PENALTY = "setup", "penalty"         # the event types the checks read (SRUN-6, SRUN-10)
# the files the envelopes name that also have a fixed path (SRUN-4): envelope field -> its file, relative to the folder
FIXED = {"plan_commit": "plan.commit.json", "results": "results/tests.json", "result_sheet": "result-sheet.json"}
ROLE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")          # role names, and assignment labels
ISO = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z")     # ASCII digits only
HEX = re.compile(r"(?:[0-9a-f]{2})*")                     # a hex field (SRUN-13): lowercase, two digits per byte
HEX64 = re.compile(r"[0-9a-f]{64}")                       # beacon.randomness (SRUN-13)
STATEMENT_NAME = re.compile(r"(0|[1-9][0-9]*)\.json")    # a checkpoint statement's name, <n>.json (SRUN-9)
# Bounds (SPEC.md section 14.2): each is checked before the work it limits, so no sealed-run disc makes the checker
# allocate or loop beyond them, whatever its plan says.
MAX_SIGNERS = 256                 # sealed_run.signers (SRUN-1)
MAX_ASSIGNMENTS = 64              # plan.assignments (SRUN-7)
MAX_POOL = 1000000                # each assignment's pool_size (SRUN-7)
MAX_COUNT = 100000                # plan.hidden_tests.count (SRUN-10)
MAX_RESAMPLES = 100000            # plan.scoring.interval.resamples (SRUN-10)
MAX_WORK = 10000000               # resamples x count: the hashes the bootstrap makes (SRUN-10)
MAX_SEED = 1024                   # plan.scoring.interval.seed, in UTF-8 bytes (SRUN-10)
MAX_DOC = 4194304                 # one document the checks parse, in bytes (SRUN-13)
MAX_INTAKE = 256                  # open.json intake entries (SRUN-4)


class Stop(Exception):
    """A check found its first problem."""


def _int(v, what, low=None, high=None):
    """A field the tables of SPEC.md 18.2.1 give as an integer: a JSON number written without a fraction or an
    exponent (so 3.0 is not one), within the bounds given. Anything else is input the check cannot read."""
    if not isinstance(v, int) or isinstance(v, bool):
        raise Stop("%s is not an integer" % what)
    if (low is not None and v < low) or (high is not None and v > high):
        raise Stop("%s is %d, outside %s to %s" % (what, v, low, "any" if high is None else high))
    return v


def _str(v, what):
    """A field the tables of SPEC.md 18.2.1 give as a string (a digest, a name, an id): a JSON string, compared as
    one. JSON 1, 1.0 and true are not strings, so no two of them are ever taken for each other (SRUN-6)."""
    if not isinstance(v, str):
        raise Stop("%s is not a string" % what)
    return v


def intake_entries(op):
    """The open envelope's intake list: an array of at most MAX_INTAKE objects, refused before any of them is read
    (SPEC.md SRUN-4, section 14.2), and one entry per candidate: two entries naming one candidate are refused
    (SRUN-4), so no check has to choose which of the two files is that candidate's intake record."""
    items = op["intake"]
    if not isinstance(items, list) or len(items) > MAX_INTAKE:
        raise Stop("intake is not an array of at most %d intake records (it %s)" % (
            MAX_INTAKE, "holds %d" % len(items) if isinstance(items, list) else "is not an array"))
    seen = {}
    for i, w in enumerate(items):
        if not isinstance(w, dict):
            raise Stop("intake[%d] is not an object" % i)
        c = w.get("candidate")
        if isinstance(c, str):
            if c in seen:
                raise Stop("intake[%d] and intake[%d] both name the candidate %r: the open envelope's intake holds "
                           "one entry per candidate" % (seen[c], i, c))
            seen[c] = i
    return items


def statement_check(path):
    """The check (C1..C7) a statement on member `path` belongs to (SPEC SRUN-11)."""
    if path in (COMMIT, SEALED):
        return "C2"
    if path in (RESULTS, SHEET):
        return "C7"
    if path.startswith(CHECKPOINTS):
        return "C6"
    return "C1"


# ---------------------------------------------------------------- shared with the writers of sealed-run discs

def signer_name(disc, role):
    """The key name of a run signer, in statements and in cosignatures (SPEC SRUN-3)."""
    return "trigpoint/%s/sealed-run/%s" % (disc, role)


def statement_text(disc, path, data):
    """The text of the statement on member `path` with bytes `data` (SPEC SRUN-3)."""
    return ("%s\n%s\n%s\n%s\n" % (STATEMENT, disc, path, fmt.digest(data))).encode("utf-8")


def iso_seconds(s):
    """Seconds since 1970 of a document time, YYYY-MM-DDTHH:MM:SSZ in ASCII digits naming a real date and time in the
    years 1970 to 9999 (SPEC SRUN-13); None if s is not one."""
    m = ISO.fullmatch(s) if isinstance(s, str) else None
    if not m:
        return None
    y, mo, d, h, mi, sec = (int(x) for x in m.groups())
    if y < 1970:
        return None
    try:
        datetime.datetime(y, mo, d, h, mi, sec)
    except ValueError:
        return None
    return calendar.timegm((y, mo, d, h, mi, sec, 0, 0, 0))


def row_time(start, t_ms):
    """The disc time of an event t_ms after the start (SPEC SRUN-8)."""
    return fmt.format_time(iso_seconds(start) * 1000 + t_ms)


def event_digest(ev):
    return fmt.digest(jcs.dumps(ev))


def commitment(plan, salt_hex):
    """SHA-256 of the JCS bytes of the plan, a zero byte, and the salt's bytes (SPEC SRUN-5)."""
    return fmt.digest(jcs.dumps(plan) + b"\x00" + bytes.fromhex(salt_hex))


def assign_indices(randomness_hex, run_id, label, pool_size, count):
    """`count` distinct indices from range(pool_size): a partial Fisher-Yates shuffle driven by SHA-256
    (SPEC SRUN-7). The pool is never built: only the places a swap touched are kept, so the cost is in count, not
    in pool_size."""
    moved = {}                        # place -> the index now there, for the places a swap has touched
    out = []
    for k in range(count):
        h = hashlib.sha256(bytes.fromhex(randomness_hex) + b"|" + run_id.encode() + b"|" + label.encode()
                           + b"|" + str(k).encode()).digest()
        j = k + int.from_bytes(h, "big") % (pool_size - k)
        at_k, at_j = moved.get(k, k), moved.get(j, j)
        moved[k], moved[j] = at_j, at_k
        out.append(at_j)
    return out


_INTERVALS = {}                       # a few recent results: the same result sheet is often checked more than once


def bootstrap_interval(a_bits, b_bits, seed, resamples, level_permille):
    """The paired bootstrap interval of the margin sum(a) - sum(b) over the tests (SPEC SRUN-10). The seed is
    hashed once: each resample and each test continues from a copy of that hash's state, so the cost is the seed's
    length plus resamples x count, whatever the seed's length (within MAX_SEED)."""
    key = (a_bits, b_bits, seed, resamples, level_permille)
    if key in _INTERVALS:
        return list(_INTERVALS[key])
    n = len(a_bits)
    diff = [int(a_bits[i]) - int(b_bits[i]) for i in range(n)]
    base = hashlib.sha256(seed.encode("utf-8") + b":")
    margins = []
    for r in range(resamples):
        total = 0
        at_r = base.copy()
        at_r.update(str(r).encode() + b":")
        for j in range(n):
            h = at_r.copy()
            h.update(str(j).encode())
            total += diff[int.from_bytes(h.digest()[:8], "big") % n]
        margins.append(total)
    margins.sort()
    tail = (1000 - level_permille) * resamples // 2000
    out = [margins[tail], margins[resamples - tail - 1]]
    if len(_INTERVALS) >= 32:
        _INTERVALS.clear()
    _INTERVALS[key] = tuple(out)
    return out


def allowed_member(path):
    """SRUN-2: the profile's own members, beyond those of the agent profile."""
    return "sealed-run" if path.startswith(FOLDER) and fmt.safe_path(path) else None


def parse_document(data, what="the document"):
    """A profile document as SRUN-13 reads it: at most MAX_DOC bytes (counted before it is parsed), JSON with the
    refusals of JCS-2, no number token written with a fraction or an exponent (1e400, 1e20 and 2.0 are refused, and
    none is read as a float), and every integer within +/-(2**53 - 1), refused before it is read as a number (`-0`
    is the integer 0). Raises Stop."""
    if len(data) > MAX_DOC:
        raise Stop("%s is %d bytes, more than the %d the format allows; it is not read" % (what, len(data), MAX_DOC))
    try:
        return jcs.loads(data, ints_only=True)
    except jcs.JCSError as e:
        raise Stop("%s cannot be read: %s" % (what, e)) from None


# ---------------------------------------------------------------- mapping failures onto the seven checks

# SRUN-11's table, by the identifier a failure cites (the classes below are check.py's ROW, CUT and CHECKPOINT)
BY_ID = {"SRUN-5": "C2", "SRUN-6": "C3", "SRUN-7": "C4", "SRUN-10": "C7", "SRUN-8": "C5", "SRUN-9": "C6"}
CHAIN_IDS = frozenset(["LOG-1"] + ["ROW-%d" % k for k in range(1, 6)] + ["TREE-%d" % k for k in range(1, 5)])
CHECKPOINT_IDS = frozenset(["WIT-2", "WIT-5", "CKPT-1", "COSIG-1", "COSIG-2"])
JCS_IDS = frozenset(["JCS-1", "JCS-2", "JCS-3"])
NOTE_IDS = frozenset(["NOTE-1", "NOTE-2", "NOTE-3"])
ROW_CLASS, CUT_CLASS, CHECKPOINT_CLASS = "row-changed", "log-cut", "bad-checkpoint"


def assign(f):
    """The check (C1..C7) a failure belongs to: SPEC SRUN-11's table, row by row, by the identifier the failure
    cites. Where the table splits one identifier (JCS-1 to JCS-3 for a row or outside one; NOTE-1 to NOTE-3 for a
    checkpoint member or outside one; WIT-3 for changed rows or not; WIT-4 for a cut log or not), the failure's
    class says which: row-changed is a row's, bad-checkpoint a checkpoint member's, log-cut a cut log's. SRUN-3 and
    SRUN-13 go to the check that reads the document concerned, which the failure's class names. Every other
    identifier goes to the envelopes (C1)."""
    must = f.must
    if must is None:                  # a fault of the checker, not of the disc (VER-1)
        return "C1"
    if must in BY_ID:
        return BY_ID[must]
    if must in CHAIN_IDS:
        return "C5"
    if must in CHECKPOINT_IDS:
        return "C6"
    if must in JCS_IDS:
        return "C5" if f.cls == ROW_CLASS else "C1"
    if must in NOTE_IDS:
        return "C6" if f.cls == CHECKPOINT_CLASS else "C1"
    if must == "WIT-3":
        return "C5" if f.cls == ROW_CLASS else "C6"
    if must == "WIT-4":
        return "C5" if f.cls == CUT_CLASS else "C6"
    if must in ("SRUN-3", "SRUN-13"):
        return BY_CLASS.get(f.cls, "C1")
    return "C1"


def summarise(rep):
    """Per check: ok, or its failures. The first failing check, in the order C1..C7."""
    per = {cid: [] for cid, _ in CHECKS}
    for f in rep.failures:
        per[assign(f)].append(str(f))
    first = next((cid for cid, _ in CHECKS if per[cid]), None)
    return {"checks": [{"id": cid, "name": NAMES[cid], "ok": not per[cid], "failures": per[cid]}
                       for cid, _ in CHECKS],
            "first_failing": first}


# ---------------------------------------------------------------- the checks

class Ctx:
    def __init__(self, disc, rep, disc_id, block, log_pub):
        self.members, self.rep, self.disc, self.block, self.log_pub = disc.members, rep, disc_id, block, log_pub
        self.signers = dict(block["signers"]) if block else {}
        self.operator = block["operator"] if block else None
        self._docs = {}
        self._digests = {}
        self._events = None
        self._cosigners = {}

    def fail(self, cid, must, msg):
        self.rep.fail(CLASS[cid], must, msg)

    def doc(self, path):
        if path not in self._docs:
            if path not in self.members:
                raise KeyError("%s is not in the disc" % path)
            try:
                self._docs[path] = (True, parse_document(self.members[path], path))
            except Stop as e:
                self._docs[path] = (False, str(e))
        ok, v = self._docs[path]
        if not ok:
            raise Stop(v)
        return v

    def digest(self, path):
        """The digest of member `path`, made once per check of the disc however many fields name it (section 14.2:
        the work stays linear in the disc)."""
        if path not in self._digests:
            self._digests[path] = fmt.digest(self.members[path])
        return self._digests[path]

    def rows(self):
        """Every row of the record, in order (the checker keeps them all on a sealed-run disc)."""
        info = self.rep.logs.get("record")
        if info is None:
            raise KeyError("the disc has no record log")
        if info.malformed:
            raise ValueError("record row %d is not a JSON object the format accepts, so it holds no event"
                             % info.first_malformed)
        return [row for _, row in info.rows]

    def events(self):
        """The run's events, one per record row (data.event)."""
        if self._events is None:
            out = []
            for i, row in enumerate(self.rows()):
                d = row.get("data")
                if not isinstance(d, dict) or set(d) != {"event"} or not isinstance(d["event"], dict):
                    raise ValueError("record row %d does not hold exactly one event" % i)
                out.append(d["event"])
            self._events = out
        return self._events

    def signed_by(self, path):
        """The roles whose statement signature on member `path` is valid. Failures of the statement itself are
        reported once, by check_statements."""
        npath = path + ".note"
        if npath not in self.members or path not in self.members:
            return set()
        try:
            text, sigs = note.parse_note(self.members[npath])
        except note.NoteError:
            return set()
        if text != statement_text(self.disc, path, self.members[path]):
            return set()
        good = set()
        for role, pub in self.signers.items():
            v = note.Verifier(signer_name(self.disc, role), pub)
            lines = [s for s in sigs if s.name == v.name and s.kid == v.note_key_id]
            if lines and all(v.check(text, s.sig) for s in lines):
                good.add(role)
        return good

    def cosigners(self, size, text, sigs):
        """The roles with a valid cosignature/v1 on the record's checkpoint at `size`. Each checkpoint's
        cosignatures are checked once, however many checkpoint statements point at it."""
        if size not in self._cosigners:
            out = set()
            for role, pub in self.signers.items():
                v = note.Verifier(signer_name(self.disc, role), pub, note.ALG_COSIGNATURE_V1)
                if any(note.check_cosignature(text, s, v) is not None for s in sigs):
                    out.add(role)
            self._cosigners[size] = out
        return self._cosigners[size]


def _envelope_signed(ctx, path, others=True):
    who = ctx.signed_by(path)
    name = path[len(FOLDER):]
    if ctx.operator not in who:
        raise Stop("no valid operator signature on " + name)
    if others and not who - {ctx.operator}:
        raise Stop("no valid signature from anyone but the operator on " + name)


def c1_envelopes(ctx):
    op, cl = ctx.doc(OPEN), ctx.doc(CLOSE)
    intake = intake_entries(op)                  # a bound (section 14.2): refused before any entry is read
    wanted = [(op["plan_commit"]["file"], op["plan_commit"]["sha256"]),
              (op["keys"]["file"], op["keys"]["sha256"]),
              (cl["results"]["file"], cl["results"]["sha256"]),
              (cl["result_sheet"]["file"], cl["result_sheet"]["sha256"])]
    wanted += [(w["file"], w["sha256"]) for w in intake]
    for field, env in (("plan_commit", op), ("results", cl), ("result_sheet", cl)):
        if env[field]["file"] != FIXED[field]:
            raise Stop("%s.file is %r, but that document's path is %s%s" % (field, env[field]["file"], FOLDER,
                                                                           FIXED[field]))
    for rel, want in wanted:
        p = FOLDER + rel if isinstance(rel, str) else None
        if p is None or not fmt.safe_path(p) or p not in ctx.members or ctx.digest(p) != want:
            raise Stop("%s does not match the hash named for it" % rel)
    _envelope_signed(ctx, OPEN)
    _envelope_signed(ctx, CLOSE)
    if _str(cl["run_id"], "close.json run_id") != _str(op["run_id"], "open.json run_id"):
        raise Stop("open.json and close.json name different runs")
    if ctx.block and ctx.block["id"] != op["run_id"]:
        raise Stop("the manifest's sealed_run.id is not the run the open envelope names")


def _hex(v, what, pattern=HEX):
    """A field the tables of SPEC.md 18.2.1 give in hex: lowercase digits, two per byte, nothing else (SRUN-13)."""
    if not isinstance(v, str) or not pattern.fullmatch(v):
        raise Stop("%s is not %s" % (what, "64 lowercase hex digits" if pattern is HEX64 else
                                     "lowercase hex, two digits per byte"))
    return v


def _time(v, what):
    """A document time (SRUN-13): exactly YYYY-MM-DDTHH:MM:SSZ, a real date and time in the years 1970 to 9999."""
    if iso_seconds(v) is None:
        raise Stop("%s is not a document time (YYYY-MM-DDTHH:MM:SSZ, a real date and time)" % what)
    return v


def c2_plan(ctx):
    op, com, sealed = ctx.doc(OPEN), ctx.doc(COMMIT), ctx.doc(SEALED)
    _hex(sealed["salt"], "the salt")
    _time(com["committed_at"], "committed_at")
    _time(op["schedule"]["start"], "the start")
    if commitment(sealed["plan"], sealed["salt"]) != com["commitment"]:
        raise Stop("the sealed plan and salt do not hash to the commitment")
    if not com["committed_at"] < op["schedule"]["start"]:
        raise Stop("the commitment is not dated before the start")
    if _str(sealed["plan"]["run_id"], "the plan's run_id") != _str(op["run_id"], "open.json run_id"):
        raise Stop("the plan names a different run")


def c3_intake(ctx):
    op = ctx.doc(OPEN)
    intake = {}
    for i, w in enumerate(intake_entries(op)):
        c = _str(w["candidate"], "intake[%d].candidate" % i)
        rec = ctx.doc(FOLDER + _str(w["file"], "intake[%d].file" % i))
        # typed values (SRUN-6): a digest and a model name are strings, never 1, 1.0 or true
        intake[c] = (_str(rec["harness"]["image_digest"], "%s's intake image_digest" % c),
                     _str(rec["model"]["name"], "%s's intake model name" % c))
    seen = set()
    for ev in ctx.events():
        if ev["type"] != SETUP:
            continue
        cand = _str(ev["candidate"], "a setup event's candidate")
        w = intake.get(cand)
        if w is None:
            raise Stop("a setup event names a candidate with no intake: " + cand)
        if _str(ev["data"]["harness_digest"], cand + "'s setup event harness_digest") != w[0]:
            raise Stop(cand + ": the harness in the stream is not the harness fingerprinted at intake")
        if _str(ev["data"]["model_observed"], cand + "'s setup event model_observed") != w[1]:
            raise Stop(cand + ": the model in the stream is not the model fingerprinted at intake")
        seen.add(cand)
    missing = sorted(set(intake) - seen)
    if missing:
        raise Stop("no setup event for " + ", ".join(missing))


def c4_assignment(ctx):
    op, sealed = ctx.doc(OPEN), ctx.doc(SEALED)
    b, plan = op["beacon"], sealed["plan"]
    _hex(b["randomness"], "the beacon's randomness", HEX64)
    _hex(b["signature"], "the beacon's signature")
    if hashlib.sha256(bytes.fromhex(b["signature"])).hexdigest() != b["randomness"]:
        raise Stop("the beacon's randomness is not the hash of its signature")
    items = plan["assignments"]
    if not isinstance(items, list) or not 1 <= len(items) <= MAX_ASSIGNMENTS:
        raise Stop("plan.assignments is not an array of 1 to %d task assignments" % MAX_ASSIGNMENTS)
    labels = set()
    for i, a in enumerate(items):
        label = a["label"]
        if not isinstance(label, str) or not ROLE.fullmatch(label) or label in labels:
            raise Stop("plan.assignments[%d] has no label of its own" % i)
        labels.add(label)
        pool = _int(a["pool_size"], "assignment %s's pool_size" % label, 1, MAX_POOL)
        got = a["assigned"]
        if not isinstance(got, list) or len(got) != 1:
            raise Stop("assignment %s's assigned is not an array of one index" % label)
        _int(got[0], "assignment %s's assigned[0]" % label)
        if got != assign_indices(b["randomness"], op["run_id"], label, pool, 1):     # the open envelope's run_id
            raise Stop("the task assignment %s in the plan is not the one the beacon gives" % label)


def c5_chain(ctx):
    op, cl, sheet = ctx.doc(OPEN), ctx.doc(CLOSE), ctx.doc(SHEET)
    rows = ctx.rows()
    for i, row in enumerate(rows):
        # SEAL-1 and SEAL-2 are the agent profile's: here a seal row (a seal event) is refused, whatever its data
        if row.get("type") == "seal":
            raise Stop("record row %d is of type seal, which a sealed-run disc's record never holds: the candidates' "
                       "fingerprints are their intake records" % i)
    events = ctx.events()
    start = op["schedule"]["start"]
    if iso_seconds(start) is None:
        raise Stop("the start is not a time")
    prev, last_t = fmt.GENESIS, -1
    for i, ev in enumerate(events):
        if rows[i].get("type") != ev["type"]:
            raise Stop("record row %d's type is not its event's type" % i)
        if _int(ev["seq"], "event %d's seq" % i) != i:        # JSON true is not the integer 1
            raise Stop("seq breaks at line " + str(i))
        if ev["prev"] != prev:
            raise Stop("the chain breaks at seq " + str(i))
        if _int(ev["t_ms"], "event %d's t_ms" % i, 0) < last_t:
            raise Stop("time runs backwards at seq " + str(i))
        if rows[i].get("time") != row_time(start, ev["t_ms"]):
            raise Stop("record row %d's time is not the start plus its event's t_ms" % i)
        prev, last_t = event_digest(ev), ev["t_ms"]
    if prev != cl["events_head"]:
        raise Stop("the stream's head is not the head named in close.json")
    if prev != sheet["inputs"]["events_head"]:
        raise Stop("the stream's head is not the head the result sheet was scored on")


def checkpoint_statements(members):
    """The run's own checkpoint statements (every member sealed-run/checkpoints/<name>.json, <name> holding no /),
    by name: those named <n>.json in the numeric order of n (SPEC SRUN-9; for decimals with no leading zero that is
    the order of their length, then their digits, so 10.json comes after 9.json), then any other name, by bytes."""
    names = [p[len(CHECKPOINTS):] for p in members
             if p.startswith(CHECKPOINTS) and p.endswith(".json") and "/" not in p[len(CHECKPOINTS):]]
    good = sorted((n for n in names if STATEMENT_NAME.fullmatch(n)), key=lambda n: (len(n), n))
    return good + sorted((n for n in names if not STATEMENT_NAME.fullmatch(n)), key=lambda n: n.encode("utf-8"))


def c6_checkpoints(ctx):
    cl = ctx.doc(CLOSE)
    events = ctx.events()
    hashes = [event_digest(ev) for ev in events]
    names = checkpoint_statements(ctx.members)
    if not names:
        raise Stop("no checkpoint statements")
    for name in names:
        if not STATEMENT_NAME.fullmatch(name):
            raise Stop("checkpoints/%s is not named <n>.json, n a decimal number with no leading zero" % name)
    held = ctx.rep.logs["record"].checkpoints
    last = None
    for i, name in enumerate(names):
        # the names are 0.json to <k - 1>.json for k statements, with no gap: statement i is i.json (SRUN-9)
        if name != "%d.json" % i:
            raise Stop("checkpoints/%s: the checkpoint statements are named 0.json, 1.json and so on with no gap, "
                       "one for each, so statement %d is %d.json" % (name, i, i))
        cp = ctx.doc(CHECKPOINTS + name)
        _int(cp["n"], name + " n")
        _int(cp["at_seq"], name + " at_seq", 0)
        if cp["n"] != i:
            raise Stop(name + " is out of order")
        if cp["at_seq"] >= len(hashes) or cp["public_head"] != hashes[cp["at_seq"]]:
            raise Stop(name + " does not match the stream at its seq")
        size = cp["at_seq"] + 1
        if size not in held:
            raise Stop("no valid operator signature on checkpoints/%s: the disc holds no checkpoint of the record "
                       "at size %d signed by the log key" % (name, size))
        _, text, sigs = held[size]
        if not ctx.cosigners(size, text, sigs) - {ctx.operator}:
            raise Stop("no valid signature from anyone but the operator on checkpoints/%s: the checkpoint at size %d "
                       "has no cosignature by another run signer" % (name, size))
        last = cp
    if last["at_seq"] != len(events) - 1:
        raise Stop("the last checkpoint statement does not cover the last event")
    if last["n"] != _int(cl["last_checkpoint"], "close.json last_checkpoint"):
        raise Stop("close.json names a different last checkpoint")


def c7_result_sheet(ctx):
    op, sealed, sheet, res = ctx.doc(OPEN), ctx.doc(SEALED), ctx.doc(SHEET), ctx.doc(RESULTS)
    plan = sealed["plan"]
    events = ctx.events()
    if not isinstance(res["passing"], dict) or not isinstance(sheet["results"], dict):
        raise Stop("passing or results is not an object")
    candidates = sorted(res["passing"])
    taken_in = sorted(_str(w["candidate"], "intake[%d].candidate" % i) for i, w in enumerate(intake_entries(op)))
    if candidates != taken_in:
        raise Stop("the candidates in passing (%s) are not the candidates taken in at intake (%s)" % (
            ", ".join(map(str, candidates)), ", ".join(map(str, taken_in))))
    if sorted(sheet["results"]) != candidates:
        raise Stop("the result sheet's results do not name exactly the candidates in passing")
    count = _int(plan["hidden_tests"]["count"], "hidden_tests.count", 1, MAX_COUNT)
    # the bounds of the bootstrap (section 14.2), read before any other work of this check
    iv = plan["scoring"]["interval"]
    if not isinstance(iv["seed"], str):
        raise Stop("scoring.interval.seed is not a string")
    seed_len = len(iv["seed"].encode("utf-8", "surrogatepass"))
    if seed_len > MAX_SEED:                     # a bound (section 14.2): refused before the bootstrap runs
        raise Stop("scoring.interval.seed is %d bytes, more than the %d the format allows" % (seed_len, MAX_SEED))
    resamples = _int(iv["resamples"], "scoring.interval.resamples", 1, MAX_RESAMPLES)
    level = _int(iv["level_permille"], "scoring.interval.level_permille", 0, 1000)
    if resamples * count > MAX_WORK:
        raise Stop("scoring.interval.resamples times hidden_tests.count is %d, more than the %d the format allows"
                   % (resamples * count, MAX_WORK))
    penalties = {c: 0 for c in candidates}
    table = plan["penalties"]["points"]
    if not isinstance(table, dict):
        raise Stop("penalties.points is not an object")
    for sev, pts in table.items():
        _int(pts, "the penalty points for severity %r" % sev)
    for ev in events:
        if ev["type"] == PENALTY:
            # typed values (SRUN-6, SRUN-10): a penalty event's candidate and severity are strings, never 1 or [..]
            cand = _str(ev.get("candidate"), "a penalty event's candidate")
            if cand not in penalties:
                raise Stop("a penalty event names %r, which is not a candidate in passing" % cand)
            sev = _str(ev["data"]["severity"], "a penalty event's severity")
            if sev not in table:
                raise Stop("a penalty event has severity %r, which the plan gives no points" % sev)
            penalties[cand] += table[sev]
    points = {}
    for c in candidates:
        bits = res["passing"][c]
        if not isinstance(bits, str) or len(bits) != count or set(bits) - {"0", "1"}:
            raise Stop("%s: the test results are not %d characters, each 0 or 1" % (c, count))
        points[c] = bits.count("1") - penalties[c]
        got = sheet["results"][c]
        for k in ("tests_passed", "penalty_points", "points"):
            _int(got[k], "%s's %s" % (c, k))
        if (got["tests_passed"] != bits.count("1") or got["penalty_points"] != penalties[c]
                or got["points"] != points[c]):
            raise Stop(c + ": the result sheet's points do not follow from the results and the penalties")
    a, b = sheet["margin"]["leader"], sheet["margin"]["trailer"]
    if a not in points or b not in points or a == b:
        raise Stop("the leader and the trailer are not two different candidates in passing")
    # the leader and the trailer are the first two candidates in order of points, most first, and of their ids'
    # UTF-8 bytes among equal points, lowest first (SRUN-10): the margin is between the two best, never between a
    # pair the sheet picked, and a tie at the top or for second still names one pair, so the sheet is a function of
    # the documents
    order = sorted(points, key=lambda c: (-points[c], c.encode("utf-8", "surrogatepass")))
    if a != order[0]:
        raise Stop("the result sheet names the wrong leader: %s has %d points, and the leader is %s (%d points; "
                   "among equal points, the id whose UTF-8 bytes sort first)" % (a, points[a], order[0],
                                                                                 points[order[0]]))
    if b != order[1]:
        raise Stop("the result sheet names the wrong trailer: %s has %d points, and the trailer is %s (%d points; "
                   "among equal points, the id whose UTF-8 bytes sort first)" % (b, points[b], order[1],
                                                                                 points[order[1]]))
    _int(sheet["margin"]["points"], "margin.points")
    if not isinstance(sheet["margin"]["interval"], list) or len(sheet["margin"]["interval"]) != 2:
        raise Stop("margin.interval is not two integers")
    for x in sheet["margin"]["interval"]:
        _int(x, "margin.interval")
    raw = bootstrap_interval(res["passing"][a], res["passing"][b], iv["seed"], resamples, level)
    shift = penalties[b] - penalties[a]
    interval = [raw[0] + shift, raw[1] + shift]
    if sheet["margin"]["points"] != points[a] - points[b] or sheet["margin"]["interval"] != interval:
        raise Stop("the margin or its interval does not recompute")
    # the decision reads the interval just computed: the bootstrap plus the penalty shift (margin.interval)
    # equal points at the top are a tie, whatever the interval (SRUN-10)
    want = ({"type": "points", "winner": a} if interval[0] > 0 and points[a] > points[b]
            else {"type": "tie", "winner": None})
    # compared field by field, as the table gives them (SRUN-10, section 18.2.1): `type`, and `winner`, the leader
    # for points and null for a tie; any other member of decision is a field no check reads, kept and not checked
    dec = sheet["decision"]
    if not isinstance(dec, dict):
        raise Stop("the result sheet's decision is not an object")
    if "type" not in dec or not isinstance(dec["type"], str) or dec["type"] != want["type"]:
        raise Stop("the decision's type is not %r, which the plan's decision rule gives" % want["type"])
    if "winner" not in dec or (want["winner"] is None and dec["winner"] is not None) or (
            want["winner"] is not None and (not isinstance(dec["winner"], str) or dec["winner"] != want["winner"])):
        raise Stop("the decision's winner is not %s, which the plan's decision rule gives" % (
            "null" if want["winner"] is None else repr(want["winner"])))
    _envelope_signed(ctx, SHEET, others=False)


RUN = (("C1", "SRUN-4", c1_envelopes), ("C2", "SRUN-5", c2_plan), ("C3", "SRUN-6", c3_intake),
       ("C4", "SRUN-7", c4_assignment), ("C5", "SRUN-8", c5_chain), ("C6", "SRUN-9", c6_checkpoints),
       ("C7", "SRUN-10", c7_result_sheet))


# ---------------------------------------------------------------- the manifest's sealed_run block

def check_block(m, rep, log_pub):
    """SRUN-1. Returns {"id", "operator", "signers": {role: public key bytes}}, or None if the block cannot be used
    at all (its failures are reported either way)."""
    b = m.get(BLOCK)

    def bad(msg):
        rep.fail(CLASS["C1"], "SRUN-1", msg)

    if not isinstance(b, dict):
        bad("the manifest of a sealed-run disc has no sealed_run block")
        return None
    for k in b:
        if k not in ("id", "operator", "signers", "source"):
            bad("the sealed_run block holds a field the format does not define: %r" % k)
    if not isinstance(b.get("id"), str) or not b.get("id"):
        bad("sealed_run.id is not a non-empty string")
    if "source" in b and not isinstance(b["source"], dict):       # present means an object: null is not absent
        bad("sealed_run.source is present but is not an object (it is %s)" % ("null" if b["source"] is None
                                                                              else type(b["source"]).__name__))
    signers = {}
    raw = b.get("signers")
    if not isinstance(raw, dict) or not raw:
        bad("sealed_run.signers is not a non-empty object")
        return None
    if len(raw) > MAX_SIGNERS:                 # a bound (section 14.2): no key of them is read
        bad("sealed_run.signers names %d signers, more than the %d the format allows" % (len(raw), MAX_SIGNERS))
        return None
    for role, k in raw.items():
        try:
            pub = note.b64decode(k, canonical=True) if isinstance(k, str) else b""
        except note.NoteError:
            pub = b""
        if not ROLE.fullmatch(role) or not ed25519.valid_public(pub):
            bad("sealed_run.signers holds %r, which is not a role name and an Ed25519 public key" % role)
            continue
        signers[role] = pub
    seen = {}
    for role, pub in sorted(signers.items()):
        if pub in seen:
            bad("sealed_run.signers gives %s and %s the same key: each run signer has its own key" % (seen[pub], role))
        seen.setdefault(pub, role)
    operator = b.get("operator")
    if not isinstance(operator, str) or operator not in signers:
        bad("sealed_run.operator does not name one of sealed_run.signers")
        return None
    if log_pub is not None and signers[operator] != log_pub:
        bad("the operator's key in sealed_run.signers is not the disc's log key")
    return {"id": b.get("id"), "operator": operator, "signers": signers}


# ---------------------------------------------------------------- checks across the documents

def check_statements(ctx):
    """SRUN-3, for every member sealed-run/<file>.note: a statement on the member sealed-run/<file>, which the disc
    holds; no two lines by one key; every line by a run signer holds. Each failure goes to the check that reads the
    document (SRUN-11)."""
    for npath in sorted(p for p in ctx.members if p.startswith(FOLDER) and p.endswith(".note")):
        path = npath[:-5]
        cid = statement_check(path)
        if path not in ctx.members:           # SRUN-11: a statement on a member the disc does not hold is C1's
            ctx.fail("C1", "SRUN-3", "%s is a statement on %s, which the disc does not hold" % (npath, path))
            continue
        try:
            text, sigs = note.parse_note(ctx.members[npath])
        except note.NoteError as e:
            ctx.fail(cid, "SRUN-3", "%s is not a signed note: %s" % (npath, e))
            continue
        if text != statement_text(ctx.disc, path, ctx.members[path]):
            ctx.fail(cid, "SRUN-3", "%s is not the statement on these bytes of %s" % (npath, path))
            continue
        if len({(x.name, x.kid) for x in sigs}) != len(sigs):
            ctx.fail(cid, "SRUN-3", "%s holds two signature lines by one key" % npath)
        for role, pub in sorted(ctx.signers.items()):
            v = note.Verifier(signer_name(ctx.disc, role), pub)
            for x in sigs:
                if x.name == v.name and x.kid == v.note_key_id and not v.check(text, x.sig):
                    ctx.fail(cid, "SRUN-3", "the signature by %s on %s does not check out" % (role, npath))


def check_cosignature_lines(ctx):
    """SRUN-9: on every checkpoint of the record the disc holds, a cosignature line under a run signer's key name
    and cosignature key ID must hold, as SRUN-3 asks of statement lines."""
    info = ctx.rep.logs.get("record")
    if info is None:
        return
    for size, (_, text, sigs) in sorted(info.checkpoints.items()):
        for role, pub in sorted(ctx.signers.items()):
            v = note.Verifier(signer_name(ctx.disc, role), pub, note.ALG_COSIGNATURE_V1)
            for x in sigs:
                if x.name == v.name and x.kid == v.cosig_key_id and note.check_cosignature(text, x, v) is None:
                    ctx.fail("C6", "SRUN-9", "the cosignature by run signer %s on the record's checkpoint at size "
                             "%d does not check out" % (role, size))


def check_no_growth(ctx, m):
    """SRUN-12: a sealed run does not grow or reflect: its growth log is empty, every reflection budget limit is 0,
    and the slot's max_gap_s is 0 (no ceiling)."""
    info = ctx.rep.logs.get("growth")
    if info is not None and info.count:
        ctx.fail("C1", "SRUN-12", "the growth log of a sealed-run disc has %s: a sealed run does not grow"
                 % fmt.plural(info.count, "row"))
    parts = m.get("parts") if isinstance(m.get("parts"), dict) else {}
    refl = parts.get("reflection") if isinstance(parts.get("reflection"), dict) else {}
    budget = refl.get("budget")
    if isinstance(budget, dict):
        for k, v in sorted(budget.items()):
            if v != 0 or isinstance(v, bool):
                ctx.fail("C1", "SRUN-12", "the reflection budget of a sealed-run disc gives %s the limit %r, not 0: "
                         "a sealed run does not reflect" % (k, v))
    if "max_gap_s" in refl and (refl["max_gap_s"] != 0 or isinstance(refl["max_gap_s"], bool)):
        ctx.fail("C1", "SRUN-12", "the reflection slot of a sealed-run disc gives max_gap_s %r, not 0: a sealed run "
                 "does not reflect, so its slot gives no ceiling" % (refl["max_gap_s"],))


def key_lines(ctx, custody, entries=None):
    """VER-5 and KEY-2 for the run signers: the operator's key is the log key, and carries the custody the roles
    statement declares for the log key (custody: that word, or None). entries: {Ed25519 public key: ([role words],
    custody word or None)} for the owner and approver keys of the roles in force; a run signer whose key is one of
    them carries that entry's custody (SRUN-1 allows an owner's or approver's key to be a run signer's). No custody
    word names any other run signer."""
    entries = entries or {}
    for role in sorted(ctx.signers):
        if role == ctx.operator:
            c = ("custody, as the roles statement declares it for the log key (not checked): %s" % custody
                 if custody else "custody: not declared")
            ctx.rep.keys.append("statements and cosignatures by %s (the operator): the key sealed_run.signers "
                                "names, which is the log key (from the disc, not pinned); %s" % (role, c))
        elif ctx.signers[role] in entries:
            words, c = entries[ctx.signers[role]]
            ctx.rep.keys.append("statements and cosignatures by %s: the key sealed_run.signers names, which is also "
                                "the %s key of the roles in force (from the disc, not pinned); %s" % (
                                    role, " and ".join(words),
                                    "custody, as the roles statement declares it for that key (not checked): %s" % c
                                    if c else "custody: not declared"))
        else:
            ctx.rep.keys.append("statements and cosignatures by %s: the key sealed_run.signers names (from the "
                                "disc, not pinned); custody: not declared" % role)


# ---------------------------------------------------------------- entry point

def check(disc, rep, m, disc_id, log_pub, custody=None, entries=None):
    block = check_block(m, rep, log_pub)
    ctx = Ctx(disc, rep, disc_id, block, log_pub)
    if block:
        key_lines(ctx, custody, entries)
    check_no_growth(ctx, m)
    check_statements(ctx)
    check_cosignature_lines(ctx)
    for cid, must, fn in RUN:
        try:
            fn(ctx)
        except Stop as e:
            ctx.fail(cid, must, str(e))
        except (KeyError, TypeError, ValueError, IndexError, AttributeError, ZeroDivisionError) as e:
            ctx.fail(cid, must, "could not be run: %s %s" % (type(e).__name__, e))
    rep.cannot.append("that the beacon's signature is genuine: only that its randomness is the hash of its signature")
    rep.cannot.append("the sealed traces: each checkpoint statement's private_root is kept, not checked")
    rep.cannot.append("which tests passed: the passing strings of sealed-run/results/tests.json are the operator's "
                      "word; the result sheet is recomputed from them, and no check compares them with the record, "
                      "the tasks or any test")
    rep.cannot.append("that the run's record was written honestly while the run went on: that rests on who signed "
                      "its checkpoints as they happened")
