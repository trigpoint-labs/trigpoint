# SPDX-License-Identifier: Apache-2.0
"""Names, patterns and small helpers shared by the writer and the checker (SPEC.md sections 1.2, 5, 7, 11)."""
import base64
import calendar
import datetime
import hashlib
import re

from . import jcs, note

FORMAT = "trigpoint-disc/0"
PROFILE_AGENT = "agent"
PROFILE_SEALED_RUN = "sealed-run"
PROFILE_ARCHIVE = "archive"
PROFILES = (PROFILE_AGENT, PROFILE_SEALED_RUN, PROFILE_ARCHIVE)     # the profiles version 0 defines (MAN-2)
STANDARD_LOGS = ("record", "lock", "growth")
GENESIS = "sha256:" + "0" * 64
MAX_ROW = 1 << 20
# Bounds (SPEC.md section 14.2): a checker refuses a disc beyond them before it does the work they limit.
MAX_MEMBERS = 100000             # members of a disc, and entries of its manifest's members list (MEM-7)
MAX_WITNESSES = 256              # parts.witness.witnesses (PWIT-2)
MAX_MANIFEST = 32 << 20          # bytes of manifest.json (MAN-1)
MAX_CAPS = 1 << 20               # bytes of lock/caps.json (LOCK-1)
MAX_LEDGER = 10000000            # papers held after each change, summed over the ledger's changes (LOCK-2)
ALWAYS_LEFT_OUT = ("do-not-name-lists", "private-keys", "secrets")

# Rollover and archive discs (SPEC.md section 9.5, rc4). Each choice the owner has not yet made (design section 6) is
# one constant here, named in BUILD_NOTES.md, so that it is easy to change.
OFFLOADED = "offloaded"          # the record log's row type that names an archive (OFF-4)
NEVER_OFFLOADED = STANDARD_LOGS  # OFF-1: the logs that never move (owner's question 5: the record log never moves)
OFFLOADED_FIELDS = ("period", "archive", "previous", "logs", "walk")       # an offloaded row's data, in its table's order
OFFLOADED_LOG_FIELDS = ("from", "to", "checkpoint", "frontier")            # each of its logs' entries
ARCHIVE_FIELDS = ("of", "period", "logs", "previous")                      # the archive block of an archive's manifest
# OFF-4: one form per period: YYYY-MM for a month's first archive, then -2, -3 and so on (no -0, -1 or leading zero)
PERIOD = re.compile(r"[0-9]{4}-(0[1-9]|1[0-2])(-([2-9]|[1-9][0-9]{1,2}))?")
LESSONS_PAPER = "lessons.md"     # LESS-1: the reserved paper name of the lessons file
LESSONS_MAX = 16384              # LESS-1: its most bytes (owner's question 7: 16 KiB)
VIA = ("reflection", "walk")     # GROW-1's via: REFL-2's reflection, LESS-2's walk (owner's question 6)
OFFLOAD_BYTES = 4 << 30          # fullness by bytes beside members (owner's question 8): 4 GiB of offloadable logs
PUBLIC_LEFT_OUT = ("growth-content", "papers-content")

DISC_ID = re.compile(r"[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?")
LOG_NAME = re.compile(r"[a-z][a-z0-9-]{0,31}")
PAPER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
PROPOSAL_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
ROW_TYPE = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
LIMIT_NAME = re.compile(r"[a-z][a-z0-9_]{0,63}")
DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
# Every number and time is read with ASCII digits only ([0-9], never \d, which in Python also matches the decimal
# digits of other scripts, so that full-width digits would pass and compare out of order as text). SPEC.md 1.2.
TIME = re.compile(r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})\.([0-9]{3})Z")
PATH = re.compile(r"[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*")
# SPEC.md section 9.3: the reflection slot, its fields in the order of the section's table (PART-1's order), and the
# three threshold names the format defines (any other name's count is defined outside the format, REFL-3)
REFLECTION_FIELDS = ("trigger", "min_gap_s", "max_gap_s", "budget", "lands_in")
TRIGGER_NAMES = ("rows", "runs", "notable")
MAX_MTIME = 8 ** 11 - 1        # the largest ustar mtime in 11 octal digits (SPEC.md MAN-3, EXP-2)
CUSTODY = ("hsm", "kms", "platform_held", "self_held", "session_delegated", "threshold")   # SPEC.md KEY-2
SECRET_MARKERS = (b"PRIVATE KEY-----", b"PRIVATE+KEY+", b"OPENSSH PRIVATE KEY")
# SPEC.md MEM-5's do-not-name mark: do, not and name, each joined to the next by _ or - in any mix, in any case. It is
# looked for in paper names and proposal ids only (papers/ and growth/ member paths, the manifest's names, change
# targets and growth rows' ids), never in other names: a log may be named do-not-name.
DO_NOT_NAME = re.compile(r"do[_-]not[_-]name", re.I)

def frontier_field(hashes):
    """An offloaded row's frontier (OFF-3), as written: the canonical base64 of each hash."""
    return [base64.b64encode(bytes(h)).decode("ascii") for h in hashes]


# SPEC section 15: witnesses
REFUSAL_FORMAT = "trigpoint-witness-refusal/0"
REFUSAL_HEADER = b"trigpoint-witness/0 refusal\n"
REFUSAL_REASONS = ("fork", "inconsistent")
REFUSAL_STATUS = (400, 409, 422)
# the statuses each reason takes (SPEC.md section 15.4, VER-6): the pairing is part of a record's form
REFUSAL_PAIRS = {"fork": (400, 409, 422), "inconsistent": (422,)}
MAX_PROOF_LINES = 63


def digest(b):
    return "sha256:" + hashlib.sha256(b).hexdigest()


def is_digest(s):
    return isinstance(s, str) and DIGEST.fullmatch(s) is not None


def is_lessons(name):
    """LESS-1 binds the paper named exactly lessons.md."""
    return name == LESSONS_PAPER


def lessons_problem(data):
    """Why LESS-1 refuses the bytes of a lessons.md paper, as a clause, or None: longer than LESSONS_MAX bytes, or
    not UTF-8 text."""
    if len(data) > LESSONS_MAX:
        return "is %d bytes, more than the %d a lessons file may hold" % (len(data), LESSONS_MAX)
    try:
        bytes(data).decode("utf-8")
    except UnicodeDecodeError:
        return "is not UTF-8 text"
    return None


def fullness(members, offloadable_bytes):
    """How full a disc is, as the larger of its members over MEM-7's bound and its offloadable logs' bytes (every
    log but record, lock and growth) over OFFLOAD_BYTES (owner's question 8), as a fraction. A daemon's thresholds
    (80%, 90%) read it; the format reads none of it."""
    return max(members / MAX_MEMBERS, offloadable_bytes / OFFLOAD_BYTES)


def time_seconds(t):
    """Whole seconds since the epoch of a disc time, or None if t is not one."""
    if not isinstance(t, str):
        return None
    m = TIME.fullmatch(t)
    if not m:
        return None
    y, mo, d, h, mi, s, _ = (int(x) for x in m.groups())
    if y < 1970:                                     # SPEC.md 1.2: years 1970 to 9999
        return None
    try:
        dt = datetime.datetime(y, mo, d, h, mi, s)
    except ValueError:
        return None
    return calendar.timegm(dt.timetuple())


def is_time(t):
    return time_seconds(t) is not None


def reflection_due(slot, counts, now_s, last_start_s=None, oldest_new_s=None):
    """SPEC.md section 9.3, REFL-3: whether a reflection pass is due at now_s under the slot (a slot REFL-1 accepts),
    and why, as (due, reason).

    counts: {threshold name: its count over what is new since the last pass}, as the runner counted them (`rows`,
    `runs` and `notable` as section 9.3 defines them); a name the slot's trigger holds and counts lacks is never
    reached (REFL-3). last_start_s: when the last pass began, or None before the first. oldest_new_s: the `time` of
    the oldest new row, or None when nothing is new. Times are whole seconds of the runner's clock."""
    if oldest_new_s is None:
        return False, "nothing is new since the last pass"
    if last_start_s is not None and now_s - last_start_s < slot["min_gap_s"]:
        return False, "the last pass began %d s ago, less than min_gap_s (%d s)" % (now_s - last_start_s,
                                                                                      slot["min_gap_s"])
    reached = sorted(k for k, v in slot["trigger"].items() if k in counts and counts[k] >= v)
    if reached:
        return True, "reached: " + ", ".join("%s %d of %d" % (k, counts[k], slot["trigger"][k]) for k in reached)
    if slot["max_gap_s"]:
        since = now_s - (last_start_s if last_start_s is not None else oldest_new_s)
        if since >= slot["max_gap_s"]:
            return True, "something is new and %d s have passed, max_gap_s (%d s) or more" % (
                since, slot["max_gap_s"])
    return False, "no threshold reached, and no ceiling passed"


def format_time(epoch_ms):
    s, ms = divmod(int(epoch_ms), 1000)
    return datetime.datetime.fromtimestamp(s, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S") + ".%03dZ" % ms


def now():
    import time
    return format_time(int(time.time() * 1000))


def origin(disc, log):
    return "trigpoint/%s/%s" % (disc, log)


def owner_key_name(disc):
    """The name keygen gives an owner's Ed25519 key, in its signer and verifier key files: a pin in verifier-key form
    names its disc by it (VER-2). An owner key signs no note: it approves decisions (section 11)."""
    return "trigpoint/%s/owner" % disc


def manifest_key_name(disc):
    """The key name of the log key's line in manifest.sig (MSIG-2). Its text is never a checkpoint's (CKPT-1: its
    third line is a digest, not base64), so a log named `manifest` and the manifest share a key name and key ID
    without either note being taken for the other."""
    return "trigpoint/%s/manifest" % disc


def log_path(log):
    return "logs/%s.jsonl" % log


def checkpoint_path(log, size):
    return "witness/%s/%d.note" % (log, size)


def allowed_member(path):
    """MEM-2: what kind of member a path is in the agent profile, or None."""
    parts = path.split("/")
    if len(parts) == 2 and parts[0] == "papers" and PAPER_NAME.fullmatch(parts[1]):
        return "paper"
    if len(parts) == 2 and parts[0] == "growth" and PROPOSAL_ID.fullmatch(parts[1]):
        return "growth"
    if len(parts) == 2 and parts[0] == "logs" and parts[1].endswith(".jsonl") and LOG_NAME.fullmatch(parts[1][:-6]):
        return "log"
    if (len(parts) == 3 and parts[0] == "witness" and LOG_NAME.fullmatch(parts[1]) and parts[2].endswith(".note")
            and re.fullmatch(r"0|[1-9][0-9]{0,19}", parts[2][:-5])):
        return "checkpoint"
    if path == "lock/caps.json":
        return "caps"
    return None


def path_clash(paths):
    """The first pair (a, b) of paths in which a is a proper prefix of b at a "/" (a file and a folder at one path,
    which no place can hold: SPEC.md MEM-1), or None. Linear in the number of paths, after a sort."""
    have = set(paths)
    for p in sorted(have):
        parts = p.split("/")
        for i in range(1, len(parts)):
            q = "/".join(parts[:i])
            if q in have:
                return q, p
    return None


def env_component(path):
    """MEM-1: whether a path has a component named .env, or beginning .env., in any case (.ENV, .env.local): the
    name of a file that conventionally holds an environment's secrets, which no disc carries, in any profile."""
    return isinstance(path, str) and any(c.lower() == ".env" or c.lower().startswith(".env.")
                                         for c in path.split("/"))


def safe_path(path):
    """MEM-1. A name that is not text (a file name holding bytes that are not UTF-8, which Python reads as lone
    surrogates) is not a path the format allows either, nor is one with a .env component (env_component)."""
    if not isinstance(path, str) or not PATH.fullmatch(path) or len(path) > 100:
        return False
    return all(c not in (".", "..") for c in path.split("/")) and not env_component(path)


def path_why(path):
    """Why MEM-1 refuses a path, as a clause."""
    if isinstance(path, str) and PATH.fullmatch(path) and env_component(path):
        return "has a component named .env or beginning .env. (a file that holds an environment's secrets, which " \
               "no disc carries)"
    return None


def manifest_sig_text(disc, manifest_bytes):
    return ("%s manifest\n%s\n%s\n" % (FORMAT, disc, digest(manifest_bytes))).encode("utf-8")


def plural(n, one, many=None):
    """A count and its noun, in the right number: plural(1, "row") is "1 row", plural(2, "row") "2 rows"."""
    return "%d %s" % (n, one if n == 1 else (many or one + "s"))


def papers_fingerprint(papers):
    return digest(jcs.dumps(dict(papers)))


def manifest_verifier(disc, public):
    return note.Verifier(manifest_key_name(disc), public)


def log_verifier(disc, log, public):
    return note.Verifier(origin(disc, log), public)


def note_field(data):
    """A signed note's bytes as a witness writes them in its state and in a refusal record (SPEC.md sections 15.1
    and 15.4): their canonical base64. Every byte sequence a note parser accepts, U+FEFF in an extension line
    included, goes through it and comes back unchanged, where JSON text could not hold every one (JCS-2)."""
    return base64.b64encode(bytes(data)).decode("ascii")


def read_note_field(s):
    """The bytes of a note written by note_field. Raises ValueError for anything that is not canonical base64."""
    if not isinstance(s, str):
        raise ValueError("a note field is a string")
    try:
        raw = s.encode("ascii")
        out = base64.b64decode(raw, validate=True)
    except (UnicodeEncodeError, ValueError):
        raise ValueError("not standard base64") from None
    if base64.b64encode(out) != raw:
        raise ValueError("base64 that is not in its canonical form")
    return out


def refusal_message(record):
    """SPEC section 15.4: the bytes a refusal record's signature covers."""
    return REFUSAL_HEADER + jcs.dumps({k: v for k, v in record.items() if k != "sig"})


# SPEC.md section 8.3: who authorises each manifest field. A path names a field: `.` between names, `*` for any name
# of an object whose names are free, `[]` for any entry of an array, `**` for anything below (content kept as given).
# Authority: "owner" (set by a row an approver or owner approved, which the checker replays and compares), "log key"
# (the daemon's word: what it assembled, signed by the log key alone), "derived" (the checker computes it from the
# members and logs), "fixed" (a constant of the format). The identifiers are the requirements that bind the field: a
# change to it, the manifest signed again by the log key alone, fails one of them (tests/test_field_map.py).
MANIFEST_MAP = (
    ("format", "fixed", ("MAN-2",)),
    ("disc", "owner", ("ROLE-3",)),
    ("profile", "owner", ("ROLE-3", "ARC-1")),
    ("public", "log key", ("PUB-1",)),
    ("as_of", "derived", ("MAN-3",)),
    ("keys", "derived", ("KEY-1",)),
    ("keys.log", "owner", ("ROLE-7",)),
    ("papers", "owner", ("LOCK-3",)),
    ("papers.*", "owner", ("LOCK-3",)),
    ("growth", "derived", ("MAN-1",)),
    ("growth.log", "fixed", ("MAN-1",)),
    ("growth.proposals", "derived", ("GROW-4",)),
    ("growth.proposals.*", "derived", ("GROW-4",)),
    ("parts", "derived", ("PART-1",)),
    ("parts.witness", "derived", ("PART-1",)),
    ("parts.witness.logs", "derived", ("PWIT-1",)),
    ("parts.witness.logs.*", "derived", ("PWIT-1",)),
    ("parts.witness.logs.*.rows", "derived", ("PWIT-1",)),
    ("parts.witness.logs.*.checkpoints", "derived", ("PWIT-1",)),
    ("parts.witness.logs.*.checkpoints[]", "derived", ("PWIT-1",)),
    ("parts.witness.logs.*.from", "derived", ("PWIT-1",)),
    ("parts.witness.witnesses", "owner", ("LOCK-3",)),
    ("parts.witness.witnesses[]", "owner", ("LOCK-3",)),
    ("parts.lock", "derived", ("PART-1",)),
    ("parts.lock.caps", "owner", ("LOCK-3",)),
    ("parts.lock.ledger", "fixed", ("LOCK-1",)),
    ("parts.reflection", "owner", ("LOCK-3",)),
    ("parts.reflection.trigger", "owner", ("LOCK-3",)),
    ("parts.reflection.trigger.*", "owner", ("LOCK-3",)),
    ("parts.reflection.min_gap_s", "owner", ("LOCK-3",)),
    ("parts.reflection.max_gap_s", "owner", ("LOCK-3",)),
    ("parts.reflection.budget", "owner", ("LOCK-3",)),
    ("parts.reflection.budget.*", "owner", ("LOCK-3",)),
    ("parts.reflection.lands_in", "owner", ("LOCK-3",)),
    ("members", "derived", ("MEM-3",)),
    ("members[]", "derived", ("MEM-3",)),
    ("members[].path", "derived", ("MEM-3",)),
    ("members[].sha256", "derived", ("MEM-4",)),
    ("members[].size", "derived", ("MEM-4",)),
    ("left_out", "derived", ("PUB-1",)),
    ("left_out[]", "derived", ("PUB-1",)),
    ("sealed_run", "owner", ("LOCK-3",)),
    ("sealed_run.id", "owner", ("LOCK-3",)),
    ("sealed_run.operator", "owner", ("LOCK-3",)),
    ("sealed_run.signers", "owner", ("LOCK-3",)),
    ("sealed_run.signers.*", "owner", ("LOCK-3",)),
    ("sealed_run.source", "owner", ("LOCK-3",)),
    ("sealed_run.source.**", "owner", ("LOCK-3",)),
    ("archive", "derived", ("ARC-1",)),
    ("archive.of", "derived", ("ARC-1",)),
    ("archive.period", "log key", ("ARC-1",)),
    ("archive.logs", "derived", ("ARC-1",)),
    ("archive.logs.*", "derived", ("ARC-1",)),
    ("archive.logs.*.from", "derived", ("ARC-1",)),
    ("archive.logs.*.to", "derived", ("ARC-1",)),
    ("archive.previous", "derived", ("ARC-1",)),
)
AUTHORITIES = ("owner", "log key", "derived", "fixed")


def _components(pattern):
    out = []
    for part in pattern.split("."):
        name, _, rest = part.partition("[]")
        out.append(name)
        out.extend(["[]"] * (part.count("[]")))
    return out


def map_entry(path):
    """The MANIFEST_MAP entry for a field path, or None. path is a tuple of components: a name of an object's member
    (which may hold `.`, as a paper name does), or "[]" for an entry of an array."""
    path = tuple(path)
    for pattern, who, ids in MANIFEST_MAP:
        comps = _components(pattern)
        if comps[-1] == "**":
            head = comps[:-1]
            if len(path) > len(head) and all(c == "*" or c == x for c, x in zip(head, path)):
                return pattern, who, ids
            continue
        if len(comps) == len(path) and all(c == x or (c == "*" and x != "[]") for c, x in zip(comps, path)):
            return pattern, who, ids
    return None
