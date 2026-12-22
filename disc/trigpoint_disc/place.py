# SPDX-License-Identifier: Apache-2.0
"""Writing a disc: a place (a directory) that grows row by row, and export and import.

    p = Place.create(path, disc="example", owner=..., log_seed=..., papers={...}, caps={...},
                     reflection={...}, harness={...}, brain={...}, time="2026-11-25T03:00:00.000Z")
    p.append("record", "note", {"n": 1}, time)
    p.change_paper("charter.md", text, approval, time)      # approval: a key file's LocalKey, or a Given one
    p.checkpoint(log_seed)
    p.sign(log_seed)
    export(path, "example.disc")
    import_disc("example.disc", "elsewhere")

Key roles (SPEC.md section 9.4). The log key signs checkpoints and the manifest; it never approves. Every owner
decision (a change to a paper, the caps, the reflection slot, the witnesses named or a roles statement, and every
growth decision) is a row that carries a decision object and an approval by a key the roles in force authorise. An
approval is either made here with a key file on the owner's own machine (roles.LocalKey: Ed25519 or es256), or made
elsewhere and recorded exactly as given (roles.Given): this module never makes an approval with the log key, or
with any key that the roles in force do not authorise for that decision, and never re-signs one.

Every write goes through the same rules the checker applies to what it writes, and refuses, before it writes
anything, what breaks one: so a place this module writes checks clean once its checkpoints and manifest are signed.
They are MEM-5's key marks in every member, the manifest and its signature; for every row, ROW-1 (its type and
data), ROW-2, ROW-5, JCS-2, JCS-3 and MAN-3 (a time an export can carry); the row types the format gives a meaning
(the lock log's `roles` and `change` rows, ROLE-1 to ROLE-6, CHG-1 and LOCK-2; the growth log's `propose`, `accept`
and `decline`, GROW-1 to GROW-5; every decision and approval, APR-1 to APR-15; an agent disc's `seal` rows, SEAL-1
and SEAL-2, written only by seal(); a sealed-run disc's record events, SRUN-8, and its empty growth log, SRUN-12);
LOCK-1 for the caps; MEM-7 for the number of members; and the name rules for papers and proposals. This module
never writes a private key into a place.
"""
import errno
import os
import re
import shutil
import stat
import tempfile

from . import check as checker
from . import approval as A
from . import container, ed25519, fmt, jcs, note, safeio
from . import roles as R

# Signature checks a writer makes again and again (every checkpoint before each checkpoint and sign, ROLE-7) give the
# same answer for the same key, text and signature: each is checked once per process, so a write's cost doesn't grow
# with the number of checkpoints a place holds. Nothing is taken on trust: the cache holds only checks that were made.
_CHECKED, _PUBLIC = {}, {}


def _checked_key(lv, text, sig):
    """The cache's key for one signature check: a digest of what was checked, so the checks that held can be kept
    by the key's holder between runs (checked_held, remember_checked) without keeping the texts."""
    import hashlib
    h = hashlib.sha256()
    for part in (lv.name.encode("utf-8", "surrogatepass"), _b(repr(lv.note_key_id)), _b(repr(getattr(lv, "alg", None))),
                 bytes(lv.public) if hasattr(lv, "public") else b"", _b(text), _b(sig)):
        h.update(len(part).to_bytes(8, "big"))
        h.update(part)
    return h.digest()


def _b(x):
    return x if isinstance(x, (bytes, bytearray)) else str(x).encode("utf-8", "surrogatepass")


def checked_held():
    """The digests of the signature checks that held in this process, for the log key's holder to keep (a daemon's
    own state) and hand back at its next start, so a place of many checkpoints isn't checked whole again."""
    return [k for k, v in _CHECKED.items() if v]


def remember_checked(keys):
    """Take back checks that held (checked_held, from this holder's own state): only digests of exactly what was
    checked, so a digest can only stand for that very text, signature and key. A digest taken here spares the check
    of that line: keep them only in a file of the log key's holder that no one else can write (read_checked checks
    that, and is the way to read one)."""
    for k in keys:
        if isinstance(k, (bytes, bytearray)) and len(k) == 32:
            _CHECKED[bytes(k)] = True


def read_checked(path):
    """Read the checks that held (checked_held's digests, 32 bytes each, as write_checked writes them) from the log
    key's holder's own file and take them back (remember_checked); returns how many. Refused (NotUsable), taking
    none, unless the file is a regular file (not a link) of this user's that no one else can read or write (mode
    0600 or narrower): a digest there spares a signature check. No file: none taken (0)."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0))
    except FileNotFoundError:
        return 0
    except OSError as e:
        raise NotUsable("the file of checks that passed, %s, cannot be opened (%s); none was taken"
                        % (path, e.strerror or e)) from None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise NotUsable("%s, the file of checks that passed, is not a file of yours that only you can read and "
                            "write (mode 0600): none was taken; remove it (they are made again as they are needed)"
                            % path)
        b = f.read()
    keys = [b[i:i + 32] for i in range(0, len(b) - len(b) % 32, 32)]
    remember_checked(keys)
    return len(keys)


def write_checked(path):
    """Write the checks that held in this process (checked_held) to the log key's holder's own file, 0600, whole (a
    new file renamed over it)."""
    import secrets
    tmp = "%s.%s.tmp" % (path, secrets.token_hex(4))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(b"".join(checked_held()))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _checked(lv, text, sig):
    k = _checked_key(lv, text, sig)
    hit = _CHECKED.get(k)
    if hit is None:
        hit = bool(lv.check(text, sig))
        if len(_CHECKED) > 200000:
            _CHECKED.clear()
        _CHECKED[k] = hit
    return hit


_VERIFIERS = {}


def _verifier(origin, pub):
    v = _VERIFIERS.get((origin, pub))
    if v is None:
        if len(_VERIFIERS) > 10000:
            _VERIFIERS.clear()
        v = _VERIFIERS[(origin, pub)] = note.Verifier(origin, pub)
    return v


def _log_public(seed):
    import hashlib
    k = hashlib.sha256(bytes(seed)).digest()
    pub = _PUBLIC.get(k)
    if pub is None:
        pub = _PUBLIC[k] = ed25519.public_key(seed)
    return pub


# What this writer has checked, by the digest of the bytes it checked, never by what a file is said to hold now (a
# file's stat says nothing sure about its bytes: a store through a shared mapping changes them and no time). Every
# command reads each file it judges, and judges and lists the bytes of that one reading; a record only spares it a
# check it made before on bytes with the same digest (fix list ROLLOVER_STREAMING H1 to H3):
# - _CHECKED (above): a signature line that held, by the digest of the key, the text and the signature;
# - _TEXT_OK: a checkpoint member's bytes (by digest) found to be the checkpoint of (origin, size, root);
# - _LOGS: per log, what one pass over its first `size` bytes gave (its rows read as the writer reads them, its tree's
#   frontier, its roots at the sizes asked for), with those bytes' digest: a later pass reads and hashes the whole
#   file again, and takes the record only when the file's first `size` bytes have that digest, reading the rows
#   after them. Only a writer of this library reads these, never the checker.
_TEXT_OK = {}
_LOGS = {}
_WATCH = {}                         # real path of a log a drop is rewriting -> the rows this library appended to it since
_RECORDS_MAX = 400000
CHUNK = 1 << 20


def _text_ok_key(digest, origin, n, root):
    """_TEXT_OK's key: bytes with this digest were found to be the checkpoint of (origin, n, root)."""
    import hashlib
    return hashlib.sha256(digest + origin.encode("utf-8", "surrogatepass") + b"\0" + str(n).encode() + root).digest()


def _remember_text(k):
    if len(_TEXT_OK) > _RECORDS_MAX:
        _TEXT_OK.clear()
    _TEXT_OK[k] = True


class _LogState:
    """What one pass over a log's file gave: the running sha256 (to carry it on over an append), the digest and
    size of the bytes read, their newline count, first and last lines, the first row the writer cannot read (a
    Damaged's arguments) or None, the base it was read from (k and the frontier's hashes, or None), the tree's
    frontier over every row ([(height, hash)], with the row count n), the roots computed at sizes asked for, the
    digests of the prefixes asked for ({size: digest}), whether a private key's mark is in the bytes, and the bytes
    after the last newline."""
    __slots__ = ("digest", "h", "size", "nl", "first", "last", "damaged", "base", "n", "frontier", "roots",
                 "prefixes", "marked", "partial", "base_err")


def _fr_add(fr, leaf):
    """One leaf hash onto a frontier ([(height, hash)], heights strictly decreasing)."""
    height, node = 0, leaf
    while fr and fr[-1][0] == height:
        node = node_hash(fr.pop()[1], node)
        height += 1
    fr.append((height, node))


def _fr_root(fr):
    if not fr:
        from .merkle import EMPTY_ROOT
        return EMPTY_ROOT
    acc = fr[-1][1]
    for _, x in reversed(fr[:-1]):
        acc = node_hash(x, acc)
    return acc


def _fr_from_base(base):
    from .merkle import frontier_heights
    if not base:
        return [], 0
    k, hashes = base[0], base[1]
    return list(zip(frontier_heights(k), hashes)), k


def leaf_hash(data):
    import hashlib
    return hashlib.sha256(b"\x00" + data).digest()


def _sha(data):
    import hashlib
    return hashlib.sha256(data).digest()


def node_hash(left, right):
    import hashlib
    return hashlib.sha256(b"\x01" + left + right).digest()


class _LogTree:
    """A log's tree as the writer holds it (L-1): its size and frontier, nothing per row. len(t), t.base, t.root()
    and t.frontier() at its size are at hand; a root or a frontier at an earlier size is computed by reading the log
    once more, as a stream (Place._roots, Place._frontier_at)."""

    def __init__(self, place, log, state):
        self._place, self._log = place, log
        self.n, self.base = state.n, (state.base[0] if state.base else 0)
        self._fr = list(state.frontier)

    def __len__(self):
        return self.n

    def root(self, n=None):
        from .merkle import ProofError
        n = self.n if n is None else n
        if not 0 <= n <= self.n:
            raise ProofError("size %d is beyond the tree (%d leaves)" % (n, self.n))
        if n and n < self.base:
            raise ProofError("size %d is before the tree's base (%d)" % (n, self.base))
        if n == self.n:
            return _fr_root(self._fr)
        return self._place._roots(self._log, [n])[n]

    def frontier(self, n=None):
        from .merkle import ProofError
        n = self.n if n is None else n
        if not 0 <= n <= self.n:
            raise ProofError("size %d is beyond the tree (%d leaves)" % (n, self.n))
        if n == self.n:
            return [x for _, x in self._fr]
        return self._place._frontier_at(self._log, n)
from .safeio import DiscError, Unsafe, TMP_PREFIX      # noqa: F401 -- DiscError and TMP_PREFIX are this module's too


class NotUsable(DiscError):
    """Not a refusal by a rule of the format: an argument or a place the command cannot use (a folder that is not
    empty where a new disc goes, a log that is not there, say). trigpoint-disc exits 2 for it, as for a usage
    error; nothing was written."""


class Damaged(NotUsable):
    """A log of the place that a writing command cannot read: a row that is not JSON the format reads, not an object,
    or without what the command reads in it (its type, time and data; a change's target and digests; a proposal's
    id). The command could not run (exit 2) and wrote nothing; trigpoint-verify says which rule the row breaks."""

    def __init__(self, log, row, why):
        self.log, self.row, self.why = log, row, why
        super().__init__("could not run: the place's %s is damaged at row %d (%s), so no command writes in it; "
                         "trigpoint-verify says which rule it breaks; nothing was written"
                         % (fmt.log_path(log), row, why))


class Refused(DiscError):
    """Export or import refused: .report holds every reason."""

    def __init__(self, report, what):
        self.report = report
        why = [str(f) for f in report.failures] + ["diverged: " + d for d in report.diverged]
        super().__init__("%s refused: %s" % (what, "; ".join(why[:5])))


# Every file of a place is read and written through safeio.Root (see that module): one name at a time from the
# place's own folder, never through a link, never opening a FIFO, socket or device. A file being written goes first
# to a name no member path can have (safeio.TMP_PREFIX, "~" being outside MEM-1's characters) in its own folder,
# then takes its own name, so a file left by a write that stopped part way is never taken for a member.


def no_key_marks(what, data):
    """MEM-5: a checker refuses any member, manifest.json and manifest.sig that holds the mark of a private key, so
    the writer refuses to write one, before anything is written (DiscError, naming the rule)."""
    for mark in fmt.SECRET_MARKERS:
        if mark in data:
            raise DiscError("%s would hold %r, the mark of a private key, which a checker refuses in any member "
                            "(SPEC.md MEM-5): nothing was written" % (what, mark.decode()))


def reflection_refusal(reflection, profile=fmt.PROFILE_AGENT):
    """Why the checker would refuse this reflection slot (PART-1, REFL-1, and SRUN-12 for a sealed run), as the
    checker says it, or None: the writer runs the checker's own checks on it before it writes a manifest."""
    rep = checker.Report()
    _, _, pr = checker._check_parts({"reflection": reflection}, rep)
    checker._check_reflection(pr, rep)
    why = [f for f in rep.failures if f.must != "PART-1" or "reflection" in f.msg]
    why.sort(key=lambda f: checker.OLD_SLOT not in f.msg)       # the old cron form: its reason first (REFL-1)
    if not why and profile == fmt.PROFILE_SEALED_RUN and (any(v != 0 for v in reflection["budget"].values())
                                                          or reflection["max_gap_s"] != 0):
        return ("a sealed run does not reflect: every limit of its reflection budget is 0, and its max_gap_s is 0 "
                "(SPEC.md SRUN-12)")
    return "; ".join("%s (SPEC.md %s)" % (f.msg, f.must) for f in why) or None


def value_refusal(target, value, profile=fmt.PROFILE_AGENT):
    """Why the checker would refuse this value in a change row of target `target` (CHG-1: the rules of the manifest
    field it sets, check.check_value), as the checker says it, or None: the writer runs the checker's own check on
    every value before it records one, so no value it writes fails, now or after a later change replaces it."""
    rep = checker.Report()
    checker.check_value(rep, "the new %s" % target, target, value, profile)
    return "; ".join("%s (SPEC.md %s)" % (f.msg, f.must) for f in rep.failures) or None


def _source(approval):
    """An approval source: a LocalKey, a Given or a Propose as they are; a 32-byte Ed25519 seed as the LocalKey it
    makes (the tests' and examples' owner keys)."""
    if isinstance(approval, (bytes, bytearray)) and len(approval) == 32:
        return R.LocalKey("ed25519", bytes(approval))
    if isinstance(approval, (R.LocalKey, R.Given, R.Propose)):
        return approval
    raise DiscError("an owner decision needs an approval: a key file on the owner's own machine, or an approval "
                    "made elsewhere (SPEC.md APR-15): nothing was written")


class Proposed(Exception):
    """Not an error: the decision a Propose source asked for, built and not written (.decision)."""

    def __init__(self, decision, signers=(), log_keys=(), statement=None, pq_key=None, pq_new_key=None):
        super().__init__("a proposed decision")
        self.decision = decision
        # the pq key that must sign H beside the classical approval (section 3.3.1, PQ-4), as <kind>:sha256:<hex>, or
        # None when the roles at its place require none
        self.pq_key = pq_key
        self.pq_new_key = pq_new_key      # a roles statement's new pq key, which signs H too (approval_pq_new, PQ-7)
        # the row's statement (its data without decision and approval): what a decision's after_sha256 or diff_sha256
        # is the digest of, so whoever approves it elsewhere can see exactly what it says (APR-16)
        self.statement = statement
        self.signers = sorted("%s:%s" % k for k in signers)   # the keys the roles at its place authorise for it
        self.log_keys = sorted(R.label("ed25519", f) for f in log_keys)   # the log key there (and a new one), as
        #                                                        <kind>:sha256:<hex>, the form every command prints


ARCHIVE_PLACE = ("%s holds an archive disc (its manifest's profile is archive): an archive is read-only, so no command "
                 "writes rows, changes or signatures in it (SPEC.md ARC-2); it is checked as it is, alone or with "
                 "trigpoint-verify LIVE --archive; nothing was written")
PUBLIC_PLACE = ("%s holds a disc imported from a public export (its manifest says public: true): it holds no papers "
                "or proposal texts, so it cannot be written; write in the full place and sign it there, then export "
                "it again (SPEC.md PUB-2, MAN-4): nothing was written")


def place_problem(path, one_line=str):
    """Why path is no place a command can read or write (a folder holding a disc), as one sentence, or None. A
    path that names no folder, or a folder that holds no disc, is an argument a command cannot use (exit 2). A
    folder whose logs/lock.jsonl or manifest.json is there in any form holds a disc: one that is a link, a FIFO or
    anything but a regular file is then refused by the command, naming MEM-6 (exit 1), and never opened."""
    if not os.path.isdir(path):
        return "there is no place (a folder holding a disc) at %s: check the path; nothing was written" % one_line(path)
    if not (os.path.lexists(os.path.join(path, fmt.log_path("lock"))) or
            os.path.lexists(os.path.join(path, "manifest.json"))):
        return ("%s holds no disc (no logs/lock.jsonl and no manifest.json): check the path, or make a disc there with "
                "trigpoint-disc init or import; nothing was written" % one_line(path))
    return None


def _is_place(d):
    """Whether folder d holds a disc: a lock log, or a signed manifest (each there in any form: nothing is opened)."""
    return (os.path.lexists(os.path.join(d, fmt.log_path("lock"))) or
            (os.path.lexists(os.path.join(d, "manifest.json")) and os.path.lexists(os.path.join(d, "manifest.sig"))))


def _place_at_or_above(d):
    """The first folder that holds a disc, d or any folder above it, or None."""
    while True:
        if _is_place(d):
            return d
        up = os.path.dirname(d)
        if up == d:
            return None
        d = up


def inside_place(path):
    """The place (a folder holding a disc) that a file or folder written at path would be inside, or None: path's
    folder, or any folder above it, that holds a disc, as the path is written and as the file system resolves it.
    The second reading follows symbolic links: the nearest part of path that exists (path itself, if it does) is
    resolved with os.path.realpath, so a path that reaches a place through a link is inside that place."""
    a = os.path.abspath(path)
    hit = _place_at_or_above(os.path.dirname(a))
    if hit is not None:
        return hit
    p = a
    while not os.path.lexists(p):
        up = os.path.dirname(p)
        if up == p:
            break
        p = up
    r = os.path.realpath(p)
    return _place_at_or_above(os.path.dirname(r) if p == a else r)


def output_problem(path, what, one_line=str):
    """Why a command must not write its output at path, as one sentence, or None: an output inside a place would
    be a stray file there, which the checker refuses (MEM-2), and one with a key in it a private key's mark
    (MEM-5). Every command that writes a file or folder outside a place's own members checks this first (exit 2)."""
    where = inside_place(path)
    if where is None:
        return None
    return ("%s %s is inside the place %s: a place holds its disc's members and nothing else, so a file written there "
            "is one the checker refuses (SPEC.md MEM-2); give a path outside it; nothing was written"
            % (what, one_line(path), one_line(where)))


def _writes(fn):
    """A method that writes in the place. Before anything is written (Place.writable): the place is walked, and a
    link, a FIFO, a socket, a device or a hard link anywhere in it is refused (MEM-6, exit 1); a place whose manifest
    is public (a place imported from a public export), which holds no papers or proposal texts, is refused (signing
    it would make a manifest that is not public and names no paper, which the checker refuses: MAN-4, PUB-2); and
    a log it cannot read is one it cannot run on (Damaged, exit 2). Such a method refuses a place whose manifest is
    signed by a log key that a roles statement replaced (ROLE-7): only checkpoint and sign (_finishes) run there."""
    def wrapper(self, *args, **kw):
        with writer_lock(self.path):
            # this command's one reading of each log (_state), from writable() to its end, and only within it: on
            # here, inside the try, so it is off again whatever happens (M-1)
            self._snap, self._mread, self._in_command = {}, None, True
            try:
                self.writable()
                return fn(self, *args, **kw)
            finally:
                self._snap, self._mread, self._in_command = {}, None, False   # the next reads the place again
    wrapper.__name__, wrapper.__doc__, wrapper.__wrapped__ = fn.__name__, fn.__doc__, fn
    return wrapper


def _finishes(fn):
    """checkpoint and sign: a method that writes in the place, as _writes, and that may also finish a change of log
    key. It takes former_log_key (the 32 bytes of the Ed25519 public key the change replaced, which its caller has
    from its own records, never from the place): a place whose manifest is signed by a key the roles in force no
    longer name is taken as the state to check only when that key is former_log_key (ROLE-7, Place.signed_state).
    Given when the manifest is signed by the key in force, it is refused (NotUsable, exit 2)."""
    def wrapper(self, *args, former_log_key=None, **kw):
        with writer_lock(self.path):
            self._snap, self._mread, self._in_command = {}, None, True
            try:
                self.writable(former_log_key=former_log_key, finishing=True)
                return fn(self, *args, **kw)
            finally:
                self._snap, self._mread, self._in_command = {}, None, False
    wrapper.__name__, wrapper.__doc__, wrapper.__wrapped__ = fn.__name__, fn.__doc__, fn
    return wrapper


_LOCKS = {}                         # {realpath: _WriterLock}: the paths this process took a place's lock by
_FOLDERS = {}                       # {(st_dev, st_ino) of a place folder: _WriterLock}: one per place, whatever path
LOCK_WAIT = 600                     # seconds a writer waits for another's lock before it says so and stops
WRITER_LOCK = safeio.WRITER_LOCK    # the lock file's name at the place's top: reserved, no member (SPEC.md MEM-6)


class _WriterLock:
    def __init__(self):
        import threading
        self.rlock, self.depth, self.fd = threading.RLock(), 0, None


def _lock_refusal(path, why):
    return NotUsable("the writer lock of %s cannot be taken: %s; a place has one writer user, the owner of its folder, "
                     "and only that user can make, open or remove its lock file %s (SPEC.md MEM-6); nothing was "
                     "written" % (path, why, WRITER_LOCK))


def _open_lock_file(path, dfd):
    """The descriptor of the place's lock file, opened through the place folder's descriptor dfd, never through a
    link; made (0600) if it is not there, unless the folder holds no disc (place_problem: None is returned, nothing
    is made, and the command refuses the folder as before, so an empty folder stays empty) or the place is an archive
    (ARC-2: nothing is made in one)."""
    flags = os.O_RDWR | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        return os.open(WRITER_LOCK, flags, dir_fd=dfd)
    except FileNotFoundError:
        pass
    except OSError as e:
        raise _lock_refusal(path, "%s cannot be opened (%s)" % (WRITER_LOCK, e.strerror or e)) from None
    if place_problem(path) is not None:
        return None                                   # no disc here: nothing to lock, and nothing made
    try:
        data = safeio.Root(os.path.abspath(path)).read("manifest.json")
        m = jcs.loads(data, ints_only=True) if data is not None else None
    except (OSError, DiscError, jcs.JCSError):
        m = None                                      # the command's own checks refuse such a place
    if isinstance(m, dict) and m.get("profile") == fmt.PROFILE_ARCHIVE:
        raise DiscError(ARCHIVE_PLACE % path)       # nothing made in an archive (ARC-2), not even the lock file
    try:
        return os.open(WRITER_LOCK, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=dfd)
    except FileExistsError:
        return os.open(WRITER_LOCK, flags, dir_fd=dfd)     # another writer made it meanwhile: the same file
    except OSError as e:
        raise _lock_refusal(path, "%s cannot be made (%s)" % (WRITER_LOCK, e.strerror or e)) from None


def _make_lock_file(folder):
    """The writer lock file (empty, 0600) in a new place's folder, which init and import make with the place, so a
    command refused on it writes nothing at all; one already there (a writer made it) is kept."""
    try:
        os.close(os.open(os.path.join(folder, WRITER_LOCK), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0), 0o600))
    except FileExistsError:
        pass


def writer_lock(path, wait=None):
    """The place's writer lock, held by every command of this library that writes in a place (each method that
    checks the place first, and rollover's commit_offloaded, drop and undrop) for its whole run. It is the place's
    own: an exclusive flock on the file .writer-lock at the place's top (WRITER_LOCK), so every path, bind mount,
    environment and process that reaches the place takes the same lock. One writer user: it is refused (NotUsable)
    unless this process's effective user owns the place folder, which its group and others cannot write, and the lock
    file is that user's, an empty regular file with one name that no one else can read or write (made 0600 with the place
    by init and import, or by the first write if it is not there, never in an archive, and never written to). After the flock, the file's descriptor and the name are
    compared, and the path and the folder: if the file or the folder was replaced, it lets go and takes it again. In
    this process, a lock per place folder (by its device and inode, not its path), taken again by the thread that
    holds it (a command made of commands). A writer that cannot have it within `wait` seconds (LOCK_WAIT) stops,
    naming the lock, with nothing written (NotUsable). A process forked while the lock is held lets go of it in the
    child at once (os.register_at_fork): the child takes it afresh. A path that is no folder, or a folder that holds
    no disc (place_problem), holds nothing to lock, and no lock file is made there: the command refuses it as before."""
    import contextlib
    import time as _time

    @contextlib.contextmanager
    def held():
        limit = LOCK_WAIT if wait is None else wait
        end = _time.monotonic() + limit
        try:
            dfd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0))
        except (FileNotFoundError, NotADirectoryError):
            yield                                    # no place: the command refuses it, writing nothing
            return
        except OSError as e:
            raise _lock_refusal(path, "the place folder cannot be opened (%s)" % (e.strerror or e)) from None
        try:
            fst = os.fstat(dfd)
            folder = (fst.st_dev, fst.st_ino)
            wl = _FOLDERS.get(folder)
            if wl is None:
                with _LOCKS_GUARD:
                    wl = _FOLDERS.setdefault(folder, _WriterLock())
            _LOCKS[os.path.realpath(path)] = wl
            if not wl.rlock.acquire(timeout=limit):
                raise NotUsable("another thread of this process has held the writer lock of %s for over %d s; nothing "
                                "was written" % (path, limit))
        except BaseException:
            os.close(dfd)
            raise
        try:
            if wl.depth == 0:
                wl.fd = _take(path, dfd, folder, end, limit)
            wl.depth += 1
            try:
                yield
            finally:
                wl.depth -= 1
                if wl.depth == 0 and wl.fd is not None:
                    os.close(wl.fd)                      # closing it lets the flock go
                    wl.fd = None
        finally:
            wl.rlock.release()
            os.close(dfd)
    return held()


def _take(path, dfd, folder, end, limit):
    """The flock of the place's lock file, by the rules writer_lock gives: its descriptor."""
    import fcntl
    import time as _time
    fst = os.fstat(dfd)
    if fst.st_uid != os.geteuid():
        raise _lock_refusal(path, "the place folder is owned by user %d, and this process runs as user %d"
                            % (fst.st_uid, os.geteuid()))
    if fst.st_mode & 0o022:
        raise _lock_refusal(path, "the place folder can be written by its group or by others (mode %03o): make it "
                                  "the owner's alone (chmod go-w)" % stat.S_IMODE(fst.st_mode))
    while True:
        fd = _open_lock_file(path, dfd)
        if fd is None:
            return None                              # a folder holding no disc: the command refuses it
        try:
            st = os.fstat(fd)
            if st.st_nlink == 0 and stat.S_ISREG(st.st_mode):
                if _time.monotonic() >= end:         # (the except below closes fd)
                    raise NotUsable("the writer lock of %s (%s) was replaced again and again for over %d s; nothing "
                                    "was written" % (path, os.path.join(path, WRITER_LOCK), limit))
                os.close(fd)                         # replaced between its open and this look: take the new one
                _time.sleep(0.01)
                continue
            if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o077
                    or st.st_nlink != 1 or st.st_size != 0):
                raise _lock_refusal(path, "%s is not an empty file of this user's, with one name, that no one else "
                                          "can read or write (mode 0600)" % WRITER_LOCK)
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if _time.monotonic() >= end:
                        raise NotUsable("another process has held the writer lock of %s (%s) for over %d s: "
                                        "another writer of the place is running, or stopped holding it; nothing was "
                                        "written" % (path, os.path.join(path, WRITER_LOCK), limit)) from None
                    _time.sleep(0.05)
            try:
                now = os.stat(WRITER_LOCK, dir_fd=dfd, follow_symlinks=False)
                there = os.stat(path)
            except OSError:
                now = there = None
            if (now is not None and (now.st_dev, now.st_ino) == (st.st_dev, st.st_ino)
                    and (there.st_dev, there.st_ino) == folder):
                return fd
        except BaseException:
            os.close(fd)
            raise
        os.close(fd)                                 # the file (or the folder) was replaced: take it again
        if _time.monotonic() >= end:
            raise NotUsable("the writer lock of %s (%s) was replaced again and again for over %d s; nothing was "
                            "written" % (path, os.path.join(path, WRITER_LOCK), limit))


def _make_guard():
    import threading
    return threading.Lock()


_LOCKS_GUARD = _make_guard()


def _after_fork_in_child():
    """A child of a fork holds no writer lock: the parent's thread that held one is not in the child, and the flock
    stays the parent's. The child closes its own copy of each lock file's descriptor and forgets the number (L-1: a
    with-block the child leaves then closes nothing, not a file the child opened since under that number)."""
    global _LOCKS_GUARD
    for wl in set(_FOLDERS.values()) | set(_LOCKS.values()):
        if wl.fd is not None:
            try:
                os.close(wl.fd)
            except OSError:
                pass
            wl.fd = None
    _LOCKS.clear()
    _FOLDERS.clear()
    _LOCKS_GUARD = _make_guard()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_after_fork_in_child)


class Place:
    def __init__(self, path):
        self.given = path                       # as the user gave it, for the lines a command prints
        self.path = os.path.abspath(path)
        self.root = safeio.Root(self.path)     # every file of the place is reached through it, never by a path string
        self._tails = {}
        self._trees = {}
        self._members = None          # the number of members, counted at the first new member this object writes
        # True only for init's own build, before its first manifest is signed, and for a caller that is the log key's
        # holder rewriting the place on purpose (tests/fixture.py's holder(), to make discs a checker must refuse):
        # then writable() skips signed_state. No command of trigpoint-disc or trigpoint-witness sets it.
        self._trust_place = False
        self.settings = None
        if self.root.exists(fmt.log_path("lock")):
            self._load_settings()

    def _load_settings(self):
        """The disc's settings, from its lock log: the disc id, profile and log key from the roles in force, and the
        reflection slot, the witnesses named and a profile's block from the ledger's replay (section 9.4, CHG-1)."""
        # read leniently (a row it cannot read is passed over here): every command that writes checks every log first
        # (writable), and refuses a damaged one (Damaged, exit 2); a Place made only to read is not refused for it
        roles = [r for r in self.rows("lock", strict=False) if r.get("type") == "roles"]
        if not roles:
            self._manifest_settings()
            return
        values = self._values(strict=False)
        self.settings = {"disc": roles[0]["data"].get("disc"), "profile": roles[0]["data"].get("profile"),
                         "log": (roles[-1]["data"].get("log") or {}).get("public"), "reflection": values["reflection"],
                         "witnesses": values["witnesses"]}
        if self.settings["profile"] == fmt.PROFILE_SEALED_RUN:
            self.settings["sealed_run"] = values["sealed-run"]

    def _manifest_settings(self):
        """A place whose lock log holds no roles statement (one damaged on purpose, say) takes its settings from its
        manifest, if it has one, so that it can still be signed and checked (and fail)."""
        data = self.read("manifest.json")
        if data is None:
            return
        try:
            m = jcs.loads(data, ints_only=True)
            if not isinstance(m, dict):
                raise jcs.JCSError("not a JSON object")
        except jcs.JCSError as e:
            raise NotUsable("could not run: the place's lock log holds no roles statement, and its manifest.json, "
                            "where the settings would be read from, is not JSON the format reads (%s); "
                            "trigpoint-verify says what is wrong with it; nothing was written" % e) from None
        parts = m.get("parts", {})
        self.settings = {"disc": m["disc"], "profile": m["profile"], "log": m["keys"]["log"],
                         "reflection": parts.get("reflection"), "witnesses": parts.get("witness", {}).get("witnesses")}
        if m["profile"] == fmt.PROFILE_SEALED_RUN:
            self.settings["sealed_run"] = m.get("sealed_run")

    def _values(self, strict=True):
        out = {t: None for t in R.VALUE_TARGETS}
        for r in self.rows("lock", strict=strict):
            d = r.get("data") if isinstance(r.get("data"), dict) else {}
            if r.get("type") == "change" and d.get("target") in R.VALUE_TARGETS:
                out[d["target"]] = d.get("value")
        return out

    # ------------------------------------------------------------ creating

    @classmethod
    def create(cls, path, disc, owner, log_seed, papers, caps, reflection, harness, brain, time,
               witnesses=None, custody=None, approvers=(), genesis_nonce=None):
        """A new disc: its first roles statement (the owner key the one owner, and an approver with `approvers`,
        the log key its log key), approved by the owner key; its papers, caps, reflection slot (and witnesses, if
        given) set by changes the owner key approves; one seal row; a checkpoint of each log; and the manifest,
        signed by the log key. owner: a LocalKey, or a 32-byte Ed25519 seed. custody: optional {"owner": word,
        "log": word}, how each key is held (SPEC.md KEY-2). approvers: more Keys to register as approvers.
        genesis_nonce: the first roles statement's 128 random bits (ROLE-3); default fresh from os.urandom (a test or
        an example that must rebuild byte for byte gives its own)."""
        if not fmt.DISC_ID.fullmatch(disc):
            raise DiscError("%r is not a disc id (lowercase letters, digits and -, 1 to 64, starting and ending with a "
                            "letter or digit) (SPEC.md MAN-1): nothing was written" % (disc,))
        if custody is not None and (not isinstance(custody, dict) or not custody
                                    or not set(custody) <= {"owner", "log"}
                                    or not all(v in fmt.CUSTODY for v in custody.values())):
            raise DiscError("custody maps owner and/or log to one of the custody words: %s (SPEC.md KEY-2): nothing "
                            "was written" % ", ".join(fmt.CUSTODY))
        owner = _source(owner)
        if not isinstance(owner, R.LocalKey):
            raise NotUsable("init needs the owner's key file, to approve the disc's first roles statement")
        named = re.fullmatch(r"trigpoint/([^/]*)/(.*)", getattr(owner, "name", None) or "")
        if named and named.group(1) != disc:
            # its verifier key (keygen's owner.vkey), the pin a checker is given, would name another disc, and every
            # check with it would give diverged (SPEC.md VER-2): keygen --disc and init --disc name the same id
            raise DiscError("the owner key file's key is named %r, for the disc %r, not %r: its verifier key, given to "
                            "a checker with --owner, would make every check of this disc diverged (SPEC.md VER-2); "
                            "make the keys with keygen --disc %s, or give init --disc %s: nothing was written"
                            % (owner.name, named.group(1), disc, disc, named.group(1)))
        if owner.kind == "ed25519" and owner.public == ed25519.public_key(log_seed):
            raise DiscError("the owner key and the log key are one key: the log key never approves, so the owner "
                            "key is another key (SPEC.md ROLE-4): nothing was written")
        _new_folder_ok(path, "init")
        if os.path.lexists(path) and (os.path.islink(path) or not os.path.isdir(path) or os.listdir(path)):
            raise NotUsable("a new disc goes in a new folder, or an empty one: %s is not one; nothing was written"
                            % path)
        why = reflection_refusal(reflection)
        if why:
            raise DiscError("the reflection slot is not one the checker accepts: %s: nothing was written" % why)
        if not papers:
            raise DiscError("a disc names at least one paper (SPEC.md MAN-4): nothing was written")
        # Built whole in a new folder beside the place, which takes the place's name only when the disc is made: a
        # create refused part way (a paper name or caps the format does not allow, say) leaves nothing behind, not
        # at the place and not beside it, so the same command can be run again once it is put right.
        parent = os.path.dirname(os.path.abspath(path))
        made = []                                  # folders above the place that this call makes, deepest last
        up = parent
        while not os.path.exists(up):
            made.insert(0, up)
            up = os.path.dirname(up)
        os.makedirs(parent, mode=0o755, exist_ok=True)
        tmp = None
        try:
            tmp = tempfile.mkdtemp(dir=parent, prefix=".init-")
            cls._build(tmp, disc, owner, log_seed, papers, caps, reflection, harness, brain, time, witnesses,
                       custody or {}, approvers, genesis_nonce or R.random_genesis_nonce())
            _make_lock_file(tmp)                   # the place's writer lock, with the place
            os.chmod(tmp, 0o755)
            os.replace(tmp, path)                  # an empty folder at the place is replaced; anything else is not
        except BaseException:
            if tmp is not None:
                shutil.rmtree(tmp, ignore_errors=True)
            for d in reversed(made):
                try:
                    os.rmdir(d)
                except OSError:
                    pass
            raise
        return cls(path)

    @classmethod
    def _build(cls, path, disc, owner, log_seed, papers, caps, reflection, harness, brain, time, witnesses,
               custody, approvers, genesis_nonce):
        built = safeio.Root(path)
        for log in fmt.STANDARD_LOGS:
            built.write(fmt.log_path(log), b"", new=True)
        p = cls(path)
        p._trust_place = True                      # no signed state yet: init signs the first manifest at the end
        mine = R.Key(owner.kind, owner.public, custody=custody.get("owner"))
        log_key = R.Key("ed25519", ed25519.public_key(log_seed), custody=custody.get("log"))
        p.settings = {"disc": disc, "profile": fmt.PROFILE_AGENT, "log": note.b64encode(log_key.public),
                      "reflection": None, "witnesses": None}
        extra = [k for k in approvers if k.id != mine.id]
        p.change_roles(log_key, [mine], [mine] + extra, owner, time, genesis_nonce=genesis_nonce)
        for name in sorted(papers):
            p.change_paper(name, papers[name], owner, time)
        p.change_caps(caps, owner, time)
        p.change_reflection(reflection, owner, time)
        if witnesses:
            p.change_witnesses(witnesses, owner, time)
        p.seal(harness, brain, time)
        p.checkpoint(log_seed)
        p.sign(log_seed)
        return p

    @property
    def disc(self):
        return self.settings["disc"]

    def is_public(self):
        """Whether the place's manifest says public: true (a place imported from a public export)."""
        data = self.read("manifest.json")
        if data is None:
            return False
        try:
            m = jcs.loads(data, ints_only=True)
        except jcs.JCSError:
            return False
        return isinstance(m, dict) and m.get("public") is True

    def refuse_if_public(self):
        if self.is_public():
            raise DiscError(PUBLIC_PLACE % self.given)

    def is_archive(self):
        """Whether the place's manifest says profile archive: an archive disc, which is read-only (ARC-2)."""
        data = self.read("manifest.json")
        if data is None:
            return False
        try:
            m = jcs.loads(data, ints_only=True)
        except jcs.JCSError:
            return False
        return isinstance(m, dict) and m.get("profile") == fmt.PROFILE_ARCHIVE

    def refuse_if_archive(self):
        if self.is_archive():
            raise DiscError(ARCHIVE_PLACE % self.given)

    def writable(self, former_log_key=None, finishing=False):
        """Every check a method that writes in the place makes before it reads a row or writes anything: the place
        holds regular files and folders only (a link, a FIFO, a socket, a device or a hard link anywhere in it is
        refused at once, naming MEM-6, and nothing is opened through it or written); its manifest is not public
        (PUB-2, MAN-4); every log reads (Damaged, exit 2, naming the log and the row); and the place is the one the
        log key last signed (signed_state, ROLE-7; former_log_key and finishing as there). Within a command (_writes,
        _finishes) its reading of each log is the command's; called alone, it reads each log once for itself and
        keeps nothing after it returns or refuses (M-1)."""
        if getattr(self, "_in_command", False):
            return self._writable(former_log_key, finishing)
        self._snap, self._mread, self._in_command = {}, None, True
        try:
            self._writable(former_log_key, finishing)
        finally:
            self._snap, self._mread, self._in_command = {}, None, False

    def one_reading(self):
        """A with-block within which this object's readings of each log are one reading (as within a command): for a
        caller that checks the place (writable) and then reads it, under the writer lock. Off again at the block's end,
        whatever happens in it (M-1). Within a command, or within another such block, it changes nothing."""
        import contextlib

        @contextlib.contextmanager
        def block():
            if getattr(self, "_in_command", False):
                yield self
                return
            self._snap, self._mread, self._in_command = {}, None, True
            try:
                yield self
            finally:
                self._snap, self._mread, self._in_command = {}, None, False
        return block()

    def _writable(self, former_log_key=None, finishing=False):
        self.root.scan()
        self.refuse_if_archive()
        self.refuse_if_public()
        self._finish_manifest()                           # never in an archive (ARC-2) or a public place: checked first
        listed = self._listed_logs() if not self._trust_place else {}
        for log in self.logs():
            # every row read as rows(log) reads it, as a stream (L-1); from the same reading, the roots at the
            # log's checkpoint sizes and at the sizes the signed manifest lists, and the digest of the prefix it
            # lists, for signed_state, checkpoint and sign
            size, cps = listed.get(log, (None, ()))
            self._check_rows(log, sorted(set(self.checkpoint_sizes(log)) | set(cps)), prefix=size)
        if not self._trust_place:
            self.signed_state(former_log_key=former_log_key, finishing=finishing)

    # ------------------------------------------------------------ the state the log key last signed (ROLE-7)

    def _listed_logs(self):
        """{log: (the byte count the signed manifest lists for its file, the checkpoint sizes it lists)}, read from
        manifest.json (kept, with its bytes, for signed_state); {} when there is none that reads (signed_state says
        why)."""
        mj = self.read("manifest.json")
        try:
            m = jcs.loads(mj, ints_only=True)
            out = {}
            for e in m["members"]:
                kind = fmt.allowed_member(e["path"])
                if kind == "log":
                    out.setdefault(e["path"][5:-6], [None, []])[0] = e["size"]
                elif kind == "checkpoint":
                    out.setdefault(e["path"].split("/")[1], [None, []])[1].append(int(e["path"].split("/")[2][:-5]))
        except Exception:                               # noqa: BLE001 -- signed_state refuses it, naming the rule
            return {}
        self._mread = (mj, m)
        return {log: (sz if isinstance(sz, int) and not isinstance(sz, bool) else None, cps)
                for log, (sz, cps) in out.items()}

    def _refuse_state(self, rule, why):
        raise DiscError("the place is not the one the log key last signed, so no command writes or signs in it: %s "
                        "(SPEC.md ROLE-7, %s); someone who can write in the place has changed it, or it was changed by "
                        "hand: put it back from an export you trust (trigpoint-disc import), and check that export "
                        "first; nothing was signed or written" % (why, rule))

    def signed_state(self, former_log_key=None, finishing=False):
        """ROLE-7, "the state it has checked": before any command signs with the log key or adds a row, the place is
        checked against the manifest the log key last signed, and refused (DiscError, exit 1, naming the rule, with
        nothing signed or written) unless every one of these holds:

        1. manifest.json and manifest.sig are there, and manifest.sig is manifest.json's signed text (MSIG-1) with a
           valid line by the log key in force at the lock row count the manifest gives: the key the roles in force
           name, or, after a roles statement named a new log key and before that key signed a manifest, the key that
           statement replaced (MSIG-2). In that second case (a change of log key not yet finished) the manifest is
           taken as the state to check only by a command that finishes the change (finishing: checkpoint and sign),
           and only when its caller names the key the change replaced (former_log_key, the 32 bytes of its public
           key, from the caller's own records) and that is the key whose line the manifest carries; every other
           case is refused, naming ROLE-7. There is no other way to take such a manifest: without it, a party with
           no key could put in the place a disc of its own (its own root, its own owner key, its own log key that
           signed its manifest, and a last roles statement naming the disc's log key), which the holder's commands
           would sign. A former_log_key given when the manifest is signed by the key in force is refused as an
           argument the command cannot use (NotUsable, exit 2);
        2. every log the manifest lists is there, and begins with the bytes the manifest lists for it (its first
           `size` bytes have the listed digest): a log is only ever appended to;
        3. every checkpoint member the manifest lists is there: byte for byte the listed one, or a signed note with
           the same checkpoint text and a valid line by the log key in force or the manifest's key (signed again
           after a new log key, or given a witness's cosignature since); and each log's first n rows give the root
           of the checkpoint at n, for every n listed, so each log extends the largest checkpoint listed for it;
        4. every other member the manifest lists is there with its listed digest, unless a change row recorded in
           the lock log after the manifest's rows changes it (a paper, the caps); then it holds what the ledger now
           gives (absent, for a paper removed);
        5. every roles and change row recorded in the lock log after the manifest's rows carries a decision and an
           approval that hold (APR-10 to APR-15, by the roles in force at it).

        A place with no manifest is refused: only init and import make a place. What this does not cover is said in
        SPEC.md section 16 ("What the log key signs in a place others can write")."""
        if getattr(self, "_in_command", False):
            return self._signed_state(former_log_key, finishing)      # writable's: the command's own reading
        self._snap, self._mread, self._in_command = {}, None, True    # one reading of each log, for this call only
        try:
            self._signed_state(former_log_key, finishing)
        finally:
            self._snap, self._mread, self._in_command = {}, None, False

    def _signed_state(self, former_log_key=None, finishing=False):
        from . import merkle
        mj, ms = self.read("manifest.json"), self.read("manifest.sig")
        if mj is None or ms is None:
            self._refuse_state("MSIG-1", "it holds no %s, so there is no signed state to check it against (only "
                                         "trigpoint-disc init and import make a place)"
                               % " and no ".join(n for n, b in (("manifest.json", mj), ("manifest.sig", ms))
                                                 if b is None))
        try:
            mread = getattr(self, "_mread", None)
            m = mread[1] if mread is not None and mread[0] == mj else jcs.loads(mj, ints_only=True)
            logs_m = m["parts"]["witness"]["logs"]
            m_lock = logs_m["lock"]["rows"]
            members = {e["path"]: (e["sha256"], e["size"]) for e in m["members"]}
            if not (isinstance(m_lock, int) and not isinstance(m_lock, bool) and m_lock >= 0
                    and all(isinstance(p, str) and isinstance(d, str) and isinstance(s, int) and not isinstance(s, bool)
                            for p, (d, s) in members.items())):
                raise TypeError("a field of the wrong type")
        except (jcs.JCSError, KeyError, TypeError, AttributeError) as e:
            self._refuse_state("MSIG-1", "its manifest.json is not a manifest this writer can read (%s)" % e)
        disc = self.disc
        lock_lines = self._lines("lock") or []
        lock_rows = self.rows("lock")
        # 1. the manifest's signature, by the log key in force at the lock row count it gives
        roles_m = [r for r in lock_rows[:m_lock] if r["type"] == "roles"]
        parsed = R.read_roles(roles_m[-1]["data"])[0] if roles_m else None
        if m_lock > len(lock_rows) or parsed is None:
            self._refuse_state("MSIG-2", "its manifest gives the lock log %d rows, and the place's first %d lock rows "
                                         "hold no roles statement naming a log key to check its signature by"
                               % (m_lock, min(m_lock, len(lock_rows))))
        key_m = parsed["log"].public
        try:
            text, sigs = note.parse_note(ms)
        except note.NoteError as e:
            self._refuse_state("MSIG-1", "its manifest.sig is not a signed note (%s)" % e)
        mv = fmt.manifest_verifier(disc, key_m)
        if text != fmt.manifest_sig_text(disc, mj) or not any(
                s.name == mv.name and s.kid == mv.note_key_id and mv.check(text, s.sig) for s in sigs):
            self._refuse_state("MSIG-2", "its manifest.sig is not a valid signature over its manifest.json by the log "
                                         "key in force at the manifest's lock rows (%s)"
                               % R.label("ed25519", parsed["log"].fingerprint))
        keys = {key_m}
        if self.settings and self.settings.get("log"):
            keys.add(note.b64decode(self.settings["log"]))
            self._former_log_key_check(key_m, note.b64decode(self.settings["log"]), former_log_key, finishing)
        # 2. every log listed begins with the bytes listed for it, or (a log cut since, by an offloaded row the
        # manifest's record rows hold) begins at its cut, its rows bound by the listed checkpoints above the cut (3).
        # Each log is read as a stream (L-1), or not at all when this writer's own record of it holds (L-5)
        kinds = {path: fmt.allowed_member(path) for path in members}
        listed = {}
        for path, (dg, size) in members.items():
            if kinds[path] == "checkpoint":
                log, n = path.split("/")[1], int(path.split("/")[2][:-5])
                listed.setdefault(log, []).append((n, path, dg))
        cut_since = {}
        for path, (dg, size) in sorted(members.items()):
            if kinds[path] != "log":
                continue
            log = path[5:-6]
            try:
                ls = self._state(log, sizes=[n for n, _, _ in listed.get(log, ())], prefix=size)
            except Damaged:
                ls = False
            if ls is None:
                self._refuse_state("WIT-3", "%s, which the signed manifest lists, is gone" % path)
            if ls is False or ls.size < size or "sha256:" + ls.prefixes[size].hex() != dg:
                first = self._first_line(path) or b""
                why = self._cut_since(log, (first + b"\n") if first or self._first_or_newline(log) else b"",
                                      logs_m, members)
                if why is not True:
                    self._refuse_state("WIT-3", "%s does not begin with the %s the signed manifest lists for it: rows "
                                                "it signed were changed or cut%s" % (path, fmt.plural(size, "byte"),
                                                                                    why or ""))
                cut_since[log] = True
        # 3. every checkpoint listed, and each log's rows under it
        for log, cps in sorted(listed.items()):
            origin = fmt.origin(disc, log)
            ls = self._check_rows(log, sizes=[n for n, _, _ in cps], rows=False)
            nl = ls.nl if ls is not None else 0
            base = self._base(log)                   # Damaged for a file that begins at a row no offloaded row gives
            k = base[0] if base else 0
            top = max(n for n, _, _ in cps)
            if top > k + nl:
                self._refuse_state("WIT-3", "log %s has %s, fewer than the %d of the largest checkpoint the signed "
                                            "manifest lists for it: rows it signed were cut"
                                   % (log, fmt.plural(k + nl, "row"), top))
            roots = self._roots(log, [n for n, _, _ in cps if n > k or not k]) if ls is not None else {}
            above = []
            for n, path, dg in sorted(cps):
                if k and n <= k:
                    # at or below the cut: the drop removes it, and the archive holds it (OFF-2)
                    if self.root.stat(path) is not None:
                        self._refuse_state("OFF-2", "%s is at or below log %s's cut at %d, so it is no member the "
                                                    "place can hold once the log is cut" % (path, log, k))
                    continue
                if n == 0 and n not in roots:
                    from .merkle import EMPTY_ROOT
                    roots[n] = EMPTY_ROOT
                above.append((n, path, dg))
            # each member read once (the folder opened once), and judged on the bytes read: its text against the root
            # the rows give, and, unless its bytes are the listed ones, its log key's line (each check made once for
            # the same bytes: _TEXT_OK, _CHECKED)
            reads = self.root.read_many("witness/" + log, [path.split("/")[2] for _, path, _ in above])
            for (n, path, dg), (_, cur) in zip(above, reads):
                if cur is None:
                    self._refuse_state("WIT-3", "%s, a checkpoint the signed manifest lists, is gone" % path)
                ok_key = _text_ok_key(_sha(cur), origin, n, roots[n])
                if ok_key not in _TEXT_OK:
                    want = note.format_checkpoint(origin, n, roots[n])
                    try:
                        got, csigs = note.parse_note(cur)
                    except note.NoteError as e:
                        self._refuse_state("WIT-3", "%s is not a signed note (%s)" % (path, e))
                    if got != want:
                        self._refuse_state("WIT-3", "%s is not the checkpoint the first %d rows of log %s give: rows "
                                                    "under a checkpoint the log key signed were changed"
                                           % (path, n, log))
                    _remember_text(ok_key)
                if fmt.digest(cur) != dg:
                    got, csigs = note.parse_note(cur)
                    if not any(sg.name == origin and sg.kid == v.note_key_id and _checked(v, got, sg.sig)
                               for sg in csigs for v in [_verifier(origin, kk) for kk in keys]):
                        self._refuse_state("WIT-3", "%s is not the checkpoint the signed manifest lists, and carries "
                                                    "no valid line by the log key" % path)
        # 5. the roles and change rows recorded since, each approved
        for i in range(m_lock, len(lock_rows)):
            why = self._approval_why(lock_rows, lock_lines, i)
            if why:
                self._refuse_state(why[0], "lock row %d, recorded since the manifest was signed, %s" % (i, why[1]))
        # 4. every other member listed, with its digest, unless a change row recorded since changes it
        changed = {r["data"]["target"] for r in lock_rows[m_lock:] if r["type"] == "change"}
        papers, caps = self.papers_state(), self.caps_state()
        for path, (dg, size) in sorted(members.items()):
            kind = kinds[path]
            if kind in ("log", "checkpoint"):
                continue
            target = "paper:" + path[7:] if kind == "paper" else "caps" if kind == "caps" else None
            cur = self.read(path)
            cur_dg = None if cur is None else fmt.digest(cur)
            if target in changed:
                now = papers.get(path[7:]) if kind == "paper" else caps
                if cur_dg != now:
                    self._refuse_state("LOCK-3", "%s is not what the lock log's change rows give it" % path)
                continue
            if cur_dg is None:
                self._refuse_state("MEM-4", "%s, which the signed manifest lists, is gone" % path)
            if cur_dg != dg:
                self._refuse_state("MEM-4", "%s is not the one the signed manifest lists, and no change row "
                                            "recorded since changes it" % path)

    def _cut_since(self, log, data, logs_m, members):
        """True when log `log`, whose file no longer begins with the bytes the signed manifest lists, was cut since that
        manifest by an offloaded row the manifest's record rows hold (the drop, after the row was signed: design
        4.2 step 6), so that its file now begins at the row's cut, which is above the cut the manifest lists, and
        every row the manifest lists above the cut lies under a checkpoint it lists, which (3) checks against the
        frontier and the rows; else a clause saying why not (or None)."""
        try:
            base = self._base(log, data)
        except Damaged:
            return None
        if not base or log not in logs_m:
            return None
        k = base[0]
        m_from = logs_m[log].get("from", 0) if isinstance(logs_m[log], dict) else 0
        m_rows = logs_m[log].get("rows") if isinstance(logs_m[log], dict) else None
        if not isinstance(m_from, int) or not isinstance(m_rows, int) or not m_from < k <= m_rows:
            return None
        rec = checker.Disc(None, None, {fmt.log_path("record"): self.read(fmt.log_path("record")) or b""}, [])
        entries = checker._named(checker._read_offloads(rec)).get(log) or []
        m_record = logs_m.get("record", {}).get("rows", 0) if isinstance(logs_m.get("record"), dict) else 0
        if not entries or entries[-1][1] is None or entries[-1][1][1] != k or entries[-1][0].i >= m_record:
            return " (the offloaded row that cuts it is not one the signed manifest's record rows hold)"
        sizes = [n for n in logs_m[log].get("checkpoints", []) if isinstance(n, int) and n > k]
        if not sizes or max(sizes) < m_rows:
            return (" (it was cut at %d, but the manifest signed before the drop lists rows of it beyond its last "
                    "checkpoint, which a cut place cannot show unchanged: to get out, put the dropped rows back from "
                    "the archive (trigpoint_disc.rollover.undrop PLACE ARCHIVE), checkpoint every log and sign with no "
                    "row between (rollover.write_offloaded_and_sign does it for an offload), then drop again)" % k)
        return True

    def _tail_above_cut(self):
        """(log, rows, its last checkpoint) for the first log whose latest offloaded row is not dropped yet and that
        has a row above its last checkpoint, or None (OFF-4: a writer signs no manifest with such a row)."""
        rec = checker.Disc(None, None, {fmt.log_path("record"): self.read(fmt.log_path("record")) or b""}, [])
        for log, entries in sorted(checker._named(checker._read_offloads(rec)).items()):
            r = entries[-1][1]
            first = self._first_line(fmt.log_path(log))        # only the first line read, never the whole log
            if r is None or first is None:
                continue
            if checker._first_seq(first) != r[0] or r[0] == r[1]:
                continue                  # dropped (or not this row's): nothing waits for a drop
            n = len(self._tree(log))
            sizes = self.checkpoint_sizes(log)
            if not sizes or sizes[-1] < n:
                return log, fmt.plural(n, "row"), sizes[-1] if sizes else "none"
        return None

    def _former_log_key_check(self, key_m, key_now, former, finishing):
        """ROLE-7: the manifest is signed by key_m, a key a roles statement replaced, and key_now, the key the roles
        in force name, has not yet signed a manifest. Only checkpoint and sign (finishing) run then, and only when
        their caller names, as former, the key the change replaced, which must be key_m. Every other case is refused
        (DiscError, exit 1, naming ROLE-7), with nothing signed or written. When key_m is key_now there is no change
        to finish, and a former key given is an argument the command cannot use (NotUsable, exit 2, nothing signed or
        written): the option is given only in that window, never left on by habit, where a party holding the former
        key could later use it."""
        if key_m == key_now:
            if former is not None:
                raise NotUsable("--former-log-key is not used here: the place's manifest is signed by the log key in "
                                "force (%s), so no change of log key is waiting to be finished; give it only to the "
                                "first checkpoint and sign after a change, never by habit (SPEC.md ROLE-7); nothing "
                                "was signed or written" % R.label("ed25519", A.fingerprint("ed25519", key_now)))
            return
        lm = R.label("ed25519", A.fingerprint("ed25519", key_m))
        ln = R.label("ed25519", A.fingerprint("ed25519", key_now))
        steps = ("finish it with trigpoint-disc checkpoint and then trigpoint-disc sign, each given the new key's file "
                 "as --log-key and --former-log-key FILE, the key the change replaced, from your own records (its "
                 ".vkey, or the log.key it was), never from the place")
        mine = ("if you did not change the log key, this place is not your disc: someone who can write in it may have "
                "put a disc of its own there; put it back from an export you trust (trigpoint-disc import)")
        if not finishing:
            raise DiscError("the roles in force name a new log key (%s), which has not yet signed a manifest: the "
                            "place's manifest is signed by %s, the key a roles statement replaced, so until that "
                            "change is finished no command but checkpoint and sign runs here (SPEC.md ROLE-7): %s; %s; "
                            "nothing was signed or written" % (ln, lm, steps, mine))
        if former is None:
            raise DiscError("the place's manifest is signed by %s, a log key that a roles statement replaced, and the "
                            "key now in force (%s) has not yet signed a manifest: a command that signs with the new "
                            "key takes that manifest as the state to check only when you name the key the change "
                            "replaced (SPEC.md ROLE-7): give --former-log-key FILE, from your own records, never "
                            "from the place; %s; nothing was signed or written" % (lm, ln, mine))
        if former != key_m:
            raise DiscError("--former-log-key names %s, but the place's manifest is signed by %s, so the place is not "
                            "the one your former log key last signed (SPEC.md ROLE-7): %s; if you gave the wrong "
                            "file, give the former log key's own; nothing was signed or written"
                            % (R.label("ed25519", A.fingerprint("ed25519", former)), lm, mine))

    def _approval_why(self, rows, lines, i):
        """(identifier, why) when lock row i, a roles or change row, does not carry a decision and an approval that
        hold by the roles in force at it (APR-10 to APR-15, ROLE-5, ROLE-6), as the checker judges them; None when
        they hold, or when the row is of another type."""
        r = rows[i]
        if r["type"] not in ("roles", "change"):
            return None
        before = [x for x in rows[:i] if x["type"] == "roles"]
        if not before:
            return ("ROLE-6", "has no roles statement before it to approve it")
        force = R.read_roles(before[-1]["data"])[0]
        if force is None:
            return ("ROLE-1", "follows a roles statement that cannot be read")
        after_row = fmt.digest(lines[i - 1]) if i else fmt.GENESIS
        d = r["data"]
        if r["type"] == "change":
            allowed, want = force["approvers"], R.expected("change", R.statement(d), after_row=after_row)
        else:
            allowed = force["owners"]
            want = R.expected("roles", R.statement(d), before[-1]["data"], after_row=after_row)
        problems = R.decision_problems(d.get("decision"), want, R.agent_of(rows[0]["data"]), r["time"])
        if problems:
            return (problems[0][0], "carries a decision that does not check out: %s" % problems[0][1])
        try:
            h = A.decision_hash(d["decision"])
        except (TypeError, jcs.JCSError) as e:
            return ("APR-10", "carries a decision with no JCS form: %s" % e)
        bad = R.approval_problem(d.get("approval"), h, allowed)
        if bad is not None:
            return (bad[0], "carries an approval that does not check out: %s" % bad[1])
        judging = force["pq"]
        ap = d.get("approval_pq")
        if ap is None:
            if judging is not None and judging.requires(r["type"]):
                return ("PQ-4", "carries no approval_pq, which the roles that judge it require")
        else:
            bad, _, _ = R.approval_pq_problem(ap, h, judging)
            if bad == R.NOT_CHECKED:
                return ("PQ-2", "carries an approval_pq, of a kind this version does not check")
            if bad is not None:
                return (bad[0], "carries an approval_pq that does not check out: %s" % bad[1])
        new = R.introduces_pq(d, judging, False) if r["type"] == "roles" else None
        an = d.get("approval_pq_new")
        if an is None:
            return ("PQ-7", "names a new pq key and carries no approval_pq_new by it") if new is not None else None
        if new is None:
            return ("PQ-7", "carries an approval_pq_new, but names no new pq key")
        bad, _, _ = R.approval_pq_problem(an, h, new, "approval_pq_new", "PQ-7")
        if bad == R.NOT_CHECKED:
            return ("PQ-2", "carries an approval_pq_new, of a kind this version does not check")
        if bad is not None:
            return (bad[0], "carries an approval_pq_new that does not check out: %s" % bad[1])
        return None

    def read(self, rel):
        """The bytes of the place's file rel, or None if it is not there (safeio: never through a link; a FIFO,
        socket or device is refused, Unsafe)."""
        return self.root.read(rel)

    def _put(self, rel, data):
        """Write the place's file rel whole (safeio: in its own folder, by that folder's descriptor), after MEM-5's
        scan."""
        no_key_marks(rel.split("/")[-1], data)
        self.root.write(rel, data)

    def _logstates(self):
        m = _LOGS.get(self.path)
        if m is None:
            m = _LOGS[self.path] = {}
        return m

    def _first_line(self, rel):
        """The first line of the place's file rel (without its newline; the whole file when it holds none, up to
        fmt.MAX_ROW + 1 bytes), b"" for an empty file, None if it is not there."""
        f = self.root.open_read(rel)
        if f is None:
            return None
        out = []
        n = 0
        with f:
            while n <= fmt.MAX_ROW:
                b = f.read(65536)
                if not b:
                    break
                j = b.find(b"\n")
                out.append(b if j < 0 else b[:j])
                n += len(out[-1])
                if j >= 0:
                    break
        return b"".join(out)[:fmt.MAX_ROW + 1]

    def _base_first(self, log, first, size):
        """_base, from the log file's first line and size (no read of the file)."""
        if log in fmt.NEVER_OFFLOADED:
            return None
        data = (first + b"\n") if size else b""
        try:
            return checker.log_base(self.read(fmt.log_path("record")), log, data)
        except ValueError as e:
            raise Damaged(log, self._first_row(log, data), str(e)) from None

    def _state(self, log, sizes=(), prefix=None):
        """What one pass over log's file gives (_LogState), never the file held whole. Within one command (writable()
        to its end) the pass that command made, kept in self._snap, so a command judges and lists the bytes of one
        reading; else (or when the pass made lacks a root or prefix asked for) a new pass, which reads and hashes the
        whole file and takes this writer's record of its beginning only when those bytes have the recorded digest
        (_LOGS). sizes: roots wanted (each above the log's cut and within its rows); prefix: a byte count whose
        prefix digest is wanted. None when there is no such file."""
        rel = fmt.log_path(log)
        # kept only for a command that writes (writable() to its end, or one signed_state() call): any other reading
        # through this object reads the log again (fix list ROLLOVER_STREAMING_2 N1)
        snap = self.__dict__.setdefault("_snap", {}) if getattr(self, "_in_command", False) else {}
        ls = snap.get(rel)
        if ls is not None:
            k = ls.base[0] if ls.base else 0
            need = {s for s in sizes if k < s <= ls.n and s not in ls.roots and s != ls.n}
            if not need and (prefix is None or prefix in ls.prefixes or prefix > ls.size):
                return ls
            sizes = set(sizes) | set(ls.roots)
            prefixes = set(ls.prefixes) | ({prefix} if prefix is not None else set())
        else:
            prefixes = {prefix} if prefix is not None else set()
        for _ in range(3):
            first = self._first_line(rel)
            if first is None:
                snap.pop(rel, None)
                self._logstates().pop(rel, None)
                return None
            st = self.root.stat(rel)
            try:
                base, berr = self._base_first(log, first, st.st_size if st is not None else 0), None
            except Damaged as e:
                # a file that begins at a row no offloaded row gives: its rows are still read (rows(log) reads
                # them so), and the error is raised where the base is wanted (_tail, _tree, _roots)
                base, berr = None, (e.row, e.why)
            bsig = (base[0], tuple(base[1])) if base else None
            old = self._logstates().get(rel)
            k = bsig[0] if bsig else 0
            if old is not None and (old.base != bsig or old.base_err != berr or old.partial
                                    or any(k < s <= old.n and s not in old.roots for s in sizes)):
                old = None
            ls = self._pass(log, rel, first, base, bsig, sizes, prefixes, old)
            if ls is False:
                ls = self._pass(log, rel, first, base, bsig, sizes, prefixes, None)
            if ls is not None and ls is not False:
                ls.base_err = berr
                if ls.n > k:
                    ls.roots.setdefault(ls.n, _fr_root(ls.frontier))
                snap[rel] = ls
                self._logstates()[rel] = ls
                return ls
        raise NotUsable("log %s changed each time it was read (another program is writing it): stop that program, "
                        "then run again; nothing was written" % log)

    def _pass(self, log, rel, first, base, bsig, sizes, prefixes, old):
        """One pass over a log's file (see _state): the whole file read in parts and hashed. With old (this writer's
        record of a pass over the file's first old.size bytes), the rows of those bytes are not read again when the
        bytes have old's digest (False when they do not: the caller reads the file again without it). None when the
        file's first line is not the one its base was worked out from (it changed: look again)."""
        import hashlib
        f = self.root.open_read(rel)
        if f is None:
            return None
        ls = _LogState()
        ls.first, ls.base, ls.roots, ls.prefixes = first, bsig, {}, {}
        fr, n = _fr_from_base(base)
        k = n
        want = sorted({s for s in sizes if s > k})
        row0 = self._first_row(log, (first + b"\n") if first else b"")
        h, size, nl, last, damaged = hashlib.sha256(), 0, 0, b"", None
        pend = sorted(x for x in prefixes if x is not None)
        for x in pend:
            if x == 0:
                ls.prefixes[0] = hashlib.sha256().digest()
        pend = [x for x in pend if x > 0]
        marks, over, tail = set(), max(len(m) for m in fmt.SECRET_MARKERS) - 1, b""
        buf, i, wi = b"", 0, 0
        skip = old.size if old is not None else 0        # bytes hashed only, until they are found to be old's
        seen_first = old is not None
        parse, add, root = self._parse, _fr_add, _fr_root
        with f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                while pend and size + len(chunk) >= pend[0]:
                    hp = h.copy()
                    hp.update(chunk[:pend[0] - size])
                    ls.prefixes[pend.pop(0)] = hp.digest()
                if skip and size + len(chunk) >= skip:
                    hp = h.copy()
                    hp.update(chunk[:skip - size])
                    if hp.digest() != old.digest or old.first != first:
                        return False
                    # the first old.size bytes are the ones the record was made from: take it, read what follows
                    fr, n, nl0 = list(old.frontier), old.n, old.nl
                    ls.roots = dict(old.roots)
                    for x, d in old.prefixes.items():
                        ls.prefixes.setdefault(x, d)
                    damaged, last, i, marks = old.damaged, old.last, old.nl, set(old.marked)
                    tail = b""
                    rest = chunk[skip - size:]
                    h.update(chunk)
                    size += len(chunk)
                    nl = nl0 + rest.count(b"\n")
                    marks |= {m for m in fmt.SECRET_MARKERS if m in rest}
                    tail = rest[-over:]
                    skip = 0
                    data = rest
                    while wi < len(want) and want[wi] <= n:
                        wi += 1
                else:
                    if skip:
                        h.update(chunk)
                        size += len(chunk)
                        continue
                    h.update(chunk)
                    size += len(chunk)
                    nl += chunk.count(b"\n")
                    sc = tail + chunk
                    if len(marks) < len(fmt.SECRET_MARKERS):
                        marks |= {m for m in fmt.SECRET_MARKERS if m in sc}
                    tail = sc[-over:]
                    data = buf + chunk if buf else chunk
                pos = 0
                while True:
                    j = data.find(b"\n", pos)
                    if j < 0:
                        buf = data[pos:]
                        break
                    line = data[pos:j]
                    pos = j + 1
                    if not seen_first:
                        if line[:fmt.MAX_ROW + 1] != first:
                            return None
                        seen_first = True
                    if damaged is None:
                        try:
                            parse(log, row0 + i, line)
                        except Damaged as e:
                            damaged = (e.row, e.why)
                    add(fr, leaf_hash(line))
                    n += 1
                    while wi < len(want) and want[wi] <= n:
                        if want[wi] == n:
                            ls.roots[n] = root(fr)
                        wi += 1
                    last = line
                    i += 1
        if skip:
            return False                                  # shorter than the record: read it whole
        if not seen_first and buf[:fmt.MAX_ROW + 1] != first and size:
            return None
        ls.digest, ls.h, ls.size, ls.nl, ls.last, ls.damaged = h.digest(), h, size, nl, last, damaged
        ls.n, ls.frontier = n, fr
        ls.marked, ls.partial = tuple(sorted(marks)), buf
        return ls

    def _roots(self, log, sizes):
        """{size: the root of the log's first size rows} for sizes above its cut and within its rows (L-1: computed
        by reading the log as a stream, when they are asked for)."""
        ls = self._check_rows(log, sizes=sizes, rows=False, base=True)
        out = {}
        for s in sizes:
            if s == 0:
                from .merkle import EMPTY_ROOT
                out[s] = EMPTY_ROOT
            elif ls is not None and s in ls.roots:
                out[s] = ls.roots[s]
            elif ls is not None and s == ls.n:
                out[s] = _fr_root(ls.frontier)
            elif ls is not None and ls.base and s == ls.base[0]:
                from .merkle import root_from_frontier
                out[s] = root_from_frontier(s, list(ls.base[1]))
            else:
                from .merkle import ProofError
                raise ProofError("no root of log %s at size %d" % (log, s))
        return out

    def _frontier_at(self, log, size):
        """The frontier of the log's tree at size (its cut, or a size within its rows), by reading the log as a
        stream."""
        from .merkle import ProofError
        rel = fmt.log_path(log)
        ls = self._check_rows(log, rows=False, base=True)
        if ls is None:
            raise ProofError("log %s has no file" % log)
        k = ls.base[0] if ls.base else 0
        if size == k:
            return list(ls.base[1]) if ls.base else []
        if not k < size <= ls.n:
            raise ProofError("size %d is not within log %s's rows (%d to %d)" % (size, log, k, ls.n))
        if size == ls.n:
            return [x for _, x in ls.frontier]
        fr, n = _fr_from_base((ls.base[0], list(ls.base[1])) if ls.base else None)
        f = self.root.open_read(rel)
        buf = b""
        with f:
            while n < size:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                data = buf + chunk if buf else chunk
                pos = 0
                while n < size:
                    j = data.find(b"\n", pos)
                    if j < 0:
                        buf = data[pos:]
                        break
                    _fr_add(fr, leaf_hash(data[pos:j]))
                    pos = j + 1
                    n += 1
        if n != size:
            raise ProofError("log %s changed while it was read" % log)
        return [x for _, x in fr]

    def _check_rows(self, log, sizes=(), rows=True, base=False, prefix=None):
        """Damaged, as rows(log) raises it, for a log whose rows the writer cannot read (rows False: only for one
        whose last row does not end with a newline, as _lines raises it); the log read as a stream (L-1), or not at
        all when this writer's record of it holds. Returns its _LogState (None: no file)."""
        ls = self._state(log, sizes=sizes, prefix=prefix)
        if ls is None:
            return None
        if ls.partial:
            raise Damaged(log, self._first_row(log, ls.first + b"\n") + ls.nl,
                          "its last row does not end with a newline")
        if rows and ls.damaged is not None:
            raise Damaged(log, *ls.damaged)
        if base and ls.base_err is not None:
            raise Damaged(log, *ls.base_err)
        return ls

    # ------------------------------------------------------------ rows

    def logs(self):
        names = self.root.listdir("logs") or []
        return sorted(n[:-6] for n in names if n.endswith(".jsonl") and fmt.LOG_NAME.fullmatch(n[:-6]))

    def _lines(self, log, data=None):
        """A log's lines (each row's bytes, without its newline), or None if the place has no such log. A log whose
        last row does not end with a newline is Damaged."""
        data = self.read(fmt.log_path(log)) if data is None else data
        if data is None:
            return None
        if data and not data.endswith(b"\n"):
            raise Damaged(log, self._first_row(log, data) + data.count(b"\n"),
                          "its last row does not end with a newline")
        return data.split(b"\n")[:-1] if data else []

    @staticmethod
    def _first_row(log, data):
        """The seq of a log file's first row: 0, or a cut log's cut (OFF-2), so that a row is named by its seq."""
        if log in fmt.NEVER_OFFLOADED or not data:
            return 0
        first = checker._first_seq(data)
        return first if first is not None and first >= 0 else 0

    @staticmethod
    def _parse(log, i, line):
        """Row i of a log, as the writer reads it: Damaged when it is not JSON the format reads, not an object, or
        lacks what a writer reads in it (a type, a time and data; in the lock log a change's target and digests; in
        the growth log a proposal's id, digest and target, and a decision's id)."""
        try:
            row = jcs.loads(line, ints_only=True)
        except jcs.JCSError as e:
            raise Damaged(log, i, "it is not JSON the format reads: %s" % e) from None
        if not isinstance(row, dict):
            raise Damaged(log, i, "it is not a JSON object")
        if not (isinstance(row.get("type"), str) and isinstance(row.get("time"), str)
                and isinstance(row.get("data"), dict)):
            raise Damaged(log, i, "it does not hold a type, a time and an object of data")
        d, typ = row["data"], row["type"]
        digest = (lambda v: v is None or isinstance(v, str))
        if log == "lock" and typ == "change" and not (isinstance(d.get("target"), str) and digest(d.get("to"))
                                                       and digest(d.get("from"))):
            raise Damaged(log, i, "a change row without a target, and a from and to that are digests or null")
        if log == "growth" and typ in ("propose", "accept", "decline") and not isinstance(d.get("id"), str):
            raise Damaged(log, i, "a %s row without an id" % typ)
        if log == "growth" and typ == "propose" and not (isinstance(d.get("sha256"), str)
                                                         and isinstance(d.get("target"), str)):
            raise Damaged(log, i, "a propose row without its digest and target")
        return row

    def _base(self, log, data=None):
        """(k, frontier hashes, final checkpoint bytes) for a log whose rows before k were offloaded (SPEC.md OFF-2,
        OFF-3), read from the record log's offloaded rows as the checker reads them (check.log_base); None for a log
        that holds every row from row 0. A file that begins at a row no offloaded row's cut gives is Damaged."""
        if log in fmt.NEVER_OFFLOADED:
            return None
        if data is None:
            # only the file's first line is read (its first row's seq), never the whole log
            first = self._first_line(fmt.log_path(log))
            data = (first + b"\n") if first else (b"" if first is None else self._first_or_newline(log))
        try:
            return checker.log_base(self.read(fmt.log_path("record")), log, data)
        except ValueError as e:
            raise Damaged(log, self._first_row(log, data), str(e)) from None

    def _first_or_newline(self, log):
        """b"" for an empty log file, b"\\n" for one whose first line is empty (the first line is b"" in both)."""
        st = self.root.stat(fmt.log_path(log))
        return b"\n" if st is not None and st.st_size else b""

    def _tail(self, log, new=False):
        if log not in self._tails:
            # the log read as a stream, its last row kept (L-1): never the whole file held
            ls = self._check_rows(log, rows=False, base=True)
            if ls is None and not new:
                raise NotUsable("the place has no log %r" % log)
            k = ls.base[0] if ls is not None and ls.base else 0
            n, prev, last, row = k, fmt.GENESIS, None, None
            if ls is not None and ls.nl:
                n = k + ls.nl
                prev = fmt.digest(ls.last)
                row = self._parse(log, n - 1, ls.last)
                last = row["time"]
            elif k:
                raise NotUsable("log %s holds no row past its cut at %d: its next row's prev would be the digest of "
                                "row %d, which only the archive holds (SPEC.md OFF-2: a cut leaves at least one row)"
                                % (log, k, k - 1))
            self._tails[log] = [n, prev, last, row]      # rows, the last row's digest, its time, the row itself
        return self._tails[log]

    def _new_member(self, rel):
        """MEM-7: refuse a new member past the bound on the number of members, before it is written."""
        if self.root.exists(rel):
            return
        if self._members is None:
            self._members = len(self.member_files(read=False))
        if self._members + 1 > fmt.MAX_MEMBERS:
            raise DiscError("%s would be member %d, more than the %d a disc may have (SPEC.md MEM-7): nothing was "
                            "written" % (rel, self._members + 1, fmt.MAX_MEMBERS))

    def _added(self, rel):
        if self._members is not None:
            self._members += 1

    def _row(self, log, type_, data, time):
        """One row's line, after every rule the checker applies to a row's type, data and time (see the module's
        docstring); DiscError, naming the rule, for one that breaks a rule. Moves the log's tail on."""
        if not isinstance(type_, str) or not fmt.ROW_TYPE.fullmatch(type_):
            raise DiscError("%r is not a row type (lowercase letters, digits, _ . and -, starting with a letter, up "
                            "to 64; SPEC.md ROW-1): nothing was written" % (type_,))
        if not isinstance(data, dict):
            raise DiscError("a row's data is a JSON object (SPEC.md ROW-1): nothing was written")
        if not isinstance(time, str) or not fmt.is_time(time):
            raise DiscError("%r is not a time (SPEC.md ROW-1): nothing was written" % (time,))
        if fmt.time_seconds(time) > fmt.MAX_MTIME:
            raise DiscError("time %s is later than the latest time an export can carry, 8^11 - 1 seconds after 1970 "
                            "(SPEC.md MAN-3): nothing was written" % time)
        tail = self._tail(log)
        if tail[2] is not None and time < tail[2]:
            raise DiscError("time %s is earlier than the last row of log %s (%s) (SPEC.md ROW-5): nothing was "
                            "written" % (time, log, tail[2]))
        self._profile_rules(log, tail, type_, data, time)
        row = {"data": data, "prev": tail[1], "seq": tail[0], "time": time, "type": type_}
        try:
            line = jcs.dumps(row)
            jcs.loads(line, ints_only=True)              # integers only, within 2**53; no U+FEFF; at most 64 levels
        except jcs.JCSError as e:
            raise DiscError("a %s row of log %s is not JSON the format accepts: %s (SPEC.md %s): nothing was written"
                            % (type_, log, e, e.rule or "ROW-2")) from None
        if len(line) > fmt.MAX_ROW:
            raise DiscError("a row is longer than 1 MiB (SPEC.md ROW-2): nothing was written")
        no_key_marks("a %s row of log %s" % (type_, log), line)
        tail[0], tail[1], tail[2], tail[3] = tail[0] + 1, fmt.digest(line), time, row
        return line

    def _profile_rules(self, log, tail, type_, data, time):
        """The rules the checker applies to a row because of its profile and its type (SEAL-1 and SEAL-2 in an
        agent disc's record; SRUN-8 and SRUN-12 in a sealed-run disc)."""
        profile = self.settings["profile"] if self.settings else fmt.PROFILE_AGENT
        if profile == fmt.PROFILE_SEALED_RUN:
            if log == "growth":
                raise DiscError("a sealed run does not grow: its growth log stays empty (SPEC.md SRUN-12): nothing "
                                "was written")
            if log == "record":
                self._event_rules(tail, type_, data, time)
            return
        if log == "record" and type_ == "seal":
            pair = {"name": str, "sha256": str}
            if set(data) != {"harness", "brain", "papers"} or not all(
                    isinstance(data[k], dict) and set(data[k]) == set(pair) and isinstance(data[k]["name"], str)
                    and fmt.is_digest(data[k]["sha256"]) for k in ("harness", "brain")) \
                    or not fmt.is_digest(data["papers"]):
                raise DiscError("a seal row holds exactly harness and brain (each name and sha256) and papers "
                                "(SPEC.md SEAL-1): nothing was written")
            reached = self._reached().get(data["papers"])
            if reached is None:
                raise DiscError("the seal row names papers the owner never signed (SPEC.md SEAL-2): nothing was "
                                "written")
            if reached > time:
                raise DiscError("the seal row's time %s is earlier than the change that reached its papers (%s) "
                                "(SPEC.md SEAL-2): nothing was written" % (time, reached))

    def _event_rules(self, tail, type_, data, time):
        """SRUN-8 for one row of a sealed-run disc's record: never a seal row; its data exactly {event}; the event's
        type, seq, prev and t_ms follow the event before; the row's time is the start plus t_ms."""
        from .profiles import sealed_run as S

        def no(why):
            raise DiscError("%s (SPEC.md SRUN-8): nothing was written" % why)
        if type_ == "seal":
            no("a sealed-run disc's record holds no seal row: its candidates' fingerprints are their intake records")
        ev = data.get("event")
        if set(data) != {"event"} or not isinstance(ev, dict):
            no("a sealed-run disc's record row holds exactly one event, as {\"event\": {...}}")
        if ev.get("type") != type_:
            no("the event's type is not the row's type")
        seq = ev.get("seq")
        if not isinstance(seq, int) or isinstance(seq, bool) or seq != tail[0]:
            no("the event's seq is not %d, its row's" % tail[0])
        before = tail[3]["data"].get("event") if isinstance(tail[3], dict) and isinstance(
            tail[3].get("data"), dict) else None
        if tail[0] and not isinstance(before, dict):
            no("the row before holds no event to chain to")
        if ev.get("prev") != (S.event_digest(before) if tail[0] else fmt.GENESIS):
            no("the event's prev is not the digest of the event before")
        t_ms = ev.get("t_ms")
        if not isinstance(t_ms, int) or isinstance(t_ms, bool) or t_ms < 0 or (
                tail[0] and isinstance(before.get("t_ms"), int) and t_ms < before["t_ms"]):
            no("the event's t_ms is not an integer, from 0, and not less than the event before's")
        try:
            start = S.parse_document(self.read(S.OPEN))["schedule"]["start"]
        except Exception:                                  # noqa: BLE001 -- no open envelope to read the start from
            start = None
        if S.iso_seconds(start) is None:
            no("the open envelope's start cannot be read, so the row's time cannot be checked")
        if time != S.row_time(start, t_ms):
            no("the row's time is not the start (%s) plus its event's t_ms (%s)" % (start, S.row_time(start, t_ms)))

    def _reached(self):
        """{papers fingerprint: the time of the change that first reached it} over the ledger (section 11.1)."""
        state, out = {}, {}
        for r in self.rows("lock"):
            if r["type"] != "change":
                continue
            d = r["data"]
            if d["target"].startswith("paper:"):
                if d["to"] is None:
                    state.pop(d["target"][6:], None)
                else:
                    state[d["target"][6:]] = d["to"]
            out.setdefault(fmt.papers_fingerprint(state), r["time"])
        return out

    # the rows append does not write: each has its own command, which builds and signs its data
    OWN_COMMANDS = {"lock": "the lock log's rows are roles and change rows, each with an approval: write them with "
                            "trigpoint-disc change, caps, reflection, witnesses or roles (SPEC.md LOCK-2, CHG-1)",
                    "growth": "the growth log's rows are propose, accept and decline: write them with trigpoint-disc "
                              "propose or decide (SPEC.md GROW-1)"}

    def _generic(self, log, types):
        if log in self.OWN_COMMANDS:
            raise DiscError(self.OWN_COMMANDS[log] + ": nothing was written")
        profile = self.settings["profile"] if self.settings else fmt.PROFILE_AGENT
        if fmt.OFFLOADED in types:
            raise DiscError("an offloaded row is written only in the record log, by trigpoint-disc offload (the "
                            "library's rollover.write_offloaded), which checks the archive it names first (SPEC.md "
                            "OFF-4): append writes none: nothing was written")
        if log == "record" and "seal" in types and profile == fmt.PROFILE_AGENT:
            raise DiscError("a seal row is written by trigpoint-disc seal, which computes its papers fingerprint "
                            "(SPEC.md SEAL-1, SEAL-2): append writes no seal row: nothing was written")

    @_writes
    def append(self, log, type_, data, time=None):
        """Append one row of a type the format leaves free (any row type but the lock and growth logs' and, in an
        agent disc's record, seal). Returns its seq."""
        self._generic(log, [type_])
        return self._append(log, [(type_, data, time or fmt.now())])

    @_writes
    def append_many(self, log, rows):
        """Append (type, data, time) rows in one write, as append does. Returns the last seq."""
        self._generic(log, [r[0] for r in rows])
        return self._append(log, rows)

    def _append(self, log, rows):
        """Append rows to a log, after every check of every row: a refused append writes nothing, and a new log's
        file is made only with its rows in it (never an empty file left by a refusal)."""
        if not fmt.LOG_NAME.fullmatch(log):
            raise DiscError("%r is not a log name (a lowercase letter, then up to 31 lowercase letters, digits and -) "
                            "(SPEC.md MEM-2): nothing was written" % (log,))
        rel = fmt.log_path(log)
        new = not self.root.exists(rel)
        if new:
            self._new_member(rel)
            self.root.writable(rel)
        else:
            self.root.writable(rel, append=True)
        saved = list(self._tail(log, new=new))
        try:
            out = b"".join(self._row(log, t, d, tm) + b"\n" for t, d, tm in rows)
        except Exception:
            if new:
                self._tails.pop(log, None)
            else:
                self._tails[log] = saved
            raise
        try:
            if new:
                no_key_marks(rel, out)
                self.root.write(rel, out, new=True)
                self._added(rel)
            else:
                before, after = self.root.append(rel, out)
                w = _WATCH.get(os.path.realpath(os.path.join(self.path, *rel.split("/"))))
                if w is not None:
                    w.append(out)                       # a drop is rewriting this log: the rows it may carry over
                self._appended(rel, before, after, out)
        except BaseException:
            self._tails.pop(log, None)
            self._logstates().pop(rel, None)
            raise
        return self._tails[log][0] - 1

    def _appended(self, rel, before, after, out):
        """Carry this command's reading of a log, and this writer's record of it, over its own append (L-1): the
        bytes it wrote follow the bytes it read. The record says no more than that: the next command reads the file
        again and takes it only when the file's first bytes have its digest (_state). When the file was not the size
        read just before the write, both are dropped."""
        snap = self.__dict__.setdefault("_snap", {}) if getattr(self, "_in_command", False) else {}
        for ls in {id(x): x for x in (snap.get(rel), self._logstates().get(rel)) if x is not None}.values():
            if ls.partial or before.st_size != ls.size or after.st_size != before.st_size + len(out):
                snap.pop(rel, None)
                self._logstates().pop(rel, None)
                return
            lines = out.split(b"\n")[:-1]
            ls.h.update(out)
            ls.digest = ls.h.copy().digest()
            ls.size += len(out)
            ls.nl += len(lines)
            for ln in lines:
                _fr_add(ls.frontier, leaf_hash(ln))
            ls.n += len(lines)
            if lines:
                if not ls.first and before.st_size == 0:
                    ls.first = lines[0]
                ls.last = lines[-1]
            ls.marked = tuple(sorted(set(ls.marked) | {m for m in fmt.SECRET_MARKERS if m in out}))

    def rows(self, log, strict=True):
        """A log's rows, each read as the writer reads it (Damaged for one it cannot read; with strict False, such a
        row is passed over)."""
        try:
            lines = self._lines(log) or []
        except Damaged:
            if strict:
                raise
            data = self.read(fmt.log_path(log)) or b""
            lines = data.split(b"\n")
        out = []
        k = self._first_row(log, b"\n".join(lines[:1]))
        for i, x in enumerate(lines):
            try:
                out.append(self._parse(log, k + i, x))
            except Damaged:
                if strict:
                    raise
        return out

    # ------------------------------------------------------------ papers, caps, growth, seals

    def papers_state(self):
        state = {}
        for r in self.rows("lock"):
            if r["type"] != "change":
                continue
            d = r["data"]
            if d["target"].startswith("paper:"):
                if d["to"] is None:
                    state.pop(d["target"][6:], None)
                else:
                    state[d["target"][6:]] = d["to"]
        return state

    def caps_state(self):
        cur = None
        for r in self.rows("lock"):
            if r["type"] == "change" and r["data"]["target"] == "caps":
                cur = r["data"]["to"]
        return cur

    def _ledger_check(self, target, to):
        """LOCK-2: the papers held after each change, summed over the ledger's changes, with this one, stay within
        the bound a checker reads (else no papers fingerprint is computed and the disc fails)."""
        state, work = {}, 0
        for r in self.rows("lock"):
            if r["type"] != "change":
                continue
            d = r["data"]
            if d["target"].startswith("paper:"):
                if d["to"] is None:
                    state.pop(d["target"][6:], None)
                else:
                    state[d["target"][6:]] = d["to"]
            work += len(state)
        if target.startswith("paper:"):
            if to is None:
                state.pop(target[6:], None)
            else:
                state[target[6:]] = to
        work += len(state)
        if work > fmt.MAX_LEDGER:
            raise DiscError("this change would make the ledger's states hold %d papers, summed over its changes, more "
                            "than the %d a checker reads (SPEC.md LOCK-2): nothing was written" % (work, fmt.MAX_LEDGER))

    def _carries_out(self, growth, target, time):
        """GROW-5: a change naming a proposal carries out one accepted, for the same target, no later than it."""
        for r in self.rows("growth"):
            if r["type"] == "accept" and r["data"]["id"] == growth:
                break
        else:
            raise DiscError("proposal %r has not been accepted (SPEC.md GROW-5): nothing was written" % growth)
        proposed = [p["data"]["target"] for p in self.rows("growth")
                    if p["type"] == "propose" and p["data"]["id"] == growth]
        if proposed and proposed[0] != target:
            raise DiscError("proposal %r was for %s, not %s (SPEC.md GROW-5): nothing was written"
                            % (growth, proposed[0], target))
        if r["time"] > time:
            raise DiscError("this change, at %s, would carry out proposal %r before it was accepted (at %s) (SPEC.md "
                            "GROW-5): nothing was written" % (time, growth, r["time"]))

    # ------------------------------------------------------------ roles and approvals

    def roles_rows(self):
        return [r for r in self.rows("lock") if r["type"] == "roles"]

    def roles_in_force(self, lock_row=None):
        """The roles in force (ROLE-6): at the end of the lock log, or, given lock_row (the digest of a lock row, as
        a growth decision names it), the last roles statement at or before that row; None if there is none (or no
        lock row has that digest). Parsed as roles.read_roles gives it."""
        rows = self.rows("lock")
        if lock_row is not None:
            idx = self._index("lock").get(lock_row)
            if idx is None:
                return None
            rows = rows[:idx + 1]
        rr = [r for r in rows if r["type"] == "roles"]
        if not rr:
            return None
        parsed, _ = R.read_roles(rr[-1]["data"])
        return parsed

    def _index(self, log):
        """{the digest of each row's line: its index} for a log (a decision names rows by these)."""
        data = self.read(fmt.log_path(log)) or b""
        return {fmt.digest(x): i for i, x in enumerate(data.split(b"\n")[:-1])}

    def _growth_marks(self):
        """[(lock row index, growth_row index)] for each roles statement: where the growth log stood when the owner
        approved it (-1: empty; None: a growth_row that names no growth row, which the checker refuses)."""
        gidx = self._index("growth")
        out = []
        for i, r in enumerate(self.rows("lock")):
            if r["type"] != "roles":
                continue
            gr = (r["data"].get("decision") or {}).get("growth_row")
            out.append((i, -1 if gr == fmt.GENESIS else gidx.get(gr)))
        return out

    def agent(self):
        """The disc's agent value (APR-11)."""
        rr = self.roles_rows()
        return R.agent_of(rr[0]["data"]) if rr else None

    def _nonces(self):
        out = set()
        for log in ("lock", "growth"):
            for r in self.rows(log):
                d = r["data"].get("decision") if isinstance(r.get("data"), dict) else None
                if isinstance(d, dict) and isinstance(d.get("nonce"), str):
                    out.add(d["nonce"])
        return out

    def _authorise(self, row_type, data, approval, time, allowed, want, agent, log_keys, what, reason=None,
                   line=None, lock_row=None, growth_row=None, pq=None, pq_new=None):
        """The row's data with its decision and approval (section 11), after every check the checker makes of them
        (APR-10 to APR-15); DiscError, naming the rule, when one fails. With a Propose source, Proposed carries the
        decision object and nothing is written. A key file is refused, before anything is signed, when it is a log
        key, or a key the roles in force do not authorise for this decision: the writer never makes an approval with
        a key it holds for another role (APR-16). want holds the after_row its row needs (the log's last row); a
        decision made here names lock_row (a growth decision) and growth_row (a roles statement) as given; a decision
        made elsewhere must name the place it was made for, or it is refused, to be made again. pq: the pq of the roles
        that judge the row; pq_new: the pq a roles statement introduces (a first or another pq key, PQ-7), whose key
        must sign the same decision as approval_pq_new."""
        src = _source(approval)
        needs_pq = pq is not None and pq.requires(row_type)
        if isinstance(src, R.LocalKey):
            if pq_new is not None:
                raise DiscError("this roles statement names the pq key %s, and a statement that sets or replaces the "
                                "pq key carries an approval_pq_new by the new key over the same decision, the proof "
                                "that it can sign (a pq key nobody holds would freeze the lock log for good); this "
                                "writer never makes one: print the decision with trigpoint-disc decision, have it "
                                "signed elsewhere, and record it with --approval (SPEC.md PQ-7): nothing was signed or "
                                "written" % pq_new.key.label)
            if needs_pq:
                raise DiscError("the roles that judge this %s decision require an approval_pq by the pq key %s beside "
                                "the classical approval, and this writer never makes one: print the decision with "
                                "trigpoint-disc decision, have it signed elsewhere by an approver's key and by the pq "
                                "key, and record both with --approval (SPEC.md PQ-4): nothing was signed or written"
                                % (row_type, pq.key.label))
            if src.kind == "ed25519" and src.fingerprint in log_keys:
                raise DiscError("this is the disc's log key: it signs checkpoints and the manifest, and never approves "
                                "a decision (SPEC.md ROLE-4, APR-16): nothing was written")
            if src.id not in allowed:
                raise DiscError("the key %s is not one the roles in force authorise to approve %s (they authorise %s) "
                                "(SPEC.md APR-15): nothing was written"
                                % (src.label, what, ", ".join(R.label(*k) for k in sorted(allowed)) or "no key"))
            sp = R.scope_problem(allowed[src.id], row_type)
            if sp is not None:
                raise DiscError("%s (SPEC.md %s): nothing was written" % (sp[1], sp[0]))
            decision = R.make_decision(want, agent, time, R.later(time, R.DEFAULT_MINUTES), key=src, reason=reason,
                                       line=line, lock_row=lock_row, growth_row=growth_row)
            appr = src.approve(A.decision_hash(decision))
        elif isinstance(src, R.Propose):
            decision = R.make_decision(want, agent, src.issued_at, src.expires_at, nonce=src.nonce, reason=reason,
                                       line=line, lock_row=lock_row, growth_row=growth_row)
            problems = R.decision_problems(decision, want, agent, None, decline=row_type == "decline")
            if problems:
                raise DiscError("this decision could not be recorded: %s (SPEC.md %s)" % (problems[0][1],
                                                                                         problems[0][0]))
            if decision["nonce"] in self._nonces():
                raise DiscError("the nonce is used by a decision this disc already records (SPEC.md APR-14)")
            # the keys that may sign it are those whose scope holds it (ROLE-9): a scoped approver is never named
            allowed = {k: v for k, v in allowed.items() if R.scope_problem(v, row_type) is None}
            raise Proposed(decision, allowed, log_keys, statement=R.statement(data),
                           pq_key=pq.key.label if needs_pq else None,
                           pq_new_key=pq_new.key.label if pq_new is not None else None)
        else:
            decision, appr = src.decision, src.approval
            if isinstance(decision, dict) and "after_row" in decision and decision["after_row"] != want["after_row"]:
                log = "lock" if row_type in ("roles", "change") else "growth"
                raise DiscError("this decision was made for the place after row %s of the %s log, but that log's last "
                                "row is now %s: a decision binds its place, so one overtaken by another row is made "
                                "again (run trigpoint-disc decision again, approve the new decision, and record "
                                "that) (SPEC.md APR-12): nothing was written"
                                % (decision["after_row"], log, want["after_row"]))
        problems = R.decision_problems(decision, want, agent, time, decline=row_type == "decline")
        if problems:
            raise DiscError("the decision cannot be recorded: %s (SPEC.md %s): nothing was written"
                            % (problems[0][1], problems[0][0]))
        if decision["nonce"] in self._nonces():
            raise DiscError("the decision's nonce is used by a decision this disc already records: each decision is "
                            "recorded once (SPEC.md APR-14): nothing was written")
        bad = R.approval_problem(appr, A.decision_hash(decision), allowed)
        if bad is not None:
            raise DiscError("the approval cannot be recorded: %s (SPEC.md %s): nothing was written" % (bad[1], bad[0]))
        sp = R.scope_problem(allowed[(appr["kind"], appr["key"])], row_type)
        if sp is not None:
            raise DiscError("the approval cannot be recorded: %s (SPEC.md %s): nothing was written" % (sp[1], sp[0]))
        out = dict(data)
        out["decision"], out["approval"] = decision, appr
        appr_pq = getattr(src, "approval_pq", None)
        appr_new = getattr(src, "approval_pq_new", None)
        h = A.decision_hash(decision)
        state = self._pq_state()
        why = self._pq_why(row_type, data, decision, appr_pq, h, pq, state)
        if why is None:
            why = self._pq_new_why(decision, appr_new, h, pq_new, state)
        if why is not None:
            raise DiscError("the approval_pq cannot be recorded: %s (SPEC.md %s): nothing was written"
                            % (why[1], why[0]))
        if appr_pq is not None:
            out["approval_pq"] = appr_pq         # exactly as given (APR-16): this writer never makes one
        if appr_new is not None:
            out["approval_pq_new"] = appr_new
        return out

    def _pq_state(self):
        """What PQ-5 and PQ-6 judge a new approval_pq against: (uses, order, bind, counts), as roles.index_problem and
        roles.pq_maxima read them, from every approval_pq and approval_pq_new on this disc and every decision's
        binding to the other log. The indices are read from the signatures without verifying them again: the writer
        checked each when it recorded it, and a place whose rows were changed since (by someone with no key) is one
        whose own check fails; in such a place an index read here could be one no valid signature carries, which can
        only make the writer refuse more, never record a reuse or a falling index."""
        from . import hss
        uses, order, bind, counts = {}, {"lock": {}, "growth": {}}, {"lock": {}, "growth": {}}, {}
        idx_of = {"lock": self._index("lock"), "growth": self._index("growth")}
        for log in ("lock", "growth"):
            rows = self.rows(log)
            counts[log] = len(rows)
            for i, r in enumerate(rows):
                d = r["data"] if isinstance(r.get("data"), dict) else {}
                dec = d.get("decision") if isinstance(d.get("decision"), dict) else {}
                ref = dec.get("lock_row") if log == "growth" else dec.get("growth_row")
                b = idx_of["lock" if log == "growth" else "growth"].get(ref) if isinstance(ref, str) else None
                if b is not None:
                    bind[log][i] = b
                for name in ("approval_pq", "approval_pq_new"):
                    ap = d.get(name)
                    if not isinstance(ap, dict) or not isinstance(ap.get("sig"), str):
                        continue
                    try:
                        sig = note.b64decode(ap["sig"])
                    except note.NoteError:
                        continue
                    idx = hss.index_of(sig)
                    if idx is not None:
                        where = "%s row %d" % (log, i)
                        R.note_index(uses, ap.get("key"), idx, sig, where)
                        order[log].setdefault(i, []).append((ap.get("key"), idx, where))
        return uses, order, bind, counts

    def _order_why(self, state, fp, log, binding, index, what):
        """PQ-5's order half for a new row of log, binding the other log's row `binding` (or None)."""
        _uses, order, bind, counts = state
        m = R.pq_maxima(order, bind, counts, fp)
        other = "growth" if log == "lock" else "lock"
        v = m[log][-1] if m[log] else -1
        if binding is not None and 0 <= binding < len(m[other]):
            v = max(v, m[other][binding])
        if index < v:
            return ("PQ-5", "its %s by the pq key %s uses index %d, below the index %d of the same key on a row that "
                    "comes before it (in its log, or at or before the row of the other log its decision names): a pq "
                    "key's indices rise" % (what, R.label(R.PQ_KIND, fp), index, v))
        return None

    def _binding(self, row_type, decision):
        """The row of the other log a decision binds (PQ-5): a growth decision's lock_row, a roles statement's
        growth_row; None for a change, or for the genesis value."""
        ref = decision.get("lock_row") if row_type in ("accept", "decline") else \
            decision.get("growth_row") if row_type == "roles" else None
        if not isinstance(ref, str):
            return None
        return self._index("lock" if row_type in ("accept", "decline") else "growth").get(ref)

    def _pq_why(self, row_type, data, decision, appr_pq, h, pq, state):
        """(identifier, why) when a row's approval_pq (None: it has none) would fail PQ-2, PQ-4, PQ-5 or PQ-6 under
        pq, the pq of the roles that judge it; None when it holds or none is needed. A build with no HSS verifier
        records none (it cannot check it)."""
        if appr_pq is None:
            if pq is not None and pq.requires(row_type):
                return ("PQ-4", "the roles that judge this %s decision require an approval_pq by the pq key %s, and "
                        "none was given: a classical approval alone does not approve it; sign H with the pq key "
                        "too, and give it as approval_pq in the approval file" % (row_type, pq.key.label))
            return None
        bad, index, sig = R.approval_pq_problem(appr_pq, h, pq)
        if bad == R.NOT_CHECKED:
            return ("PQ-2", "the approval_pq is of the kind %s: %s, so it is not recorded" % (R.PQ_KIND,
                                                                                         R.NOT_CHECKED))
        if bad is not None:
            return bad
        problems = R.index_problem(state[0], pq.key.fingerprint, index, sig, R.replaces_pq(data, pq), row_type)
        if problems:
            return problems[0]
        log = "lock" if row_type in ("change", "roles") else "growth"
        return self._order_why(state, pq.key.fingerprint, log, self._binding(row_type, decision), index,
                               "approval_pq")

    def _pq_new_why(self, decision, appr_new, h, pq_new, state):
        """PQ-7 for a roles statement: (identifier, why) when it introduces a pq key (pq_new) and carries no
        approval_pq_new by that key that holds, or carries one when it introduces none; None otherwise."""
        if appr_new is None:
            if pq_new is not None:
                return ("PQ-7", "this roles statement names the pq key %s, which the roles in force do not, and no "
                        "approval_pq_new by that key was given: a statement that sets or replaces the pq key carries "
                        "the new key's signature of the same decision, the proof that someone can sign with it"
                        % pq_new.key.label)
            return None
        if pq_new is None:
            return ("PQ-7", "an approval_pq_new was given, but this is not a roles statement that names a new pq key")
        bad, index, sig = R.approval_pq_problem(appr_new, h, pq_new, "approval_pq_new", "PQ-7")
        if bad == R.NOT_CHECKED:
            return ("PQ-2", "the approval_pq_new is of the kind %s: %s, so it is not recorded" % (R.PQ_KIND,
                                                                                             R.NOT_CHECKED))
        if bad is not None:
            return bad
        problems = R.index_problem(state[0], pq_new.key.fingerprint, index, sig, False, "roles", "approval_pq_new")
        if problems:
            return problems[0]
        return self._order_why(state, pq_new.key.fingerprint, "lock", self._binding("roles", decision), index,
                               "approval_pq_new")

    def decision_facts(self, decision, now=None):
        """For a signing tool given this place beside a decision file (trigpoint-disc approve --place): the decision
        checked against the place as it stands, before anything is signed. Checked: its form (APR-10); its agent
        is this disc's (APR-11); it says what a row here would do, so far as the place can tell before the row is
        written: its item names a lock row (`roles`, `change`) or a proposal the growth log holds and has not
        decided, its target is that row's, its before_sha256 is what the target holds now, and for a growth decision
        its after_sha256 is the proposal's digest (APR-12); its after_row is the last row of its log now (APR-12:
        one overtaken is made again); a growth decision's lock_row and a roles statement's growth_row name rows of
        the other log in the order ROLE-6 and ROLE-8 ask; it has not expired by `now` (this machine's clock, APR-13);
        and its nonce is new to this disc (APR-14). Not checked, because the place does not hold it until the row is
        written: after_sha256 of a change or a roles statement, and diff_sha256 (the command that records the
        approval checks both). Returns (allowed, log_keys): {(kind, fingerprint): Key} the roles at the decision's
        place authorise to approve it, and the fingerprints of the log key there. DiscError, naming the rule, when a
        check fails."""
        why = R.fields_problem(decision, R.DECISION_FIELDS, "the decision") if isinstance(decision, dict) else \
            "the decision is not a JSON object"
        if why:
            raise DiscError("%s (SPEC.md APR-10): nothing was signed" % why)
        item = decision["item"]

        def no(rule, msg):
            raise DiscError("the decision is not one for this place as it stands: %s (SPEC.md %s): nothing was "
                            "signed" % (msg, rule))

        if item in ("roles", "change"):
            log = "lock"
            force = self.roles_in_force()
            if force is None:
                no("ROLE-6", "the place has no roles statement, so no key can approve a lock row")
            if item == "roles":
                rr = self.roles_rows()
                want = {"item": "roles", "action": "approve", "target": "roles",
                        "before_sha256": R.statement_digest(rr[-1]["data"])}
                allowed = force["owners"]
                if "growth_row" in decision and isinstance(decision["growth_row"], str):
                    try:
                        self._growth_row_check(decision["growth_row"])
                    except DiscError as e:
                        raise DiscError(str(e).replace("nothing was written", "nothing was signed")) from None
            else:
                target = decision["target"]
                if not isinstance(target, str):
                    no("APR-12", "its target is not a string")
                if target.startswith("paper:"):
                    frm = self.papers_state().get(target[6:])
                elif target == "caps":
                    frm = self.caps_state()
                elif target in R.VALUE_TARGETS:
                    cur = self._values()[target]
                    frm = None if cur is None else R.value_digest(cur)
                else:
                    no("APR-12", "its target %s is no ledger target (paper:<name>, caps, reflection, witnesses, "
                       "sealed-run)" % jcs.dumps(target).decode()[:80])
                want = {"item": "change", "action": "approve", "target": target, "before_sha256": frm}
                allowed = force["approvers"]
            log_keys = {force["log"].fingerprint}
        elif isinstance(item, str) and item.startswith(R.ITEM_PROPOSAL):
            log = "growth"
            pid = item[len(R.ITEM_PROPOSAL):]
            props = [r for r in self.rows("growth") if r["type"] == "propose" and r["data"]["id"] == pid]
            if not props:
                no("GROW-2", "it decides proposal %s, which the growth log does not hold" % jcs.dumps(pid).decode()[:80])
            if any(r["type"] in ("accept", "decline") and r["data"]["id"] == pid for r in self.rows("growth")):
                no("GROW-2", "proposal %s is decided already" % jcs.dumps(pid).decode()[:80])
            want = {"item": item, "action": decision["action"] if decision["action"] in ("approve", "decline")
                    else "approve", "target": props[0]["data"]["target"], "before_sha256": None,
                    "after_sha256": props[0]["data"]["sha256"]}
            lock_row = decision.get("lock_row")
            force = self.roles_in_force(lock_row) if isinstance(lock_row, str) else None
            if force is None:
                no("ROLE-6", "its lock_row names no lock row of this disc at or after a roles statement")
            try:
                self._lock_row_check(lock_row)
            except DiscError as e:
                raise DiscError(str(e).replace("nothing was written", "nothing was signed")) from None
            allowed, log_keys = force["approvers"], {force["log"].fingerprint}
        else:
            no("APR-12", "its item %s names no row a decision approves (roles, change, or proposal:<id>)"
               % jcs.dumps(item).decode()[:80])
        want["after_row"] = self._tail(log)[1]
        problems = R.decision_problems(decision, want, self.agent(), now or fmt.now(),
                                       decline=decision["action"] == "decline")
        if problems:
            rule, msg = problems[0]
            if rule == "APR-13" and "expired" in msg:
                msg = "it expired (%s) by this machine's clock (%s)" % (decision["expires_at"], now or fmt.now())
            no(rule, msg)
        if decision["nonce"] in self._nonces():
            no("APR-14", "its nonce is used by a decision this disc already records")
        # a key whose scope doesn't hold this row is not one the roles authorise for it (ROLE-9, APR-16)
        # an accept's action is "approve" on a proposal item (roles.py): its row is an accept (round 15 reader M1)
        row_type = "change" if item == "change" else (
            "decline" if decision["action"] == "decline" else "accept") if str(item).startswith("proposal:") else None
        if row_type is not None:
            allowed = {k: v for k, v in allowed.items() if R.scope_problem(v, row_type) is None}
        return allowed, log_keys

    def _lock_row_check(self, lock_row):
        """ROLE-8 for a growth decision to be recorded as the next growth row: the roles statement in force at its
        lock_row is the last one whose growth_row it stands after, and no later roles statement was approved before
        it (else it was overtaken, and is made again)."""
        idx = self._index("lock")[lock_row]
        marks = self._growth_marks()
        k = max(n for n, (i, _) in enumerate(marks) if i <= idx)
        nxt = marks[k + 1][1] if k + 1 < len(marks) else None
        if k + 1 < len(marks) and nxt is None:
            nxt = -1
        why = R.place_problems(k, self._tail("growth")[0], marks[k][1], nxt)
        if why:
            raise DiscError("this growth decision cannot be recorded here: %s (SPEC.md ROLE-8): make the decision "
                            "again: nothing was written" % why[0])

    def _growth_row_check(self, growth_row):
        """ROLE-8 for a roles statement made elsewhere: its growth_row names a growth row (or the genesis value for
        an empty growth log), no earlier than the one the roles statement before it names, and no growth decision has
        been recorded after that row since (else it was overtaken, and is made again)."""
        gidx = self._index("growth")
        g = -1 if growth_row == fmt.GENESIS else gidx.get(growth_row)
        if g is None:
            raise DiscError("the roles statement's growth_row %s names no row of the growth log (SPEC.md ROLE-8): make "
                            "the decision again: nothing was written" % jcs.dumps(growth_row).decode()[:80])
        marks = self._growth_marks()
        if marks and marks[-1][1] is not None and g < marks[-1][1]:
            raise DiscError("the roles statement's growth_row names growth row %d, earlier than the one the roles "
                            "statement before it names (SPEC.md ROLE-8): nothing was written" % g)
        later = [j for j, r in enumerate(self.rows("growth")) if j > g and r["type"] in ("accept", "decline")]
        if later:
            raise DiscError("growth row %d, a growth decision, was recorded after the growth row this roles statement "
                            "was approved after: it was overtaken, so it is made again (run trigpoint-disc decision "
                            "roles again) (SPEC.md ROLE-8): nothing was written" % later[0])

    @_writes
    def change_roles(self, log_key, owners, approvers, approval, time=None, genesis_nonce=None, pq=None):
        """Write a roles statement (section 9.4): the log key, the owners and the approvers, each a roles.Key. The
        first is approved by one of its own owners, and holds genesis_nonce (default fresh); each later one by an
        owner of the one in force before it. Its decision names the growth log's last row (growth_row, ROLE-8). pq:
        a roles.PQ to set or replace the pq key (section 3.3.1); None keeps the pq of the roles in force, if any (once
        set, it is never dropped, PQ-3)."""
        time = time or fmt.now()
        rr = self.roles_rows()
        if not rr and self.rows("lock"):
            raise DiscError("the lock log begins with the disc's first roles statement (SPEC.md ROLE-3)")
        data = {"disc": self.disc, "profile": self.settings["profile"], "seq": len(rr), "log": log_key.entry(),
                "owners": [k.entry() for k in owners], "approvers": [k.entry() for k in approvers]}
        if pq is None and rr and "pq" in rr[-1]["data"]:
            data["pq"] = rr[-1]["data"]["pq"]
        elif pq is not None:
            data["pq"] = pq.value()
        if not rr:
            data["genesis_nonce"] = genesis_nonce or R.random_genesis_nonce()
            why = R.genesis_problem(data)
            if why:
                raise DiscError("%s (SPEC.md ROLE-3): nothing was written" % why)
        parsed, problems = R.read_roles(data, statement_only=True)
        # ROLE-4 across the roles history, before anything is signed, whatever the approval's route (a key file
        # here, an approval made elsewhere, or a decision printed for one)
        problems = problems or R.history_problems(*R.history_marks([R.read_roles(r["data"])[0] for r in rr]),
                                                  parsed)
        if not problems and rr:
            seen = []
            for r in rr:
                fp = ((r["data"].get("pq") or {}).get("key") or {}).get("fingerprint")
                if fp is not None and fp not in seen:
                    seen.append(fp)
            cur_fp = ((rr[-1]["data"].get("pq") or {}).get("key") or {}).get("fingerprint")
            problems = R.pq_history_problems(seen, cur_fp, data, parsed["pq"])
        if problems:
            raise DiscError("this roles statement is not one the checker accepts: %s (SPEC.md %s): nothing was "
                            "written" % (problems[0][1], problems[0][0]))
        if rr:
            current, _ = R.read_roles(rr[-1]["data"])
            allowed, previous, agent = current["owners"], rr[-1]["data"], self.agent()
            logs = {current["log"].fingerprint, parsed["log"].fingerprint}
            judging_pq = current["pq"]
            pq_new = parsed["pq"] if parsed["pq"] is not None and (
                judging_pq is None or judging_pq.key.fingerprint != parsed["pq"].key.fingerprint) else None
        else:
            pq_new = None
            allowed, previous, agent = parsed["owners"], None, R.agent_of(data)
            logs = {parsed["log"].fingerprint}
            judging_pq = parsed["pq"]
        gtail = self._tail("growth")[1]
        src = _source(approval)
        if isinstance(src, R.Given) and isinstance(src.decision, dict) and "growth_row" in src.decision:
            self._growth_row_check(src.decision["growth_row"])
        data = self._authorise("roles", data, src, time, allowed,
                               R.expected("roles", data, previous, after_row=self._tail("lock")[1]), agent,
                               logs, "a roles statement (only an owner does)", growth_row=gtail, pq=judging_pq,
                               pq_new=pq_new)
        seq = self._append("lock", [("roles", data, time)])
        self.settings["log"] = data["log"]["public"]
        return seq

    def _change(self, target, frm, to, approval, time, growth=None, note_text=None, value=None):
        time = time or fmt.now()
        if growth is not None:
            self._carries_out(growth, target, time)
        self._ledger_check(target, to)
        data = {"target": target, "from": frm, "to": to}
        if growth is not None:
            data["growth"] = growth
        if note_text is not None:
            data["note"] = note_text
        if value is not None:
            data["value"] = value
        force = self.roles_in_force()
        if force is None:
            raise DiscError("the disc has no roles statement, so no key can approve a change (SPEC.md ROLE-6): "
                            "nothing was written")
        data = self._authorise("change", data, approval, time, force["approvers"],
                               R.expected("change", data, after_row=self._tail("lock")[1]),
                               self.agent(), {force["log"].fingerprint}, "a change to " + target, pq=force["pq"])
        return self._append("lock", [("change", data, time)])

    @_writes
    def change_paper(self, name, content, approval, time=None, growth=None, note_text=None):
        """Write, replace or (content None) remove a paper, with an approved change."""
        if not fmt.PAPER_NAME.fullmatch(name) or fmt.DO_NOT_NAME.search(name):
            raise DiscError("%r is not a paper name the format allows (%s): nothing was written" % (
                name, "a paper name holds no do-not-name mark (SPEC.md MEM-5)" if fmt.DO_NOT_NAME.search(name) else
                "letters, digits, ., _ and -, starting with a letter or digit, up to 64 (SPEC.md MEM-2)"))
        if content is not None and fmt.is_lessons(name) and fmt.lessons_problem(content):
            raise DiscError("the lessons file %s %s (SPEC.md LESS-1): nothing was written"
                            % (name, fmt.lessons_problem(content)))
        state = self.papers_state()
        frm = state.get(name)
        to = None if content is None else fmt.digest(content)
        if to is None and frm is not None and set(state) == {name}:
            raise DiscError("paper %r is the disc's only paper, and a disc names at least one (SPEC.md MAN-4): add "
                            "another before removing it: nothing was written" % name)
        if frm == to:
            raise DiscError("paper %r would not change: a change's from and to differ (SPEC.md CHG-1): nothing was "
                            "written" % name)
        if content is not None:                     # every check before the change row is written
            no_key_marks("paper %r" % name, content)
            self._new_member("papers/" + name)
        self.root.writable("papers/" + name)
        self.root.writable(fmt.log_path("lock"), append=True)
        seq = self._change("paper:" + name, frm, to, approval, time, growth, note_text)
        if content is None:
            if self.root.exists("papers/" + name):
                self.root.remove("papers/" + name)
        else:
            new = not self.root.exists("papers/" + name)
            self._put("papers/" + name, content)
            if new:
                self._added("papers/" + name)
        return seq

    @staticmethod
    def _caps_rules(caps):
        """LOCK-1 on the caps' values: any JSON value but null."""
        if any(v is None for v in caps.values()):
            raise DiscError("a cap's value is any JSON value but null (SPEC.md LOCK-1): nothing was written")

    @_writes
    def change_caps(self, caps, approval, time=None, growth=None, note_text=None):
        if not isinstance(caps, dict) or not caps or not all(fmt.LIMIT_NAME.fullmatch(k) for k in caps):
            raise DiscError("caps is a non-empty object of named caps, each name lowercase letters, digits and _, "
                            "starting with a letter (SPEC.md LOCK-1): nothing was written")
        self._caps_rules(caps)
        b = jcs.dumps(caps)
        jcs.loads(b, ints_only=True)
        if len(b) > fmt.MAX_CAPS:
            raise DiscError("the caps are %d bytes, more than the %d of lock/caps.json a checker reads (SPEC.md "
                            "LOCK-1): nothing was written" % (len(b), fmt.MAX_CAPS))
        no_key_marks("lock/caps.json", b)
        self._new_member("lock/caps.json")
        frm, to = self.caps_state(), fmt.digest(b)
        if frm == to:
            raise DiscError("the caps would not change: a change's from and to differ (SPEC.md CHG-1): nothing was "
                            "written")
        self.root.writable("lock/caps.json")
        self.root.writable(fmt.log_path("lock"), append=True)
        seq = self._change("caps", frm, to, approval, time, growth, note_text)
        new = not self.root.exists("lock/caps.json")
        self._put("lock/caps.json", b)
        if new:
            self._added("lock/caps.json")
        return seq

    def _value_change(self, target, value, approval, time, note_text):
        if value is not None:
            why = value_refusal(target, value, self.settings["profile"])
            if why:
                raise DiscError("the %s is not one the checker accepts: %s: nothing was written" % (target, why))
        cur = self._values()[target]
        frm = None if cur is None else R.value_digest(cur)
        to = None if value is None else R.value_digest(value)
        if frm == to:
            raise DiscError("the %s would not change: a change's from and to differ (SPEC.md CHG-1): nothing was "
                            "written" % target)
        try:
            jcs.loads(jcs.dumps(value), ints_only=True)
        except (jcs.JCSError, TypeError) as e:
            raise DiscError("the %s is not JSON the format accepts in a row: %s (SPEC.md %s): nothing was written"
                            % (target, e, getattr(e, "rule", None) or "JCS-3")) from None
        seq = self._change(target, frm, to, approval, time, note_text=note_text, value=value)
        if target == "sealed-run":
            self.settings["sealed_run"] = value
        else:
            self.settings[target] = value
        return seq

    @_writes
    def change_reflection(self, reflection, approval, time=None, note_text=None):
        """Set the reflection slot (section 9.3) with an approved change: its value is held in the change row, and
        the manifest's parts.reflection must equal the ledger's (LOCK-3)."""
        why = reflection_refusal(reflection, self.settings["profile"])
        if why:
            raise DiscError("the reflection slot is not one the checker accepts: %s: nothing was written" % why)
        return self._value_change("reflection", reflection, approval, time, note_text)

    @_writes
    def change_witnesses(self, witnesses, approval, time=None, note_text=None):
        """Set (None: remove) the witnesses the disc names (parts.witness.witnesses, PWIT-2) with an approved
        change. An ML-DSA-44 witness (type 0x06) may be named; this version neither checks nor counts it."""
        if witnesses is not None:
            if not isinstance(witnesses, list) or not 1 <= len(witnesses) <= fmt.MAX_WITNESSES:
                raise DiscError("the witnesses named are 1 to %d verifier keys (SPEC.md PWIT-2): nothing was written"
                                % fmt.MAX_WITNESSES)
            for w in witnesses:
                try:
                    note.witness_key(w)              # type 0x04, or a well-formed ML-DSA-44 key (type 0x06)
                except note.NoteError as e:
                    raise DiscError("%r is not a witness's verifier key (type 0x04, or a well-formed ML-DSA-44 key of "
                                    "type 0x06): %s (SPEC.md PWIT-2): nothing was written" % (w, e)) from None
        return self._value_change("witnesses", witnesses, approval, time, note_text)

    def _proposals(self, strict=True):
        out = {}
        for r in self.rows("growth", strict=strict):
            if r["type"] == "propose":
                out[r["data"]["id"]] = r["data"]["sha256"]
        return out

    @_writes
    def propose(self, pid, text, target, time=None, via=None):
        if not fmt.PROPOSAL_ID.fullmatch(pid) or fmt.DO_NOT_NAME.search(pid):
            raise DiscError("%r is not a proposal id the format allows (%s): nothing was written" % (
                pid, "a proposal id holds no do-not-name mark (SPEC.md MEM-5)" if fmt.DO_NOT_NAME.search(pid) else
                "lowercase letters, digits, ., _ and -, starting with a letter or digit, up to 64 (SPEC.md GROW-1)"))
        if pid in self._proposals():
            raise DiscError("proposal %r exists: proposal ids are unique (SPEC.md GROW-2): nothing was written" % pid)
        if not (target == "caps" or target.startswith("paper:") and fmt.PAPER_NAME.fullmatch(target[6:])):
            raise DiscError("a proposal targets caps or paper:<paper name> (SPEC.md GROW-1): nothing was written")
        if target == "paper:" + fmt.LESSONS_PAPER and fmt.lessons_problem(text):
            raise DiscError("the proposed lessons file %s (SPEC.md LESS-1): nothing was written" % fmt.lessons_problem(text))
        data = {"id": pid, "sha256": fmt.digest(text), "target": target}
        if via is not None and via not in fmt.VIA:
            raise DiscError("via is %r: a propose row's via is reflection, for a reflection pass's proposal (REFL-2), "
                            "or walk, for the record walk's (LESS-2), or absent (SPEC.md GROW-1): nothing was written"
                            % (via,))
        if via is not None:
            data["via"] = via
        time = time or fmt.now()
        no_key_marks("proposal %r" % pid, text)       # every check before anything is written: the text, the row
        self._new_member("growth/" + pid)
        tail = list(self._tail("growth"))
        self._row("growth", "propose", data, time)
        self._tails["growth"] = tail
        self.root.writable("growth/" + pid)
        self.root.writable(fmt.log_path("growth"), append=True)
        self._put("growth/" + pid, text)
        self._added("growth/" + pid)
        return self._append("growth", [("propose", data, time)])

    @_writes
    def decide(self, pid, accept, approval, time=None, note_text=None, reason=None, line=None):
        """Accept or decline a proposal, with an approved decision. A decline's decision holds the owner's reason
        and line (APR-10): with a key file here, reason defaults to "declined" and line to ""."""
        props = self._proposals()
        if pid not in props:
            raise DiscError("there is no proposal %r: a decision follows a propose row of its id (SPEC.md GROW-2): "
                            "nothing was written" % pid)
        if any(r["type"] in ("accept", "decline") and r["data"]["id"] == pid for r in self.rows("growth")):
            raise DiscError("proposal %r is decided already: each id is decided at most once (SPEC.md GROW-2): "
                            "nothing was written" % pid)
        typ = "accept" if accept else "decline"
        if accept and (reason is not None or line is not None):
            raise DiscError("an accept's decision holds no reason or line: only a decline's does (SPEC.md APR-10)")
        if not accept:
            reason = "declined" if reason is None else reason
            line = "" if line is None else line
        time = time or fmt.now()
        data = {"id": pid, "sha256": props[pid]}
        if note_text is not None:
            data["note"] = note_text
        src = _source(approval)
        lock_row = self._tail("lock")[1]
        if isinstance(src, R.Given) and isinstance(src.decision, dict) and "lock_row" in src.decision:
            lock_row = src.decision["lock_row"]
        force = self.roles_in_force(lock_row)
        if force is None:
            raise DiscError("the decision's lock_row %s names no lock row of this disc at or after a roles statement, "
                            "so no roles are in force for it (SPEC.md ROLE-6): make the decision again: nothing was "
                            "written" % jcs.dumps(lock_row).decode()[:80])
        self._lock_row_check(lock_row)
        target = next(r["data"]["target"] for r in self.rows("growth") if r["type"] == "propose"
                      and r["data"]["id"] == pid)
        data = self._authorise(typ, data, src, time, force["approvers"],
                               R.expected(typ, data, proposal_target=target, after_row=self._tail("growth")[1]),
                               self.agent(), {force["log"].fingerprint}, "a growth decision", reason, line,
                               lock_row=lock_row, pq=force["pq"])
        return self._append("growth", [(typ, data, time)])

    @_writes
    def seal(self, harness, brain, time=None):
        data = {"harness": {"name": harness["name"], "sha256": harness["sha256"]},
                "brain": {"name": brain["name"], "sha256": brain["sha256"]},
                "papers": fmt.papers_fingerprint(self.papers_state())}
        return self._append("record", [("seal", data, time or fmt.now())])

    # ------------------------------------------------------------ checkpoints and the manifest

    def checkpoint_sizes(self, log):
        names = self.root.listdir("witness/" + log) if self.root.kind("witness") == "dir" else None
        return sorted(int(n[:-5]) for n in names or ()
                      if n.endswith(".note") and re.fullmatch(r"0|[1-9][0-9]{0,19}", n[:-5]))     # ASCII digits

    def _log_key_check(self, log_seed):
        if note.b64encode(ed25519.public_key(log_seed)) != self.settings["log"]:
            raise DiscError("this is not the disc's log key: the roles in force name another (SPEC.md ROLE-7)")

    @_finishes
    def checkpoint(self, log_seed, logs=None):
        """Sign a checkpoint of each log whose size has no checkpoint yet, with the log key the roles in force name.
        A checkpoint the place holds that carries no line by that key (after a roles statement named a new log key)
        is signed again by it: its line takes the place of the old log key's, and every other line is kept, so that
        every checkpoint carries the log key's signature (WIT-2, ROLE-7). Returns the paths written.

        The log key signs only text this method computed itself from the place's rows (ROLE-7): a checkpoint member
        is signed again only when its text is a checkpoint (CKPT-1) of this log's origin, of the size its file name
        gives, no larger than the log's row count, with no extension lines, whose root is the log's own tree root at
        that size, computed from the place's rows; and what is signed is that checkpoint, formatted here, never the
        member's bytes. A member that needs the log key's line and is not such a checkpoint (or is not a signed
        note at all) refuses the whole command, naming the rule, before anything is signed or written: so a party
        that can write files in the place, but holds no key, cannot get the log key's signature on a text of its
        choosing by leaving it there for the key's holder to sign."""
        self._log_key_check(log_seed)
        resign = []                                       # (rel, the checkpoint text computed here, the lines kept)
        # every member read (once) and its log key's line checked on the bytes read; a check made before on the same
        # key, text and signature is not made again (_CHECKED: bytes checked, never what a file is said to hold)
        for log in logs or self.logs():
            origin = fmt.origin(self.disc, log)
            lv = _verifier(origin, _log_public(log_seed))
            found = []                                    # (size, rel, what, text, sigs), in size order
            sizes = self.checkpoint_sizes(log)
            for size, (_, cur) in zip(sizes, self.root.read_many("witness/" + log, ["%d.note" % x for x in sizes])):
                rel = fmt.checkpoint_path(log, size)
                try:
                    text, sigs = note.parse_note(cur)
                except note.NoteError as e:
                    found.append((size, rel, "note", e, None))
                    break
                mine = [sg for sg in sigs if sg.name == lv.name and sg.kid == lv.note_key_id]
                if mine:
                    # a line under the log key's name and key ID is taken only when it is the log key's signature
                    # of the member's text: a planted line (a signature that does not hold) refuses the whole
                    # command, never passed over (ROLE-7)
                    if not all(_checked(lv, text, sg.sig) for sg in mine):
                        found.append((size, rel, "planted", None, None))
                        break
                    continue
                found.append((size, rel, "sign", text, sigs))
            # the text the rows give, worked out only for the members the log key must sign again, all from one
            # read of the log (L-1): a place whose checkpoints all carry its line costs no root per member
            t = self._tree(log) if found else None
            good = [size for size, _, what, _, _ in found if what == "sign" and size <= len(t)
                    and not (t.base and size <= t.base)]
            roots = self._roots(log, good) if good else {}
            for size, rel, what, text, sigs in found:     # the first that does not hold, in size order, refuses
                if what == "note":
                    raise DiscError("%s is not a signed note (%s), so it is no checkpoint the log key can sign again "
                                    "(SPEC.md NOTE-1, ROLE-7): put it right or move it out of the place; nothing was "
                                    "signed or written" % (rel, text))
                if what == "planted":
                    raise DiscError(
                        "%s carries a line under the log key's name that is not the log key's signature of its "
                        "text (SPEC.md ROLE-7, WIT-2): the log key's holder lists and signs nothing over a member "
                        "it did not make; put it right or move it out of the place; nothing was signed or "
                        "written" % rel)
                want = note.format_checkpoint(origin, size, roots[size]) if size in roots else None
                if want is None or text != want:
                    raise DiscError(
                        "%s carries no line by the log key, and its text is not the checkpoint of log %s at size %d "
                        "that the place's rows give (%s): the log key signs only a checkpoint computed from the "
                        "place's own rows, never a text found in the place (SPEC.md ROLE-7, CKPT-1, WIT-3); put it "
                        "right or move it out of the place; nothing was signed or written"
                        % (rel, log, size, self._checkpoint_why(log, origin, size, text)))
                # the old log key's line (under the log's own name) gives way to the new key's; every other line (a
                # witness's cosignature) is kept as it was, unsigned by this key
                resign.append((rel, want, [sg.raw for sg in sigs if sg.name != origin], False))
            t = self._tree(log) if t is None else t
            if len(t) not in self.checkpoint_sizes(log):
                rel = fmt.checkpoint_path(log, len(t))
                resign.append((rel, note.format_checkpoint(origin, len(t), t.root()), [], True))
        new_members = [rel for rel, _, _, new in resign if new]
        if new_members:                                   # MEM-7 for all of them, before anything is written
            self._new_member(new_members[0])
            if self._members + len(new_members) > fmt.MAX_MEMBERS:
                raise DiscError("%s would be member %d, more than the %d a disc may have (SPEC.md MEM-7): nothing was "
                                "written" % (new_members[-1], self._members + len(new_members), fmt.MAX_MEMBERS))
        out = []
        for rel, text, keep, new in resign:               # every member checked above, before any is signed
            origin = fmt.origin(self.disc, rel.split("/")[1])
            signed = note.sign_note(text, [note.Signer(origin, log_seed)])
            # this writer's own signature of a text it computed: a line that holds, by its bytes (_CHECKED)
            lv = _verifier(origin, _log_public(log_seed))
            for sg in note.parse_note(signed)[1]:
                if sg.name == lv.name and sg.kid == lv.note_key_id:
                    _CHECKED[_checked_key(lv, text, sg.sig)] = True
            self._put(rel, note.add_signatures(signed, keep) if keep else signed)
            if new:
                self._added(rel)
            out.append(rel)
        return out

    def _checkpoint_text(self, log, origin, size):
        """The text of the checkpoint of `log` at `size` that the place's rows give (origin, size, and the root of the
        log's tree at that size, computed here from the rows, as a stream), or None when the log has fewer rows than
        size."""
        t = self._tree(log)
        if size > len(t) or (t.base and size <= t.base):
            return None                   # beyond the rows, or at or below a cut (OFF-2: no member there)
        return note.format_checkpoint(origin, size, t.root(size))

    def _checkpoint_why(self, log, origin, size, text):
        """Why a checkpoint member's text is not the checkpoint the place's rows give, in a few words."""
        try:
            cp = note.parse_checkpoint(text)
        except note.NoteError as e:
            return "it is not a checkpoint: %s" % e
        rows = len(self._tree(log))
        if self._tree(log).base and size <= self._tree(log).base:
            return "it is at or below the log's cut at %d, whose rows were offloaded (SPEC.md OFF-2)" % (
                self._tree(log).base)
        if cp.origin != origin:
            return "its origin is not %s" % origin
        if cp.size != size:
            return "its size line says %d, not the %d of its file name" % (cp.size, size)
        if size > rows:
            return "the log has %s, fewer than its size" % fmt.plural(rows, "row")
        if cp.extensions:
            return "it has extension lines, which no checkpoint of a disc's log has"
        return "its root is not the root of the log's first %d rows" % size

    def _tree(self, log):
        """The log's tree as the writer holds it (L-1): its size and frontier (_LogTree), from one pass over the log
        read as a stream, carried over this writer's own appends; a root or frontier at an earlier size is computed
        by reading the log again when it is asked for. Damaged for a log whose last row has no newline."""
        ls = self._check_rows(log, rows=False, base=True)
        if ls is None:
            ls = _LogState()
            ls.n, ls.base, ls.frontier = 0, None, []
        return _LogTree(self, log, ls)

    @_writes
    def add_cosignature(self, log, size, line):
        if not isinstance(log, str) or not fmt.LOG_NAME.fullmatch(log) or isinstance(size, bool) \
                or not isinstance(size, int) or size < 0:
            raise NotUsable("not a log name and size: %r, %r" % (log, size))
        rel = fmt.checkpoint_path(log, size)
        cur = self.read(rel)
        if cur is None:
            raise NotUsable("the place has no checkpoint %s" % rel)
        self._put(rel, note.add_signatures(cur, [line]))

    def member_files(self, read=True):
        """{path: bytes (None unless read)} of every file of the place but manifest.json and manifest.sig. A link,
        or a file that is not a regular file (a FIFO, a socket, a device), is refused at once, and never opened, so
        that no writer blocks on one or reads through one (Unsafe, MEM-6); a folder it cannot list stops it."""
        out = {}
        for rel, kind, _ in self.root.walk():
            if kind == "dir":
                continue
            if kind != "file":
                raise self.root._unsafe(rel, kind)
            if rel in ("manifest.json", "manifest.sig") or (
                    rel.split("/")[-1].startswith(TMP_PREFIX)
                    and os.path.join(self.path, *rel.split("/")) in safeio.IN_PROGRESS):
                continue           # the manifest, or a file this command is writing now; any other "~tmp-" file is
                #                    a stray (left by a write killed part way), which sign refuses (MEM-1)
            if not read:
                out[rel] = None
                continue
            b = self.root.read(rel)
            if b is not None:
                out[rel] = b
        return out

    def member_problems(self, files):
        """Why the checker would refuse the place's files, as (identifier, one sentence), or None: a file at a path
        the format does not allow (MEM-1, MEM-2), one that holds the mark of a private key or names a do-not-name
        list (MEM-5), a hard link or an empty folder (MEM-6). sign() refuses such a place, rather than sign a manifest
        that lists them."""
        profile = self.settings["profile"] if self.settings else fmt.PROFILE_AGENT
        walked = self.root.walk()
        nlinks = {rel: n for rel, kind, n in walked if kind == "file"}
        holding = {rel.rsplit("/", 1)[0] for rel, _, _ in walked if "/" in rel}
        for rel, kind, _ in walked:
            if kind == "dir" and rel not in holding:
                return ("MEM-6", "%r is an empty folder, which a place may not hold" % rel)
        for rel in sorted(files, key=lambda x: x.encode("utf-8", "surrogatepass")):
            if not fmt.safe_path(rel):
                return ("MEM-1", "%r %s" % (rel, fmt.path_why(rel) or "has a path the format does not allow"))
            if checker._allowed(rel, profile) is None:
                return ("MEM-2", "%r is not a member path the format allows (a stray file: move it out of the "
                                 "place)" % rel)
            if fmt.allowed_member(rel) in ("paper", "growth") and fmt.DO_NOT_NAME.search(rel):
                return ("MEM-5", "%r looks like a do-not-name list" % rel)
            b = files[rel]
            try:
                if b is not None:
                    no_key_marks(repr(rel), b)        # MEM-5, the same scan every write runs
            except DiscError:
                mark = next(m for m in fmt.SECRET_MARKERS if m in b)
                return ("MEM-5", "%r holds %r, the mark of a private key (move it out of the place)"
                        % (rel, mark.decode()))
            if nlinks.get(rel, 1) > 1:
                return ("MEM-6", "%r is a hard link" % rel)
        return None

    def build_manifest(self, public=False, files=None, digests=None):
        """The manifest for the place as it stands. files: {path: bytes} of every member (member_files()); or
        digests: {path: (digest, size)} of every member (sign's, from this writer's record where it holds, L-5): the
        logs are then read as streams, never whole."""
        if digests is None:
            files = self.member_files() if files is None else files
            digests = {p: (fmt.digest(b), len(b)) for p, b in files.items()}
        logs, latest = {}, None
        for log in self.logs():
            rel = fmt.log_path(log)
            if files is not None:
                data = files.get(rel, b"")
                lines = data.split(b"\n")[:-1] if data else []
                for ln in reversed(lines):               # the last row that reads (a damaged log still signs)
                    try:
                        t = jcs.loads(ln)["time"]
                    except (jcs.JCSError, KeyError, TypeError):
                        continue
                    latest = t if latest is None or t > latest else latest
                    break
                base = self._base(log, data) if data else self._base(log, b"")
                nrows = len(lines)
            else:
                ls = self._state(log) if rel in digests else None
                t = self._last_time(log, ls) if ls is not None else None
                if t is not None:
                    latest = t if latest is None or t > latest else latest
                first = ls.first if ls is not None else b""
                base = self._base(log, ((first + b"\n") if ls.size else b"") if ls is not None else b"")
                nrows = ls.nl if ls is not None else 0
            k = base[0] if base else 0
            logs[log] = {"rows": k + nrows, "checkpoints": self.checkpoint_sizes(log)}
            if k:
                logs[log]["from"] = k             # its rows before k were offloaded (PWIT-1, OFF-2)
        listed = {p: d for p, d in digests.items() if not public or fmt.allowed_member(p) not in ("paper", "growth")}
        papers = {p[7:]: d for p, (d, _) in digests.items() if fmt.allowed_member(p) == "paper"}
        witness = {"logs": logs}
        if self.settings.get("witnesses"):
            witness["witnesses"] = self.settings["witnesses"]
        caps = self.read("lock/caps.json")
        left = sorted(fmt.ALWAYS_LEFT_OUT + (fmt.PUBLIC_LEFT_OUT if public else ()))
        out = {
            "format": fmt.FORMAT, "disc": self.disc, "profile": self.settings["profile"], "public": bool(public),
            "as_of": latest, "keys": {"log": self.settings["log"]}, "papers": papers,
            "growth": {"log": "growth", "proposals": self._proposals(strict=False)},
            "parts": {"witness": witness,
                      "lock": {"caps": fmt.digest(caps) if caps is not None else None, "ledger": "lock"},
                      "reflection": self.settings["reflection"]},
            "members": [{"path": p, "sha256": listed[p][0], "size": listed[p][1]}
                        for p in sorted(listed, key=lambda x: x.encode("utf-8"))],
            "left_out": left,
        }
        if self.settings["profile"] == fmt.PROFILE_SEALED_RUN:
            out["sealed_run"] = self.settings.get("sealed_run")
        return out

    def _last_time(self, log, ls):
        """The time of the log's last row that reads (a damaged log still signs), from its last line, or (when that
        one does not read) from one more pass over the log."""
        if not ls.nl:
            return None
        try:
            return jcs.loads(ls.last)["time"]
        except (jcs.JCSError, KeyError, TypeError):
            pass
        found = None
        f = self.root.open_read(fmt.log_path(log))
        if f is None:
            return None
        buf = b""
        with f:
            while True:
                chunk = f.read(CHUNK)
                if not chunk:
                    break
                data = buf + chunk if buf else chunk
                pos = 0
                while True:
                    j = data.find(b"\n", pos)
                    if j < 0:
                        buf = data[pos:]
                        break
                    try:
                        found = jcs.loads(data[pos:j])["time"]
                    except (jcs.JCSError, KeyError, TypeError):
                        pass
                    pos = j + 1
        return found

    def signed_manifest(self, log_seed, public=False, files=None, digests=None):
        """manifest.json and manifest.sig for the place as it stands, signed by the log key (MSIG-2)."""
        self._log_key_check(log_seed)
        mb = jcs.dumps(self.build_manifest(public, files, digests))
        sig = note.sign_note(fmt.manifest_sig_text(self.disc, mb), [note.Signer(fmt.manifest_key_name(self.disc),
                                                                                log_seed)])
        return mb, sig

    def _checkpoints_problem(self, log_seed, files, found=None):
        """None if every checkpoint member of every log carries a line by the log key that holds as its signature,
        else one sentence naming the first that does not. sign() lists no checkpoint the log key has not signed
        (ROLE-7): a member planted with a line under the log key's name and key ID is refused, never listed. found:
        {path: the sentence for that member, or None}, judged by sign on the bytes it read and lists (_read_members);
        without it, each member is read here."""
        for log in self.logs():
            origin = fmt.origin(self.disc, log)
            lv = _verifier(origin, _log_public(log_seed))
            for size in self.checkpoint_sizes(log):
                rel = fmt.checkpoint_path(log, size)
                if found is not None and rel in found:
                    why = found[rel]
                else:
                    cur = files.get(rel) if found is None else None
                    if cur is None and found is None and rel in files:
                        cur = self.read(rel)
                    why = _line_problem(rel, cur, lv)
                if why:
                    return why
        return None

    def _read_members(self, names, log_seed):
        """sign's one reading of every member (names): {path: (digest, size)} of the bytes read; {path: those bytes}
        for each that holds a private key's mark (MEM-5; for a log, the mark itself); {path: the sentence that
        refuses it, or None} for each checkpoint member, its log key's line checked on those same bytes. A log is
        this command's one reading of it (writable's pass, _state), never held whole; every other member is read
        once, from its folder, and judged and listed as read."""
        digests, marked, found = {}, {}, {}
        folders = {}
        for rel in names:
            if fmt.allowed_member(rel) == "log":
                ls = self._state(rel[5:-6])
                if ls is not None:
                    digests[rel] = ("sha256:" + ls.h.copy().digest().hex(), ls.size)
                    marks = [m for m in fmt.SECRET_MARKERS if m in (ls.marked or ())]
                    if marks:
                        marked[rel] = marks[0]
                continue
            d, _, n = rel.rpartition("/")
            folders.setdefault(d, []).append(n)
        verifiers = {}
        for d, ns in sorted(folders.items()):
            for n, b in self.root.read_many(d, ns):
                rel = (d + "/" + n) if d else n
                if b is None:
                    continue
                digests[rel] = (fmt.digest(b), len(b))
                if any(m in b for m in fmt.SECRET_MARKERS):
                    marked[rel] = b
                if fmt.allowed_member(rel) == "checkpoint":
                    log = rel.split("/")[1]
                    lv = verifiers.get(log)
                    if lv is None:
                        lv = verifiers[log] = _verifier(fmt.origin(self.disc, log), _log_public(log_seed))
                    found[rel] = _line_problem(rel, b, lv)
        return digests, marked, found

    @_finishes
    def sign(self, log_seed, before_write=None):
        """Write manifest.json and manifest.sig for the place as it stands, signed by the log key. It decides
        nothing: every field an owner decides comes from an approved row (section 8.3). A place holding a file the
        checker would refuse (member_problems) is refused, and nothing is signed. before_write(mb, sig), if given,
        is called with both before either is written, so a writer can keep them and finish a write a stop cut
        between the two without signing anything again.

        Every member is read once, and the bytes read are the ones judged and listed: a log is this command's one
        reading of it (its rows read, its digest, MEM-5's scan); every other member's digest and MEM-5's scan, and a
        checkpoint member's log key line, are of that one reading (fix list ROLLOVER_STREAMING H1). A line checked
        before on the same key, text and signature is not checked again (_CHECKED: bytes checked, never a file's
        stat). manifest.sig is written first under a temporary name, then manifest.json, then manifest.sig given its
        name: a stop between leaves the signature beside the place's manifest.json, and the next writer puts it in
        its place (Place._finish_manifest). A caller that tidies a place after a stop (moving its "~tmp-" files
        out) leaves a "~tmp-" file at the place's top alone, or keeps the pair itself (before_write): it may be the
        only copy of that signature."""
        self._log_key_check(log_seed)
        names = list(self.member_files(read=False))
        digests, marked, found = self._read_members(names, log_seed)
        del names
        files = {rel: marked.get(rel) for rel in digests}
        why = self.member_problems(files)
        if why:
            raise DiscError("the place holds a file the checker refuses: %s (SPEC.md %s): nothing was signed"
                            % (why[1], why[0]))
        why = self._checkpoints_problem(log_seed, files, found)
        if why:
            raise DiscError("%s (SPEC.md ROLE-7, WIT-2): run trigpoint-disc checkpoint, or move the member out of the "
                            "place; nothing was signed" % why)
        tail = self._tail_above_cut()
        if tail:
            raise DiscError("log %s, whose last offloaded row is not dropped yet, has %s, above its last checkpoint "
                            "(%s): a manifest signed so would leave a place no writer takes after the drop (SPEC.md "
                            "OFF-4): run trigpoint-disc checkpoint, then sign with no row between; nothing was signed"
                            % tail)
        mb, sig = self.signed_manifest(log_seed, digests=digests)
        no_key_marks("manifest.json", mb)             # both, before either is written
        no_key_marks("manifest.sig", sig)
        if before_write is not None:
            before_write(mb, sig)
        self.root.writable("manifest.json")
        self.root.writable("manifest.sig")
        tmp = self.root.write_temp("", sig)
        try:
            self._put("manifest.json", mb)
            self.root.rename(tmp, "manifest.sig")
        finally:
            safeio.IN_PROGRESS.discard(os.path.join(self.path, tmp))

    def _finish_manifest(self):
        """A sign stopped between manifest.json and manifest.sig left the new manifest.json with the old manifest.sig,
        and the new signature under a temporary name at the place's top (sign writes it first): put it in its place.
        Only a signed note whose text is manifest.json's signed text, with a valid line by the log key the roles in
        force name, is put there (a signature the log key already made over these very bytes: nothing is signed
        here). Returns whether it did."""
        mj, ms = self.read("manifest.json"), self.read("manifest.sig")
        if mj is None or not self.settings or not self.settings.get("log"):
            return False
        v = fmt.manifest_verifier(self.disc, note.b64decode(self.settings["log"]))
        text = fmt.manifest_sig_text(self.disc, mj)

        def good(b):
            try:
                t, sigs = note.parse_note(b)
            except (note.NoteError, TypeError):
                return False
            return t == text and any(sg.name == v.name and sg.kid == v.note_key_id and _checked(v, t, sg.sig)
                                     for sg in sigs)
        if ms is not None and good(ms):
            return False
        for name in self.root.listdir() or []:
            if not name.startswith(TMP_PREFIX) or os.path.join(self.path, name) in safeio.IN_PROGRESS:
                continue
            if self.root.kind(name) != "file":
                continue
            b = self.root.read(name)
            if b is not None and len(b) < 65536 and good(b):
                self.root.rename(name, "manifest.sig")
                return True
        return False


def _line_problem(rel, cur, lv):
    """The sentence _checkpoints_problem gives for a checkpoint member with these bytes (None if its log key line
    holds), checked on these bytes."""
    try:
        text, sigs = note.parse_note(cur if cur is not None else b"")
    except note.NoteError as e:
        return "%s is not a signed note (%s)" % (rel, e)
    mine = [sg for sg in sigs if sg.name == lv.name and sg.kid == lv.note_key_id]
    if not mine:
        return "%s carries no line by the log key" % rel
    if not all(_checked(lv, text, sg.sig) for sg in mine):
        return "%s carries a line under the log key's name that is not the log key's signature" % rel
    return None


# ---------------------------------------------------------------- export and import

def export_bytes(place_path, public=False, log_seed=None):
    """The export of a place. A public export is signed afresh, so it needs the log key."""
    disc, rep = checker.read_place(place_path)
    if public:
        if log_seed is None:
            raise NotUsable("a public export is signed afresh: it needs the log key")
        p = Place(place_path)
        if p.is_public():
            # a public place holds no papers to take the digests of: signing it afresh would name none (MAN-4)
            raise NotUsable("%s holds a disc imported from a public export: it is public already, so export it "
                            "without --public, which writes it as it is; nothing was written" % place_path)
        # the place is checked against the manifest the log key last signed (ROLE-7), as every command that signs
        # with the log key checks it, before anything is signed
        p.signed_state()
        files = dict(disc.members)
        # the place's files are checked as sign checks them before anything is signed (ROLE-7: the log key signs
        # only a manifest built here from state checked here); the public disc is then checked whole, and nothing
        # signed leaves this function unless it passes
        why = p.member_problems(files)
        if why:
            raise DiscError("the place holds a file the checker refuses: %s (SPEC.md %s): nothing was signed or "
                            "written" % (why[1], why[0]))
        mb, sig = p.signed_manifest(log_seed, public=True, files=files)
        kept = {k: v for k, v in files.items() if fmt.allowed_member(k) not in ("paper", "growth")}
        disc = checker.Disc(mb, sig, kept, sorted(kept, key=lambda x: x.encode("utf-8")), None, source="place")
    checker.check(disc, rep)
    if rep.failures:
        raise Refused(rep, "export")
    m = jcs.loads(disc.manifest)
    entries = [("manifest.json", disc.manifest), ("manifest.sig", disc.sig)]
    entries += [(e["path"], disc.members[e["path"]]) for e in m["members"]]
    big = [(p, len(b)) for p, b in entries if len(b) > container.MAX_SIZE]
    if big:
        # EXP-2: a header's size is 11 octal digits, so no member of 8 GiB or more fits an export; a place may hold
        # one (no requirement bounds a member's size) and pass, but it cannot be exported
        raise DiscError("%s is %d bytes: an export's header gives a member's size in 11 octal digits, so a member of "
                        "an export is at most %d bytes (SPEC.md EXP-2); this place cannot be exported, and nothing "
                        "was written" % (big[0][0], big[0][1], container.MAX_SIZE))
    return container.write(entries, fmt.time_seconds(m["as_of"]))


def export(place_path, out_path, public=False, log_seed=None, force=False):
    """Write the export of a place to out_path. A file already at out_path is never written over unless force is
    given (NotUsable otherwise, before the place is read), and out_path is never inside a place (output_problem).
    Every error names out_path, never the temporary file the export is written to first."""
    why = output_problem(out_path, "the export file")
    if why:
        raise NotUsable(why)
    if os.path.isdir(out_path):
        raise IsADirectoryError(errno.EISDIR, "a folder, where the export file goes", out_path)
    if os.path.lexists(out_path) and not force:
        raise NotUsable("a file is already there at %s, and export never writes over one: give another path, or "
                        "--force to replace it; nothing was written" % out_path)
    d = os.path.dirname(os.path.abspath(out_path))
    if not os.path.isdir(d):
        raise NotUsable("there is no folder %s to write %s in: make it first; nothing was written" % (d, out_path))
    data = export_bytes(place_path, public, log_seed)
    # made in OUT's folder by its descriptor, then given OUT's name: never over a file (even one made since the check
    # above) without force, never through a link at OUT, and never over anything but a regular file; every failure
    # leaves no temporary file (safeio.write_output)
    safeio.write_output(out_path, data, 0o644, replace=force)
    return data


def path_conflicts(paths):
    """Why these paths cannot all be written into one empty folder, or None (IMP-2): a path twice, a file where
    another path needs a folder (MEM-1 refuses that in the checker too), or two paths that differ only in case or
    Unicode form, which a case-insensitive or normalising file system would write to one file."""
    seen = {}
    for p in paths:
        if not fmt.safe_path(p):
            return "%r is not a path the format allows%s" % (p, " (it %s; SPEC.md MEM-1)" % fmt.path_why(p)
                                                               if fmt.path_why(p) else "")
        folded = p.casefold()
        if folded in seen:
            return "%r and %r would be one file on a file system that ignores case" % (seen[folded], p)
        seen[folded] = p
    clash = fmt.path_clash(paths)
    if clash:
        return "%r is a file, and %r needs it to be a folder" % clash
    folders = {"/".join(p.casefold().split("/")[:i]) for p in paths for i in range(1, p.count("/") + 1)}
    for p in paths:
        if p.casefold() in folders:
            return "%r is a file, and another path needs a folder of that name (in another case)" % p
    return None


def _new_folder_ok(path, what):
    """Where init and import put a new disc: a new folder, or an empty one, which a folder built beside it replaces
    whole when every file is in it. Refused, before anything is read or written (NotUsable: exit 2), when the folder
    it would go in does not exist (import makes none: init does), and when it is the folder the command runs in (or
    holds it), which cannot be replaced while it is in use."""
    full = os.path.abspath(path)
    parent = os.path.dirname(full)
    if what == "import" and not os.path.isdir(parent):
        raise NotUsable("there is no folder %s to import into: make it first, or give a place in a folder that "
                        "exists; nothing was written" % parent)
    here = os.path.abspath(os.getcwd())
    if full == here or here.startswith(full.rstrip(os.sep) + os.sep) or full == os.sep:
        raise NotUsable("%s writes a new folder for the disc and gives it its name when it is whole, so it cannot "
                        "write into the folder you are in (%s): give the path of a new folder, such as %s; nothing "
                        "was written" % (what, path, os.path.join(path, "disc")))


def import_disc(export_path, place_path, **options):
    """Check an export whole, then write it into an empty place. Writes nothing if any check fails, and raises
    Refused with the report. Every path is checked for conflicts before anything is written, and the files are
    written into a new folder beside the place, which takes the place's name only when every file is in it: an
    import that stops part way leaves nothing at the place (IMP-1, IMP-2)."""
    data = safeio.read_input(export_path)         # a FIFO, a socket or a device is refused at once, never read
    disc, rep = checker.read_export(data)
    checker.check(disc, rep, **options)
    if rep.failures or rep.diverged:              # diverged: it conflicts with what the caller pinned or holds
        raise Refused(rep, "import")
    _new_folder_ok(place_path, "import")
    if os.path.lexists(place_path) and (os.path.islink(place_path) or not os.path.isdir(place_path)
                                        or os.listdir(place_path)):
        raise NotUsable("import goes into a new folder, or an empty one: %s is not one; nothing was written"
                        % place_path)
    files = [("manifest.json", disc.manifest), ("manifest.sig", disc.sig)]
    files += [(p, disc.members[p]) for p in disc.order]
    why = path_conflicts([rel for rel, _ in files])
    if why:                                        # before anything is written
        raise NotUsable("import refused before writing anything: %s" % why)
    parent = os.path.dirname(os.path.abspath(place_path))
    tmp = tempfile.mkdtemp(dir=parent, prefix=".import-")
    try:
        built = safeio.Root(tmp)                   # each file made by its folder's descriptor, never over one
        for rel, b in files:
            built.write(rel, b, new=True)
        if jcs.loads(disc.manifest).get("profile") != fmt.PROFILE_ARCHIVE:
            _make_lock_file(tmp)                   # the place's writer lock, with the place (never in an archive)
        os.chmod(tmp, 0o755)
        os.replace(tmp, place_path)                # an empty folder at the place is replaced; anything else is not
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise
    return rep
