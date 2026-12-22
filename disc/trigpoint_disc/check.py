# SPDX-License-Identifier: Apache-2.0
"""The checker: every check of SPEC.md, on a disc read from an export or a place.

    disc, rep = read_export(data)        # or read_place(path)
    check(disc, rep, owner=..., witnesses=[...], known=[...], refusals=[...])
    rep.result  ->  "witnessed" | "consistent-unwitnessed" | "unanchored" | "diverged" | "fails"

The four words other than "fails" are those of draft-maintainer-1f916-agent-record-01 section 3.6; SPEC.md section
14.1 says how this checker reads them and where it differs.

Each failure names a class (what kind of damage it looks like), the SPEC identifier it breaks, and a sentence.
The checker never writes anything and never opens a network connection.
"""
import os
import re
import stat

from . import approval, container, ed25519, fmt, hss, jcs, merkle, note, safeio, roles as R
from .profiles import sealed_run as sealed_run_profile

# Failure classes, in the words the checker prints.
CHANGED = "changed-member"
REMOVED = "removed-member"
ADDED = "added-member"
RENAMED = "renamed-member"
UNSAFE = "unsafe-path"
EDITED = "manifest-edited"
WRONG_KEY = "wrong-key"
ROW = "row-changed"
CUT = "log-cut"
UNSIGNED = "unsigned-rows"
NOT_A_DISC = "not-a-disc"
CONTAINER = "bad-container"
MANIFEST = "bad-manifest"
CHECKPOINT = "bad-checkpoint"
LOCK = "bad-lock"
GROWTH = "bad-growth"
SEAL = "bad-seal"
REFLECTION = "bad-reflection"
KEY_MATERIAL = "key-material"
LEFT_OUT = "left-out"
PROFILE = "unknown-profile"
OFFLOAD = "bad-offload"              # an offloaded row, or a log cut at one (OFF-1 to OFF-4)
ARCHIVE = "bad-archive"              # an archive disc, alone or against the live disc (ARC-1, ARC-3)
LESSONS = "bad-lessons"              # the lessons file (LESS-1)
CHECKER_ERROR = "checker-error"     # a fault of this checker on some input: it cites no identifier (VER-1)

RESULTS = ("witnessed", "consistent-unwitnessed", "unanchored")
# An empty log (0 rows) gets no result of its own (VER-4): it is shown with this status and left out of the disc's
# weakest-of (VER-3).
EMPTY = "empty"
MAX_PER_LOG = 5


class UsageError(ValueError):
    """A pin (--owner, --witness, --known, --refusal) that is not well formed: the checker cannot run, and gives no
    result (SPEC.md VER-7; trigpoint-verify exits 2)."""


class Pins:
    """The user's pins, parsed (VER-7). owner: (kind, fingerprint, key name or None); witnesses: [note.Verifier] of
    type 0x04; known: [(text, [SigLine], Checkpoint)]; refusals: [Refusal], each a record in the form of SPEC.md
    section 15.4 (one that is not is a usage error: it is never ignored)."""

    def __init__(self, owner=None, witnesses=(), known=(), refusals=()):
        self.owner = _parse_owner(owner) if owner is not None else None
        self.witnesses = [_parse_witness(w) for w in witnesses]
        self.known = [_parse_known(k, i) for i, k in enumerate(known)]
        self.refusals = [_parse_refusal(r, i) for i, r in enumerate(refusals)]


def _text_pin(s):
    """A pin as text: a str whose characters are all text (no lone surrogate, which is how Python holds bytes that are
    not UTF-8), else "" (which no key parses as)."""
    if not isinstance(s, str):
        return ""
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        return ""
    return s.strip()


def key_form(s):
    """Whether a command-line pin has the form of a key (VER-7). The forms: 44 characters of canonical base64 of 32
    bytes (an Ed25519 key); a verifier key, <name>+<8 lowercase hex digits>+<canonical base64 of 33 bytes>;
    es256:<canonical base64 of 65 bytes> or webauthn-es256:<canonical base64 of 65 bytes> (a P-256 key, 0x04 || X ||
    Y); <kind>:sha256:<64 lowercase hex digits>, the fingerprint of a key of kind ed25519, es256 or
    webauthn-es256 (APR-2); and sha256:<64 lowercase hex digits>, a fingerprint of a key of any kind. Only the form is tested here (not the key's type, SIG-2, APR-4 or its key ID), so that an
    argument with that form is always read as the key it spells, and a file of the same name is never looked up in
    its place. Leading and trailing white space is not part of the form."""
    s = _text_pin(s)
    if not s:
        return False
    if len(s) == 44:
        try:
            if len(note.b64decode(s, canonical=True)) == 32:
                return True
        except note.NoteError:
            pass
    if R.FINGERPRINT_ARG.fullmatch(s):
        return True
    for kind in ("es256", "webauthn-es256"):
        if s.startswith(kind + ":"):
            try:
                return len(note.b64decode(s[len(kind) + 1:], canonical=True)) == 65
            except note.NoteError:
                return False
    parts = s.split("+", 2)
    if len(parts) != 3 or not note.valid_name(parts[0]) or not re.fullmatch(r"[0-9a-f]{8}", parts[1]):
        return False
    try:
        return len(note.b64decode(parts[2], canonical=True)) == 33
    except note.NoteError:
        return False


def _parse_owner(s):
    """--owner: the key that approved the disc's first roles statement (VER-2), in any of the three kinds, as one of
    key_form's forms. Returns (kind, fingerprint, key name or None); kind is None for a bare fingerprint
    (sha256:<hex>), which pins the key with that fingerprint, of whichever kind."""
    s = _text_pin(s)
    if re.fullmatch(r"sha256:[0-9a-f]{64}", s):
        return None, s, None
    try:
        kind, pub, name = R.parse_key_literal(s)
    except ValueError as e:
        raise UsageError("--owner: %s" % e) from None
    if kind is None:
        raise UsageError("--owner is not a key: the base64 of a 32-byte Ed25519 key, an Ed25519 verifier key, "
                         "es256:<base64 of 65 bytes>, webauthn-es256:<base64 of 65 bytes>, <kind>:sha256:<hex>, or "
                         "sha256:<hex>")
    if name is not None and not OWNER_NAME.fullmatch(name):
        # a verifier key names its disc in its key name; one whose name is not trigpoint/<disc id>/owner names no
        # disc's owner key, so it is not a pin (VER-7). One of that form for another disc is a conflict (VER-2).
        raise UsageError("--owner %s: a verifier key given as --owner is named trigpoint/<disc id>/owner (the name "
                         "keygen gives the owner key), not %r; to pin a key under another name, give its base64 or "
                         "ed25519:sha256:<hex> (SPEC.md VER-7)" % (s[:120], name[:80]))
    fp = R.literal_fingerprint(s) if pub is None else approval.fingerprint(kind, pub)
    return kind, fp, name


OWNER_NAME = re.compile(r"trigpoint/[a-z0-9]([a-z0-9-]{0,62}[a-z0-9])?/owner")


def _parse_named_witness(s):
    """A witness key a disc may name (PWIT-2), as a pin is given: type 0x04, or a well-formed ML-DSA-44 key (type
    0x06), which a disc may name though this version neither checks nor counts it. Its verifier key text."""
    try:
        return note.witness_key(_text_pin(s)).vkey()
    except note.NoteError as e:
        raise UsageError("--witness %r is not a witness's verifier key (type 0x04, or a well-formed ML-DSA-44 key of "
                         "type 0x06): %s" % (s, e)) from None


def _parse_witness(s):
    try:
        u = note.UncheckedWitnessKey.from_vkey(_text_pin(s))
    except (note.NoteError, UsageError):
        u = None
    if u is not None:
        raise UsageError("--witness %s: an ML-DSA-44 witness key (type 0x06): %s, so it cannot be trusted; give the "
                         "witness's Ed25519 cosignature key (type 0x04)" % (u.name, WITNESS_NOT_CHECKED))
    try:
        v = note.Verifier.from_vkey(_text_pin(s))
    except note.NoteError as e:
        raise UsageError("--witness %r is not a verifier key: %s" % (s, e)) from None
    if v.alg != note.ALG_COSIGNATURE_V1:
        raise UsageError("--witness %s: a witness key is a cosignature/v1 key, so its verifier key has type 0x04, "
                         "not %#04x" % (v.name, v.alg))
    return v


def _parse_known(data, i):
    try:
        text, sigs = note.parse_note(data)
        cp = note.parse_checkpoint(text)
    except note.NoteError as e:
        raise UsageError("--known file %d is not a signed checkpoint: %s" % (i + 1, e)) from None
    return text, sigs, cp


REFUSAL_FIELDS = {"format": ("str", True), "witness": ("str", True), "origin": ("str", True), "time": ("int", True),
                  "status": ("int", True), "reason": ("str", True), "held": ("str", True), "offered": ("str", True),
                  "old": ("int", True), "proof": ("list", True), "log_key": ("str", True), "sig": ("str", True)}


class Refusal:
    """A refusal record in the form of SPEC.md section 15.4, parsed: rec (the object), body (its JCS bytes),
    witness (note.Verifier of type 0x04), log_key (note.Verifier of type 0x01: the log key the record was made
    under, named by the record), and held and offered, each (text, [SigLine], Checkpoint)."""

    def __init__(self, rec, body, witness, held, offered, log_key=None):
        self.rec, self.body, self.witness, self.held, self.offered = rec, body, witness, held, offered
        self.log_key = log_key


def _proof_lines(proof):
    """A refusal record's proof (section 15.4): at most 63 lines, each the canonical base64 of a 32-byte hash."""
    if len(proof) > fmt.MAX_PROOF_LINES:
        return False
    for x in proof:
        try:
            if not isinstance(x, str) or len(note.b64decode(x, canonical=True)) != 32:
                return False
        except note.NoteError:
            return False
    return True


def _parse_refusal(data, i):
    """--refusal: a refusal record in the form of SPEC.md section 15.4 (VER-6 says what that form is). One that is
    not, JSON the format does not accept among them, is a pin that is not well formed: UsageError (VER-7). It is
    never ignored, so a record a witness wrote can never be made to hide what it shows by spoiling its form."""
    where = "--refusal file %d" % (i + 1)
    if not isinstance(data, (bytes, bytearray)):
        raise UsageError("%s is not a file's bytes" % where)
    data = bytes(data)
    body = data[:-1] if data.endswith(b"\n") else data         # JCS bytes, then at most one newline (WTN-8)
    try:
        rec = jcs.loads(body, ints_only=True)
    except jcs.JCSError as e:
        raise UsageError("%s is not JSON the format accepts (%s), so it is not a refusal record (SPEC.md section "
                         "15.4)" % (where, e)) from None
    scratch = Report()
    if not isinstance(rec, dict) or not _types(rec, REFUSAL_FIELDS, where, scratch, CHECKPOINT, "WTN-8"):
        raise UsageError("%s does not hold exactly the fields of a refusal record, of their types (SPEC.md section "
                         "15.4)" % where)
    if jcs.dumps(rec) != body:
        raise UsageError("%s is not in JCS (SPEC.md WTN-8)" % where)
    if rec["format"] != fmt.REFUSAL_FORMAT or rec["reason"] not in fmt.REFUSAL_REASONS or (
            rec["status"] not in fmt.REFUSAL_STATUS):
        raise UsageError("%s has a format, reason or status that SPEC.md section 15.4 does not list" % where)
    if rec["status"] not in fmt.REFUSAL_PAIRS[rec["reason"]]:     # the pairing is part of the form (VER-6)
        raise UsageError("%s has reason %s with status %d, which SPEC.md section 15.4 does not pair (%s takes %s)"
                         % (where, rec["reason"], rec["status"], rec["reason"],
                            " or ".join(map(str, fmt.REFUSAL_PAIRS[rec["reason"]]))))
    if not _proof_lines(rec["proof"]):
        raise UsageError("%s has a proof that is not at most 63 lines, each the canonical base64 of 32 bytes" % where)
    try:
        wv = note.Verifier.from_vkey(rec["witness"])
    except note.NoteError as e:
        raise UsageError("%s names no witness key: %s" % (where, e)) from None
    if wv.alg != note.ALG_COSIGNATURE_V1:
        raise UsageError("%s names a witness key of type %#04x, not a witness's cosignature key (type 0x04)"
                         % (where, wv.alg))
    try:
        lk = note.Verifier.from_vkey(rec["log_key"])
    except note.NoteError as e:
        raise UsageError("%s names no log key: %s" % (where, e)) from None
    if lk.alg != note.ALG_ED25519:
        raise UsageError("%s names a log key of type %#04x, not a log key's verifier key (type 0x01)"
                         % (where, lk.alg))
    parsed = []
    for field in ("held", "offered"):
        try:                                  # the canonical base64 of the note's bytes (section 15.4)
            raw = fmt.read_note_field(rec[field])
        except ValueError as e:
            raise UsageError("%s: its %s is not the canonical base64 of a signed note's bytes (%s; a record that "
                             "holds the note as text is of the earlier form, which is not read)" % (where, field, e)) from None
        try:
            text, sigs = note.parse_note(raw)
            cp = note.parse_checkpoint(text)
        except (note.NoteError, UnicodeError) as e:
            raise UsageError("%s: its %s is not a signed checkpoint: %s" % (where, field, e)) from None
        if cp.origin != rec["origin"]:
            raise UsageError("%s: its %s is a checkpoint of %r, not of the record's origin" % (where, field,
                                                                                            cp.origin[:80]))
        parsed.append((text, sigs, cp))
    return Refusal(rec, body, wv, parsed[0], parsed[1], lk)


class Failure:
    """One failure: its class, the identifier of a requirement the disc breaks, and a sentence. must is None only
    for CHECKER_ERROR, a fault of this checker, which cites no identifier (VER-1)."""

    def __init__(self, cls, must, msg):
        self.cls, self.must, self.msg = cls, must, msg

    def __str__(self):
        if self.must is None:
            return "%s: %s [no identifier: a fault of this checker, not a rule the disc breaks]" % (self.cls, self.msg)
        return "%s: %s [%s]" % (self.cls, self.msg, self.must)


def _lines(data):
    """The lines of a log file, one at a time, without the list of them (a log can be many small lines)."""
    pos, n = 0, len(data)
    while pos < n:
        j = data.find(b"\n", pos)
        if j < 0:
            j = n
        yield data[pos:j]
        pos = j + 1


NO_ROW = object()                    # a cut log's file holds no row to read a prev from (never a JSON value)

CHUNK = 1 << 20                      # a place's file is read in parts of this many bytes


class Changed(OSError):
    """A file of a place changed while the checker was reading the place: what it read later is not what it read
    first (another size or digest). No result (exit 2): the checker gives no verdict on bytes it could not read as
    one state of the place."""

    def __init__(self, rel, path):
        self.rel, self.place = rel, path
        self.sentence = ("the file %s changed while the checker was reading the place (it read it twice, and got two "
                         "different contents): check the place again when nothing is writing in it; no result" % rel)
        super().__init__(self.sentence)

    def __str__(self):
        return self.sentence


class _Member:
    """What the checker learned of one file of a place at its first reading: its size, the digest of its bytes,
    its newline count and last byte, and (a log's) first line. Every later reading is compared with it."""
    __slots__ = ("size", "digest", "nl", "last", "first")

    def __init__(self, size, digest, nl, last, first):
        self.size, self.digest, self.nl, self.last, self.first = size, digest, nl, last, first


class PlaceMembers:
    """The members of a place (path -> bytes), read from the place when they are wanted, never all held (SPEC.md
    section 14.2). A path's bytes are read again at each use and must be the bytes of the first reading (its size and
    digest): one that is not raises Changed. Iterates in the order the place was walked, as a dict of the bytes did.
    m[path] and m.get(path) give a file's bytes whole; chunks(path) gives them in parts, for a log."""

    def __init__(self, root):
        self._root = root
        self._info = {}

    def _add(self, rel, info):
        self._info[rel] = info

    def __contains__(self, rel):
        return rel in self._info

    def __iter__(self):
        return iter(self._info)

    def __len__(self):
        return len(self._info)

    def keys(self):
        return self._info.keys()

    def __getitem__(self, rel):
        info = self._info[rel]
        f = self._root.open_read(rel)
        if f is None:
            raise Changed(rel, self._root.path)
        with f:
            b = f.read(info.size + 1)
        if len(b) != info.size or _sha(b) != info.digest:
            raise Changed(rel, self._root.path)
        return b

    def get(self, rel, default=None):
        return self[rel] if rel in self._info else default

    def items(self):
        for rel in self._info:
            yield rel, self[rel]

    def values(self):
        for rel in self._info:
            yield self[rel]

    def info(self, rel):
        return self._info[rel]

    def chunks(self, rel):
        """The file's bytes in parts of CHUNK bytes; Changed, after the last part, if they are not the bytes of the
        first reading."""
        info = self._info[rel]
        f = self._root.open_read(rel)
        if f is None:
            raise Changed(rel, self._root.path)
        import hashlib
        h, n = hashlib.sha256(), 0
        with f:
            while True:
                b = f.read(CHUNK)
                if not b:
                    break
                h.update(b)
                n += len(b)
                if n > info.size:
                    raise Changed(rel, self._root.path)
                yield b
        if n != info.size or h.digest() != info.digest:
            raise Changed(rel, self._root.path)


def _sha(b):
    import hashlib
    return hashlib.sha256(b).digest()


def _first_reading(root, rel, log):
    """A _Member for the regular file rel of a place, read once, in parts; None if it is gone. A log's first line is
    kept (up to fmt.MAX_ROW + 1 bytes: a longer one is no row the format reads)."""
    import hashlib
    f = root.open_read(rel)
    if f is None:
        return None
    h, n, nl, last, first = hashlib.sha256(), 0, 0, b"", (b"" if log else None)
    whole = first is not None
    with f:
        while True:
            b = f.read(CHUNK)
            if not b:
                break
            h.update(b)
            n += len(b)
            nl += b.count(b"\n")
            last = b[-1:]
            if whole:
                j = b.find(b"\n")
                first += b if j < 0 else b[:j]
                if j >= 0 or len(first) > fmt.MAX_ROW:
                    whole = False
    return _Member(n, h.digest(), nl, last, first[:fmt.MAX_ROW + 1] if first is not None else None)


def _size_digest(members, rel):
    """(size, digest) of a member: for a place, those of the checker's first reading (each later reading must give
    the same, or the check stops: Changed)."""
    if isinstance(members, PlaceMembers):
        i = members.info(rel)
        return i.size, "sha256:" + i.digest.hex()
    b = members[rel]
    return len(b), fmt.digest(b)


def _chunks(members, rel):
    if isinstance(members, PlaceMembers):
        return members.chunks(rel)
    b = members[rel]
    return [b] if b else []


class _Src:
    """A log's file as the checker reads it: its size, newline count, last byte and first line, and its bytes in
    parts (a place's, read again each time, compared with the first reading; an export's, held)."""

    def __init__(self, members=None, rel=None, data=None):
        self.members, self.rel, self.data = members, rel, data
        if data is not None:
            self.size, self.nl, self.last = len(data), data.count(b"\n"), data[-1:]
            j = data.find(b"\n")
            self.first = data[:j if j >= 0 else len(data)]
        else:
            i = members.info(rel)
            self.size, self.nl, self.last, self.first = i.size, i.nl, i.last, i.first

    def chunks(self):
        if self.data is not None:
            return [self.data] if self.data else []
        return self.members.chunks(self.rel)

    def lines(self, ctl=None):
        return _Lines(self.chunks(), ctl)

    def whole_first(self):
        """The file's first line, whole (read again in parts only when it is longer than a row may be)."""
        if self.data is not None or len(self.first) <= fmt.MAX_ROW:
            return self.first
        out, it = [], iter(self.chunks())
        for ch in it:
            j = ch.find(b"\n")
            out.append(ch if j < 0 else ch[:j])
            if j >= 0:
                break
        for _ in it:
            pass
        return b"".join(out)


class _Lines:
    """The lines of a file given in parts (_chunk_lines); drain() reads the parts left unread, so a place's file is
    always read to its end and compared with the first reading."""

    def __init__(self, chunks, ctl=None):
        self._chunks = iter(chunks)
        self._it = _chunk_lines(self._chunks, ctl)

    def __iter__(self):
        return self._it

    def __next__(self):
        return next(self._it)

    def drain(self):
        self._it.close()
        for _ in self._chunks:
            pass


def _src(members, rel):
    if isinstance(members, PlaceMembers):
        return _Src(members, rel)
    return _Src(data=members[rel])


def _as_src(data):
    return data if isinstance(data, _Src) else _Src(data=data if data is not None else b"")


class _Long:
    """A line longer than fmt.MAX_ROW, not held: its length, leaf hash and digest (read in parts)."""
    __slots__ = ("length", "leaf", "digest")

    def __init__(self, length, leaf, digest):
        self.length, self.leaf, self.digest = length, leaf, digest

    def __len__(self):
        return self.length


class _Ctl:
    collapse = None               # set by the reader of the lines: a function, true when a run of empty lines is to
    #                               be given as its count


def _chunk_lines(chunks, ctl=None, hold_long=False):
    """The lines of a file given in parts, one at a time (each without its newline; a last line with no newline too).
    A line longer than fmt.MAX_ROW is given as a _Long, never held whole. With ctl.collapse set, a run of empty lines
    is given as its count (an int). hold_long: a long line is given whole, as bytes, too."""
    import hashlib
    buf, long_ = b"", None
    for ch in chunks:
        if long_ is not None:
            j = ch.find(b"\n")
            part = ch if j < 0 else ch[:j]
            long_[0] += len(part)
            long_[1].update(part)
            long_[2].update(part)
            if j < 0:
                continue
            yield _Long(long_[0], long_[1].digest(), long_[2].digest())
            long_ = None
            data, pos = ch, j + 1
        else:
            data, pos = (buf + ch if buf else ch), 0
            buf = b""
        n = len(data)
        while pos < n:
            if ctl is not None and data[pos] == 0x0A and ctl.collapse():
                k = _EMPTY_RUN.match(data, pos).end() - pos
                pos += k
                yield k
                continue
            j = data.find(b"\n", pos)
            if j < 0:
                rest = data[pos:]
                if len(rest) > fmt.MAX_ROW and not hold_long:
                    long_ = [len(rest), hashlib.sha256(b"\x00" + rest), hashlib.sha256(rest)]
                else:
                    buf = rest
                break
            yield data[pos:j]
            pos = j + 1
    if long_ is not None:
        yield _Long(long_[0], long_[1].digest(), long_[2].digest())
    elif buf:
        yield buf


def member_lines(disc, rel):
    """The lines of member rel of a disc, one at a time (a place's read in parts, never whole; a line longer than
    fmt.MAX_ROW is given as an object that is not bytes). For a reader that wants a log's rows without holding them;
    one that stops early calls drain() on it, so the rest is read and the reading compared with the first."""
    return _Lines(_chunks(disc.members, rel))


class LogInfo:
    """What the checker holds of one log. It reads the log once, as a stream: it keeps the row count, the tree's
    roots and proofs at the sizes it was asked about (merkle.Stream), and only the rows a later check reads (every
    row of lock and growth; the record's seal rows, or every record row on a sealed-run disc). So its memory is a small
    constant per row it keeps, and nothing per row it does not (SPEC.md section 14.2)."""

    def __init__(self, name, data=b""):
        self.name = name
        self.data = _as_src(data)     # the log's file (_Src): read in parts, as a stream, each time it is read
        self.count = 0                # rows (lines) in the log
        self.rows = []                # [(i, row)] for the rows kept, each a JSON object as read
        self.digests = []             # the digest of every row's line, by index, for a log whose rows are all kept
        self.malformed = 0            # rows that are not a JSON object the format accepts
        self.first_malformed = None
        self.last_time = None         # the last row's time, if the last row could be read
        self.tree = merkle.Stream()
        self.roots = {}               # size -> root, at each checkpoint size the one pass over the rows reached
        self.checkpoints = {}         # size -> (Checkpoint, note text, [SigLine]) for those that hold
        self.cosigned = {}            # trusted witness vkey -> {size: timestamp} of its valid cosignatures
        self.untrusted = set()        # names on signature lines the checker does not know
        self.proofs = 0               # consistency proofs made and checked between successive checkpoints
        self.known = None             # "consistent" | "diverged" from --known
        self.status = None
        self.newest = None            # (size, timestamp, witness name) of the largest trusted cosignature
        self.since = None             # (size, timestamp): the largest smaller checkpoint that witness cosigned earlier
        # a log whose rows before `start` were offloaded (SPEC.md OFF-2, OFF-3): its file holds rows start on, and its
        # tree begins from the frontier the base gives; start is 0 for a log that holds every row
        self.start = 0
        self.base = None              # the Base it is checked from, or None
        self.first_prev = NO_ROW      # the first row's prev and time as read (OFF-2, ROW-5 across the cut: ARC-3);
        #                               NO_ROW until a first row of a cut log is read (a prev of null is None)
        self.first_time = None
        self.last_digest = None       # the digest of the last row's line
        self.offload_rule = False     # OFF-4: an offloaded row in this log fails (agent and archive profiles)
        self.base_label = None        # (period, archive digest) of the offloaded row a cut log's base comes from

    def _rescan(self, sizes, pairs):
        t = merkle.Stream(sizes, pairs, base=(self.start, self.base.frontier) if self.base else None)
        lines = self.data.lines()
        for line in lines:
            if not t.needs_more():
                break
            _add_leaf(t, line)
        _drain(lines)
        return t

    def root(self, size):
        """The tree hash of the log's first size rows (size <= count)."""
        if size in self.roots:
            return self.roots[size]
        try:
            return self.tree.root(size)
        except merkle.ProofError:
            return self._rescan([size], []).root(size)

    def consistency_proof(self, a, b):
        try:
            return self.tree.consistency_proof(a, b)
        except merkle.ProofError:
            return self._rescan([a, b], [(a, b)]).consistency_proof(a, b)


def _add_leaf(tree, line):
    """One row's line into a tree (merkle.Stream or Tree), a _Long by its leaf hash."""
    if isinstance(line, _Long):
        if isinstance(tree, merkle.Stream) and not tree.needs_more():
            tree.n += 1
        else:
            tree.append_hash(line.leaf)
    else:
        tree.append(line)


def _drain(it):
    """Read a place's file to its end, so the reading is compared with the first (Changed): a reader that stops
    early has still read only bytes of one state of the place."""
    it.drain()


WITNESS_NOT_CHECKED = "witness kind not checked by this version"


class Report:
    def __init__(self):
        self.failures = []
        self.notes = []
        self.cannot = []
        self.logs = {}
        self.disc = None
        self.profile = None
        self.public = None
        self.result = None
        self.diverged = []
        self.sealed_run = None        # the sealed-run profile's seven checks (section 18.2), for a sealed-run disc
        self.keys = []                # which key each kind of signature was checked with, and where it came from
        self.custody = None           # keys.custody as the manifest declares it (KEY-2), or None
        self.pinned = False           # --owner was given and matched
        self.chain = None             # the lock log's roles statements as read (Chain), when the lock log was read
        self.offloads = []            # the offloaded rows of the record log, as read (SPEC.md OFF-4)
        self.archives = []            # one entry per offloaded row: the archive it names, and whether it was given
        self.manifest = None          # the manifest as read, when it is a JSON object
        self.known_below = []         # (log, checkpoint) of --known pins below a log's cut: judged with its archive
        self.known_unjudged = []      # those no archive given could judge (VER-3, VER-10): reported, never silent
        self.pq = None                # the PQ lock (section 3.3.1): None, or since which lock row, its key, its items
        self.witnesses_not_checked = []   # witnesses the manifest names of a kind this version does not check
        #                                   (ML-DSA-44, type 0x06: PWIT-2): reported, never trusted or counted
        self.not_counted = []         # (kind, line): a pin the user gave that did not count (a --refusal record only
        #                               listed, a --known at size 0, one matching an archive not linked to the disc,
        #                               --known for some logs only), one plain line each, which the default display
        #                               keeps (VER-11); the full report's note: lines say the same at length
        self.witness_run_signers = []  # (witness name, role): a --witness key that is one of a sealed-run disc's
        #                                run signers (section 15, "A run signer given as a witness"), which the
        #                                default display keeps a note of (VER-11); no other display prints it

    def fail(self, cls, must, msg):
        self.failures.append(Failure(cls, must, msg))

    @property
    def ok(self):
        return not self.failures

    @property
    def conformance(self):
        """False when the result is no conformance result: it is fails, and every failure is a fault of this checker
        (checker-error), not a rule the disc breaks. Such a fails is not a verdict about the disc (VER-1, section
        14, "Conformance")."""
        return not (self.failures and all(f.cls == CHECKER_ERROR for f in self.failures))

    def to_json(self):
        return {
            "disc": self.disc, "profile": self.profile, "public": self.public, "result": self.result,
            "failures": [{"class": f.cls, "spec": f.must, "message": f.msg} for f in self.failures],
            "diverged": self.diverged, "cannot_check": self.cannot, "notes": self.notes,
            "sealed_run": self.sealed_run, "keys": self.keys, "custody": self.custody, "is_verdict": self.conformance,
            "conformance_result": self.conformance,          # the older name of is_verdict, kept for its callers
            "logs": {n: dict({"rows": i.count, "checkpoints": sorted(i.checkpoints), "consistency_proofs": i.proofs,
                              "status": i.status, "newest_cosigned": None if i.newest is None else {
                                  "size": i.newest[0], "time": i.newest[1], "witness": i.newest[2],
                                  "since": None if i.since is None else {"size": i.since[0], "time": i.since[1]}}},
                             **({"from": i.start} if i.start else {}))
                     for n, i in sorted(self.logs.items())},
            # only for a disc with an offloaded row, so a report of any other disc is as it was before rc4
            **({"archives": [dict(a) for a in self.archives]} if self.archives else {}),
            **({"known_unjudged": [dict(k) for k in self.known_unjudged]} if self.known_unjudged else {}),
            **({"pq": self.pq} if self.pq is not None else {}),     # a disc with no pq reads as before (PQ-3)
            # only for a disc that names such a witness, so every other report is as it was
            **({"witnesses_not_checked": [dict(u, note=WITNESS_NOT_CHECKED) for u in self.witnesses_not_checked]}
               if self.witnesses_not_checked else {}),
        }


class Disc:
    """What was read: the manifest bytes, the signature bytes, and the members (path -> bytes) in the order found."""

    def __init__(self, manifest, sig, members, order, entries=None, source="export", refused=()):
        self.manifest, self.sig, self.members, self.order = manifest, sig, members, order
        self.entries = entries
        self.source = source
        # entries (or files of a place) other than manifest.json and manifest.sig that were refused for their type
        # or path: they are members of the disc too (SPEC.md section 7), with no bytes the checker can read
        self.refused = list(refused)
        self.over = None           # a place: the count of its files, when it holds more than MEM-7 allows (none read)


# ---------------------------------------------------------------- reading

def read_export(data):
    """Split an export into a Disc. Container failures go in the returned report; None if nothing is readable."""
    rep = Report()
    try:
        entries = container.read(data)
    except container.ContainerError as e:
        rep.fail(CONTAINER, "EXP-1", "the export is not a readable archive: " + str(e))
        return None, rep
    manifest = sig = None
    members, order, refused = {}, [], []
    for i, e in enumerate(entries):
        if not e.regular:
            what = {b"1": "a hard link", b"2": "a symbolic link", b"5": "a directory"}.get(e.typeflag, "not a file")
            rep.fail(UNSAFE, "EXP-2", "entry %r is %s" % (e.name, what))
            if not fmt.safe_path(e.name):
                rep.fail(UNSAFE, "MEM-1", "entry %r %s" % (e.name, fmt.path_why(e.name) or "has a path that is "
                         "absolute, escapes the disc, or uses characters the format does not allow"))
            refused.append(e.name)
            continue
        if not fmt.safe_path(e.name):
            rep.fail(UNSAFE, "MEM-1", "entry %r %s" % (e.name, fmt.path_why(e.name) or "has a path that is absolute, "
                     "escapes the disc, or uses characters the format does not allow"))
            refused.append(e.name)
            continue
        if e.name == "manifest.json":
            if i != 0 or manifest is not None:
                rep.fail(CONTAINER, "EXP-1", "manifest.json is not the first entry, or appears twice")
            manifest = e.data
            continue
        if e.name == "manifest.sig":
            if i != 1 or sig is not None:
                rep.fail(CONTAINER, "EXP-1", "manifest.sig is not the second entry, or appears twice")
            sig = e.data
            continue
        if e.name in members:
            rep.fail(CONTAINER, "EXP-1", "entry %r appears twice" % e.name)
            continue
        members[e.name] = e.data
        order.append(e.name)
    return Disc(manifest, sig, members, order, entries, refused=refused), rep


Unlisted = safeio.Unlisted        # a folder of a place that could not be listed: no result (exit 2, MEM-6, VER-8)


def read_place(path):
    """Read a place (a directory) into a Disc. A place holds manifest.json, manifest.sig and the members, and
    nothing else (MEM-6): links, files that are not regular, hard links, empty directories and files at paths the
    format does not allow are reported. Every entry is reached through safeio.Root, one name at a time from the
    place's own folder: nothing is followed, and a link, a FIFO, a socket or a device is listed and never opened, so
    the checker never blocks on one or reads through one. A folder it cannot list, or a file it cannot read, is a
    place it has not read (OSError: no result, exit 2)."""
    rep = Report()
    root = safeio.Root(path)
    members, order, refused = PlaceMembers(root), [], []
    manifest = sig = None
    # MEM-7 before any file is read: the walk lists entries without opening them, and stops past the bound; a place
    # beyond it is refused with none of its files read (section 14.2: a bound is checked before the work it limits)
    walked = root.walk(limit=fmt.MAX_MEMBERS + 2)
    n = sum(1 for rel, kind, _ in walked if kind != "dir" and rel not in ("manifest.json", "manifest.sig"))
    if n > fmt.MAX_MEMBERS:
        disc = Disc(None, None, {}, [], None, source="place")
        disc.over = n
        return disc, rep
    holding = {rel.rsplit("/", 1)[0] for rel, _, _ in walked if "/" in rel}
    for rel, kind, nlink in walked:
        if kind == "dir":
            if rel not in holding:
                rep.fail(ADDED, "MEM-6", "%r is an empty directory" % rel)
            continue
        if kind == safeio.DEEP:                        # no member can be inside it: listed, never walked
            rep.fail(UNSAFE, "MEM-1", "%r is a folder whose path is longer than 100 bytes, so no member can be inside "
                     "it; it was not walked" % rel)
            refused.append(rel)
            continue
        if kind != "file":
            rep.fail(UNSAFE, "MEM-6", "%r is a symbolic link" % rel if stat.S_ISLNK(kind) else
                     "%r is a link or not a regular file" % rel)
            if rel not in ("manifest.json", "manifest.sig"):
                refused.append(rel)
            continue
        if nlink > 1:                                  # a hard link: another name for the same file (MEM-6)
            rep.fail(UNSAFE, "MEM-6", "%r is a hard link (its link count is %d)" % (rel, nlink))
            if rel not in ("manifest.json", "manifest.sig"):
                refused.append(rel)
            continue
        if not fmt.safe_path(rel):
            rep.fail(UNSAFE, "MEM-1", "%r %s" % (rel, fmt.path_why(rel) or "has a path the format does not allow"))
            refused.append(rel)
            continue
        try:
            if rel in ("manifest.json", "manifest.sig"):
                b = root.read(rel)
            else:
                # read once now, in parts (its size, digest, newline count, last byte; a log's first line), and
                # again in parts each time a check wants it, compared with this reading (Changed): never all held
                b = _first_reading(root, rel, fmt.allowed_member(rel) == "log")
        except safeio.Unsafe as e:                     # changed since it was listed: never opened through
            rep.fail(UNSAFE, "MEM-6", "%r is %s" % (rel, e.what))
            refused.append(rel)
            continue
        if b is None:
            continue
        if rel == "manifest.json":
            manifest = b
        elif rel == "manifest.sig":
            sig = b
        else:
            members._add(rel, b)
            order.append(rel)
    order.sort(key=lambda p: p.encode("utf-8"))
    return Disc(manifest, sig, members, order, None, source="place", refused=refused), rep


# ---------------------------------------------------------------- helpers

def _types(obj, spec, where, rep, cls, must):
    """Check that obj is a dict with exactly the required and optional fields of spec: {name: (type, required)}.
    Returns True if it holds."""
    if not isinstance(obj, dict):
        rep.fail(cls, must, "%s is not a JSON object" % where)
        return False
    good = True
    for k in obj:
        if k not in spec:
            rep.fail(cls, must, "%s holds a field the format does not define: %r" % (where, k))
            good = False
    for k, (typ, required) in spec.items():
        if k not in obj:
            if required:
                rep.fail(cls, must, "%s lacks %r" % (where, k))
                good = False
            continue
        v = obj[k]
        ok = {
            "str": isinstance(v, str),
            "int": isinstance(v, int) and not isinstance(v, bool),
            "bool": isinstance(v, bool),
            "obj": isinstance(v, dict),
            "list": isinstance(v, list),
            "digest": fmt.is_digest(v),
            "digest?": v is None or fmt.is_digest(v),
            "time": fmt.is_time(v),
            "any": True,
        }[typ]
        if not ok:
            rep.fail(cls, must, "%s: %r is not of the right type (%s)" % (where, k, typ))
            good = False
    return good


def _sig_ok(public, msg, sig_b64):
    try:
        sig = note.b64decode(sig_b64, canonical=True)
    except note.NoteError:
        return False
    return len(sig) == 64 and note.verify(public, msg, sig)


# ---------------------------------------------------------------- the checks

def _allowed(path, profile):
    """MEM-2 and SRUN-2: what kind of member a path is in a profile, or None. Version 0 defines two profiles, agent
    and sealed-run (MAN-2)."""
    if profile not in fmt.PROFILES:
        return None
    kind = fmt.allowed_member(path)
    if kind is None and profile == fmt.PROFILE_SEALED_RUN:
        kind = sealed_run_profile.allowed_member(path)
    return kind


def check(disc, rep=None, owner=None, witnesses=(), known=(), refusals=(), archives=()):
    """known: checkpoints (signed notes, bytes) the user held before. refusals: refusal records (bytes) by witnesses
    (SPEC.md section 15.4). archives: [(label, Disc, the Report its reading began)] of archive discs the user gives
    (SPEC.md section 9.5): each is checked alone, then against this disc (ARC-3)."""
    # raises UsageError before anything is judged (VER-7)
    pins = Pins(owner, list(witnesses), list(known), list(refusals))
    rep = rep or Report()
    if disc is None:
        rep.result = "fails"
        return rep
    try:
        with note.checked_once():               # each signature checked once per check (section 14.2)
            _check(disc, rep, pins, pins.refusals)
    except Changed:
        raise                                    # the place changed while it was read: no result (exit 2)
    except Exception as e:                       # never crash on hostile input; say what happened
        rep.fail(CHECKER_ERROR, None, "the checker stopped on input it could not read: %s %s" % (type(e).__name__, e))
    given = []
    for label, adisc, arep in archives:
        # each archive alone, with the user's --owner and --witness (its own result word), then against this disc
        sub = check(adisc, arep, owner=owner, witnesses=witnesses)
        given.append((label, adisc, sub))
        for f in sub.failures:
            rep.fail(f.cls, f.must, "archive %s: %s" % (label, f.msg))
    if given or rep.offloads:
        try:
            _guard(rep, _cross_archives, rep, disc, given)
        except Changed:
            raise
        except Exception as e:                   # noqa: BLE001
            rep.fail(CHECKER_ERROR, None, "the checker stopped on input it could not read: %s %s"
                     % (type(e).__name__, e))
    _cannot(rep, owner)
    if rep.profile == fmt.PROFILE_SEALED_RUN:
        rep.sealed_run = sealed_run_profile.summarise(rep)
        rep.witness_run_signers = _pinned_run_signers(rep.manifest, pins.witnesses)
    if rep.failures:
        rep.result = "fails"
    elif rep.diverged:
        rep.result = "diverged"
    else:
        rep.result = _disc_result(rep)
        # with archives given, the weakest of the live disc's word and each archive's own (the archived rows are
        # this disc's history too)
        words = [rep.result] + [sub.result for _, _, sub in given if sub.result in RESULTS]
        rep.result = RESULTS[max(RESULTS.index(w) for w in words)]
    return rep


def _pinned_run_signers(m, witnesses):
    """VER-11: each --witness key that is one of this sealed-run disc's run signers (a key sealed_run.signers names,
    section 18.2), as (the witness's name, the signer's role), so that the default display can say that its
    cosignatures add little (section 15, "A run signer given as a witness"). The keys are compared, not the names. It
    judges nothing: a block that cannot be read gives none, and SRUN-1 says why in the full report."""
    block = m.get("sealed_run") if isinstance(m, dict) else None
    raw = block.get("signers") if isinstance(block, dict) else None
    if not isinstance(raw, dict) or len(raw) > sealed_run_profile.MAX_SIGNERS:
        return []
    roles = {}
    for role, k in sorted(raw.items()):
        if isinstance(role, str) and isinstance(k, str):
            try:
                roles.setdefault(note.b64decode(k, canonical=True), role)
            except note.NoteError:
                continue
    return [(w.name, roles[w.public]) for w in witnesses if w.public in roles]


def _disc_result(rep):
    """VER-3 step 3: the weakest of the results of the logs that have rows. An empty log has no result of its own
    and is left out (VER-4). A disc whose every log is empty is consistent-unwitnessed if the --owner pin matched,
    else unanchored: nothing at size 0 makes it witnessed, so a cosignature on an empty log never does."""
    statuses = [i.status for i in rep.logs.values() if i.status != EMPTY]
    if statuses:
        return RESULTS[max(RESULTS.index(x) for x in statuses)]          # the weakest
    return "consistent-unwitnessed" if rep.pinned else "unanchored"


STOPPED = object()                    # what _guard returns, as its default, for a check that stopped


def _guard(rep, fn, *args, default=None):
    """Run one check. If it fails on input it could not read (a fault of this checker), say so with a failure that
    cites no identifier, and go on with the other checks (VER-1). A caller that passes default=STOPPED learns that the
    check stopped, and skips the checks that would read its result: they depend on it (VER-1), and run on defaults
    they would cite rules the disc may meet."""
    try:
        return fn(*args)
    except Changed:
        raise                                   # no result: the place changed while it was read
    except Exception as e:                      # noqa: BLE001
        rep.fail(CHECKER_ERROR, None, "the checker could not finish one check (%s) on input it could not read: %s "
                 "%s; it went on with the others" % (fn.__name__.strip("_").replace("_", " "), type(e).__name__, e))
        return default


def _check(disc, rep, pins, refusal_opts):
    if disc.over is not None:                   # a place beyond MEM-7's bound, refused with none of its files read
        rep.fail(CONTAINER, "MEM-7", "the place holds more than %d files besides manifest.json and manifest.sig, more "
                 "than the %d members a disc may have; the checker read none of them and reads no further"
                 % (fmt.MAX_MEMBERS, fmt.MAX_MEMBERS))
        return
    # -- what needs no manifest: the private-key scan (MEM-5), on every member and on manifest.json and manifest.sig
    _scan(disc, rep)
    n = len(disc.members) + len(disc.refused)
    if n > fmt.MAX_MEMBERS:                     # a bound (section 14.2): refused before the work it limits
        rep.fail(CONTAINER, "MEM-7", "the disc has %d members, more than the %d the format allows; the checker reads "
                 "no further" % (n, fmt.MAX_MEMBERS))
        _headers_without_manifest(disc, rep)
        return
    clash = fmt.path_clash(list(disc.members) + list(disc.refused))
    if clash:
        rep.fail(UNSAFE, "MEM-1", "member %r is a file, and member %r is inside it as if it were a folder: no place "
                 "can hold both" % clash)
    # -- manifest.sig and manifest.json (an export without them breaks EXP-1; a place, MAN-1 and MSIG-1)
    if disc.manifest is None:
        rep.fail(REMOVED, "EXP-1" if disc.entries is not None else "MAN-1", "manifest.json is missing")
        _headers_without_manifest(disc, rep)
        return
    if disc.sig is None:
        rep.fail(REMOVED, "EXP-1" if disc.entries is not None else "MSIG-1", "manifest.sig is missing")
    if len(disc.manifest) > fmt.MAX_MANIFEST:   # a bound (section 14.2): refused before it is parsed
        rep.fail(MANIFEST, "MAN-1", "manifest.json is %d bytes, more than the %d the format allows; the checker does "
                 "not parse it" % (len(disc.manifest), fmt.MAX_MANIFEST))
        _headers_without_manifest(disc, rep)
        return
    try:
        m = jcs.loads(disc.manifest, ints_only=True)
    except jcs.TooDeep as e:
        rep.fail(MANIFEST, "JCS-2", "manifest.json: %s" % e)
        _headers_without_manifest(disc, rep)
        return
    except jcs.JCSError as e:
        if e.repaired is None:
            rep.fail(MANIFEST, "MAN-1", "manifest.json is not JSON the format accepts: %s" % e)
            _headers_without_manifest(disc, rep)
            return
        # a lone surrogate (JCS-2): reported, and the checks go on with it replaced, so every other fault is found
        rep.fail(MANIFEST, "JCS-2", "manifest.json holds a lone surrogate (a \\ud800 to \\udfff escape on its own), "
                 "which has no canonical form; the other checks read it as U+FFFD")
        m = e.repaired
    if _guard(rep, jcs.dumps, m, default=disc.manifest) != disc.manifest:
        rep.fail(MANIFEST, "MAN-1", "manifest.json is not in JCS")
    if not isinstance(m, dict):
        rep.fail(MANIFEST, "MAN-1", "manifest.json is not a JSON object")
        _headers_without_manifest(disc, rep)
        return
    if isinstance(m.get("members"), list) and len(m["members"]) > fmt.MAX_MEMBERS:
        rep.fail(MANIFEST, "MEM-7", "the manifest lists %d members, more than the %d the format allows; the checker "
                 "reads no further" % (len(m["members"]), fmt.MAX_MEMBERS))
        _headers_without_manifest(disc, rep)
        return
    top = {"format": ("str", True), "disc": ("str", True), "profile": ("str", True), "public": ("bool", True),
           "as_of": ("time", True), "keys": ("obj", True), "papers": ("obj", True), "growth": ("obj", True),
           "parts": ("obj", True), "members": ("list", True), "left_out": ("list", True)}
    if m.get("profile") == fmt.PROFILE_SEALED_RUN:
        top[sealed_run_profile.BLOCK] = ("obj", True)
    if m.get("profile") == fmt.PROFILE_ARCHIVE:
        top["archive"] = ("obj", True)            # ARC-1: present exactly in an archive (MAN-1)
    # parts is judged by PART-1 (its absence is "not a Trigpoint disc"), so it is left out here unless mistyped
    _types({k: v for k, v in m.items() if k != "parts"}, {k: v for k, v in top.items() if k != "parts"},
                   "the manifest", rep, MANIFEST, "MAN-1")
    if "archive" in m and m.get("profile") != fmt.PROFILE_ARCHIVE:
        rep.fail(MANIFEST, "ARC-1", "the manifest holds an archive block, but its profile is %s: only an archive "
                 "holds one" % jcs.dumps(m.get("profile")).decode("utf-8", "replace")[:40])
    if "parts" in m and not isinstance(m["parts"], dict):
        rep.fail(MANIFEST, "MAN-1", "the manifest: 'parts' is not of the right type (obj)")
    if m.get("format") != fmt.FORMAT:
        rep.fail(MANIFEST, "MAN-2", "format is %r, not %r" % (m.get("format"), fmt.FORMAT))
    disc_id = m.get("disc")
    if not isinstance(disc_id, str) or not fmt.DISC_ID.fullmatch(disc_id):
        rep.fail(MANIFEST, "MAN-1", "disc is not a disc id")
        _headers_without_manifest(disc, rep)
        return
    rep.disc = disc_id
    rep.manifest = m
    # the report holds a field only in its own type (a string, or JSON true or false), so that every display reads
    # it alike: a manifest whose profile or public is of another type fails (MAN-1 above), and the report shows no
    # value for it (null in --json, "?" in the full report), never a value no display can print
    profile = m.get("profile")
    rep.profile = profile if isinstance(profile, str) else None
    rep.public = m.get("public") if isinstance(m.get("public"), bool) else None
    if rep.profile not in fmt.PROFILES:
        # main's wording, kept (a disc that is no archive reads as before rc4); SPEC.md MAN-2 names the third profile
        rep.fail(PROFILE, "MAN-2", "profile %s is undefined: version 0 defines only 'agent' and 'sealed-run'; the "
                 "checker checked nothing that depends on the profile"
                 % (jcs.dumps(profile).decode("utf-8", "replace")[:200] if not isinstance(profile, str)
                    else repr(profile)))
        _headers_without_manifest(disc, rep)
        return

    # -- keys: the log key, which signs manifest.sig and every checkpoint (KEY-1); the roles in force name it (ROLE-7)
    keys = m.get("keys") if isinstance(m.get("keys"), dict) else {}
    log_pub = None
    if set(keys) != {"log"}:
        rep.fail(MANIFEST, "KEY-1", "keys must hold exactly 'log', the log key (the roles statement names every other "
                 "key)")
    try:
        raw = note.b64decode(keys.get("log", ""), canonical=True) if isinstance(keys.get("log"), str) else b""
    except note.NoteError:
        raw = b""
    if not ed25519.valid_public(raw):
        rep.fail(MANIFEST, "KEY-1", "keys.log is not the canonical base64 of an Ed25519 public key of prime order")
    else:
        log_pub = raw

    # -- the manifest signature, by the log key
    if disc.sig is not None:
        _check_manifest_sig(disc, rep, disc_id, log_pub)

    # -- the three standard parts
    parts = m.get("parts")
    pw, pl, pr = _guard(rep, _check_parts, parts, rep, default=(None, None, None))

    # -- members, left_out, papers, growth block
    listed = _guard(rep, _check_members_list, m, rep, rep.profile, default=STOPPED)
    _guard(rep, _check_left_out, m, rep)
    if listed is STOPPED:
        listed = {}
    else:
        _guard(rep, _check_members, disc, rep, listed, rep.profile)
    papers = m.get("papers") if isinstance(m.get("papers"), dict) else {}
    _guard(rep, _check_papers, m, disc, rep, papers)
    gblock = m.get("growth") if isinstance(m.get("growth"), dict) else {}
    _types(gblock, {"log": ("str", True), "proposals": ("obj", True)}, "growth", rep, MANIFEST, "MAN-1")
    if gblock.get("log") != "growth":
        rep.fail(MANIFEST, "MAN-1", "growth.log is not 'growth'")
    for name in list(papers) + list(gblock.get("proposals") or {} if isinstance(gblock.get("proposals"), dict)
                                    else []):
        if isinstance(name, str) and fmt.DO_NOT_NAME.search(name):
            rep.fail(KEY_MATERIAL, "MEM-5", "the manifest names %r, which looks like a do-not-name list" % name)

    # -- logs, checkpoints, cosignatures
    trusted = list(pins.witnesses)
    for w in trusted:
        rep.keys.append("cosignatures by %s: the witness key you pinned with --witness; custody: not declared"
                        % w.name)
    # a disc has log L if and only if it holds the member logs/L.jsonl (LOG-2)
    log_names = {p[5:-6] for p in disc.members if fmt.allowed_member(p) == "log"}
    cp_sizes = {}                     # log -> the sizes of its checkpoint members, ascending (one pass: linear)
    for p in sorted(disc.members):
        if fmt.allowed_member(p) == "checkpoint":
            cp_sizes.setdefault(p.split("/")[1], []).append(int(p.split("/")[2][:-5]))
            if p.split("/")[1] not in log_names:
                rep.fail(CHECKPOINT, "WIT-3", "%s is a checkpoint of log %s, which the disc does not "
                         "have (it holds no %s)" % (p, p.split("/")[1], fmt.log_path(p.split("/")[1])))
    for v in cp_sizes.values():
        v.sort()
    for std in fmt.STANDARD_LOGS:
        if fmt.log_path(std) not in disc.members:
            rep.fail(REMOVED if fmt.log_path(std) in listed else MANIFEST, "LOG-2",
                     "the disc has no %s log (%s)" % (std, fmt.log_path(std)))
    latest = None
    asked = _asked_sizes(disc_id, pins.known, refusal_opts)
    keep = {"lock": "all", "growth": "all", "record": "all" if rep.profile == fmt.PROFILE_SEALED_RUN else "seal"}
    stopped = set()                   # logs whose check stopped: nothing that reads their rows is judged
    # the offloaded rows of the record log (OFF-4), read before the logs they cut: each cut log is checked from its
    # base (OFF-2, OFF-3). A disc with none is checked exactly as before.
    offl = _guard(rep, _read_offloads, disc, default=[]) if _agentish(rep.profile) else []
    rep.offloads = offl
    bases, snaps, named = _guard(rep, _bases, rep, disc, offl, log_names, default=({}, {}, {})) if offl else (
        {}, {}, {})
    for name in sorted(log_names):
        info = LogInfo(name, _src(disc.members, fmt.log_path(name)))
        info.offload_rule = _agentish(rep.profile)
        rep.logs[name] = info
        if _guard(rep, _check_log, info, disc, rep, disc_id, log_pub, trusted, cp_sizes.get(name, []),
                  asked.get(name, set()), keep.get(name), bases.get(name), snaps.get(name, ()),
                  default=STOPPED) is STOPPED:
            stopped.add(name)
            continue
        t = info.last_time
        if isinstance(t, str) and (latest is None or t > latest):
            latest = t
    raw_w = parts.get("witness") if isinstance(parts, dict) else None
    if isinstance(raw_w, dict) and isinstance(raw_w.get("logs"), dict):
        _guard(rep, _check_witness_logs, raw_w, rep, log_names, cp_sizes, stopped)
    as_of = m.get("as_of")
    # the latest time is known only when every log's last row could be read (a last row that is not a row the format
    # accepts has no time to compare with; it fails under its own rule)
    unread = stopped or any(i.count and i.last_time is None for i in rep.logs.values())
    if as_of is not None and latest is not None and as_of != latest and not unread:
        rep.fail(MANIFEST, "MAN-3", "as_of is %s, but the latest row is at %s" % (as_of, latest))
    if fmt.time_seconds(as_of) is not None and fmt.time_seconds(as_of) > fmt.MAX_MTIME:
        rep.fail(MANIFEST, "MAN-3", "as_of is %s, later than an export's mtime can say (8^11 - 1 seconds after "
                 "1970)" % as_of)
    if disc.entries is not None:
        # with no time to compare mtime with, every other field of each header is still compared (VER-1)
        _guard(rep, _check_headers, disc, rep, fmt.time_seconds(as_of))

    # -- lock, growth, reflection, seals
    # the logs whose check stopped were not all read: the checks below do not see them, and they are put back, not
    # judged, at the end
    held_back = {name: rep.logs.pop(name) for name in stopped}
    fingerprints, needed, chain = _guard(rep, _check_lock, disc, rep, disc_id, m, pl, papers,
                                         default=(None, [], None))
    if "lock" in stopped:
        fingerprints, chain = None, None
    rep.chain = chain                 # what a witness's first-use check reads (WTN-1)
    accepted = _guard(rep, _check_growth, disc, rep, disc_id, chain, gblock, m.get("public") is True,
                      default=None)
    if chain is not None:
        _guard(rep, _check_roles_in_force, rep, chain, disc_id, log_pub, pins)
    for i, gid, target, t in needed if accepted is not None else ():
        if gid not in accepted:
            rep.fail(LOCK, "GROW-5", "lock row %d names proposal %r, which was not accepted in the growth log"
                     % (i, gid))
            continue
        a_target, a_time = accepted[gid]
        if a_target != target:
            rep.fail(LOCK, "GROW-5", "lock row %d changes %s, but proposal %r was for %s" % (i, target, gid,
                                                                                         a_target))
        if isinstance(t, str) and isinstance(a_time, str) and a_time > t:
            rep.fail(LOCK, "GROW-5", "lock row %d (at %s) carries out proposal %r before it was accepted (at %s)"
                     % (i, t, gid, a_time))
    _guard(rep, _check_reflection, pr, rep)
    if _agentish(rep.profile):
        _guard(rep, _check_seals, rep, fingerprints)
    if offl:
        _guard(rep, _check_offloads, rep, disc, disc_id, offl, named, chain, trusted, stopped)
    if rep.profile == fmt.PROFILE_ARCHIVE:
        _guard(rep, _check_archive, rep, m, disc_id, offl, log_names, stopped)

    # -- what the user already holds
    if log_pub is not None:
        _guard(rep, _check_known, rep, disc_id, log_pub, pins.known)
        _guard(rep, _check_refusals, rep, disc_id, log_pub, trusted, refusal_opts)
    for info in rep.logs.values():
        info.status = _log_status(info, rep.pinned)

    # -- the sealed-run profile's own members and checks
    if rep.profile == fmt.PROFILE_SEALED_RUN and "record" in stopped:
        rep.notes.append("the sealed run's seven checks were not run: they read the record log, whose check stopped")
    elif rep.profile == fmt.PROFILE_SEALED_RUN:
        cur = chain.current() if chain is not None else None
        log_key = cur["log"] if cur is not None else None
        # KEY-2: a run signer whose key is also an Ed25519 owner or approver key of the roles in force (SRUN-1 allows
        # it) carries that key entry's custody
        entries = {}
        if cur is not None:
            for field, word in (("owners", "owner"), ("approvers", "approver")):
                for k in cur[field].values():
                    if k.kind == "ed25519":
                        entries.setdefault(k.public, ([], k.custody))[0].append(word)
        _guard(rep, sealed_run_profile.check, disc, rep, m, disc_id, log_pub, log_key.custody if log_key else None,
               entries)
    rep.logs.update(held_back)


def _check_roles_in_force(rep, chain, disc_id, log_pub, pins):
    """ROLE-7: the manifest's log key is the log key of the roles in force at the end of the lock log, so the key
    that signed manifest.sig and every checkpoint is the one the owners named. VER-2: an --owner pin is matched with
    the key that approved the first roles statement. VER-5 and KEY-2: the key lines, with each key's declared
    custody."""
    _pq_order(rep, chain)
    cur = chain.current()
    if cur is not None and log_pub is not None and cur["log"] is not None and cur["log"].public != log_pub:
        rep.fail(WRONG_KEY, "ROLE-7", "the manifest's keys.log is not the log key the roles in force name (%s): the "
                 "manifest, and the checkpoints, are signed by a key the owners did not name" % cur["log"].label)
    if pins.owner is not None and chain.entries:
        kind, fp, name = pins.owner
        root = chain.root
        # a pin of a given kind matches a key of that kind and fingerprint; a bare fingerprint (no kind) matches the
        # key with that fingerprint, of whichever kind (VER-2, VER-7)
        same = root is not None and root.fingerprint == fp and (kind is None or root.kind == kind)
        if root is not None and not same:
            rep.diverged.append("the key that approved this disc's first roles statement (%s) is not the key you "
                                "pinned with --owner (%s): it is another owner's disc, or this one begun again "
                                "under another root [VER-2]" % (root.label, R.label(kind, fp) if kind else
                                                               "the key " + fp + ", of any kind"))
        if name is not None and name != fmt.owner_key_name(disc_id):
            rep.diverged.append("the key you pinned with --owner is named %r, the owner key of another disc, not %r "
                                "[VER-2]" % (name, fmt.owner_key_name(disc_id)))
        if same and (
                name is None or name == fmt.owner_key_name(disc_id)):
            rep.pinned = True
    custody = {}
    if cur is not None:
        pqk = [cur["pq"].key] if cur.get("pq") is not None else []
        for k in [cur["log"]] + list(cur["owners"].values()) + list(cur["approvers"].values()) + pqk:
            # keyed by kind and fingerprint (<kind>:sha256:<hex>): one P-256 key may stand as es256 and as
            # webauthn-es256 under one fingerprint (APR-2), each entry with its own word; a key of one kind named in
            # two lists keeps the word of the first, in the order log key, owners, approvers
            if k is not None and k.custody is not None:
                custody.setdefault(k.label, k.custody)
    rep.custody = custody or None
    if cur is not None and cur["log"] is not None:
        rep.keys.insert(0, "manifest.sig and checkpoint signatures: the log key %s, which the roles in force name; %s; "
                        "%s" % (cur["log"].label, "bound by the key you pinned with --owner, through the roles "
                                "statements' approvals" if rep.pinned else "from the disc (not pinned: no --owner)"
                                if pins.owner is None else "from the disc (the --owner pin did not match)",
                                _custody_words(cur["log"])))
    if chain.root is not None:
        rep.keys.insert(1, "the first roles statement, the disc's root of authority: approved by the %s; %s; %s" % (
            chain.root.describe(), "the key you pinned with --owner" if rep.pinned else
            "taken on first sight from the disc (not pinned: no --owner)" if pins.owner is None else
            "not the key you pinned with --owner", _custody_words(chain.root)))
    # the keys the roles in force at the end of the lock log name, as owner or approver
    now = set()
    if cur is not None:
        now = {k.id for field in ("owners", "approvers") for k in cur[field].values()}
        if cur.get("pq") is not None:
            now.add(cur["pq"].key.id)
    for (kind, fp), (key, what) in sorted(chain.used.items()):
        if key is chain.root and what == {"roles statements"} and len(chain.entries) == 1:
            continue
        # a key a later roles statement removed keeps the rows it approved before (ROLE-6, ROLE-8), and says so
        named = ("which the roles in force named" if cur is None or key.id in now else
                 "which the roles in force named as their pq key when it signed them; since replaced: the roles in "
                 "force name another pq key" if key.kind == R.PQ_KIND else
                 "which the roles in force named when it approved them; since removed: the roles in force now name "
                 "it as neither owner nor approver")
        rep.keys.append("approvals of %s: the %s, %s; %s; %s" % (
            " and ".join(sorted(what)), key.describe(), named, "bound by the key you pinned with --owner"
            if rep.pinned else "from the disc (not pinned)", _custody_words(key)))
    # every key the roles in force name, whether or not it has approved anything here, so that each can be named back
    # (roles --remove-owner, --remove-approver, --owner take this form) without reading the lock log
    if cur is not None:
        named = {}
        for field, word in (("owners", "owner"), ("approvers", "approver")):
            for k in cur[field].values():
                sc = getattr(k, "scope", None)
                # a scoped approver is named with its scope (ROLE-9), so a reader never takes it for a full one
                named.setdefault(k.id, (k, []))[1].append(
                    "%s (scope: %s only)" % (word, ", ".join(sc)) if sc else word)
        if cur.get("pq") is not None:
            named.setdefault(cur["pq"].key.id, (cur["pq"].key, []))[1].append(
                "pq key (an approval_pq beside the classical approval, for %s)" % ", ".join(cur["pq"].required_for))
        for _, (key, words) in sorted(named.items()):
            rep.keys.append("in the roles in force: %s, the %s; %s; %s" % (
                " and ".join(words), key.describe(), "bound by the key you pinned with --owner" if rep.pinned
                else "from the disc (not pinned)", _custody_words(key)))
    # the PQ lock (section 3.3.1): since which roles row, never "PQ-locked" alone: the rows before it carry classical
    # approvals only
    if rep.pq is not None and cur is not None and cur.get("pq") is not None:
        rep.pq.update({"key": cur["pq"].key.label, "required_for": list(cur["pq"].required_for),
                       "required_since": {k: v for k, v in sorted(chain.pq_since.items(), key=lambda x: x[1])},
                       "checked": hss.AVAILABLE})
    elif rep.pq is not None:
        rep.pq.update({"key": None, "required_for": [], "required_since": {}, "checked": hss.AVAILABLE})


def _scan(disc, rep):
    """MEM-5: the private-key markers, in every member and in manifest.json and manifest.sig; do-not-name in the
    paths of papers and proposals. Needs no manifest, so it runs even when the manifest cannot be read (VER-1)."""
    for p, b in [("manifest.json", disc.manifest), ("manifest.sig", disc.sig)]:
        if b is None:
            continue
        for mark in fmt.SECRET_MARKERS:
            if mark in b:
                rep.fail(KEY_MATERIAL, "MEM-5", "file %r holds %r, the mark of a private key" % (p, mark.decode()))
    over = max(len(m) for m in fmt.SECRET_MARKERS) - 1
    for p in disc.members:
        found, tail = set(), b""
        for ch in _chunks(disc.members, p):          # a place's member in parts, a mark across two parts found too
            buf = tail + ch if tail else ch
            for mark in fmt.SECRET_MARKERS:
                if mark in buf:
                    found.add(mark)
            tail = buf[-over:]
        for mark in fmt.SECRET_MARKERS:
            if mark in found:
                rep.fail(KEY_MATERIAL, "MEM-5", "member %r holds %r, the mark of a private key" % (p, mark.decode()))
    for p in disc.members:
        if fmt.allowed_member(p) in ("paper", "growth") and fmt.DO_NOT_NAME.search(p):
            rep.fail(KEY_MATERIAL, "MEM-5", "member %r looks like a do-not-name list" % p)


def _custody_words(key):
    """KEY-2: a key's declared custody, as its key entry in the roles statement gives it."""
    if key is not None and key.custody is not None:
        return "custody, as the roles statement declares it (not checked): %s" % key.custody
    return "custody: not declared"


def _check_manifest_sig(disc, rep, disc_id, log_pub):
    try:
        text, sigs = note.parse_note(disc.sig)
    except note.NoteError as e:
        rep.fail(EDITED, "NOTE-1", "manifest.sig is not a signed note: %s" % e)
        return
    want = fmt.manifest_sig_text(disc_id, disc.manifest)
    if text != want:
        lines = text.split(b"\n")
        if len(lines) == 4 and lines[0] == want.split(b"\n")[0] and lines[2] != want.split(b"\n")[2]:
            rep.fail(EDITED, "MSIG-1", "manifest.json has changed since manifest.sig was signed (its digest is "
                     "not the one signed)")
        else:
            rep.fail(EDITED, "MSIG-1", "manifest.sig does not sign this manifest (its text is not the three lines "
                     "the format gives for it)")
    if log_pub is None:
        return
    seen = set()
    for s in sigs:
        if (s.name, s.kid) in seen:
            rep.fail(EDITED, "MSIG-2", "manifest.sig holds two signature lines by one key (%s)" % s.name)
        seen.add((s.name, s.kid))
    mv = fmt.manifest_verifier(disc_id, log_pub)
    mine = [s for s in sigs if s.name == mv.name and s.kid == mv.note_key_id]
    if not mine:
        rep.fail(WRONG_KEY, "MSIG-2", "manifest.sig carries no signature by the log key named in the manifest, "
                 "under the key name %s (it is signed by another key)" % mv.name)
    elif not all(mv.check(text, s.sig) for s in mine):
        rep.fail(WRONG_KEY, "MSIG-2", "the log key's signature on manifest.sig is not valid")
    others = [s for s in sigs if not (s.name == mv.name and s.kid == mv.note_key_id)]
    if mine and others:
        # only the log key writes manifest.sig: a line by any other key is covered by no signature and no digest,
        # so it would be bytes that ride along unsigned (section 13.1); it is refused, never ignored
        rep.fail(EDITED, "MSIG-2", "manifest.sig holds %s by keys other than the log key (%s): "
                 "it may hold only the log key's line" % (fmt.plural(len(others), "signature line"), ", ".join(sorted({x.name for x in others}))[:200]))


PART_FIELDS = {"witness": (("logs", dict),), "lock": (("caps", str), ("ledger", str)),
               "reflection": (("trigger", dict), ("min_gap_s", int), ("max_gap_s", int), ("budget", dict),
                              ("lands_in", str))}
# REFL-1: the slot's fields, as _types reads them (section 9.3's table, in its order)
SLOT_TYPES = {"trigger": ("obj", True), "min_gap_s": ("int", True), "max_gap_s": ("int", True),
              "budget": ("obj", True), "lands_in": ("str", True)}
OLD_SLOT = ("holds `schedule`, the cron form of drafts before v0.1-rc3, which the format no longer reads: the slot is "
            "now a trigger on new data, with `trigger`, `min_gap_s` and `max_gap_s` in place of `schedule` (SPEC.md "
            "section 9.3)")


def _of_type(v, typ):
    """PART-1's JSON types: an integer is never true or false (ROW-1)."""
    if typ is int:
        return isinstance(v, int) and not isinstance(v, bool)
    return isinstance(v, typ)


def _slot_fields(slot, where, rep):
    """REFL-1 and FIELD-1 on a reflection slot's fields (the manifest's, or a change row's value): exactly those of
    section 9.3's table. A slot holding `schedule` (the cron form before rc3) is refused once, with a sentence
    saying what replaced it, and its value is not read."""
    if isinstance(slot, dict) and "schedule" in slot:
        rep.fail(REFLECTION, "REFL-1", "%s %s" % (where, OLD_SLOT))
        slot = {k: v for k, v in slot.items() if k != "schedule"}
    return _types(slot, SLOT_TYPES, where, rep, REFLECTION, "REFL-1")


def _empty(v):
    """PART-1: a required field is empty if it is JSON null, "", {} or []."""
    return v is None or (isinstance(v, (str, dict, list)) and len(v) == 0)


def _check_parts(parts, rep):
    """PART-1, with its exact sentences. Returns the parts (witness, lock, reflection) that are whole, else None."""
    if not isinstance(parts, dict):
        parts = {}                    # absent, or not an object (MAN-1 says so): no part can be found in it
    out = []
    for part in ("witness", "lock", "reflection"):
        if part not in parts:
            rep.fail(NOT_A_DISC, "PART-1", "not a Trigpoint disc: %s missing" % part)
            out.append(None)
            continue
        p = parts[part]
        if not isinstance(p, dict):
            rep.fail(NOT_A_DISC, "PART-1", "not a Trigpoint disc: %s is not an object" % part)
            out.append(None)
            continue
        whole = True
        for field, typ in PART_FIELDS[part]:
            v = p.get(field)
            if field not in p or _empty(v) or not _of_type(v, typ):
                rep.fail(NOT_A_DISC, "PART-1", "not a Trigpoint disc: %s lacks %s" % (part, field))
                whole = False
        if part == "witness" and isinstance(p.get("logs"), dict) and p["logs"]:
            # the witness part's per-log sentences, here with the rest of that part's, so that PART-1's sentences
            # come parts in the order witness, lock, reflection, as PART-1 says
            for std in fmt.STANDARD_LOGS:
                if std not in p["logs"]:
                    rep.fail(NOT_A_DISC, "PART-1", "not a Trigpoint disc: witness lacks the %s log" % std)
        out.append(p if whole else None)
    for k in parts:
        if k not in PART_FIELDS:
            rep.fail(MANIFEST, "MAN-1", "parts holds something the format does not define: %r" % k)
    pw, pl, pr = out
    if pr is None and isinstance(parts.get("reflection"), dict) and "schedule" in parts["reflection"]:
        # a slot in the old cron form lacks trigger and the gaps (PART-1, above); say why, once (REFL-1)
        rep.fail(REFLECTION, "REFL-1", "parts.reflection %s" % OLD_SLOT)
    if pw is not None:
        _types(pw, {"logs": ("obj", True), "witnesses": ("list", False)}, "parts.witness", rep, MANIFEST, "PWIT-1")
        ws = pw.get("witnesses")
        if isinstance(ws, list):
            _check_witness_list(ws, rep, "parts.witness.witnesses", in_force=True)
    if pl is not None:
        _types(pl, {"caps": ("digest", True), "ledger": ("str", True)}, "parts.lock", rep, LOCK, "LOCK-1")
        if pl.get("ledger") != "lock":
            rep.fail(LOCK, "LOCK-1", "parts.lock.ledger is not 'lock'")
    if pr is not None:
        _slot_fields(pr, "parts.reflection", rep)
    return pw, pl, pr


def _check_witness_list(ws, rep, where, in_force=False):
    """PWIT-2 on a list of named witnesses (the manifest's, or a change row's value): 1 to MAX_WITNESSES entries,
    each a verifier key of type 0x04, or a well-formed ML-DSA-44 cosignature key of type 0x06 (note.witness_key);
    a longer list is refused without reading its keys (section 14.2). in_force: the manifest's list, whose type 0x06
    witnesses the report names as witnesses of a kind this version does not check (never silent: PWIT-2)."""
    if len(ws) > fmt.MAX_WITNESSES:                                    # a bound (section 14.2)
        rep.fail(MANIFEST, "PWIT-2", "%s names %d keys, more than the %d the format allows; none of them is read"
                 % (where, len(ws), fmt.MAX_WITNESSES))
        return
    if not ws:
        rep.fail(MANIFEST, "PWIT-2", "%s is present but empty" % where)
    for w in ws:
        try:
            v = note.witness_key(w)
        except note.NoteError:
            rep.fail(MANIFEST, "PWIT-2", "%s holds something that is not a witness's verifier key (type 0x04, or a "
                                         "well-formed ML-DSA-44 key of type 0x06)" % where)
            continue
        if in_force and isinstance(v, note.UncheckedWitnessKey) and hasattr(rep, "witnesses_not_checked"):
            if not any(u["key"] == v.vkey() for u in rep.witnesses_not_checked):
                rep.witnesses_not_checked.append({"name": v.name, "key_id": v.key_id.hex(), "kind": v.KIND,
                                                  "key": v.vkey()})


class _Placed:
    """A report that says where each failure is: the rules of a manifest field, applied to a change row's value
    (CHG-1), report against the row."""

    def __init__(self, rep, where):
        self.rep, self.where = rep, where

    def fail(self, cls, must, msg):
        self.rep.fail(cls, must, "%s: %s" % (self.where, msg))


def check_value(rep, where, tgt, value, profile, replaced=False):
    """CHG-1 and FIELD-1: a change row's value, as its row records it (whether or not a later change replaces it),
    held to the rules of the manifest field it sets that read the value alone, each failure citing that field's
    requirement: REFL-1 (its fields exactly those of section 9.3's table) and, in the sealed-run profile, SRUN-12's
    budget of zeros, for `reflection`; PWIT-2, its bound included, for `witnesses`; SRUN-1 for `sealed-run`, all of
    it but the operator's key against keys.log, which compares the block with the manifest and so binds the block in
    force only (LOCK-3). The caller has checked that value is of its target's JSON type (CHG-1). The writer runs the
    same function before it records a value (place.value_refusal), never with replaced. replaced: a later change
    replaced this value, so REFL-1 allows it in the earlier form of a disc made before rc3 (_check_earlier_slot)."""
    at = _Placed(rep, where)
    if tgt == "reflection" and replaced and _earlier_slot(value):
        _check_earlier_slot(value, at, profile)
    elif tgt == "reflection":
        _slot_fields(value, "the reflection slot", at)
        _check_reflection(value, at)
        if profile == fmt.PROFILE_SEALED_RUN and isinstance(value, dict):
            b = value.get("budget")
            for k, v in sorted(b.items()) if isinstance(b, dict) else ():
                if v != 0 or isinstance(v, bool):
                    at.fail(REFLECTION, "SRUN-12", "the reflection budget gives %s the limit %r, not 0: a sealed run "
                            "does not reflect" % (k, v))
            g = value.get("max_gap_s")
            if "max_gap_s" in value and (g != 0 or isinstance(g, bool)):
                at.fail(REFLECTION, "SRUN-12", "the reflection slot's max_gap_s is %r, not 0: a sealed run does not "
                        "reflect, so its slot gives no ceiling" % (g,))
    elif tgt == "witnesses":
        _check_witness_list(value, at, "the witness list")
    elif tgt == "sealed-run":
        sealed_run_profile.check_block({sealed_run_profile.BLOCK: value}, at, None)


def _earlier_slot(value):
    """REFL-1: a slot in the earlier form, as a disc made before rc3 holds it: `schedule`, and none of the fields that
    replaced it."""
    return isinstance(value, dict) and "schedule" in value and not any(
        k in value for k in ("trigger", "min_gap_s", "max_gap_s"))


def _check_earlier_slot(value, at, profile):
    """REFL-1 on a replaced value in the earlier form: exactly `schedule` (a string, not read), `budget` and
    `lands_in`, the last two held to the rule as in the new form; in the sealed-run profile, SRUN-12's zero budget."""
    _types(value, {"schedule": ("str", True), "budget": ("obj", True), "lands_in": ("str", True)},
           "the reflection slot (in the earlier form, replaced)", at, REFLECTION, "REFL-1")
    b = value.get("budget")
    if isinstance(b, dict) and not _limits_ok(b):
        at.fail(REFLECTION, "REFL-1", "the reflection budget is not a set of named non-negative limits")
    if value.get("lands_in") != "growth":
        at.fail(REFLECTION, "REFL-1", "reflection.lands_in is not 'growth'")
    if profile == fmt.PROFILE_SEALED_RUN and isinstance(b, dict):
        for k, v in sorted(b.items()):
            if v != 0 or isinstance(v, bool):
                at.fail(REFLECTION, "SRUN-12", "the reflection budget gives %s the limit %r, not 0: a sealed run "
                        "does not reflect" % (k, v))


def _check_members_list(m, rep, profile):
    listed = {}
    mem = m.get("members")
    if not isinstance(mem, list):
        return listed
    prev = None
    for e in mem:
        if not _types(e, {"path": ("str", True), "sha256": ("digest", True), "size": ("int", True)},
                      "a members entry", rep, MANIFEST, "MAN-5"):
            continue
        p = e["path"]
        if p in ("manifest.json", "manifest.sig"):
            rep.fail(MANIFEST, "MAN-5", "members lists %s" % p)
            continue
        if p in listed:
            rep.fail(MANIFEST, "MAN-5", "members lists %r twice" % p)
            continue
        if prev is not None and p.encode("utf-8") < prev.encode("utf-8"):
            rep.fail(MANIFEST, "MAN-5", "members is not sorted by path (at %r)" % p)
        prev = p
        if not fmt.safe_path(p):
            rep.fail(UNSAFE, "MEM-1", "members lists a path the format does not allow: %r%s" % (
                p, " (it %s)" % fmt.path_why(p) if fmt.path_why(p) else ""))
        elif _allowed(p, profile) is None:
            rep.fail(MANIFEST, "MEM-2", "members lists %r, which is not a member path of the %s profile"
                     % (p, profile))
        listed[p] = e
    return listed


def _check_left_out(m, rep):
    lo = m.get("left_out")
    if not isinstance(lo, list):
        return
    if not all(isinstance(x, str) for x in lo) or lo != sorted(set(lo)):
        rep.fail(LEFT_OUT, "PUB-1", "left_out is not a sorted list of distinct kinds")
    want = set(fmt.ALWAYS_LEFT_OUT) | (set(fmt.PUBLIC_LEFT_OUT) if m.get("public") is True else set())
    have = set(x for x in lo if isinstance(x, str))
    for k in sorted(want - have):
        rep.fail(LEFT_OUT, "PUB-1", "left_out does not list %r" % k)
    for k in sorted(have - want):
        rep.fail(LEFT_OUT, "PUB-1", "left_out lists %r, which this disc does not leave out" % k)


def _check_members(disc, rep, listed, profile):
    """MEM-2, MEM-3, MEM-4 and EXP-1. Every entry of an export (every file of a place) other than manifest.json and
    manifest.sig is a member, including one refused for its type or path (SPEC.md section 7). Linear in the
    members: sets and dicts, never a search through a list."""
    present = disc.members
    refused = set(disc.refused)
    missing = [p for p in listed if p not in present and p not in refused]
    extra = [p for p in present if p not in listed]
    extra_set = set(extra)
    for p in disc.refused:
        if p in listed:
            rep.fail(CHANGED, "MEM-4", "member %r is not a regular file, so it has no bytes to match its size and "
                     "digest in the manifest" % p)
        if p not in listed and p not in extra_set:
            rep.fail(ADDED, "MEM-3", "member %r (an entry the checker refused) is not listed in the manifest" % p)
            if _allowed(p, profile) is None:
                rep.fail(ADDED, "MEM-2", "member %r is not a member path the format allows" % p)
    by_digest = {}
    for p in extra:
        by_digest.setdefault(_size_digest(present, p)[1], []).append(p)
    taken = {}                         # digest -> how many of by_digest[digest] a rename has used
    renamed = set()
    for p in missing:
        d = listed[p].get("sha256")
        k = taken.get(d, 0)
        if d in by_digest and k < len(by_digest[d]):
            q = by_digest[d][k]
            taken[d] = k + 1
            renamed.add(q)
            rep.fail(RENAMED, "MEM-3", "member %r was renamed to %r" % (p, q))
        else:
            rep.fail(REMOVED, "MEM-3", "member %r, listed in the manifest, is missing" % p)
    for p in extra:
        if p in renamed:
            continue
        rep.fail(ADDED, "MEM-3", "member %r is not listed in the manifest" % p)
        if _allowed(p, profile) is None:
            rep.fail(ADDED, "MEM-2", "member %r is not a member path the format allows" % p)
    for p, e in listed.items():
        if p in present:
            size, dg = _size_digest(present, p)
            if size != e.get("size") or dg != e.get("sha256"):
                rep.fail(CHANGED, "MEM-4", "member %r does not match its size and digest in the manifest" % p)
    if disc.entries is not None:
        got = [e.name for e in disc.entries]
        want = ["manifest.json", "manifest.sig"] + list(listed)
        if got != want:
            if sorted(got) == sorted(want):
                why = "they are not in the order of the manifest's members"
            else:
                gone, more = len(set(want) - set(got)), len(set(got) - set(want))
                why = "; ".join(x for x in (
                    "no entry for %d of the listed members" % gone if gone else "",
                    "%d %s the manifest does not list" % (more, "entry" if more == 1 else "entries") if more else "",
                    "an entry twice" if len(set(got)) != len(got) else "") if x)
            rep.fail(CONTAINER, "EXP-1", "the archive does not hold exactly manifest.json, manifest.sig and the "
                     "listed members, in order: %s" % why)


def _check_papers(m, disc, rep, papers):
    if not papers:
        rep.fail(MANIFEST, "MAN-4", "papers names no paper")
    public = m.get("public") is True
    for name, d in papers.items():
        if not fmt.PAPER_NAME.fullmatch(name) or not fmt.is_digest(d):
            rep.fail(MANIFEST, "MAN-4", "papers holds an entry that is not <paper name>: <digest>: %r" % name)
            continue
        p = "papers/" + name
        if public:
            continue
        if p not in disc.members:
            rep.fail(REMOVED, "MAN-4", "paper %r is not in the disc" % name)
        elif _size_digest(disc.members, p)[1] != d:
            rep.fail(CHANGED, "MAN-4", "paper %r does not match its digest in the manifest" % name)
        elif fmt.is_lessons(name) and fmt.lessons_problem(disc.members[p]):
            rep.fail(LESSONS, "LESS-1", "the lessons file %s %s" % (p, fmt.lessons_problem(disc.members[p])))
    for p in list(disc.members) + [q for q in disc.refused if q not in disc.members]:
        if fmt.allowed_member(p) == "paper":
            if public:
                rep.fail(LEFT_OUT, "PUB-2", "a public disc holds paper %r" % p)
            elif p[7:] not in papers:
                rep.fail(ADDED, "MAN-4", "%r is not one of the manifest's papers" % p)


_EMPTY_RUN = re.compile(b"\n+")


class _Pairs:
    """The consistency proofs between a log's successive checkpoints, made and checked as the one pass over its rows
    reaches each (TREE-4): at each checkpoint size a it keeps the tree's root, and starts a small stream from the
    frontier at a (merkle.Stream with that base) that keeps only what the proof (a, b) to the next size b needs: the
    frontier, and the O(log n) hashes the proof names. At b the proof is taken from it and checked against the two
    signed roots when the rows give both (the checkpoints that hold), so the proof and its result are the ones a
    whole tree gives, and nothing kept grows with the rows between two checkpoints. roots: {size: the rows' root} at
    every checkpoint size; results: {(a, b): bool} for each pair of successive checkpoints whose roots both hold."""

    def __init__(self, sizes, signed):
        self.sizes = sorted(sizes)
        self.set = set(self.sizes)
        self.next = {a: b for a, b in zip(self.sizes, self.sizes[1:])}
        self.signed = signed               # size -> the root its checkpoint signs
        self.last = self.sizes[-1] if self.sizes else 0
        self.at = None                     # the last checkpoint size reached
        self.cur = None                    # the stream from it to the next (merkle.Stream), or None
        self.roots, self.results = {}, {}

    def leaf(self, h):
        if self.cur is not None:
            self.cur.append_hash(h)

    def reached(self, tree):
        """The tree (merkle.Stream) has just reached one of the sizes."""
        b = tree.n
        root = _fold(tree.frontier)
        self.roots[b] = root
        a = self.at
        if a is not None and self.cur is not None:
            if self.roots[a] == self.signed[a] and root == self.signed[b]:
                self.results[(a, b)] = merkle.verify_consistency(a, b, self.signed[a], self.signed[b],
                                                                 self.cur.consistency_proof(a, b))
        self.at, self.cur = b, None
        nxt = self.next.get(b)
        if nxt is not None:
            self.cur = merkle.Stream([nxt], [(b, nxt)], base=(b, [x for _, x in tree.frontier]))


def _fold(frontier):
    """The root of a tree from its frontier ([(height, hash)])."""
    if not frontier:
        return merkle.EMPTY_ROOT
    acc = frontier[-1][1]
    for _, x in reversed(frontier[:-1]):
        acc = merkle.node_hash(x, acc)
    return acc


def _parse_log(info, data, rep, keep=None, start=0, pairs=None):
    """Read a log as a stream (SPEC.md section 14.2): every row is judged as it goes past, its leaf goes into the
    tree only while a size asked about is still ahead, and the row itself is kept only if keep asks for it ("all",
    or "seal" for the seal rows only). start: the seq of the file's first row, for a log whose rows before it were
    offloaded (OFF-2): that row's seq must be start, and its prev and time, which name a row only the archive
    holds, are kept for ARC-3 rather than judged here."""
    name = info.name
    errs = 0
    more = {}                        # identifier -> failures past the first MAX_PER_LOG, each still cited (VER-1)

    def bad(cls, must, msg):
        nonlocal errs
        errs += 1
        if errs <= MAX_PER_LOG:
            rep.fail(cls, must, "log %s: %s" % (name, msg))
        else:
            more[must] = more.get(must, 0) + 1

    def malformed(i):
        info.malformed += 1
        if info.first_malformed is None:
            info.first_malformed = i

    src = _as_src(data)
    if src.size and src.last != b"\n":
        bad(ROW, "LOG-1", "the file does not end in a newline (a cut or partial last row)")
    prev_digest, prev_time = (fmt.GENESIS if not start else None), None
    digests = info.digests if keep == "all" else None     # a decision names rows by these (APR-12, ROLE-6, ROLE-8)
    tree = info.tree
    i = start
    empty_digest = fmt.digest(b"")
    ctl = _Ctl()
    ctl.collapse = lambda: errs >= MAX_PER_LOG and not tree.needs_more()
    for line in src.lines(ctl):
        if line.__class__ is int:
            # a run of empty lines, past the ones listed one by one and past every size asked about: count them
            k = line
            more["LOG-1"] = more.get("LOG-1", 0) + k
            errs += k
            tree.skip(k)
            info.malformed += k
            if info.first_malformed is None:
                info.first_malformed = i
            info.last_time = None
            prev_digest = empty_digest
            if digests is not None:
                digests.extend([empty_digest] * k)
            i += k
            continue
        if pairs is not None and tree.n < pairs.last:
            leaf = line.leaf if line.__class__ is _Long else merkle.leaf_hash(line)
            if tree.needs_more():
                tree.append_hash(leaf)
            else:
                tree.n += 1
            pairs.leaf(leaf)
            if tree.n in pairs.set:
                pairs.reached(tree)
        else:
            _add_leaf(tree, line)
        info.last_time = None
        if not line:
            bad(ROW, "LOG-1", "row %d is an empty line" % i)
            malformed(i)
            prev_digest = empty_digest
            if digests is not None:
                digests.append(prev_digest)
            i += 1
            continue
        if len(line) > fmt.MAX_ROW:
            # a bound (section 14.2): the row is not parsed, so its length never sets the checker's memory
            bad(ROW, "ROW-2", "row %d is longer than 1 MiB (%d bytes): it is not read" % (i, len(line)))
            malformed(i)
            prev_digest = fmt.digest(line) if not isinstance(line, _Long) else "sha256:" + line.digest.hex()
            if digests is not None:
                digests.append(prev_digest)
            i += 1
            continue
        try:
            row = jcs.loads(line, ints_only=True)
        except jcs.TooDeep as e:
            bad(ROW, "JCS-2", "row %d: %s" % (i, e))
            malformed(i)
            prev_digest = fmt.digest(line)
            if digests is not None:
                digests.append(prev_digest)
            i += 1
            continue
        except jcs.JCSError as e:
            if e.repaired is None:
                bad(ROW, "ROW-2", "row %d is not JSON the format accepts (%s)" % (i, e))
                malformed(i)
                prev_digest = fmt.digest(line)
                if digests is not None:
                    digests.append(prev_digest)
                i += 1
                continue
            bad(ROW, "JCS-2", "row %d holds a lone surrogate, which has no canonical form (read as U+FFFD for the "
                "other checks)" % i)
            row = e.repaired
        if not isinstance(row, dict):
            bad(ROW, "ROW-1", "row %d is not a JSON object" % i)
            malformed(i)
            row = {}
        elif jcs.dumps(row) != line:
            bad(ROW, "ROW-2", "row %d is not in JCS" % i)
        if row and (keep == "all" or (keep == "seal" and row.get("type") == "seal")):
            info.rows.append((i, row))
        if set(row) != {"seq", "prev", "time", "type", "data"}:
            bad(ROW, "ROW-1", "row %d does not hold exactly seq, prev, time, type and data" % i)
        seq, prev, t, typ, d = (row.get(k) for k in ("seq", "prev", "time", "type", "data"))
        if not isinstance(typ, str) or not fmt.ROW_TYPE.fullmatch(typ):
            bad(ROW, "ROW-1", "row %d has no valid type" % i)
        if not isinstance(d, dict):
            bad(ROW, "ROW-1", "row %d's data is not an object" % i)
        first_cut = start and i == start   # the first row of a log cut at start: OFF-2 judges its seq
        if isinstance(seq, bool) or not isinstance(seq, int):      # JSON true is not the integer 1 (ROW-1)
            if "seq" in row:
                bad(ROW, "ROW-1", "row %d's seq is %s, not an integer" % (i, jcs.dumps(seq)[:40].decode()))
            if first_cut:
                bad(OFFLOAD, "OFF-2", "the first row of log %s, cut at %d, has no integer seq" % (name, start))
            else:
                bad(ROW, "ROW-3", "row %d has no integer seq (a row removed, inserted or moved, or seq mistyped)" % i)
        elif seq != i:
            if first_cut:
                bad(OFFLOAD, "OFF-2", "the first row of log %s, cut at %d, has seq %r" % (name, start, seq))
            else:
                bad(ROW, "ROW-3", "row %d has seq %r (a row removed, inserted or moved)" % (i, seq))
        if first_cut:
            info.first_prev, info.first_time = prev, t      # row start - 1 is in the archive (OFF-2, ARC-3)
            if not fmt.is_digest(prev):
                # its value is judged with the archive; its form needs none (OFF-2, ROW-1)
                bad(OFFLOAD, "OFF-2", "the first row of log %s, cut at %d, has a prev that is not a digest (%s): it "
                    "must be the digest of row %d, which the archive holds" % (
                        name, start, jcs.dumps(prev).decode("utf-8", "replace")[:40] if "prev" in row else "absent",
                        start - 1))
        elif prev != prev_digest:
            bad(ROW, "ROW-4", "row %d's prev does not match row %d (a row before it was changed, removed, inserted "
                "or moved)" % (i, i - 1) if i else "row 0's prev is not the genesis value")
        if info.offload_rule and typ == fmt.OFFLOADED and name != "record":
            bad(OFFLOAD, "OFF-4", "row %d is an offloaded row, which only the record log holds" % i)
        if not fmt.is_time(t):
            bad(ROW, "ROW-1", "row %d's time is not a time" % i)
        elif prev_time is not None and t < prev_time:
            bad(ROW, "ROW-5", "row %d's time is earlier than row %d's" % (i, i - 1))
        else:
            prev_time = t
        if isinstance(t, str):
            info.last_time = t
        prev_digest = fmt.digest(line)
        if digests is not None:
            digests.append(prev_digest)
        i += 1
    info.count = i
    info.last_digest = prev_digest
    for must in sorted(more, key=lambda x: (x.split("-")[0], int(x.split("-")[1]))):
        rep.fail(ROW, must, "log %s: %d more failures of this rule, not listed one by one" % (name, more[must]))


def _check_log(info, disc, rep, disc_id, log_pub, trusted, sizes, asked, keep, base=None, snap=()):
    """One log: its rows (_parse_log) and its checkpoints (WIT-2 to WIT-5, CKPT-1, TREE-4). Each checkpoint member
    is read and its log-key signature judged first, so that the one pass over the rows knows the sizes whose roots
    and proofs it must keep; the failures are reported in the order the rows, then the checkpoints, are judged.

    base: for a log whose rows before k were offloaded (OFF-2, OFF-3), its Base: the file holds rows k on, the tree
    begins from the base's frontier, the final checkpoint at k (inside the offloaded row) is one of the log's
    checkpoints for the proofs and the cosignatures (WIT-3, WIT-4, VER-4), and a checkpoint member at k or below is
    refused (OFF-2). snap: sizes at which to keep the tree's frontier (OFF-4, a log that still holds rows an
    offloaded row names)."""
    name = info.name
    data = info.data
    k = base.k if base is not None else 0
    info.start, info.base = k, base
    rows = k + data.nl + (1 if data.size and data.last != b"\n" else 0)
    lv = fmt.log_verifier(disc_id, name, log_pub) if log_pub else None
    # (size, [failure args], (its root, (text, [lines other than the log key's]) or None) or None): what the
    # checks after the pass over the rows need, not the member (a full log has tens of thousands of checkpoints)
    pre = []
    for size in sizes:
        where = "checkpoint %s" % fmt.checkpoint_path(name, size)
        fails = []
        pre.append((size, fails, None))
        if base is not None and size <= k:
            fails.append((OFFLOAD, "OFF-2", "%s is at or below the log's cut at %d: the rows it covers were offloaded, "
                          "and with them its checkpoints, which the archive holds" % (where, k)))
            continue
        try:
            text, sigs = note.parse_note(disc.members[fmt.checkpoint_path(name, size)])
            cp = note.parse_checkpoint(text)
        except note.NoteError as e:
            fails.append((CHECKPOINT, "CKPT-1", "%s is not a signed checkpoint: %s" % (where, e)))
            continue
        seen = set()
        for sg in sigs:
            if (sg.name, sg.kid) in seen:
                fails.append((CHECKPOINT, "WIT-5", "%s holds two signature lines by one key" % where))
            seen.add((sg.name, sg.kid))
        if cp.extensions:
            fails.append((CHECKPOINT, "WIT-2", "%s has extension lines" % where))
        if cp.origin != fmt.origin(disc_id, name):
            fails.append((CHECKPOINT, "WIT-2", "%s names origin %r, not %r" % (where, cp.origin,
                                                                                fmt.origin(disc_id, name))))
            continue
        if cp.size != size:
            fails.append((CHECKPOINT, "WIT-3", "%s says size %d" % (where, cp.size)))
            continue
        if lv is not None:
            mine = [sg for sg in sigs if sg.name == lv.name and sg.kid == lv.note_key_id]
            if not mine:
                fails.append((WRONG_KEY, "WIT-2", "%s carries no signature by the disc's log key" % where))
                continue
            if not lv.check(text, mine[0].sig):
                fails.append((WRONG_KEY, "WIT-2", "the log key's signature on %s is not valid" % where))
                continue
        if size > rows:
            fails.append((CUT, "WIT-4", "log %s has %s, but %s is signed for %d: the log holds fewer rows than "
                          "a checkpoint it carries" % (name, fmt.plural(rows, "row"), where, size)))
            continue
        others = [sg for sg in sigs if not (lv is not None and sg.name == lv.name and sg.kid == lv.note_key_id)]
        pre[-1] = (size, fails, (cp.root, (text, others) if others else None))
    cands = [size for size, _, ok in pre if ok is not None]
    extra = {x for x in asked if k <= x <= rows}
    bpairs = [(k, cands[0])] if base is not None and cands else []
    # the roots at the candidates, and the proofs between successive ones, made as the pass reaches them (_Pairs);
    # the stream keeps what the other sizes and pairs asked about need, and hashes up to the last candidate
    pairs = _Pairs(cands, {size: ok[0] for size, _, ok in pre if ok is not None})
    info.tree = merkle.Stream(extra | ({rows} if extra else set()) | ({k} if base is not None else set())
                              | ({cands[0], cands[-1]} if cands else set()),
                              [(x, rows) for x in extra] + bpairs,
                              base=(k, base.frontier) if base is not None else None,
                              frontiers={x for x in snap if k <= x <= rows})
    if info.tree.n in pairs.set:
        pairs.reached(info.tree)
    _parse_log(info, data, rep, keep, start=k, pairs=pairs)
    info.roots = pairs.roots
    if not sizes and base is None:
        rep.fail(UNSIGNED, "WIT-4", "log %s has no checkpoint" % name)
        return
    held = {}                         # size -> root, of the checkpoints that hold
    if base is not None and base.held is not None:
        # the final checkpoint at the cut, inside the offloaded row: its form, its root against the frontier and its
        # signature are judged with the row (OFF-3, _check_offloads); here it stands as the log's checkpoint at k
        cp, text, sigs = base.held
        held[k] = cp.root
        for sg in sigs:
            if sg.name == fmt.origin(disc_id, name):
                continue                  # a log key's line: judged with the row (OFF-3)
            w = next((v for v in trusted if v.name == sg.name and v.cosig_key_id == sg.kid), None)
            if w is None:
                info.untrusted.add(sg.name)
                continue
            ts = note.check_cosignature(text, sg, w)
            if ts is not None:            # one that does not hold is reported with the row (WIT-5)
                info.cosigned.setdefault(_wkey(w), {})[k] = ts
    for size, fails, ok in pre:
        for f in fails:
            rep.fail(*f)
        if ok is None:
            continue
        root, others = ok
        where = "checkpoint %s" % fmt.checkpoint_path(name, size)
        if info.root(size) != root:
            rep.fail(ROW, "WIT-3", "the first %d rows of log %s do not hash to the root signed in %s: rows under a "
                     "signed checkpoint were changed, removed, inserted or moved" % (size, name, where))
            continue
        held[size] = root
        text, sigs = others if others is not None else (None, ())
        for sg in sigs:
            w = next((v for v in trusted if v.name == sg.name and v.cosig_key_id == sg.kid), None)
            if w is None:
                info.untrusted.add(sg.name)
                continue
            ts = note.check_cosignature(text, sg, w)
            if ts is None:
                rep.fail(CHECKPOINT, "WIT-5", "the cosignature by %s on %s is not valid" % (w.name, where))
                continue
            info.cosigned.setdefault(_wkey(w), {})[size] = ts
    info.checkpoints = _Held(disc.members, name, held, {k: base.held} if base is not None and k in held else {})
    del pre
    top = max([s for s in sizes if s > k] + ([k] if base is not None else []) or [0])
    if top < rows:
        rep.fail(UNSIGNED, "WIT-4", "log %s has %s, but its largest checkpoint covers %d: rows were added after "
                 "the last signed checkpoint" % (name, fmt.plural(rows, "row"), top))
    hs = sorted(held)
    pairs_held = list(zip(hs, hs[1:]))
    # The one pass over the rows kept the proofs between successive candidates. A checkpoint whose root was wrong
    # is not held, so the pair of held checkpoints around it was not kept: every such pair is proved from one more
    # pass, made once for all of them, so the work stays linear in the log however many roots are wrong (SPEC.md
    # section 14.2), where a pass per pair would be quadratic.
    succ = set(zip(cands, cands[1:]))
    kept = succ | set(bpairs)
    missing = [p for p in pairs_held if p not in kept]
    again = info._rescan({x for p in missing for x in p}, missing) if missing else None
    for a, b in pairs_held:
        if (a, b) in succ and (a, b) not in bpairs:
            good = pairs.results[(a, b)]          # made and checked as the pass reached b (_Pairs)
        else:
            proof = info.consistency_proof(a, b) if (a, b) in kept else again.consistency_proof(a, b)
            good = merkle.verify_consistency(a, b, held[a], held[b], proof)
        if not good:
            rep.fail(ROW, "TREE-4", "log %s: no consistency between checkpoints %d and %d" % (name, a, b))
        else:
            info.proofs += 1
    newest = [(size, ts, wk.split("+", 1)[0], wk) for wk, got in info.cosigned.items() for size, ts in got.items()]
    if newest:
        top = max(n[0] for n in newest)
        # Of the witnesses that cosigned the largest, the one whose pair makes the log witnessed (VER-4), when there
        # is one: the newest line then gives the smaller size and both times from that same witness. Among several
        # such, the one with the largest smaller checkpoint (the most rows shown unchanged), then the latest time.
        best = None
        for size, ts, who, wk in newest:
            if size != top:
                continue
            earlier = [(s, t) for s, t in info.cosigned[wk].items() if 1 <= s < size and t < ts]
            since = max(earlier) if earlier else None
            key = (since is not None, since or (0, 0), ts, who)
            if best is None or key > best[0]:
                best = (key, (size, ts, who), since)
        info.newest, info.since = best[1], best[2]


class _Held:
    """A log's checkpoints that hold, as {size: (Checkpoint, note text, [SigLine])}: the sizes are kept, and each
    member is read again (and parsed) only when it is asked for (a place's member compared with the first reading),
    so a log of tens of thousands of checkpoints does not hold them all. extra: {size: (cp, text, sigs)} held
    already (a cut log's final checkpoint, from its offloaded row)."""

    def __init__(self, members, log, roots, extra):
        self._members, self._log, self._sizes, self._extra = members, log, sorted(roots), extra
        self._set = set(self._sizes)

    def __len__(self):
        return len(self._sizes)

    def __iter__(self):
        return iter(self._sizes)

    def __contains__(self, size):
        return size in self._set

    def keys(self):
        return list(self._sizes)

    def __bool__(self):
        return bool(self._sizes)

    def __getitem__(self, size):
        if size not in self._set:
            raise KeyError(size)
        if size in self._extra:
            return self._extra[size]
        text, sigs = note.parse_note(self._members[fmt.checkpoint_path(self._log, size)])
        return note.parse_checkpoint(text), text, sigs

    def get(self, size, default=None):
        return self[size] if size in self._set else default

    def items(self):
        for size in self._sizes:
            yield size, self[size]

    def values(self):
        for size in self._sizes:
            yield self[size]


def _check_witness_logs(pw, rep, log_names, cp_sizes, stopped=()):
    """PWIT-1. (PART-1's per-log sentences are given by _check_parts, in PART-1's order.) An empty witness.logs gets
    PART-1's one sentence ("witness lacks logs", from _check_parts) and a PWIT-1 failure for each log it does not
    name."""
    logs = pw["logs"]
    for name in sorted(log_names | set(logs)):
        e = logs.get(name)
        info = rep.logs.get(name)
        if name in stopped:
            continue                    # its check stopped: its rows were not all counted
        if e is None:
            rep.fail(MANIFEST, "PWIT-1", "parts.witness.logs does not name log %s" % name)
            continue
        if name not in log_names and name not in fmt.STANDARD_LOGS:      # a missing standard log is LOG-2's
            rep.fail(MANIFEST, "PWIT-1", "parts.witness.logs names log %r, which the disc does not have" % name)
        if not _types(e, {"rows": ("int", True), "checkpoints": ("list", True), "from": ("int", False)},
                      "parts.witness.logs.%s" % name, rep, MANIFEST, "PWIT-1"):
            continue
        if info is None:
            continue
        if info.start and e.get("from") != info.start:
            rep.fail(MANIFEST, "PWIT-1", "parts.witness.logs.%s.from is %s, but the log's file begins at row %d (its "
                     "rows before it were offloaded)" % (name, jcs.dumps(e.get("from")).decode()[:20]
                                                        if "from" in e else "absent", info.start))
        elif not info.start and "from" in e:
            rep.fail(MANIFEST, "PWIT-1", "parts.witness.logs.%s.from is given, but the log holds every row from row "
                     "0: from is given only for a log whose first rows were offloaded" % name)
        if e["rows"] != info.count:
            rep.fail(MANIFEST, "PWIT-1", "parts.witness.logs.%s.rows is %d, but the log has %s"
                     % (name, e["rows"], fmt.plural(info.count, "row")))
        cps = e["checkpoints"]
        members = cp_sizes.get(name, [])
        if cps == [] and not members:
            continue                    # a log with no checkpoint: reported once, under WIT-4
        if (not cps or not all(isinstance(x, int) and not isinstance(x, bool) for x in cps)
                or cps != sorted(set(cps))):
            rep.fail(MANIFEST, "PWIT-1", "parts.witness.logs.%s.checkpoints is not a non-empty ascending list of "
                     "sizes" % name)
        elif cps != members:
            rep.fail(MANIFEST, "PWIT-1", "parts.witness.logs.%s.checkpoints lists sizes %s, but the disc's checkpoint "
                     "members of that log are at sizes %s" % (name, cps, members))


def _headers_without_manifest(disc, rep):
    """VER-1: with no manifest to read, the container's own checks (EXP-2) still run, without the time."""
    if disc.entries is not None:
        _guard(rep, _check_headers, disc, rep, None)


def _check_headers(disc, rep, mtime):
    """EXP-2: each header byte for byte, and the padding after each entry's bytes (zeros). mtime None: the manifest
    gives no time, so the mtime field, and the checksum that covers it, are not compared."""
    for e in disc.entries:
        if not e.padding_zero:
            rep.fail(CONTAINER, "EXP-2", "the padding after entry %r is not all zeros: bytes no member and no "
                     "signature covers ride in the export" % e.name)
        if not e.regular or not fmt.safe_path(e.name):
            continue
        try:
            want = container.header(e.name, e.size, 0 if mtime is None else mtime)
        except container.ContainerError:
            want = None
        got = e.raw_header
        if want is not None and mtime is None:
            got, want = got[:136] + got[156:], want[:136] + want[156:]
        if got != want:
            rep.fail(CONTAINER, "EXP-2", "the header of entry %r is not the one the format builds (mode, owner, time "
                     "or another field differs)" % e.name)


class Chain:
    """The roles statements of the lock log as the checker read them (ROLE-1 to ROLE-7), and what the decisions
    used: entries [(lock row, time, data, {"log": Key, "owners": {id: Key}, "approvers": {id: Key}})], the disc's
    agent value (APR-11), the key that approved the first roles statement when its approval holds (the root, VER-2),
    the nonces seen (APR-14) and the keys whose approvals held, by what they approved."""

    def __init__(self):
        self.entries = []          # [(lock row, time, data, parsed, growth_row index or None)]
        self.rows = []             # the lock rows of the entries, ascending: what a lookup bisects
        self.lock_index = {}       # the digest of each lock row -> its index (a growth decision's lock_row)
        self.agent = None
        self.root = None
        self.nonces = {}
        self.used = {}             # key id -> (Key, set of what it approved)
        self.log_marks = {}        # every key named as the log key so far (ROLE-4 across the history)
        self.auth_marks = {}       # every key named as an owner or an approver so far
        self.roles_failures = []   # every failure found on a roles row: what trigpoint-witness trust refuses on
        self.pq_seen = []          # the fingerprint of every pq key a roles statement named, in order (PQ-3)
        self.pq_uses = {}          # per pq key: the indices its approvals that held used, and each top leaf's top
        #                            part (PQ-5, PQ-6)
        self.pq_order = {"lock": {}, "growth": {}}   # row -> [(fp, index, where)] of the approvals that held (PQ-5)
        self.pq_bind = {"lock": {}, "growth": {}}    # row -> the row of the other log its decision binds (PQ-5)
        self.pq_since = {}         # decision item -> the lock row from which the roles have required it, unbroken
        self.growth_index = None   # the digest of each growth row -> its index (a roles statement's growth_row)

    def current(self):
        return self.entries[-1][3] if self.entries else None

    def at_lock_row(self, digest):
        """ROLE-6 for a growth decision: (k, entry) for the roles statement in force at the lock row whose digest its
        lock_row is (the last roles statement at or before that row); (None, None) when no lock row has that digest;
        (-1, None) when no roles statement is at or before it. A bisect over the roles rows: each lookup costs
        O(log R), so a disc's growth decisions cost work linear in their number (section 14.2)."""
        import bisect
        i = self.lock_index.get(digest) if isinstance(digest, str) else None
        if i is None:
            return None, None
        k = bisect.bisect_right(self.rows, i) - 1
        return (k, self.entries[k]) if k >= 0 else (-1, None)


def _approved(rep, chain, where, row_type, data, row_time, allowed, want, what, pq=None, at=None, pq_new=None):
    """APR-10 to APR-15 for one row an approval authorises: the decision object's form, its agent, that it says what
    the row does, its times and its nonce (used once in the disc), then the approval, by a key of `allowed`; and,
    beside it, PQ-2 and PQ-4 to PQ-6 for its approval_pq, judged by `pq`, the pq of the roles that judge the row, and
    PQ-7 for a roles row whose statement introduces a pq key (`pq_new`). at: (log, row). Each failure is reported;
    True only when every check holds (a failed check never reads as ok)."""
    d, a = data.get("decision"), data.get("approval")
    problems = R.decision_problems(d, want, chain.agent, row_time, decline=row_type == "decline")
    for must, msg in problems:
        rep.fail(LOCK if row_type in ("change", "roles") else GROWTH, must, "%s: %s" % (where, msg))
    good = not problems
    if isinstance(d, dict) and isinstance(d.get("nonce"), str):
        first = chain.nonces.get(d["nonce"])
        if first is not None:
            rep.fail(LOCK if row_type in ("change", "roles") else GROWTH, "APR-14", "%s: its decision's nonce was "
                     "used before, by %s: each decision is recorded once in a disc" % (where, first))
            good = False
        else:
            chain.nonces[d["nonce"]] = where
    if not isinstance(d, dict):
        _pq_presence(rep, where, row_type, data, pq)
        _pq_new_presence(rep, where, data, pq_new)
        return False
    try:
        h = approval.decision_hash(d)
    except (TypeError, jcs.JCSError) as e:
        rep.fail(LOCK, "APR-10", "%s: the decision has no JCS form: %s" % (where, e))
        _pq_presence(rep, where, row_type, data, pq)
        _pq_new_presence(rep, where, data, pq_new)
        return False
    classical = True
    bad = R.approval_problem(a, h, allowed)
    if bad is not None:
        rep.fail(WRONG_KEY, bad[0], "%s: %s" % (where, bad[1]))
        classical = False
    else:
        key = allowed[(a["kind"], a["key"])]
        sp = R.scope_problem(key, row_type)
        if sp is not None:
            rep.fail(WRONG_KEY, sp[0], "%s: %s" % (where, sp[1]))
            classical = False
        else:
            chain.used.setdefault(key.id, (key, set()))[1].add(what)
    pq_ok = _pq_approved(rep, chain, where, row_type, data, h, pq, classical, at)
    new_ok = _pq_new_approved(rep, chain, where, data, h, pq_new, at)
    return classical and pq_ok and new_ok and good


def _pq_new_presence(rep, where, data, pq_new):
    """PQ-7's first half: a roles row whose statement introduces a pq key (pq_new) carries approval_pq_new, and no
    other row does. True when nothing more is judged (none, and none needed)."""
    if "approval_pq_new" not in data:
        if pq_new is not None:
            rep.fail(LOCK, "PQ-7", "%s: its statement names the pq key %s, which the roles that judge it do not, and it "
                     "carries no approval_pq_new by that key: nothing shows that anyone can sign with it, and a pq "
                     "key nobody holds would freeze the lock log for good" % (where, pq_new.key.label))
            return None
        return True
    if pq_new is None:
        rep.fail(LOCK if where.startswith("lock") else GROWTH, "PQ-7", "%s carries an approval_pq_new, but it is not "
                 "a roles statement that names a new pq key" % where)
        return None
    return False


def _pq_new_approved(rep, chain, where, data, h, pq_new, at=None):
    """PQ-7 (with PQ-2, PQ-5 and PQ-6) for a roles row's approval_pq_new: an approval of H by the pq key its own
    statement introduces, its index counted for that key. True when it holds, or none is needed and none is there."""
    present = _pq_new_presence(rep, where, data, pq_new)
    if present is not False:
        return present is True
    bad, index, sig = R.approval_pq_problem(data["approval_pq_new"], h, pq_new, "approval_pq_new", "PQ-7")
    if bad == R.NOT_CHECKED:
        rep.fail(CHECKER_ERROR, None, "%s: its approval_pq_new is of the kind %s: %s, so the proof that the new pq "
                 "key can sign is not judged, and no result here rests on it" % (where, R.PQ_KIND, R.NOT_CHECKED))
        return False
    if bad is not None:
        rep.fail(WRONG_KEY, bad[0], "%s: %s" % (where, bad[1]))
        return False
    ok = True
    fp = pq_new.key.fingerprint
    for must, msg in R.index_problem(chain.pq_uses, fp, index, sig, False, "roles", "approval_pq_new"):
        rep.fail(LOCK, must, "%s: %s" % (where, msg))
        ok = False
    R.note_index(chain.pq_uses, fp, index, sig, where)
    if at is not None:
        chain.pq_order[at[0]].setdefault(at[1], []).append((fp, index, where))
    chain.used.setdefault(pq_new.key.id, (pq_new.key, set()))[1].add("its own introduction (approval_pq_new)")
    return ok


def _pq_order(rep, chain):
    """PQ-5's order half, once both logs are read: every approval_pq's index rises past those of its key on the rows
    known to come before its row (roles.order_problems)."""
    counts = {log: rep.logs[log].count if log in rep.logs else 0 for log in ("lock", "growth")}
    for log, _i, where, why in R.order_problems(chain.pq_order, chain.pq_bind, counts):
        rep.fail(LOCK if log == "lock" else GROWTH, "PQ-5", "%s: %s" % (where, why))


def _pq_presence(rep, where, row_type, data, pq):
    """PQ-4's first half: a decision of an item the judging roles' pq requires carries an approval_pq. True when the
    row needs nothing more judged (no approval_pq, and none needed)."""
    cls = LOCK if row_type in ("change", "roles") else GROWTH
    if "approval_pq" not in data:
        if pq is not None and pq.requires(row_type):
            rep.fail(cls, "PQ-4", "%s: the roles that judge it require an approval_pq for a %s decision (by the pq key "
                     "%s), and it carries none: a classical approval alone does not approve it" % (
                         where, row_type, pq.key.label))
            return None
        return True
    return False


def _pq_approved(rep, chain, where, row_type, data, h, pq, classical, at=None):
    """PQ-2, PQ-4, PQ-5 and PQ-6 for the row's approval_pq, against H; classical: whether its classical approval
    held. True when the row's post-quantum side holds (or it has none and needs none)."""
    present = _pq_presence(rep, where, row_type, data, pq)
    if present is not False:
        return present is True
    cls = LOCK if row_type in ("change", "roles") else GROWTH
    bad, index, sig = R.approval_pq_problem(data["approval_pq"], h, pq)
    if bad == R.NOT_CHECKED:
        rep.fail(CHECKER_ERROR, None, "%s: its approval_pq is of the kind %s: %s, so the row's post-quantum approval "
                 "is not judged, and no result here rests on it" % (where, R.PQ_KIND, R.NOT_CHECKED))
        return False
    if bad is not None:
        rep.fail(WRONG_KEY, bad[0], "%s: %s" % (where, bad[1]))
        return False
    ok = True
    if not classical:
        rep.fail(WRONG_KEY, "PQ-4", "%s: its approval_pq checks out, but its classical approval does not: an approval_pq "
                 "alone approves nothing" % where)
        ok = False
    for must, msg in R.index_problem(chain.pq_uses, pq.key.fingerprint, index, sig, R.replaces_pq(data, pq),
                                     row_type):
        rep.fail(cls, must, "%s: %s" % (where, msg))
        ok = False
    R.note_index(chain.pq_uses, pq.key.fingerprint, index, sig, where)
    if at is not None:
        chain.pq_order[at[0]].setdefault(at[1], []).append((pq.key.fingerprint, index, where))
    chain.used.setdefault(pq.key.id, (pq.key, set()))[1].add(
        "roles statements" if row_type == "roles" else "lock changes" if row_type == "change"
        else "growth decisions")
    return ok


def _parse_roles(rep, where, d):
    """ROLE-1, ROLE-2 and ROLE-4 for a roles row's data (roles.read_roles, which the writer runs too): the Keys, or
    None when the statement cannot be used (its failures reported)."""
    parsed, problems = R.read_roles(d, where)
    for must, msg in problems:
        rep.fail(LOCK, must, msg)
    return parsed


def _check_lock(disc, rep, disc_id, m, pl, papers):
    """LOCK-1 to LOCK-3, CHG-1, ROLE-1 to ROLE-7, APR-10 to APR-15. Returns ({papers fingerprint: the time of the
    first change that reached it}, [(row, proposal id, target, time)] for the changes that name a proposal, the
    Chain). The fingerprints are None when the ledger is beyond the bound of section 14.2 (LOCK-2), so that SEAL-2 is
    not judged on states never computed."""
    fps, needed, chain = {}, [], Chain()
    caps_b = disc.members.get("lock/caps.json")
    if caps_b is None:
        rep.fail(REMOVED if pl is not None else LOCK, "LOCK-1", "lock/caps.json is missing")
    elif len(caps_b) > fmt.MAX_CAPS:            # a bound (section 14.2): refused before it is parsed
        rep.fail(LOCK, "LOCK-1", "lock/caps.json is %d bytes, more than the %d the format allows; it is not read"
                 % (len(caps_b), fmt.MAX_CAPS))
        if pl is not None and fmt.digest(caps_b) != pl.get("caps"):
            rep.fail(CHANGED, "LOCK-1", "lock/caps.json does not match the caps digest in the manifest")
    else:
        try:
            caps = jcs.loads(caps_b, ints_only=True)
            if jcs.dumps(caps) != caps_b:
                rep.fail(LOCK, "LOCK-1", "lock/caps.json is not in JCS")
            if not isinstance(caps, dict) or not caps or not all(fmt.LIMIT_NAME.fullmatch(k) for k in caps):
                rep.fail(LOCK, "LOCK-1", "lock/caps.json is not a non-empty object of named caps")
            elif any(v is None for v in caps.values()):
                rep.fail(LOCK, "LOCK-1", "lock/caps.json gives a cap the value null")
        except jcs.TooDeep as e:
            rep.fail(LOCK, "JCS-2", "lock/caps.json: %s" % e)
        except jcs.JCSError as e:
            rep.fail(LOCK, "LOCK-1", "lock/caps.json is not JSON the format accepts: %s" % e)
        if pl is not None and fmt.digest(caps_b) != pl.get("caps"):
            rep.fail(CHANGED, "LOCK-1", "lock/caps.json does not match the caps digest in the manifest")
    info = rep.logs.get("lock")
    if info is None:
        if fmt.log_path("lock") not in disc.members:
            rep.fail(LOCK, "ROLE-3", "the disc has no lock log, so it has no roles statement: no key is authorised to "
                     "approve anything, and the disc has no root of authority")
        return fps, needed, chain
    if info.count and (not info.rows or info.rows[0][0] != 0):
        # ROLE-3: row 0 is the first roles statement; a row 0 that could not be read as a row (not a JSON object, say,
        # which ROW-1 also names) is not one, and no later row stands in for it, so the disc has no agent value
        rep.fail(LOCK, "ROLE-3", "lock row 0 could not be read as a row: the lock log begins with the disc's first "
                 "roles statement, and no later row takes its place")
    profile = m.get("profile")
    ginfo = rep.logs.get("growth")
    growth_index = None               # the digest of each growth row -> its index (a roles statement's growth_row)
    if ginfo is not None and ginfo.digests is not None:
        growth_index = {dg: j for j, dg in enumerate(ginfo.digests)}
    chain.lock_index = {dg: j for j, dg in enumerate(info.digests)}
    last_g = -1                       # the growth_row index of the last roles statement read (ROLE-8)
    state_p, state_c = {}, None
    state_v = {t: None for t in R.VALUE_TARGETS}     # target -> its digest (the value lives in the manifest)
    ops = []                          # (paper name or None for any other target, its digest after, time)
    work = 0                          # the papers held after each change, summed: the fingerprints' cost (14.2)
    spec = {"target": ("str", True), "from": ("digest?", True), "to": ("digest?", True), "growth": ("str", False),
            "note": ("str", False), "value": ("any", False), "decision": ("obj", True), "approval": ("obj", True),
            "approval_pq": ("obj", False), "approval_pq_new": ("obj", False)}     # the last only for PQ-7 to name
    previous = None                   # the data of the last roles row read
    values = []                       # (row, target, value) of every change row that records a value (CHG-1)
    roles_from = None                 # where the failures of the roles row being read begin in rep.failures
    for i, row in info.rows:
        if roles_from is not None:
            chain.roles_failures.extend(rep.failures[roles_from:])
            roles_from = None
        typ, d, t = row.get("type"), row.get("data"), row.get("time")
        where = "lock row %d" % i
        if i == 0 and typ != "roles":
            rep.fail(LOCK, "ROLE-3", "lock row 0 has type %r: the lock log begins with the disc's first roles "
                     "statement" % (typ,))
        if typ == "roles":
            roles_from = len(rep.failures)
            parsed = _parse_roles(rep, where, d) if isinstance(d, dict) else None
            if not isinstance(d, dict):
                rep.fail(LOCK, "ROLE-1", "%s's data is not an object" % where)
                continue
            if i == 0:
                chain.agent = R.agent_of(d)
            why = R.genesis_problem(d)
            if why:
                rep.fail(LOCK, "ROLE-3", "%s: %s" % (where, why))
            seq = d.get("seq")
            want_seq = len(chain.entries)
            if seq != want_seq or isinstance(seq, bool):
                rep.fail(LOCK, "ROLE-3", "%s is roles statement %d of the lock log, but its seq is %s" % (
                    where, want_seq, jcs.dumps(seq).decode()[:20] if seq is not None else "missing"))
            if d.get("disc") != disc_id:
                rep.fail(LOCK, "ROLE-3", "%s names the disc %r, not this disc %r" % (where, d.get("disc"), disc_id))
            if d.get("profile") != _roles_profile(profile):
                rep.fail(LOCK, "ROLE-3", "%s names the profile %r, not the manifest's %r" % (
                    where, d.get("profile"), _roles_profile(profile)) if profile != fmt.PROFILE_ARCHIVE else
                    "%s names the profile %r: an archive's roles statements are those of the agent disc it "
                    "archives, so they name 'agent' (ARC-1)" % (where, d.get("profile")))
            if parsed is None:
                continue
            # ROLE-4 across the roles history: a key that is or ever was an owner or an approver is never named the
            # log key, and a key that is or ever was the log key is never named an owner or an approver
            for must, msg in R.history_problems(chain.log_marks, chain.auth_marks, parsed, where):
                rep.fail(LOCK, must, msg)
            R.add_marks(chain.log_marks, chain.auth_marks, len(chain.entries), parsed)
            # the first roles statement is approved by one of its own owners; each later one by an owner of the one
            # in force before it (ROLE-5)
            allowed = parsed["owners"] if not chain.entries else chain.current()["owners"]
            # PQ-3: once a statement sets pq every later one holds it, and a pq key once replaced is never named again
            judging_pq = parsed.get("pq") if not chain.entries else chain.current().get("pq")
            pq_new = R.introduces_pq(d, judging_pq, not chain.entries)
            gr0 = d["decision"].get("growth_row") if isinstance(d.get("decision"), dict) else None
            if growth_index is not None and isinstance(gr0, str) and gr0 in growth_index:
                chain.pq_bind["lock"][i] = growth_index[gr0]
            # M2: per decision item, the lock row from which the roles have required it without a break
            for item in R.PQ_ITEMS:
                if parsed.get("pq") is not None and parsed["pq"].requires(item):
                    chain.pq_since.setdefault(item, i)
                else:
                    chain.pq_since.pop(item, None)
            for must, msg in R.pq_history_problems(chain.pq_seen, chain.current().get("pq").key.fingerprint
                                                   if chain.entries and chain.current().get("pq") else None,
                                                   d, parsed.get("pq"), where):
                rep.fail(LOCK, must, msg)
            if parsed.get("pq") is not None:
                if rep.pq is None:
                    rep.pq = {"since_row": i}
                if parsed["pq"].key.fingerprint not in chain.pq_seen:
                    chain.pq_seen.append(parsed["pq"].key.fingerprint)
            want = R.expected("roles", d, previous, after_row=row.get("prev"))
            ok = _approved(rep, chain, where, "roles", d, t, allowed, want, "roles statements", pq=judging_pq,
                           at=("lock", i), pq_new=pq_new)
            # ROLE-8: the growth log's last row when the statement was approved; the two logs then agree on order
            g = None
            gr = d["decision"].get("growth_row") if isinstance(d.get("decision"), dict) else None
            if fmt.is_digest(gr) and growth_index is None and gr != fmt.GENESIS:
                # a growth_row names a growth row, and there is no growth log that holds it: the log the owner
                # approved this statement after is gone (ROLE-8), whatever else the missing log breaks (LOG-2)
                rep.fail(LOCK, "ROLE-8", "%s: its decision's growth_row %s names a row of the growth log, and the "
                         "disc has no growth log that could be read to hold it" % (where, gr))
                ok = False
            elif fmt.is_digest(gr) and growth_index is not None:
                g = -1 if gr == fmt.GENESIS else growth_index.get(gr)
                if g is None:
                    rep.fail(LOCK, "ROLE-8", "%s: its decision's growth_row %s names no row of the growth log: the "
                             "growth log the owner approved this statement after is not this one (cut back, or "
                             "rewritten)" % (where, gr))
                    ok = False
                elif g < last_g:
                    rep.fail(LOCK, "ROLE-8", "%s: its decision's growth_row names growth row %d, earlier than the "
                             "growth row %d the roles statement before it names" % (where, g, last_g))
                    ok = False
                else:
                    last_g = g
            # ROLE-5 judges the key only: an approval that names no owner key of those roles. An approval by such a
            # key that fails for another reason (its signature, its decision's expiry or nonce, ROLE-8) cites what it
            # breaks (APR-1 to APR-15, ROLE-8), not ROLE-5; the statement is not trusted either way
            a = d.get("approval")
            by_owner = (isinstance(a, dict) and isinstance(a.get("kind"), str) and isinstance(a.get("key"), str)
                        and (a["kind"], a["key"]) in allowed)
            if not by_owner:
                rep.fail(WRONG_KEY, "ROLE-5", "%s is not a roles statement approved as ROLE-5 asks (by %s): its "
                         "approval is by no such key, so no key it names can be trusted from it"
                         % (where, "one of its own owners" if not chain.entries
                            else "an owner of the roles statement before it"))
            if not chain.entries and ok:
                a = d["approval"]
                chain.root = parsed["owners"][(a["kind"], a["key"])]
            # a checker goes on with this statement in force even when its approval fails, so that later failures
            # are reported against what the ledger says (as CHG-1's replay does); the disc fails either way
            chain.entries.append((i, t, d, parsed, g))
            chain.rows.append(i)
            previous = d
            continue
        if typ != "change":
            rep.fail(LOCK, "LOCK-2", "%s has type %r, not 'change' or 'roles'" % (where, typ))
            continue
        if not _types(d, spec, where, rep, LOCK, "CHG-1"):
            continue
        tgt = d["target"]
        if tgt == "caps":
            cur = state_c
        elif tgt.startswith("paper:") and fmt.PAPER_NAME.fullmatch(tgt[6:]):
            cur = state_p.get(tgt[6:])
            if fmt.DO_NOT_NAME.search(tgt):
                rep.fail(KEY_MATERIAL, "MEM-5", "%s names paper %r, which looks like a do-not-name list"
                         % (where, tgt[6:]))
        elif tgt in R.VALUE_TARGETS and (tgt != "sealed-run" or profile == fmt.PROFILE_SEALED_RUN):
            cur = state_v[tgt]
        else:
            rep.fail(LOCK, "CHG-1", "%s has target %r" % (where, tgt))
            continue                  # no valid target: the replay skips it
        if tgt in R.VALUE_TARGETS:
            want_type = list if tgt == "witnesses" else dict
            if d["to"] is None and "value" in d:
                rep.fail(LOCK, "CHG-1", "%s removes %s but holds a value" % (where, tgt))
            elif d["to"] is not None and not isinstance(d.get("value"), want_type):
                rep.fail(LOCK, "CHG-1", "%s sets %s, so it holds the new value, a JSON %s" % (
                    where, tgt, "array" if want_type is list else "object"))
            elif d["to"] is not None and _guard(rep, R.value_digest, d["value"]) != d["to"]:
                rep.fail(LOCK, "CHG-1", "%s: its to is not the digest of the JCS bytes of its value" % where)
        elif "value" in d:
            rep.fail(LOCK, "CHG-1", "%s changes %s, whose content is a member: it holds no value" % (where, tgt))
        if d["from"] != cur:
            rep.fail(LOCK, "CHG-1", "%s changes %s from %s, but it was %s" % (where, tgt, d["from"], cur))
        if d["from"] == d["to"]:
            rep.fail(LOCK, "CHG-1", "%s changes nothing" % where)
        if d["to"] is None and tgt in ("caps", "reflection", "sealed-run"):
            rep.fail(LOCK, "CHG-1", "%s removes the %s" % (where, tgt))
        force = chain.current()
        if force is None:
            rep.fail(LOCK, "ROLE-6", "%s comes before any roles statement, so no key can approve it" % where)
        else:
            _approved(rep, chain, where, "change", d, t, force["approvers"],
                      R.expected("change", d, after_row=row.get("prev")), "lock changes", pq=force.get("pq"),
                      at=("lock", i))
        if tgt == "caps":
            state_c = d["to"]
        elif tgt in R.VALUE_TARGETS:
            state_v[tgt] = d["to"]
            if d["to"] is not None and isinstance(d.get("value"), list if tgt == "witnesses" else dict):
                values.append((i, tgt, d["value"]))
        elif d["to"] is None:
            state_p.pop(tgt[6:], None)
        else:
            state_p[tgt[6:]] = d["to"]
        if "growth" in d:
            needed.append((i, d["growth"], tgt, t))
        ops.append((tgt[6:] if tgt.startswith("paper:") else None, d["to"], t))
        work += len(state_p)
    if roles_from is not None:
        chain.roles_failures.extend(rep.failures[roles_from:])
    if work > fmt.MAX_LEDGER:
        rep.fail(LOCK, "LOCK-2", "the ledger's states hold %d papers, summed over its %d changes, more than the %d "
                 "the format allows; no papers fingerprint is computed, so no seal is judged against them"
                 % (work, len(ops), fmt.MAX_LEDGER))
        fps = None
    else:
        fps = _fingerprints(ops, _seal_digests(rep))
    if state_p != papers:
        diff = sorted(set(state_p) ^ set(papers) | {k for k in state_p if k in papers and state_p[k] != papers[k]})
        rep.fail(LOCK, "LOCK-3", "the ledger's replay does not give the manifest's papers (differs at %s): a paper "
                 "changed without an approved change" % ", ".join(diff))
    if pl is not None and state_c != pl.get("caps"):
        rep.fail(LOCK, "LOCK-3", "the ledger's replay does not give the manifest's caps: the caps changed without an "
                 "approved change")
    parts = m.get("parts") if isinstance(m.get("parts"), dict) else {}
    pw = parts.get("witness") if isinstance(parts.get("witness"), dict) else {}
    have = {"reflection": parts.get("reflection"), "witnesses": pw.get("witnesses"),
            "sealed-run": m.get(sealed_run_profile.BLOCK)}
    words = {"reflection": "reflection slot (parts.reflection)",
             "witnesses": "list of the witnesses it names (parts.witness.witnesses)",
             "sealed-run": "sealed_run block"}
    # CHG-1: every value a change row records is held to its field's rules, whether or not a later change replaced
    # it. The last value of a target that is the manifest's copy, byte for byte as JCS, is the one the manifest's own
    # checks just judged (PART-1, PWIT-2, REFL-1, SRUN-1), so it is not reported a second time.
    last = {tgt: j for j, (_, tgt, _) in enumerate(values)}
    for j, (i, tgt, value) in enumerate(values):
        if last[tgt] == j and have[tgt] is not None and _guard(rep, R.value_digest, have[tgt]) == _guard(
                rep, R.value_digest, value):
            continue
        check_value(rep, "lock row %d's value" % i, tgt, value, profile, replaced=last[tgt] != j)
    for tgt in R.VALUE_TARGETS:
        if tgt == "sealed-run" and profile != fmt.PROFILE_SEALED_RUN:
            continue
        if tgt == "reflection" and "reflection" not in parts:
            continue                  # PART-1 says so
        got = None if have[tgt] is None else _guard(rep, R.value_digest, have[tgt])
        if got != state_v[tgt]:
            rep.fail(LOCK, "LOCK-3", "the ledger's replay does not give the manifest's %s: %s without an approved "
                     "change" % (words[tgt], "it changed" if state_v[tgt] is not None else
                                 "the ledger never set it, so it is set"))
    if not chain.entries and info.rows is not None and not any(r.get("type") == "roles" for _, r in info.rows):
        rep.fail(LOCK, "ROLE-3", "the lock log holds no roles statement, so no key is authorised to approve "
                 "anything, and the disc has no root of authority")
    return fps, needed, chain


def _seal_digests(rep):
    """The papers digests the record's seal rows name (SEAL-2): the only fingerprints a check reads."""
    info = rep.logs.get("record")
    if info is None or not _agentish(rep.profile):
        return set()
    out = set()
    for _, row in info.rows:
        d = row.get("data")
        if row.get("type") == "seal" and isinstance(d, dict) and fmt.is_digest(d.get("papers")):
            out.add(d["papers"])
    return out


def _fingerprints(ops, wanted):
    """{papers fingerprint (section 11.1): the time of the change that first reached it}, for the replay's states,
    computed only while a fingerprint some seal names is still unfound, and only for a state whose papers changed
    since the last one computed (a change to the caps leaves the papers, and so the fingerprint, as they were).

    The state is kept as its JCS members, in JCS order (paper names are ASCII, so their UTF-16 order is their byte
    order): each fingerprint is one join and one hash, with no sort, so the work is the papers held, summed over the
    changes, which section 14.2 bounds (LOCK-2)."""
    import bisect
    import hashlib
    fps = {}
    if not wanted:
        return fps
    names, items, by = [], [], {}       # sorted names; their JCS members b'"name":"digest"'; name -> digest
    todo = set(wanted)
    last = None
    for name, to, t in ops:
        if name is not None:
            if name in by:
                k = bisect.bisect_left(names, name)
                if to is None:
                    del names[k], items[k], by[name]
                else:
                    items[k] = jcs.dumps(name) + b":" + jcs.dumps(to)
                    by[name] = to
            elif to is not None:
                k = bisect.bisect_left(names, name)
                names.insert(k, name)
                items.insert(k, jcs.dumps(name) + b":" + jcs.dumps(to))
                by[name] = to
            last = None
        if last is None:
            last = "sha256:" + hashlib.sha256(b"{" + b",".join(items) + b"}").hexdigest()
        fps.setdefault(last, t)
        todo.discard(last)
        if not todo:
            break
    return fps


def _check_growth(disc, rep, disc_id, chain, gblock, public):
    """GROW-1 to GROW-4, PUB-2, and APR-10 to APR-15 for the decisions. chain: the lock log's roles (None when the
    lock log could not be read: the decisions' approvals are then not judged). Returns {accepted proposal id: (its
    target, the time of the accept row)}."""
    info = rep.logs.get("growth")
    accepted = {}
    if info is None:
        return accepted
    proposed, decided, targets = {}, set(), {}
    decision = {"id": ("str", True), "sha256": ("digest", True), "note": ("str", False), "decision": ("obj", True),
                "approval": ("obj", True), "approval_pq": ("obj", False), "approval_pq_new": ("obj", False)}
    specs = {
        "propose": {"id": ("str", True), "sha256": ("digest", True), "target": ("str", True), "via": ("str", False)},
        "accept": decision,
        "decline": decision,
    }
    for i, row in info.rows:
        typ, d = row.get("type"), row.get("data")
        if not isinstance(typ, str) or typ not in specs:     # a list or object is no type, and is not hashable
            rep.fail(GROWTH, "GROW-1", "growth row %d has type %r" % (i, typ))
            continue
        if not _types(d, specs[typ], "growth row %d" % i, rep, GROWTH, "GROW-1"):
            continue
        gid = d["id"]
        if not fmt.PROPOSAL_ID.fullmatch(gid):
            rep.fail(GROWTH, "GROW-1", "growth row %d has id %r" % (i, gid))
            continue
        if fmt.DO_NOT_NAME.search(gid):
            rep.fail(KEY_MATERIAL, "MEM-5", "growth row %d names proposal %r, which looks like a do-not-name list"
                     % (i, gid))
        if typ == "propose":
            t = d["target"]
            if not (t == "caps" or (t.startswith("paper:") and fmt.PAPER_NAME.fullmatch(t[6:]))):
                rep.fail(GROWTH, "GROW-1", "growth row %d has target %r" % (i, t))
            if "via" in d and d["via"] not in fmt.VIA:
                rep.fail(GROWTH, "GROW-1", "growth row %d has via %r, not one of %s (REFL-2's reflection, LESS-2's "
                         "walk)" % (i, d["via"], ", ".join(fmt.VIA)))
            if gid in proposed:
                rep.fail(GROWTH, "GROW-2", "proposal %r is proposed twice" % gid)
            proposed[gid] = d["sha256"]
            targets[gid] = t
            continue
        if gid not in proposed:
            rep.fail(GROWTH, "GROW-2", "growth row %d decides %r, which was not proposed before it" % (i, gid))
        elif proposed[gid] != d["sha256"]:
            rep.fail(GROWTH, "GROW-2", "growth row %d decides %r for other text than was proposed" % (i, gid))
        if gid in decided:
            rep.fail(GROWTH, "GROW-2", "proposal %r is decided twice" % gid)
        decided.add(gid)
        if chain is not None:
            where = "growth row %d (%s)" % (i, typ)
            dec = d["decision"]
            k, entry = chain.at_lock_row(dec.get("lock_row"))
            if isinstance(dec.get("lock_row"), str) and dec["lock_row"] in chain.lock_index:
                chain.pq_bind["growth"][i] = chain.lock_index[dec["lock_row"]]
            want = R.expected(typ, d, proposal_target=targets.get(gid), after_row=row.get("prev"))
            if k is None:
                # the decision's other checks still run, against no key, so each failure is reported
                if "lock_row" in dec:
                    rep.fail(GROWTH, "ROLE-6", "%s: its decision's lock_row %s names no row of the lock log, so no "
                             "roles are in force for it: the lock log it was made after is not this one (cut back, "
                             "or rewritten)" % (where, jcs.dumps(dec.get("lock_row")).decode()[:80]))
                _approved(rep, chain, where, typ, d, row.get("time"), {}, want, "growth decisions")
            elif entry is None:
                rep.fail(GROWTH, "ROLE-6", "%s: its decision's lock_row names lock row %d, before any roles "
                         "statement, so no key can approve it" % (where, chain.lock_index[dec["lock_row"]]))
                _approved(rep, chain, where, typ, d, row.get("time"), {}, want, "growth decisions")
            else:
                _approved(rep, chain, where, typ, d, row.get("time"), entry[3]["approvers"], want,
                          "growth decisions", pq=entry[3].get("pq"), at=("growth", i))
                nxt = chain.entries[k + 1][4] if k + 1 < len(chain.entries) else None
                for why in R.place_problems(k, i, entry[4], nxt):
                    rep.fail(GROWTH, "ROLE-8", "%s: %s" % (where, why))
        if typ == "accept" and gid in targets:
            accepted[gid] = (targets[gid], row.get("time"))
    listed = gblock.get("proposals") if isinstance(gblock.get("proposals"), dict) else {}
    if listed != proposed:
        rep.fail(GROWTH, "GROW-4", "the manifest's growth.proposals is not the set of proposals in the growth log")
    for gid, d in proposed.items():
        p = "growth/" + gid
        if public:
            continue
        if p not in disc.members:
            rep.fail(REMOVED, "GROW-4", "the text of proposal %r is not in the disc" % gid)
        elif _size_digest(disc.members, p)[1] != d:
            rep.fail(CHANGED, "GROW-4", "the text of proposal %r does not match its digest" % gid)
    for p in list(disc.members) + [q for q in disc.refused if q not in disc.members]:
        if fmt.allowed_member(p) == "growth":
            if public:
                rep.fail(LEFT_OUT, "PUB-2", "a public disc holds proposal text %r" % p)
            elif p[7:] not in proposed:
                rep.fail(ADDED, "GROW-4", "%r is not a proposal in the growth log" % p)
    return accepted


def _limits_ok(d):
    """REFL-1: a non-empty set of limits (a trigger's thresholds, a budget's limits), each named as the table gives
    and each a non-negative integer."""
    return bool(d) and all(isinstance(k, str) and fmt.LIMIT_NAME.fullmatch(k) and isinstance(v, int)
                           and not isinstance(v, bool) and v >= 0 for k, v in d.items())


def _check_reflection(pr, rep):
    """REFL-1 on a slot's values (its fields' types are _slot_fields's): the trigger's thresholds, the two gaps, the
    budget and lands_in."""
    if pr is None:
        return
    t = pr.get("trigger")
    if isinstance(t, dict) and not _limits_ok(t):
        rep.fail(REFLECTION, "REFL-1", "the reflection trigger is not a set of named non-negative thresholds")
    gaps = {}
    for k in ("min_gap_s", "max_gap_s"):
        v = pr.get(k)
        if isinstance(v, int) and not isinstance(v, bool):
            if v < 0:
                rep.fail(REFLECTION, "REFL-1", "the reflection slot's %s is %d: a gap is a non-negative number of "
                         "seconds" % (k, v))
            else:
                gaps[k] = v
    if len(gaps) == 2 and gaps["max_gap_s"] != 0 and gaps["max_gap_s"] < gaps["min_gap_s"]:
        rep.fail(REFLECTION, "REFL-1", "the reflection slot's max_gap_s (%d s) is less than its min_gap_s (%d s): "
                 "it is 0 (no ceiling) or not less than min_gap_s" % (gaps["max_gap_s"], gaps["min_gap_s"]))
    b = pr.get("budget")
    if isinstance(b, dict) and not _limits_ok(b):
        rep.fail(REFLECTION, "REFL-1", "the reflection budget is not a set of named non-negative limits")
    if pr.get("lands_in") != "growth":
        rep.fail(REFLECTION, "REFL-1", "reflection.lands_in is not 'growth'")


def _check_seals(rep, fingerprints):
    info = rep.logs.get("record")
    if info is None:
        return
    seals = 0
    pair = {"name": ("str", True), "sha256": ("digest", True)}
    for i, row in info.rows:
        if row.get("type") != "seal":
            continue
        seals += 1
        d = row.get("data")
        if not _types(d, {"harness": ("obj", True), "brain": ("obj", True), "papers": ("digest", True)},
                      "seal row %d" % i, rep, SEAL, "SEAL-1"):
            continue
        _types(d["harness"], pair, "seal row %d harness" % i, rep, SEAL, "SEAL-1")
        _types(d["brain"], pair, "seal row %d brain" % i, rep, SEAL, "SEAL-1")
        if fingerprints is None:
            continue                  # the ledger is beyond its bound (LOCK-2): no state was fingerprinted
        if d["papers"] not in fingerprints:
            rep.fail(SEAL, "SEAL-2", "seal row %d names papers the owner never signed" % i)
        elif isinstance(row.get("time"), str) and isinstance(fingerprints[d["papers"]], str) and (
                fingerprints[d["papers"]] > row["time"]):
            rep.fail(SEAL, "SEAL-2", "seal row %d (at %s) names papers the owner signed only later (at %s)"
                     % (i, row["time"], fingerprints[d["papers"]]))
    if not seals:
        rep.fail(SEAL, "SEAL-1", "the record holds no seal row")


# ---------------------------------------------------------------- rollover: offloaded rows, cut logs, archives
# SPEC.md section 9.5 (rc4). A disc with no offloaded row is checked exactly as before: none of this runs.

def _agentish(profile):
    """The profiles whose rows are an agent disc's: agent, and archive (an agent disc's offloaded rows)."""
    return profile in (fmt.PROFILE_AGENT, fmt.PROFILE_ARCHIVE)


def _roles_profile(profile):
    """The profile a disc's roles statements name (ROLE-3): the manifest's, or agent for an archive (ARC-1)."""
    return fmt.PROFILE_AGENT if profile == fmt.PROFILE_ARCHIVE else profile


class Offload:
    """One offloaded row of the record log, as read: its index, the row, and its data (OFF-4)."""

    def __init__(self, i, row, line):
        self.i, self.row, self.line = i, row, line
        self.data = row.get("data") if isinstance(row.get("data"), dict) else None


class Base:
    """Where a cut log begins (OFF-3): its cut k, the frontier at k (32-byte hashes), the final checkpoint's bytes,
    the offloaded row that gives it, and the checkpoint parsed when it is one whose origin, size and root hold
    (held: (cp, text, sigs)), else None."""

    def __init__(self, k, frontier, cp_bytes, offload, disc_id, log):
        self.k, self.frontier, self.cp_bytes, self.offload = k, frontier, cp_bytes, offload
        self.held = None
        try:
            text, sigs = note.parse_note(cp_bytes)
            cp = note.parse_checkpoint(text)
        except note.NoteError:
            return
        if (cp.origin == fmt.origin(disc_id, log) and cp.size == k and not cp.extensions
                and merkle.root_from_frontier(k, frontier) == cp.root):
            self.held = (cp, text, sigs)


def _read_offloads(disc):
    """The record log's offloaded rows, read before the logs they name (only the lines that hold the row type are
    parsed; the record log's own check judges every row)."""
    rel = fmt.log_path("record")
    out = []
    if rel not in disc.members:
        return out
    tag = b'"type":"' + fmt.OFFLOADED.encode() + b'"'
    for i, line in enumerate(_chunk_lines(_chunks(disc.members, rel), hold_long=True)):
        if tag not in line:
            continue
        try:
            row = jcs.loads(line, ints_only=True)
        except jcs.JCSError:
            continue
        if isinstance(row, dict) and row.get("type") == fmt.OFFLOADED:
            out.append(Offload(i, row, line))
    return out


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _frontier_of(v, k):
    """An offloaded row's frontier (OFF-3) as hashes: one canonical base64 of 32 bytes per set bit of k, or None."""
    if not isinstance(v, list) or not _is_int(k) or k < 0 or len(v) != bin(k).count("1"):
        return None
    out = []
    for x in v:
        try:
            h = note.b64decode(x, canonical=True) if isinstance(x, str) else None
        except note.NoteError:
            h = None
        if h is None or len(h) != 32:
            return None
        out.append(h)
    return out


def _range_of(e):
    """(from, to, the final checkpoint's bytes, frontier hashes) of an offloaded row's entry for one log, or None
    when it cannot be read so far (OFF-3 and OFF-4 say why, with the row)."""
    if not isinstance(e, dict):
        return None
    f, t, c, fr = e.get("from"), e.get("to"), e.get("checkpoint"), e.get("frontier")
    if not (_is_int(f) and _is_int(t) and isinstance(c, str)):
        return None
    hashes = _frontier_of(fr, t)
    if hashes is None:
        return None
    return f, t, c.encode("utf-8", "surrogatepass"), hashes


def _first_seq(data):
    """The seq of a log file's first row, or None when the file is empty or its first row cannot be read."""
    if not data:
        return None
    j = data.find(b"\n")
    try:
        row = jcs.loads(data[:j if j >= 0 else len(data)], ints_only=True)
    except jcs.JCSError:
        return None
    seq = row.get("seq") if isinstance(row, dict) else None
    return seq if _is_int(seq) else None


def _named(offl):
    """{log: [(Offload, range or None)]}, in the order of the record log, for every log an offloaded row names."""
    named = {}
    for o in offl:
        logs = o.data.get("logs") if o.data is not None else None
        if not isinstance(logs, dict):
            continue
        for L, e in logs.items():
            if isinstance(L, str) and fmt.LOG_NAME.fullmatch(L) and L not in fmt.NEVER_OFFLOADED:
                named.setdefault(L, []).append((o, _range_of(e)))
    return named


def _bases(rep, disc, offl, log_names):
    """OFF-2 and OFF-3: for each log an offloaded row names, where its file begins. The latest row naming log L
    gives [from, to): a file that begins at row `to` (or is empty) was cut there, and is checked from that row's
    frontier; one that begins at `from` still holds the rows the row names (the moment between the row and the
    drop), and is checked from the earlier row's base (none when from is 0), its frontier at `to` kept for OFF-4.
    Returns ({log: Base}, {log: sizes to keep the frontier at}, the _named map)."""
    named = _named(offl)
    disc_id = rep.disc
    bases, snaps = {}, {}
    for L, entries in sorted(named.items()):
        if L not in log_names:
            continue                      # OFF-4 says so, with the row (an archive need not hold it)
        src = _src(disc.members, fmt.log_path(L))
        first = _first_seq(src.whole_first())
        o, r = entries[-1]
        if r is None:
            continue                      # the row cannot give a base: OFF-3 and OFF-4 say why, with the row
        f, t, c, fr = r
        if not src.size or first == t:
            bases[L] = Base(t, fr, c, o, disc_id, L)
            if not src.size:
                rep.fail(OFFLOAD, "OFF-2", "log %s is cut at %d (record row %d, offloaded) and its file holds no row: a "
                         "cut leaves at least one row, whose prev chains to the archive's last" % (L, t, o.i))
        elif first == f:
            snaps[L] = {t}
            if f:
                prev = [(po, pr) for po, pr in entries[:-1] if pr is not None and pr[1] == f]
                if prev:
                    po, pr = prev[-1]
                    bases[L] = Base(f, pr[3], pr[2], po, disc_id, L)
        else:
            rep.fail(OFFLOAD, "OFF-2", "log %s's first row has seq %s, but record row %d (offloaded) says the log "
                     "begins at row %d once cut, or at row %d until then" % (
                         L, first if first is not None else "(unreadable)", o.i, t, f))
            if first is not None and first > 0:
                bases[L] = Base(t, fr, c, o, disc_id, L)
    return bases, snaps, named


def log_base(record_bytes, log, data):
    """(k, frontier hashes, final checkpoint bytes) for log `log` of a disc whose record log is record_bytes and whose
    file for the log is data, when its rows before k were offloaded (OFF-2, OFF-3), as _bases reads it; None for a
    log that holds every row from row 0. ValueError (why) for a file that begins at a row no offloaded row gives, or
    a row that cannot give a base. For a writer and the witness client: the checker's own check is _bases."""
    if log in fmt.NEVER_OFFLOADED:
        return None
    first = _first_seq(data)
    if data and first == 0:
        return None
    rec = Disc(None, None, {fmt.log_path("record"): record_bytes or b""}, [])
    entries = _named(_read_offloads(rec)).get(log)
    if not entries:
        if data:
            raise ValueError("its first row has seq %s, and no offloaded row of the record log names the log" % first)
        return None
    o, r = entries[-1]
    if r is None:
        raise ValueError("record row %d, an offloaded row naming it, has a range, final checkpoint or frontier that "
                         "cannot be read" % o.i)
    f, t, c, fr = r
    if not data or first == t:
        return t, fr, c
    if first == f:
        prev = [pr for _, pr in entries[:-1] if pr is not None and pr[1] == f]
        return (f, prev[-1][3], prev[-1][2]) if f and prev else None
    raise ValueError("its first row has seq %s, but record row %d (offloaded) gives it a cut at %d (or %d before the "
                     "drop)" % (first, o.i, t, f))


def _log_keys(chain):
    """Every log key the disc's roles statements name, oldest first: a final checkpoint is never signed again after
    a change of log key, so it is signed by the log key in force when its row was written (OFF-3)."""
    out = []
    for e in (chain.entries if chain is not None else ()):
        k = e[3].get("log") if isinstance(e[3], dict) else None
        if k is not None and k.public not in out:
            out.append(k.public)
    return out


def _check_offloads(rep, disc, disc_id, offl, named, chain, trusted, stopped=()):
    """OFF-1 to OFF-4 on the disc alone, for every offloaded row of the record log. The rows a cut log no longer
    holds are bound here by the final checkpoint (signed, and cosigned where a witness did) and the frontier, which
    must hash to its root; with the archive given, ARC-3 compares every byte (_cross_archives)."""
    spec = {"period": ("str", True), "archive": ("digest", True), "previous": ("digest?", True),
            "logs": ("obj", True), "walk": ("digest", True)}
    lspec = {"from": ("int", True), "to": ("int", True), "checkpoint": ("str", True), "frontier": ("list", True)}
    keys = _log_keys(chain)
    periods, last_archive, cuts = set(), None, {}
    latest = {L: entries[-1][0] for L, entries in named.items()}
    for o in offl:
        where = "record row %d (offloaded)" % o.i
        d = o.data
        if d is None:
            rep.fail(OFFLOAD, "OFF-4", "%s: its data is not an object" % where)
            continue
        if not _types(d, spec, where, rep, OFFLOAD, "OFF-4"):
            if fmt.is_digest(d.get("archive")):
                last_archive = d["archive"]
            continue
        if not fmt.PERIOD.fullmatch(d["period"]):
            rep.fail(OFFLOAD, "OFF-4", "%s: its period %r is not YYYY-MM, with -N after it if the month has more than "
                     "one" % (where, d["period"][:40]))
        elif d["period"] in periods:
            rep.fail(OFFLOAD, "OFF-4", "%s: its period %s names an earlier offloaded row's period too" % (
                where, d["period"]))
        periods.add(d["period"])
        if d["previous"] != last_archive:
            rep.fail(OFFLOAD, "OFF-4", "%s: its previous is %s, but the offloaded row before it names the archive %s"
                     % (where, d["previous"], last_archive or "(none: this is the first, so previous is null)"))
        last_archive = d["archive"]
        rep.archives.append({"period": d["period"], "archive": d["archive"], "row": o.i, "given": False,
                             "result": None, "logs": {L: {"from": e.get("from"), "to": e.get("to")}
                                                      for L, e in sorted(d["logs"].items()) if isinstance(e, dict)}})
        if not d["logs"]:
            rep.fail(OFFLOAD, "OFF-4", "%s names no log" % where)
        for L, e in sorted(d["logs"].items()):
            w = "%s, log %s" % (where, L)
            if not fmt.LOG_NAME.fullmatch(L):
                rep.fail(OFFLOAD, "OFF-4", "%s: %r is not a log name" % (w, L[:40]))
                continue
            if L in fmt.NEVER_OFFLOADED:
                rep.fail(OFFLOAD, "OFF-1", "%s: the %s log is never offloaded (only a log beside record, lock and "
                         "growth is)" % (w, L))
                continue
            if not _types(e, lspec, w, rep, OFFLOAD, "OFF-4"):
                continue
            f, t = e["from"], e["to"]
            if f != cuts.get(L, 0):
                rep.fail(OFFLOAD, "OFF-4", "%s: from is %d, but the log's previous cut is %d" % (w, f, cuts.get(L, 0)))
            if not t > f:
                rep.fail(OFFLOAD, "OFF-4", "%s: to (%d) is not greater than from (%d)" % (w, t, f))
            cuts[L] = t
            hashes = _frontier_of(e["frontier"], t)
            if hashes is None:
                rep.fail(OFFLOAD, "OFF-3", "%s: its frontier is not %s, each the canonical base64 of a 32-byte hash"
                         % (w, fmt.plural(bin(t).count("1") if t >= 0 else 0, "hash", "hashes")))
            try:
                text, sigs = note.parse_note(e["checkpoint"].encode("utf-8", "surrogatepass"))
                cp = note.parse_checkpoint(text)
            except note.NoteError as x:
                rep.fail(OFFLOAD, "OFF-3", "%s: its final checkpoint is not a signed checkpoint: %s" % (w, x))
                continue
            if cp.origin != fmt.origin(disc_id, L) or cp.size != t or cp.extensions:
                rep.fail(OFFLOAD, "OFF-3", "%s: its final checkpoint is not log %s's at size %d (origin %r, size %d%s)"
                         % (w, L, t, cp.origin[:80], cp.size, ", with extension lines" if cp.extensions else ""))
                continue
            if hashes is not None and merkle.root_from_frontier(t, hashes) != cp.root:
                rep.fail(OFFLOAD, "OFF-3", "%s: its frontier does not hash to its final checkpoint's root" % w)
            if chain is not None and "lock" not in stopped:
                origin = fmt.origin(disc_id, L)
                if not any(sg.name == origin and sg.kid == v.note_key_id and v.check(text, sg.sig)
                           for sg in sigs for v in [fmt.log_verifier(disc_id, L, pub) for pub in keys]):
                    rep.fail(OFFLOAD, "OFF-3", "%s: its final checkpoint carries no valid signature by a log key the "
                             "disc's roles statements name" % w)
            for sg in sigs:
                wv = next((v for v in trusted if v.name == sg.name and v.cosig_key_id == sg.kid), None)
                if wv is not None and note.check_cosignature(text, sg, wv) is None:
                    rep.fail(CHECKPOINT, "WIT-5", "the cosignature by %s on %s's final checkpoint is not valid"
                             % (wv.name, w))
            info = rep.logs.get(L)
            if info is None or L in stopped:
                if L not in rep.logs and fmt.log_path(L) not in disc.members and rep.profile != fmt.PROFILE_ARCHIVE:
                    rep.fail(OFFLOAD, "OFF-4", "%s: the disc has no log %s (%s)" % (w, L, fmt.log_path(L)))
                continue
            if latest.get(L) is not o or info.start == t:
                continue
            # the latest row naming L, and the log still holds the rows it names (OFF-4): its frontier and final
            # checkpoint are checked against the log's own rows, and `to` is a checkpoint the log has
            if info.count < t:
                rep.fail(OFFLOAD, "OFF-4", "%s: the log has %s, fewer than its to (%d)" % (
                    w, fmt.plural(info.count, "row"), t))
                continue
            if info.start != f:
                continue                  # OFF-2 said so (_bases)
            try:
                mine_root, mine_frontier = info.root(t), info.tree.frontier_at(t)
            except merkle.ProofError:
                continue
            if cp.root != mine_root:
                rep.fail(OFFLOAD, "OFF-4", "%s: its final checkpoint's root is not the root of the log's first %d rows"
                         % (w, t))
            if hashes is not None and hashes != mine_frontier:
                rep.fail(OFFLOAD, "OFF-4", "%s: its frontier is not the log's own frontier at %d" % (w, t))
            member = disc.members.get(fmt.checkpoint_path(L, t))
            try:
                mtext = note.parse_note(member)[0] if member is not None else None
            except note.NoteError:
                mtext = None
            if mtext != text:
                rep.fail(OFFLOAD, "OFF-4", "%s: to (%d) is not the size of a checkpoint the log has (the disc holds no "
                         "%s whose text is the final checkpoint's)" % (w, t, fmt.checkpoint_path(L, t)))
    for L, info in rep.logs.items():
        if info.base is not None:
            o = info.base.offload
            info.base_label = (o.data.get("period"), o.data.get("archive")) if o.data else (None, None)


def _check_archive(rep, m, disc_id, offl, log_names, stopped=()):
    """ARC-1: the archive block of an archive's manifest, and what the archive holds."""
    a = m.get("archive")
    if not isinstance(a, dict):
        return
    where = "the manifest's archive"
    _types(a, {"of": ("str", True), "period": ("str", True), "logs": ("obj", True), "previous": ("digest?", True)},
           where, rep, ARCHIVE, "ARC-1")
    if m.get("public") is not True:
        rep.fail(ARCHIVE, "ARC-1", "an archive is public (public: true): it holds no papers or proposal texts")
    if a.get("of") != disc_id:
        rep.fail(ARCHIVE, "ARC-1", "%s.of is %r, not the disc's id %r" % (where, a.get("of"), disc_id))
    period = a.get("period")
    if isinstance(period, str) and not fmt.PERIOD.fullmatch(period):
        rep.fail(ARCHIVE, "ARC-1", "%s.period %r is not YYYY-MM (with -N after it if the month has more than one)"
                 % (where, period[:40]))
    logs = a.get("logs") if isinstance(a.get("logs"), dict) else {}
    if isinstance(a.get("logs"), dict) and not logs:
        rep.fail(ARCHIVE, "ARC-1", "%s.logs names no log" % where)
    newest = None
    for L, e in sorted(logs.items()):
        w = "%s.logs.%s" % (where, L)
        if L in fmt.NEVER_OFFLOADED or not fmt.LOG_NAME.fullmatch(L):
            rep.fail(ARCHIVE, "ARC-1", "%s: %r is not a log that is offloaded (OFF-1)" % (w, L[:40]))
            continue
        if not _types(e, {"from": ("int", True), "to": ("int", True)}, w, rep, ARCHIVE, "ARC-1"):
            continue
        if not 0 <= e["from"] < e["to"]:
            rep.fail(ARCHIVE, "ARC-1", "%s: from (%d) and to (%d) are not a range 0 <= from < to" % (
                w, e["from"], e["to"]))
        info = rep.logs.get(L)
        if info is None:
            rep.fail(ARCHIVE, "ARC-1", "%s: the archive holds no log %s" % (w, L))
            continue
        if L in stopped:
            continue
        if info.start != e["from"] or info.count != e["to"]:
            rep.fail(ARCHIVE, "ARC-1", "%s: the archive's log %s holds rows %d to %d, not [%d, %d)" % (
                w, L, info.start, info.count - 1, e["from"], e["to"]))
        if isinstance(info.last_time, str) and (newest is None or info.last_time > newest):
            newest = info.last_time
    for L in sorted(set(log_names) - set(fmt.STANDARD_LOGS) - set(logs)):
        rep.fail(ARCHIVE, "ARC-1", "the archive holds log %s, which its archive block does not name: an archive holds "
                 "the standard logs and the ranges it archives, and nothing else" % L)
    if isinstance(period, str) and fmt.PERIOD.fullmatch(period) and newest is not None and period[:7] != newest[:7]:
        rep.fail(ARCHIVE, "ARC-1", "%s.period is %s, but the newest row it archives is of %s (UTC)" % (
            where, period, newest[:7]))
    want = None
    for o in offl:
        if o.data is not None and fmt.is_digest(o.data.get("archive")):
            want = o.data["archive"]
    if "previous" in a and a.get("previous") != want:
        rep.fail(ARCHIVE, "ARC-1", "%s.previous is %s, but the last offloaded row of the archive's record log names "
                 "%s" % (where, a.get("previous"), want or "none (so previous is null)"))


def _stream_frontier(lines, start, base, size):
    """The frontier at size of a log whose file holds `lines` from row start (base: its Base, or None). lines: a
    list, or a stream of them (_Lines, read to its end)."""
    st = merkle.Stream([size], [], base=(start, base.frontier) if base is not None else None, frontiers=[size])
    n = size - start
    if isinstance(lines, list):
        lines = lines[:max(n, 0)]
    try:
        for j, ln in enumerate(lines):
            if j >= n:
                break
            _add_leaf(st, ln)
    finally:
        if isinstance(lines, _Lines):
            lines.drain()
    return st.frontier_at(size)


def _line_key(x):
    """A line as two reads compare it: a long one (_Long, or bytes past fmt.MAX_ROW, as the parts fell) by its
    length and digest."""
    if isinstance(x, _Long):
        return ("long", x.length, x.digest)
    return ("long", len(x), _sha(x)) if len(x) > fmt.MAX_ROW else x


def _first_difference(live, lo, hi, arch):
    """The index j (from 0) of the first of the live log's lines [lo, hi) that is not the archive's line j, or where
    one of the two runs out first; None when the two are the same lines. Both read in parts, side by side, to their
    ends."""
    try:
        j = 0
        for i, x in enumerate(live):
            if i < lo:
                continue
            if i >= hi:
                break
            y = next(arch, None)
            if y is None or _line_key(x) != _line_key(y):
                return j
            j += 1
        if next(arch, None) is not None:
            return j
        return None
    finally:
        live.drain()
        arch.drain()


def _starts_with(chunks, prefix_chunks):
    """Whether the bytes given in parts by chunks begin with the bytes given in parts by prefix_chunks (both read to
    their ends)."""
    a, b = iter(chunks), iter(prefix_chunks)
    abuf, ok = b"", True
    try:
        for pb in b:
            while len(abuf) < len(pb):
                nxt = next(a, None)
                if nxt is None:
                    break
                abuf += nxt
            if not abuf.startswith(pb):
                ok = False
                break
            abuf = abuf[len(pb):]
        return ok
    finally:
        for _ in b:
            pass
        for _ in a:
            pass


def _cross_archives(rep, disc, given):
    """ARC-3: each archive given against this disc, and the archives named but not given (reported, not a failure).
    given: [(label, archive Disc, its Report, checked alone)]."""
    rows = {}
    for a in rep.archives:
        rows.setdefault(a["archive"], a)
    by_row = {o.data.get("archive"): o for o in rep.offloads if o.data is not None}
    segments = {}                     # log -> [(from, to, first prev, first time, last digest, last time, where)]
    matched = []                      # (label, Report) of each archive given that an offloaded row names
    for label, adisc, arep in given:
        dg = fmt.digest(adisc.manifest) if adisc is not None and adisc.manifest is not None else None
        am = arep.manifest if isinstance(arep.manifest, dict) else {}
        block = am.get("archive") if isinstance(am.get("archive"), dict) else None
        where = "archive %s" % label
        entry = rows.get(dg)
        if entry is None or dg not in by_row:
            rep.fail(ARCHIVE, "ARC-3", "%s: its manifest's digest %s is the archive of no offloaded row of this disc"
                     % (where, dg))
            continue
        entry["given"], entry["label"], entry["result"] = True, label, arep.result
        matched.append((label, arep))
        d = by_row[dg].data
        if block is None:
            rep.fail(ARCHIVE, "ARC-3", "%s: its manifest holds no archive block (is it an archive?)" % where)
            continue
        if am.get("disc") != rep.disc or block.get("of") != rep.disc:
            rep.fail(ARCHIVE, "ARC-3", "%s is of the disc %r, not this disc %r" % (where, block.get("of"), rep.disc))
        if block.get("period") != d.get("period"):
            rep.fail(ARCHIVE, "ARC-3", "%s: its period %r is not the row's %r" % (where, block.get("period"),
                                                                                   d.get("period")))
        if block.get("previous") != d.get("previous"):
            rep.fail(ARCHIVE, "ARC-3", "%s: its previous is not the row's" % where)
        ranges = {L: (e.get("from"), e.get("to")) for L, e in (d.get("logs") or {}).items() if isinstance(e, dict)}
        mine = {L: (e.get("from"), e.get("to")) for L, e in (block.get("logs") or {}).items() if isinstance(e, dict)}
        if ranges != mine:
            rep.fail(ARCHIVE, "ARC-3", "%s: its ranges %s are not the row's %s" % (where, sorted(mine.items()),
                                                                                    sorted(ranges.items())))
        for L, (f, t) in sorted(ranges.items()):
            e = d["logs"][L]
            arel = fmt.log_path(L)
            ainfo = arep.logs.get(L)
            if arel not in adisc.members or ainfo is None or not _is_int(f) or not _is_int(t):
                rep.fail(ARCHIVE, "ARC-3", "%s holds no log %s for the row's range" % (where, L))
                continue
            if (adisc.members.get(fmt.checkpoint_path(L, t)) or b"") != (e.get("checkpoint") or "").encode(
                    "utf-8", "surrogatepass"):
                rep.fail(ARCHIVE, "ARC-3", "%s: its checkpoint of log %s at %d is not byte for byte the row's final "
                         "checkpoint" % (where, L, t))
            try:
                fr = _stream_frontier(_src(adisc.members, arel).lines(), ainfo.start, ainfo.base, t) \
                    if ainfo.count == t else None
            except merkle.ProofError:
                fr = None
            if fr is None or fr != _frontier_of(e.get("frontier"), t):
                rep.fail(ARCHIVE, "ARC-3", "%s: its rows of log %s do not give the row's frontier at %d" % (where, L, t))
            live = rep.logs.get(L)
            lrel = fmt.log_path(L)
            if live is not None and lrel in disc.members and live.start <= f and live.count >= t:
                # the live disc still holds the rows: every byte compared, both logs read in parts, side by side
                diff = _first_difference(_src(disc.members, lrel).lines(), f - live.start, t - live.start,
                                         _src(adisc.members, arel).lines())
                if diff is not None:
                    rep.fail(ARCHIVE, "ARC-3", "%s: its row %d of log %s is not the live disc's (changed, dropped or "
                             "added)" % (where, f + diff, L))
            segments.setdefault(L, []).append((f, t, ainfo.first_prev, ainfo.first_time, ainfo.last_digest,
                                               ainfo.last_time, where))
        for std in fmt.STANDARD_LOGS:
            srel = fmt.log_path(std)
            if srel not in adisc.members or srel not in disc.members:
                continue                  # each disc's own check says so
            if not _starts_with(_chunks(disc.members, srel), _chunks(adisc.members, srel)):
                rep.fail(ARCHIVE, "ARC-3", "%s: its copy of the %s log is not a prefix of this disc's" % (where, std))
            for path in adisc.members:
                if fmt.allowed_member(path) == "checkpoint" and path.split("/")[1] == std and path in disc.members:
                    try:
                        same = note.parse_note(adisc.members[path])[0] == note.parse_note(disc.members[path])[0]
                    except note.NoteError:
                        same = False
                    if not same:
                        rep.fail(ARCHIVE, "ARC-3", "%s: its checkpoint %s is not this disc's at that size"
                                 % (where, path))
    # OFF-2 and ROW-5 across each cut: the row after the cut chains to the last row before it
    for L, segs in segments.items():
        live = rep.logs.get(L)
        if live is not None and live.start:
            segs = segs + [(live.start, live.count, live.first_prev, live.first_time, None, None, "this disc")]
        segs.sort(key=lambda x: x[0])
        for a, b in zip(segs, segs[1:]):
            if a[1] != b[0] or b[2] is NO_ROW:
                continue                  # not adjacent, or no row after the cut to judge
            if b[2] != a[4]:
                rep.fail(OFFLOAD, "OFF-2", "log %s: row %d's prev (in %s) is not the digest of row %d (in %s)"
                         % (L, b[0], b[6], b[0] - 1, a[6]))
            if isinstance(b[3], str) and isinstance(a[5], str) and b[3] < a[5]:
                rep.fail(ROW, "ROW-5", "log %s: row %d's time (in %s) is earlier than row %d's (in %s)"
                         % (L, b[0], b[6], b[0] - 1, a[6]))
    _known_below(rep, matched)


def _known_below(rep, matched):
    """VER-3 and VER-10 for a --known checkpoint below a log's cut: compared with the archive that holds its rows when
    that archive is given (another root there is diverged); otherwise reported as unjudged, with the cut it lies
    below and the archive (period) that would judge it, never passed over in silence."""
    touched = set()
    for name, cp in rep.known_below:
        info = rep.logs[name]
        hit = None
        for label, arep in matched:
            a = arep.logs.get(name)
            if a is not None and a.start <= cp.size <= a.count:
                hit = (label, a)
                break
        if hit is not None:
            label, a = hit
            # linked: every archive between this one and the live disc's cut is given too, so the rows it holds are
            # chained to the live rows (ARC-3, OFF-2); only then does a match lift the log
            pos, linked = a.count, True
            while pos < info.start:
                nxt = next((x for _, r in matched for x in [r.logs.get(name)] if x is not None and x.start == pos),
                           None)
                if nxt is None:
                    linked = False
                    break
                pos = nxt.count
            try:
                root = a.root(cp.size)
            except merkle.ProofError:
                root = None
            touched.add(name)
            if root != cp.root:
                rep.diverged.append("your checkpoint of log %s at size %d does not match the rows archive %s holds for "
                                    "it: that history has another root at that size [VER-3]" % (name, cp.size, label))
                info.known = "diverged"
            elif not linked:
                rep.not_counted.append(("known-unlinked", "your --known checkpoint of log %s at size %d matches "
                                        "archive %s, but an archive linking it to this disc was not given: it does "
                                        "not anchor the log" % (name, cp.size, label)))
                rep.notes.append("your checkpoint of log %s at size %d, below the log's cut at %d, matches archive %s, "
                                 "but an archive between it and this disc (from row %d) was not given, so nothing here "
                                 "links those rows to this disc's: it does not anchor the log (VER-3)"
                                 % (name, cp.size, info.start, label, pos))
            else:
                rep.notes.append("your checkpoint of log %s at size %d, below the log's cut at %d, was compared with "
                                 "archive %s, which holds those rows: it matches" % (name, cp.size, info.start, label))
                if info.known is None:
                    info.known = "consistent"
            continue
        row = next((a for a in rep.archives if isinstance(a["logs"].get(name, {}).get("from"), int)
                    and isinstance(a["logs"][name].get("to"), int)
                    and a["logs"][name]["from"] < cp.size <= a["logs"][name]["to"]), None)
        entry = {"log": name, "size": cp.size, "cut": info.start,
                 "period": row["period"] if row else None, "archive": row["archive"] if row else None}
        rep.known_unjudged.append(entry)
        rep.notes.append("your checkpoint of log %s at size %d was not judged: it lies below the log's cut at %d, and "
                         "the rows it covers are in archive %s (%s), which was not given: give it with --archive to "
                         "judge the checkpoint (VER-3, VER-10)" % (name, cp.size, info.start, entry["period"],
                                                                     entry["archive"]))
    for name in touched:
        info = rep.logs[name]
        info.status = _log_status(info, rep.pinned)


def _wkey(v):
    """One name for a witness key, whatever type byte its verifier key was written with."""
    return note.Verifier(v.name, v.public, note.ALG_COSIGNATURE_V1).vkey()


def _reconcile(info, lv, text, sigs, cp):
    """Whether a checkpoint held outside the disc lies on the disc's log: None if it does, else "rekeyed" (not
    signed by the disc's log key), "cut" (the log is shorter than it) or "rewritten" (another root at its size)."""
    if not any(s.name == lv.name and s.kid == lv.note_key_id and lv.check(text, s.sig) for s in sigs):
        return "rekeyed"
    rows = info.count
    if cp.size > rows:
        return "cut"
    if cp.size < info.start:
        return "offloaded"            # its rows are in an archive: compared with nothing here (ARC-3 with the archive)
    if info.root(cp.size) != cp.root or not merkle.verify_consistency(
            cp.size, rows, cp.root, info.root(rows), info.consistency_proof(cp.size, rows)):
        return "rewritten"
    return None


def _log_of(rep, disc_id, cp):
    prefix = "trigpoint/%s/" % disc_id
    if cp.origin.startswith(prefix) and cp.origin[len(prefix):] in rep.logs:
        return cp.origin[len(prefix):]
    return None


def _check_known(rep, disc_id, log_pub, known):
    """VER-3, VER-4 and VER-7 for --known checkpoints (already parsed: a malformed one is a usage error). One that is
    for another disc, for a log this disc lacks, not signed by keys.log, or that cannot be reconciled with its log
    makes the result diverged. One at size 0 binds nothing: it can diverge, but it never lifts a log."""
    by_log = {}
    prefix = "trigpoint/%s/" % disc_id
    for text, sigs, cp in known:
        if not cp.origin.startswith(prefix):
            rep.diverged.append("your checkpoint for %r is not of this disc (%s...): it is another disc's [VER-3]"
                                % (cp.origin, prefix))
            continue
        name = cp.origin[len(prefix):]
        if name not in rep.logs:
            rep.diverged.append("your checkpoint names log %r of this disc, which the disc does not have [VER-3]"
                                % name)
            continue
        info = rep.logs[name]
        if cp.extensions:
            rep.diverged.append("your checkpoint of log %s at size %d has extension lines, which no checkpoint of "
                                "this disc's logs has (WIT-2) [VER-3]" % (name, cp.size))
            info.known = "diverged"
            continue
        if cp.size in by_log.setdefault(name, {}) and by_log[name][cp.size] != cp.root:
            rep.diverged.append("two of your checkpoints of log %s at size %d disagree [VER-3]" % (name, cp.size))
            info.known = "diverged"
        by_log[name][cp.size] = cp.root
        why = _reconcile(info, fmt.log_verifier(disc_id, name, log_pub), text, sigs, cp)
        if why == "rekeyed":
            rep.diverged.append("your checkpoint of log %s at size %d is not signed by this disc's log key: the disc "
                                "was re-keyed, or it is another disc with the same name [VER-3]" % (name, cp.size))
        elif why == "cut":
            rep.diverged.append("you hold a checkpoint of log %s at size %d, but the disc's log has %s: the copy "
                                "is behind this checkpoint [VER-3]" % (name, cp.size, fmt.plural(info.count, "row")))
        elif why == "rewritten":
            rep.diverged.append("your checkpoint of log %s at size %d does not match the disc's log: the disc's log "
                                "has another root at that size [VER-3]" % (name, cp.size))
        if why == "offloaded":
            # the rows it covers are in an archive: judged against it when it is given (_cross_archives), and
            # otherwise reported as unjudged, naming the archive that would judge it (VER-3, VER-10)
            rep.known_below.append((name, cp))
            continue
        if why:
            info.known = "diverged"
        elif cp.size == 0:
            rep.not_counted.append(("known-zero", "your --known checkpoint of log %s at size 0 binds nothing: it does "
                                    "not anchor the log" % name))
            rep.notes.append("your checkpoint of log %s at size 0 binds nothing (every log extends the empty tree): "
                             "it does not anchor the log" % name)
        elif info.known is None:
            info.known = "consistent"
    # a --known for some logs and not others: say which logs no checkpoint of the user's was compared with, since a
    # copy can be behind on those and still pass (VER-10)
    named = {cp.origin[len(prefix):] for _, _, cp in known if cp.origin.startswith(prefix)} & set(rep.logs)
    missing = sorted(set(rep.logs) - named)
    if named and missing:
        rep.not_counted.append(("known-some", "you gave --known for log%s %s but none for log%s %s: this does not "
                                "show that the copy is not behind on %s" % (
                                    "" if len(named) == 1 else "s", ", ".join(sorted(named)),
                                    "" if len(missing) == 1 else "s", ", ".join(missing),
                                    "it" if len(missing) == 1 else "them")))
        rep.notes.append("you gave --known for log%s %s but none for log%s %s: %s compared with no checkpoint you "
                         "hold, so this does not show that the copy is not behind on %s (VER-10)" % (
                             "" if len(named) == 1 else "s", ", ".join(sorted(named)),
                             "" if len(missing) == 1 else "s", ", ".join(missing),
                             "that log was" if len(missing) == 1 else "those logs were",
                             "it" if len(missing) == 1 else "them"))


def _asked_sizes(disc_id, known, refusals):
    """{log name: sizes} named by the --known checkpoints and by the checkpoints inside the refusal records, so the
    one pass over each log keeps their roots (read leniently: VER-6 and VER-7 judge them later)."""
    out = {}
    prefix = "trigpoint/%s/" % disc_id
    cps = [cp for _, _, cp in known]
    for r in refusals:
        cps += [r.held[2], r.offered[2]]
    for cp in cps:
        if cp.origin.startswith(prefix):
            out.setdefault(cp.origin[len(prefix):], set()).add(cp.size)
    return out


def _check_refusals(rep, disc_id, log_pub, trusted, refusals):
    """VER-6: refusal records (SPEC.md section 15.4), already parsed and in their form (one that is not is a usage
    error, VER-7). A record is judged only against the log key it names: one made under another log key than the
    disc's is listed, not counted. A refusal by a trusted witness, under the disc's log key, makes the result
    diverged only when a checkpoint in it cannot be reconciled with the disc's own rows, or its two checkpoints
    differ in root at one size; a checkpoint in it that carries no valid signature by the disc's log key was made
    under another key and is not judged. One whose checkpoints both lie on the log, or are not judged, is listed,
    whatever it refused and whatever its proof."""
    def listed(i, why):                  # kept by the default display too (VER-11)
        rep.not_counted.append(("refusal", "your --refusal record %d was listed, not counted: %s" % (i + 1, why)))

    for i, r in enumerate(refusals):
        where = "refusal record %d" % (i + 1)
        rec, wv = r.rec, r.witness
        if not any(t.name == wv.name and t.public == wv.public for t in trusted):
            listed(i, "it is by %s, a witness you did not name with --witness" % wv.name)
            rep.notes.append("%s is by %s, a witness you did not name with --witness: listed, not trusted"
                             % (where, wv.name))
            continue
        if not _sig_ok(wv.public, fmt.refusal_message(rec), rec["sig"]):
            listed(i, "it is not validly signed by %s" % wv.name)
            rep.notes.append("%s is not validly signed by %s; ignored" % (where, wv.name))
            continue
        parsed = [("held",) + r.held, ("offered",) + r.offered]
        name = _log_of(rep, disc_id, parsed[1][3])
        if name is None:
            listed(i, "it is for %r, not one of this disc's logs" % rec["origin"])
            rep.notes.append("%s by %s is for %r, not one of this disc's logs; ignored" % (where, wv.name,
                                                                                         rec["origin"]))
            continue
        info = rep.logs[name]
        lv = fmt.log_verifier(disc_id, name, log_pub)
        what = "witness %s refused a checkpoint of log %s at size %d (%s, status %d)" % (
            wv.name, name, parsed[1][3].size, rec["reason"], rec["status"])
        if r.log_key is not None and (r.log_key.public, r.log_key.name) != (lv.public, lv.name):
            listed(i, "it names another log key than this disc's for log %s" % name)
            rep.notes.append("%s, under the log key %s, which is not this disc's log key for that log: the record "
                             "is judged only against the key it names, so it says nothing about this disc's log "
                             "(its log key changed after the record was made, or it is another disc): listed, not "
                             "counted (VER-6)" % (what, r.log_key.vkey()))
            continue
        # Each checkpoint is judged only if it carries a valid signature by the disc's log key. One that does not was
        # made under another log key (a checkpoint the witness held from before the log key changed, say): it says
        # nothing about this disc's log, so it is not judged and never makes the result diverged (VER-6, and SPEC.md
        # 15.4: a record anyone can cause never makes an honest disc diverged).
        signed = [any(sg.name == lv.name and sg.kid == lv.note_key_id and lv.check(text, sg.sig) for sg in sigs)
                  for _, text, sigs, _ in parsed]
        conflicts, unjudged = [], []
        if all(signed) and parsed[0][3].size == parsed[1][3].size and parsed[0][3].root != parsed[1][3].root:
            conflicts.append("it holds two different roots at size %d" % parsed[0][3].size)
        for (field, text, sigs, cp), ok in zip(parsed, signed):
            label = {"held": "the checkpoint it held", "offered": "the checkpoint it refused"}[field]
            if not ok:
                unjudged.append("%s at size %d carries no valid signature by this disc's log key" % (label, cp.size))
                continue
            why = _reconcile(info, lv, text, sigs, cp)
            if why == "offloaded":
                unjudged.append("%s at size %d is below the log's cut at %d (its rows are in an archive)"
                                % (label, cp.size, info.start))
                continue
            if why == "cut":
                conflicts.append("%s is at size %d, but the disc's log has %s: the copy is behind this "
                                 "checkpoint" % (label, cp.size, fmt.plural(info.count, "row")))
            elif why == "rewritten":
                conflicts.append("%s at size %d does not match the disc's log: the disc's log has another root at "
                                 "that size" % (label, cp.size))
        if conflicts:
            rep.diverged.append("%s; %s [VER-6]" % (what, "; ".join(conflicts)))
            info.known = "diverged"
            continue
        if unjudged:
            listed(i, "a checkpoint in it was not judged here (made under another log key, or below the log's cut)")
            rep.notes.append("%s; %s, so that checkpoint was made under another log key (one the witness held from "
                             "before the log key changed, say) and is not judged: it says nothing about this disc's "
                             "log, and the record shows no second history here: listed, not counted (VER-6)"
                             % (what, "; ".join(unjudged)))
            continue
        # Both checkpoints lie on the rows this checker holds. Then the record says only that the request the witness
        # was sent did not hold (a bad proof, or an old size), which anyone holding a public checkpoint can cause:
        # it is listed, and does not move the result (VER-6). It is not counted as corroboration either.
        listed(i, "both checkpoints in it lie on this disc's own log, so it shows no second history")
        rep.notes.append("%s; both checkpoints in it lie on this disc's own log, so it shows no second history: "
                         "listed, not counted (a refusal over checkpoints the rows reconcile with says only that the "
                         "request the witness was sent did not check out)" % what)


def _log_status(info, pinned=False):
    """VER-4. pinned: the owner key was pinned with --owner. An empty log (0 rows) has no result of its own: EMPTY,
    left out of the disc's result (VER-3), so nothing at size 0 makes a log, or a disc, witnessed."""
    if info.count == 0:
        return EMPTY
    if not info.checkpoints:
        return "unanchored"
    top = max(info.checkpoints)
    for sizes in info.cosigned.values():
        # continuity: the same witness cosigned a strictly smaller checkpoint of size >= 1 at a strictly earlier time
        if top in sizes and any(1 <= s < top and sizes[s] < sizes[top] for s in sizes):
            return "witnessed"
    # a cosignature at size 0 binds nothing, as a --known checkpoint at size 0 does not
    if any(s >= 1 for sizes in info.cosigned.values() for s in sizes) or info.known == "consistent" or pinned:
        return "consistent-unwitnessed"
    return "unanchored"


def _cannot(rep, owner):
    c = rep.cannot
    c.append("that nothing else happened: the record shows only what reached it")
    c.append("that the rows are true, or their times: they are what their writer wrote")
    c.append("that the lock was kept while the agent ran: rows show what was decided, not what a daemon enforced between them (a daemon that wrote this disc can check its own rows, e.g. trigpoint-daemon check-lifts)")
    c.append("that the reflection slot was kept to: no reflection runner is part of v0.1")
    record = rep.logs.get("record") if rep.logs else None
    if record is not None and any(isinstance(row, dict) and row.get("type") == "seal" for _, row in record.rows):
        # only where there is a fingerprint to speak of: a sealed-run disc has no seal row (SEAL-1, section 18.2)
        c.append("what the harness and brain fingerprints refer to: they are digests the harness supplied")
    c.append("anything keyed or sealed outside the disc (for example a keyed MAC): this checker holds no such key")
    c.append("that this is the newest copy: a copy cut back to an earlier checkpoint and signed again by its log key "
             "(whoever holds it), or an older export, checks the same; --known with a witness's latest checkpoint for each log shows "
             "only that the copy is not behind that witness's latest checkpoint, and nothing shows that no later "
             "rows exist (VER-10)")
    if owner is None:
        c.append("whose key the root is: no --owner was given, so the key that approved the first roles statement "
                 "was taken on first sight from the disc, and a disc begun again under another root would look the "
                 "same")
    untrusted = sorted(set().union(*[i.untrusted for i in rep.logs.values()])) if rep.logs else []
    if untrusted:
        c.append("cosignatures by keys you did not name with --witness: " + ", ".join(untrusted))
    if rep.public:
        c.append("the papers and proposal texts: this is a public export, which holds only their digests")
    for k in rep.known_unjudged:
        c.append("your --known checkpoint of log %s at size %d: it lies below the log's cut at %d, so it is judged only "
                 "with archive %s (%s), which was not given (VER-3, VER-10)" % (k["log"], k["size"], k["cut"],
                                                                                k["period"], k["archive"]))
    missing = [a for a in rep.archives if not a.get("given")]
    if missing:
        c.append("the offloaded rows, unless their archive is given: %s named by this disc's offloaded rows %s not "
                 "given (--archive), so the rows %s only that they were there under a signed%s checkpoint "
                 "(section 16)" % (
                     fmt.plural(len(missing), "archive"), "was" if len(missing) == 1 else "were",
                     "it holds show" if len(missing) == 1 else "they hold show",
                     " and cosigned" if any(i.base is not None and i.cosigned for i in rep.logs.values()) else ""))
    judged = [i for i in rep.logs.values() if i.status != EMPTY]
    if not rep.failures and not rep.diverged and rep.logs and not judged and not rep.pinned:
        c.append("history: every log of this disc is empty, and nothing outside it vouches for it; an empty log has "
                 "no result of its own, so nothing at size 0, a cosignature included, makes the disc witnessed")
    elif not rep.failures and not rep.diverged and rep.logs and not judged:
        c.append("history before a trusted witness or you looked: no trusted witness cosigned any log with "
                 "continuity (every log is empty), so what you pinned binds the disc only from when you got it")
    # VER-5: whenever a log with rows is not witnessed, whatever the result word, "History before anyone outside
    # looked", naming the logs it speaks of
    loose = sorted(i.name for i in judged if i.status == "unanchored")
    if loose:
        one = len(loose) == 1
        c.append("history before anyone outside looked: nothing outside the disc vouches for %s %s (unanchored), "
                 "so %s only that %s consistent with %s; a holder of the log key and an owner key could have "
                 "written %s" % ("log" if one else "logs", ", ".join(loose), "it shows" if one else "they show",
                                 "it is" if one else "they are", "itself" if one else "themselves",
                                 "it" if one else "all of them"))
    weak = sorted(i.name for i in judged if i.status == "consistent-unwitnessed")
    if weak:
        # the logs it speaks of, by name (stranger n2 L2): the consistent-unwitnessed ones
        if len(weak) == 1:
            which, why, them = "log " + weak[0], "it is consistent-unwitnessed", "it"
        else:
            which, why, them = "logs " + ", ".join(weak), "they are consistent-unwitnessed", "them"
        c.append("history before a trusted witness or you looked: no trusted witness cosigned %s with continuity "
                 "(%s), so what you pinned binds %s only from when you got it" % (which, why, them))
        if rep.pinned and any(i.status == "consistent-unwitnessed" and i.known != "consistent"
                              and not any(s >= 1 for sz in i.cosigned.values() for s in sz)
                              for i in judged):
            c.append("history, for a log only the --owner pin binds: the pin binds which key signed it (the log key "
                     "the roles name), not its history: whoever holds the log key can cut the logs back and sign "
                     "again, and whoever holds an owner key (and so can name any log key) could have rewritten it")
    # VER-5: where a log is witnessed, what witnessed rests on (section 16, "History above the smaller checkpoint",
    # "That a witness kept its word", "That a witness is someone else")
    seen = sorted(i.name for i in judged if i.status == "witnessed")
    if seen:
        which = ("log " if len(seen) == 1 else "logs ") + ", ".join(seen)
        c.append("history above the smaller checkpoint, for %s (witnessed): only the rows up to the smaller checkpoint "
                 "the same witness cosigned are shown unchanged between its two cosignatures; the rows above it, up "
                 "to the largest, stand as a first sighting at the later time, and both times are the witness's own "
                 "timestamps, by its clock" % which)
        c.append("that a witness kept its word: a cosignature shows only that the witness signed; that it checked each "
                 "checkpoint extends the last one it cosigned, and never lost or rolled back its state, is its own "
                 "conduct, assumed (a stock C2SP witness promises less than SPEC.md section 15 asks%s)" % (
                     "; a run signer given as --witness promises none of it"
                     if rep.profile == fmt.PROFILE_SEALED_RUN else ""))
        c.append("that a witness is someone else: nothing in the disc shows who runs a witness, and a witness the "
                 "disc's owner runs can be made to cosign anything")
