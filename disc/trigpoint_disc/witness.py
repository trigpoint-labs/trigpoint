# SPDX-License-Identifier: Apache-2.0
"""The witness client: a C2SP tlog-witness cosigner with extra rules (SPEC.md section 15), for a disc's logs.

A witness holds checkpoints, never rows. It cosigns a checkpoint only after checking that the checkpoint extends the
last one it cosigned for that origin, and it keeps a signed refusal record when a log key has signed something that
does not. Its state is a directory:

    STATE/logs/<origin>.json        one small file per origin (the origin %-escaped): the log key it trusts for that
                                    origin (one: SPEC.md WTN-1), the last checkpoint it cosigned (with the log key's signature) and the
                                    cosignature it gave it, each as the base64 of its bytes, and the last timestamp
                                    it gave
    STATE/refusals/<origin>/*.json  the refusal records it signed (SPEC.md section 15.4)
    STATE/trigpoint-witness-state   the marker init writes: a folder without it is not a witness's state, and no
                                    command but init writes in it

    trigpoint-witness keygen NAME OUT                     write a new witness key (private) and print its verifier key
    trigpoint-witness init STATE                          make a new, empty state folder for a new witness
    (STATE must exist for every other command: none of them makes it, so a mistyped path is an error rather than a
    new, empty witness.)
    trigpoint-witness trust STATE ORIGIN LOG-VKEY         witness an origin, trusting this log key for it
    trigpoint-witness trust STATE --disc DISC             witness every log of a disc, with the log key its manifest
                                                          names (trust on first use: it first checks that the
                                                          manifest is signed by the log key that same manifest
                                                          names, and that the disc's roles statements, each
                                                          approved as the format asks, name that key; this is not
                                                          trigpoint-verify's check of the disc)
                                                          (an origin held with another log key needs --replace,
                                                          which drops the checkpoint held: the next cosignature
                                                          for that origin is a first sighting; run it again when
                                                          the disc gains a log: it adds that log, and keeps what
                                                          it holds for the others)
    trigpoint-witness request DISC --log L [--old N] [--size M]
                                                          write the add-checkpoint request for a log's checkpoint at M
                                                          (default its largest) with the proof from size N (default 0)
    trigpoint-witness cosign STATE --key KEY [REQUEST]    check a request (a file, or - for stdin) and print the
                                                          cosignature line, or refuse; KEY is a witness key (type
                                                          0x04, as keygen writes it), never a log, owner or
                                                          approver key (SPEC.md WTN-6)
    trigpoint-witness attach PLACE --log L [--size M] --witness VKEY LINES
                                                          add cosignature lines to a place's checkpoint at M
                                                          (default the log's largest, the one request sends by
                                                          default), each checked first against that checkpoint
                                                          with the witness's verifier key (a line that does not
                                                          check is refused, and nothing is written); the manifest
                                                          is then signed again with the log key (trigpoint-disc
                                                          sign)
    trigpoint-witness latest STATE ORIGIN                 print the checkpoint it last cosigned for ORIGIN (the log
                                                          key's signed note), ready for trigpoint-verify --known
    trigpoint-witness show STATE                          list the origins held, their sizes, log keys and refusal
                                                          records

`cosign` exits 0 with the cosignature line on stdout, 1 with "refused <status>: <why>" on stderr (the status is the
HTTP status c2sp.org/tlog-witness gives for that case) or with one line naming WTN-6 for a key that is not a witness
key, or 2 if it could not run. `trust` exits 1, trusting nothing, when a disc is not a whole container (EXP-1), or
its manifest or roles statements do not hold, or an origin is already held with another log key (WTN-1), naming the
rule; `latest` exits 1 when the witness
holds no checkpoint for the origin; every command exits 2 when it cannot run (a state folder init did not make, a
file it cannot read, a place that is not one, an output path inside a place, an argument it cannot use). `attach`
exits 1, and writes nothing, when a line is not a valid cosignature by the --witness key on the checkpoint of size M,
naming the size of the checkpoint it is a cosignature on, if it is one on another of the log's checkpoints, and when
the place was imported from a public export (it holds no papers, so it cannot be signed again). Text taken from a
request, a disc or the state is printed escaped, as trigpoint-verify escapes its report; request, cosign and latest
write their signed bytes as they are to a file or a pipe, and escaped to a terminal. Standard library only; it opens no
network connection.
"""
import argparse
import hashlib
import os
import re
import sys
import time

from . import ed25519, fmt, jcs, merkle, note, safeio
from .verify import once_each

try:
    import fcntl
except ImportError:                     # not POSIX: one process at a time is the caller's job
    fcntl = None

__all__ = ["Witness", "Refused", "parse_request", "make_request", "read_refusal", "escape_origin"]

SIZE = re.compile(r"0|[1-9][0-9]{0,19}")
# The largest size, old or new, a witness reads (SPEC.md WTN-3): 2**53 - 1, the largest integer its state file and
# its refusal records can hold in JCS (JCS-3). A request naming a larger one is refused (400) before anything is
# written, so the witness never writes a record or a state file that it, or a checker, cannot read back.
MAX_SIZE = jcs.MAX_SAFE_INT
# The marker init writes in a new state folder. A folder without it is not a witness's state: every other command
# refuses it, and none writes in it.
MARKER = "trigpoint-witness-state"
MARKER_TEXT = b"trigpoint-witness-state/0\n"
# the failures that mean the manifest, its keys, the log key's signature on it or the roles statements that name
# that key do not hold, or that the disc's rows or files are not ones those statements can be read from (trust
# --disc; a place that has grown since it was signed fails PWIT-1, and is not refused for that: its logs are read from
# its members). ROW-1: a row that is not a row (the lock log's row 0 among them, which ROLE-3 makes the first roles
# statement); MEM-6: a place holding a link, a FIFO, a socket, a device or a hard link, which is never read through
MANIFEST_RULES = ("MAN-1", "MAN-2", "JCS-2", "KEY-1", "MSIG-1", "MSIG-2", "NOTE-1", "MEM-6", "MEM-7", "ROW-1",
                  "ROLE-1", "ROLE-2", "ROLE-3", "ROLE-4", "ROLE-5", "ROLE-7", "ROLE-8", None)
MAX_REFUSALS = 1000          # refusal records kept per origin and reason (WTN-7), counted apart: `fork` records
                             # (which only the log key can cause: two roots signed at the size held) and
                             # `inconsistent` records (which anyone holding a later checkpoint the log key signed can
                             # cause, with a bad proof). One record per (log key, reason, size refused, root refused),
                             # whatever the size held when it was made: a stranger's bad proofs for one public
                             # checkpoint spend one record, however often the size held moves, never the one a
                             # different root at that size needs, and it is dropped when the witness cosigns that
                             # checkpoint; a replayed older checkpoint spends none
# The longest origin, %-escaped, a witness keeps state for (SPEC.md WTN-1): its file names (origin.json.tmp-..., the
# refusals folder) stay within the 255 bytes a file name may have. A longer origin is one it does not witness (404),
# found before it touches the file system.
MAX_ORIGIN = 200
_SAFE = set(b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_")


class Refused(Exception):
    """A refusal: status is the c2sp.org/tlog-witness HTTP status; size is the size held (409); record is the path of
    the refusal record written, if any."""

    def __init__(self, status, message, size=None, record=None, reason=None, why=None):
        super().__init__(message)
        self.status, self.message, self.size, self.record, self.reason = status, message, size, record, reason
        self.why = why                # a longer explanation, for the command line

    def __str__(self):
        return "refused %d: %s" % (self.status, self.message)


def escape_origin(origin):
    """A file name for an origin: every byte outside [A-Za-z0-9_-] written as %XX."""
    return "".join(chr(b) if b in _SAFE else "%%%02X" % b for b in origin.encode("utf-8"))


def origin_ok(origin):
    """Whether a witness can hold state for this origin: one non-empty line of text whose %-escaped name is at most
    MAX_ORIGIN bytes (SPEC.md WTN-1), that its state file can hold as JSON the format reads back (no U+FEFF,
    JCS-2), and that its commands print as it is (section 15.1): no C0 or C1 control, U+2028, U+2029, bidirectional
    control or backslash, the rule witness key names are held to (keygen): the tools escape the others when they
    print, and an escape such as \\x1b is the same text as a backslash and three characters typed out, so with
    neither allowed two origins never print alike and a printed origin can be given back to latest as it is
    printed."""
    if not isinstance(origin, str) or not origin or "\n" in origin or "\ufeff" in origin:
        return False
    if _one_line(origin) != origin or "\\" in origin:
        return False
    try:
        return len(escape_origin(origin)) <= MAX_ORIGIN
    except UnicodeEncodeError:
        return False


def parse_request(body):
    """The body of a c2sp.org/tlog-witness add-checkpoint request: "old <size>", 0 to 63 proof lines (base64 of 32
    bytes), an empty line, then the signed checkpoint. Returns (old, [proof hashes], note bytes).
    Raises Refused(400)."""
    if not isinstance(body, (bytes, bytearray)) or not body.startswith(b"old "):
        raise Refused(400, "a request starts with a line 'old <size>'")
    body = bytes(body)
    nl = body.find(b"\n")
    if nl < 0:
        raise Refused(400, "a request starts with a line 'old <size>'")
    s = body[4:nl].decode("ascii", "replace")
    if not SIZE.fullmatch(s) or int(s) >= 2 ** 64:
        raise Refused(400, "the old size is not a decimal number without leading zeros")
    if int(s) > MAX_SIZE:
        raise Refused(400, "the old size %s is larger than 2^53 - 1, the largest size this witness reads (SPEC.md "
                      "WTN-3)" % s)
    rest, proof = body[nl + 1:], []
    while True:
        i = rest.find(b"\n")
        if i < 0:
            raise Refused(400, "a request has no empty line before its checkpoint")
        line, rest = rest[:i], rest[i + 1:]
        if not line:
            break
        if len(proof) == fmt.MAX_PROOF_LINES:
            raise Refused(400, "a request holds more than %d proof lines" % fmt.MAX_PROOF_LINES)
        try:
            h = note.b64decode(line, canonical=True)
        except note.NoteError:
            h = b""
        if len(h) != 32:
            raise Refused(400, "a proof line is not the base64 of a 32-byte hash")
        proof.append(h)
    return int(s), proof, rest


def make_request(old, proof, checkpoint_note):
    """The add-checkpoint request body (the inverse of parse_request)."""
    return (b"old %d\n" % old + b"".join(note.b64encode(h).encode("ascii") + b"\n" for h in proof) + b"\n"
            + checkpoint_note)


STATE_WORD = "witness state folder"


def state_root(state):
    """The witness's state folder, reached only through safeio.Root: every file in it is opened one name at a time
    from the folder's own descriptor, never through a link, and a FIFO, socket or device in it is refused at once."""
    return safeio.Root(state, STATE_WORD)


def make_state(state):
    """Make a witness's state folder (or finish one): logs/, refusals/ and the marker (init)."""
    os.makedirs(state, exist_ok=True)
    root = state_root(state)
    root.mkdirs("logs")
    root.mkdirs("refusals")
    if root.kind(MARKER) is None:
        root.write(MARKER, MARKER_TEXT)


def is_state(state):
    """Whether state is a witness's state folder: a folder holding the marker init writes (a regular file: a link
    or anything else there is refused, Unsafe)."""
    return os.path.isdir(state) and not os.path.islink(state) and state_root(state).kind(MARKER) == "file"


class Witness:
    """A witness over a state directory, signing with `signer` (a note.Signer). clock gives seconds since the epoch.
    create: make the state folder if it is not one yet (as init does); without it, a folder that is not a witness's
    state is refused (ValueError) and nothing is written in it."""

    def __init__(self, state, signer, clock=time.time, create=True):
        self.state, self.signer, self.clock = state, signer, clock
        self.root = state_root(state)
        if "\ufeff" in signer.name:      # its verifier key goes into every refusal record, which JSON must hold
            raise ValueError("a witness key name that holds U+FEFF cannot be written in a refusal record (JCS-2)")
        self.verifier = note.Verifier(signer.name, signer.public, note.ALG_COSIGNATURE_V1)
        if create:
            make_state(state)
        elif not is_state(state):
            raise ValueError(_NOT_STATE % (state, state))

    def vkey(self):
        """The witness's verifier key, for a checker's --witness (cosignature/v1 type)."""
        return self.verifier.vkey()

    # ------------------------------------------------------------ state

    def _rel(self, origin):
        return "logs/" + escape_origin(origin) + ".json"

    def _path(self, origin):
        return os.path.join(self.state, "logs", escape_origin(origin) + ".json")

    def load(self, origin):
        """The state held for an origin, or None if the witness does not witness it."""
        if not origin_ok(origin):
            return None
        data = self.root.read(self._rel(origin))
        if data is None:
            return None
        st = jcs.loads(data, ints_only=True)
        if not isinstance(st, dict) or st.get("origin") != origin:
            raise ValueError("state file %s is not this witness's state for %r" % (self._path(origin), origin))
        # its own state, read as strictly as a disc: a size or a time is an integer, never JSON true or false
        if (not isinstance(st.get("keys"), list) or not all(isinstance(st.get(k), int) and not isinstance(st.get(k), bool)
                                                          for k in ("size", "time"))):
            raise ValueError("state file %s does not hold keys, size and time of the right types" % self._path(origin))
        st.setdefault("cosignature", None)
        try:                     # the checkpoint and its cosignature are the base64 of their bytes (SPEC.md 15.1)
            for k in ("checkpoint", "cosignature"):
                if st.get(k) is not None:
                    fmt.read_note_field(st[k])
        except ValueError as e:
            raise ValueError("state file %s does not hold its %s as the base64 of a note's bytes: %s"
                             % (self._path(origin), k, e)) from None
        # the checkpoint held goes, as it is, into every refusal record this witness signs (held, WTN-8), and its
        # root into every check: so it is read back as what it must be, a checkpoint of this origin carrying a valid
        # signature by the log key held, or the state is refused and nothing is signed with it (ROLE-7's rule for a
        # signer, here for the witness: it signs only what it has checked)
        held = self.held_note(st)
        if held is not None:
            try:
                text, sigs = note.parse_note(held)
                cp = note.parse_checkpoint(text)
                keys = [note.Verifier.from_vkey(k) for k in st["keys"]]
            except (note.NoteError, TypeError) as e:
                raise ValueError("state file %s does not hold a signed checkpoint: %s" % (self._path(origin), e)) \
                    from None
            if cp.origin != origin or cp.size != st["size"] or not any(
                    s.name == k.name and s.kid == k.note_key_id and k.check(text, s.sig) for s in sigs for k in keys):
                raise ValueError("state file %s holds a checkpoint that is not one of %r at size %d signed by the log "
                                 "key it trusts: the state was changed outside this witness, so nothing is signed "
                                 "with it" % (self._path(origin), origin, st["size"]))
        return st

    @staticmethod
    def held_note(st):
        """The bytes of the checkpoint held (a signed note), or None."""
        return fmt.read_note_field(st["checkpoint"]) if st.get("checkpoint") is not None else None

    def _save(self, st):
        data = jcs.dumps(st, ints_only=True) + b"\n"         # raises, before anything is written, for a size
        _reads_back(data, st, "state file")                 # beyond what jcs.loads(..., ints_only) reads back
        self.root.write(self._rel(st["origin"]), data, sync=True)

    class _Lock:
        def __init__(self, root, rel):
            self.root, self.rel = root, rel

        def __enter__(self):
            self.fd = self.root.open_lock(self.rel)
            if fcntl is not None:
                fcntl.flock(self.fd, fcntl.LOCK_EX)
            return self

        def __exit__(self, *exc):
            if fcntl is not None:
                fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)

    def _lock(self, origin):
        return self._Lock(self.root, self._rel(origin)[:-5] + ".lock")

    def origins(self):
        out = []
        for name in self.root.listdir("logs") or ():
            if name.endswith(".json"):
                out.append(jcs.loads(self.root.read("logs/" + name), ints_only=True)["origin"])
        return out

    def check_trust(self, origin, log_vkey, replace=False, st=None):
        """Raise ValueError if trust(origin, log_vkey, replace) would refuse; write nothing. Returns the verifier."""
        # the log key first: an argument that is no verifier key of type 0x01 is one the command cannot use (exit 2);
        # then the rules (an origin it cannot hold, a second log key: WTN-1), which are refusals (exit 1)
        v = note.Verifier.from_vkey(log_vkey.strip())
        if v.alg != note.ALG_ED25519:
            raise ValueError("a log key signs notes: its verifier key has type 0x01")
        if not origin_ok(origin):
            raise TrustRefused("the origin %s is not one this witness can hold: an origin is one non-empty line "
                               "without U+FEFF, at most %d bytes once %%-escaped, holding no character the tools print "
                               "escaped (a control character, C1 control, bidirectional control or backslash) "
                               "(SPEC.md WTN-1, WTN-3, section 15.1): nothing is trusted"
                               % (_one_line(origin)[:300], MAX_ORIGIN))
        if "\ufeff" in v.vkey():
            raise ValueError("a log key whose name holds U+FEFF cannot be held in a state file (JCS-2)")
        st = st if st is not None else self.load(origin)
        if st and st["keys"] and v.vkey() not in st["keys"] and not replace:
            raise TrustRefused("this witness already trusts another log key for %s (%s), and does not add a "
                               "second one (SPEC.md WTN-1): a new log key is what a re-keyed or substituted disc "
                               "shows. If the owner did change the log key, pass --replace" % (
                                   origin, ", ".join(st["keys"])))
        return v

    def trust(self, origin, log_vkey, replace=False):
        """Witness `origin`, trusting the log key `log_vkey` (a verifier key) for it. An origin already held with
        another key is refused: a witness never adds a second log key silently. With replace, the new key takes the
        place of the key held, and the checkpoint held is dropped (WTN-1): it carries the old key's signature, so no
        refusal record could be written against it under the new key (WTN-8). The witness then holds no checkpoint
        for the origin (size 0), its next cosignature is a first sighting, and the last timestamp is kept, so every
        later one is still later (WTN-10)."""
        self.root.scan()                         # a link, FIFO, socket or device anywhere in the state: refused
        self.check_trust(origin, log_vkey, replace)
        v = note.Verifier.from_vkey(log_vkey.strip())
        self.root.mkdirs("logs")                 # made only now, once every check has held (WTN-1)
        self.root.mkdirs("refusals")
        with self._lock(origin):
            st = self.load(origin) or {"origin": origin, "keys": [], "checkpoint": None, "cosignature": None,
                                       "size": 0, "time": 0}
            self.check_trust(origin, log_vkey, replace, st)
            if st["keys"] and v.vkey() not in st["keys"]:
                self._new_era(origin, v.vkey(), st["time"])
                st.update(keys=[v.vkey()], checkpoint=None, cosignature=None, size=0)
            elif not st["keys"]:
                st["keys"] = [v.vkey()]
            self._save(st)
        return st

    # ------------------------------------------------------------ cosigning

    def add_checkpoint(self, body):
        """Check a c2sp.org/tlog-witness add-checkpoint request and return the cosignature line (bytes).
        Raises Refused."""
        old, proof, signed = parse_request(body)
        return self.cosign(signed, old, proof)

    def cosign(self, signed, old, proof=()):
        """Cosign the signed checkpoint `signed`, given the old size the caller believes the witness holds and the
        consistency proof from it. Returns the cosignature/v1 line (bytes). Raises Refused. SPEC.md section 15.3.
        The state folder is walked first: a link, a FIFO, a socket, a device or a hard link anywhere in it is refused
        (safeio.Unsafe) before anything is read or written."""
        self.root.scan()
        proof = list(proof)
        try:
            text, sigs = note.parse_note(signed)
            cp = note.parse_checkpoint(text)
        except note.NoteError as e:
            raise Refused(400, "not a signed checkpoint: %s" % e) from None
        # the request's form (WTN-3), before anything else: no size this witness could not write back in JCS
        if not isinstance(old, int) or isinstance(old, bool) or not 0 <= old <= MAX_SIZE:
            raise Refused(400, "the old size %r is not a size from 0 to 2^53 - 1, the sizes this witness reads "
                          "(SPEC.md WTN-3)" % (old,))
        if cp.size > MAX_SIZE:
            raise Refused(400, "the checkpoint's size %d is larger than 2^53 - 1, the largest size this witness reads "
                          "(SPEC.md WTN-3)" % cp.size)
        # two signature lines under one key name and key ID (a line copied twice, say): not a request in form, as
        # WIT-5 refuses such a member, so nobody can make one checkpoint read as two notes (SPEC.md WTN-3)
        seen = set()
        for sg in sigs:
            if (sg.name, sg.kid) in seen:
                raise Refused(400, "the checkpoint holds two signature lines by one key (%s): a request names each "
                              "signer once (SPEC.md WTN-3)" % sg.name[:200])
            seen.add((sg.name, sg.kid))
        # 1, before anything touches the file system: an origin it cannot hold, or holds no state for, is unknown,
        # and asking about one leaves nothing behind
        if not origin_ok(cp.origin):
            raise Refused(404, "unknown origin %r: this witness does not witness it, and cannot (SPEC.md WTN-1)"
                          % cp.origin[:300])
        if self.root.kind(self._rel(cp.origin)) != "file":
            raise Refused(404, UNKNOWN_ORIGIN % cp.origin)
        with self._lock(cp.origin):
            st = self.load(cp.origin)
            if st is None:                                                        # 1
                raise Refused(404, UNKNOWN_ORIGIN % cp.origin)
            keys = [note.Verifier.from_vkey(k) for k in st["keys"]]
            good = []
            for s in sigs:                                                        # 2
                for k in keys:
                    if s.name == k.name and s.kid == k.note_key_id:
                        if not k.check(text, s.sig):
                            raise Refused(403, "the signature by trusted log key %s is not valid" % k.name)
                        good.append(s)
            if not good:
                raise Refused(403, "no signature by a log key this witness trusts for %r" % cp.origin)
            # the checkpoint as this witness keeps it: its text and one line per log key it trusts, the lines of
            # other keys left out, so what it holds has one form whatever lines a request carried (WTN-2, WTN-10)
            offered = text + b"\n" + b"".join(s.raw for s in good)
            held_size = st["size"]
            held = self.held_note(st)
            held_root = note.parse_checkpoint(note.parse_note(held)[0]).root if held is not None else None
            # Trigpoint's own, first (WTN-4, WTN-10): a request for the checkpoint this witness holds (the same
            # origin, size and root, with a valid signature by a log key it trusts, which is what steps 1 and 2
            # have just checked) gets the cosignature it made for that checkpoint, unchanged, whatever old size or
            # proof the request names, and no new timestamp. So asking again, with the README's default --old 0 or
            # any other, moves no clock and gets no 409.
            if held is not None and cp.size == held_size and cp.root == held_root:
                again = self._same_again(st, held)
                if again is not None:
                    return again
            # Evidence depends only on what the log key signed, never on the old size the caller sent, and only a
            # checkpoint off the history held is evidence (WTN-7): two roots at one size (fork) here, or a failed
            # consistency proof (inconsistent) below. A smaller checkpoint (a rollback) may lie on that history, as
            # every older checkpoint an export carries does; this witness cannot tell, so it is refused with no
            # record, and a stranger replaying old checkpoints spends neither the records nor the clock.
            rollback = held is not None and cp.size < held_size
            evidence = None
            if held is not None and cp.size == held_size and cp.root != held_root:
                evidence = "fork"
            # an `inconsistent` record needs a checkpoint held of size 1 or more (WTN-7): from size 0 the only proof
            # is the empty one (WTN-4 step 5), every log extends the empty tree, and a record of a failed proof from
            # it could never count (VER-6), so such a request is refused with no record and no new timestamp
            inconsistent = "inconsistent" if held is not None and held_size >= 1 else None

            def refuse(status, msg, reason=evidence, size=None, why=None):
                rec = self._refusal(st, reason, status, held, offered, old, proof, cp) if reason else None
                if reason and rec is None:
                    msg += " (no refusal record kept: %s)" % getattr(self, "unkept", "a bound of WTN-7")
                raise Refused(status, msg, size=size, record=rec, reason=reason, why=why)

            if old > cp.size:                                                     # 3
                refuse(400, "the old size %d is larger than the checkpoint's size %d%s" % (
                    old, cp.size, " (this witness holds size %d: a rollback)" % held_size if rollback else
                    " (this witness holds size %d with another root: a fork)" % held_size if evidence else ""))
            if old != held_size and rollback:                                    # 4, where no proof can help
                refuse(409, "this witness last cosigned size %d, and this checkpoint is of size %d, smaller: no proof "
                       "goes from a larger tree to a smaller one, so it is refused (an older checkpoint may lie on the "
                       "history held, so it is no evidence against the log, and no record is kept)"
                       % (held_size, cp.size), size=held_size,
                       why="a witness never cosigns a checkpoint smaller than the one it holds, whatever old size or "
                           "proof the request names: there is no consistency proof from a larger tree to a smaller "
                           "one. 409 is the HTTP status c2sp.org/tlog-witness gives for an old size that is not the "
                           "one it holds (this request named %d)." % old)
            if old != held_size and evidence == "fork":                          # 4, where no proof can help
                refuse(409, "this witness last cosigned size %d with another root: the log key signed two histories "
                       "at that size (a fork), which no proof can make good" % held_size, size=held_size,
                       why="409 is the HTTP status c2sp.org/tlog-witness gives for an old size that is not the one it "
                           "holds (this request named %d); asked with that size, it would refuse 422." % old)
            if old != held_size:                                                  # 4
                refuse(409, "this witness last cosigned size %d; ask with --old %d" % (held_size, held_size),
                       size=held_size,
                       why="the request named old size %d. The old size is the size the caller believes this witness "
                           "holds for the log: the consistency proof runs from it, so it must be the size of the "
                           "checkpoint the witness last cosigned (0 before its first). 409 is the HTTP status "
                           "c2sp.org/tlog-witness gives for that." % old)
            if cp.size == old:                                                    # 5
                if cp.size == 0 and cp.root != merkle.EMPTY_ROOT:
                    refuse(422, "a checkpoint of size 0 must have the empty tree's root")
                if held is not None and cp.root != held_root:
                    refuse(422, "the log key signed another root at size %d than the one this witness holds: a fork"
                           % cp.size)
                if proof:
                    refuse(422, "between equal sizes the consistency proof is empty")
            elif old == 0:
                if proof:
                    refuse(422, "from size 0 the consistency proof is empty")
            elif not merkle.verify_consistency(old, cp.size, held_root, cp.root, proof):
                refuse(422, "the consistency proof from size %d to %d does not check out: the log's history is not the "
                       "one this witness holds" % (old, cp.size), reason=inconsistent)
            ts = self._next_time(st)
            line = note.cosign(text, self.signer, ts)
            st.update(checkpoint=fmt.note_field(offered), cosignature=fmt.note_field(line), size=cp.size, time=ts)
            self._save(st)                                     # persisted before the cosignature leaves (WTN-2)
            self._drop_bad_proofs(st, cp)
            return line

    def _new_era(self, origin, log_key, ts):
        """Before a replacement takes the log key log_key (again) for an origin: records an earlier trust of that key
        left are renamed, kept whole, so that none is taken for a record of the history the witness starts now (one
        is never dropped by _drop_bad_proofs, whose cosignature shows nothing about a history held before)."""
        d = "refusals/" + escape_origin(origin)
        kh = self._key_hash(log_key)
        for name in self.root.listdir(d) or ():
            if name.startswith(kh + "-") and name.endswith(".json"):
                self.root.rename(d + "/" + name, d + "/%s.%d%s" % (kh, ts, name[len(kh):]))

    def _drop_bad_proofs(self, st, cp):
        """WTN-7: an `inconsistent` record whose refused checkpoint (size and root, under the log key trusted) is the
        one this witness has just cosigned was only a bad proof: that checkpoint does extend what it held. The record
        is dropped, so that a stranger's bad proofs for checkpoints the log key published leave nothing kept once the
        witness has cosigned them. Every record this matches was made since the witness last took this log key, while
        it held a checkpoint of the one history it has cosigned along since (an earlier trust's are renamed by
        _new_era), so both of its checkpoints lie on that history. A `fork` record is never dropped."""
        d = "refusals/" + escape_origin(st["origin"])
        kh = self._key_hash(st["keys"][0])
        tail = "-%d-%s.json" % (cp.size, cp.root.hex())
        for name in self.root.listdir(d) or ():
            parts = name[:-5].split("-") if name.endswith(".json") else []
            if len(parts) == 4 and parts[0] == kh and parts[1] != parts[2] and name.endswith(tail):
                try:
                    self.root.remove(d + "/" + name)
                except FileNotFoundError:
                    pass

    def _same_again(self, st, held):
        """The cosignature line this witness gave the checkpoint it holds, if the line is this witness's own and
        holds on that checkpoint's text; else None. The caller has found that the request's checkpoint has the held
        one's origin, size and root (WTN-10): its signature lines need not be the same bytes."""
        if held is None or st.get("cosignature") is None:
            return None
        line = fmt.read_note_field(st["cosignature"])
        text = note.parse_note(held)[0]
        try:
            _, sigs = note.parse_note(text + b"\n" + line)
        except note.NoteError:
            return None
        if len(sigs) != 1 or note.check_cosignature(text, sigs[0], self.verifier) is None:
            return None
        return line

    def _next_time(self, st):
        """WTN-5: a timestamp later than every one given before for the origin: the clock, or one second after the
        last if the clock is not past it (so two cosignatures never share a time, and a checker can order them)."""
        return max(int(self.clock()), st["time"] + 1)

    @staticmethod
    def _key_hash(log_key):
        return hashlib.sha256(log_key.encode("utf-8")).hexdigest()[:16]

    def _refusal(self, st, reason, status, held, offered, old, proof, cp):
        """Write a refusal record (WTN-7, WTN-8), at most one per (origin, log key, reason, size refused, root
        refused) in each trust of the log key, whatever the size held: a request for the same checkpoint again, with
        another proof or old size, or after the size held has moved, gets the record already kept (which names the
        checkpoint held when it was made), and no new timestamp. So a sender with no key, who can cause only
        `inconsistent` records and only with checkpoints the log key signed, spends at most one record, and one
        second of clock lead, per checkpoint it sends that the witness has not cosigned, never the record a
        checkpoint with another root at that size needs, and never a `fork` record. Records are counted by reason: at
        most MAX_REFUSALS of each per origin. Past that bound, none is written (returns None, with the reason in
        self.unkept). An `inconsistent` record whose refused checkpoint this witness later cosigns is dropped then
        (_drop_bad_proofs). The record names the log key it was made under (log_key), the one key this witness
        trusts for the origin, whose signature held and offered both carry. A record's file name is
        <log key hash>-<size held>-<size refused>-<root refused>.json: a fork is at the size held, so the two sizes
        are equal for a fork and differ for an inconsistent record."""
        d = "refusals/" + escape_origin(st["origin"])
        log_key = st["keys"][0]
        kh = self._key_hash(log_key)
        rel = d + "/%s-%d-%d-%s.json" % (kh, st["size"], cp.size, cp.root.hex())
        path = os.path.join(self.state, *rel.split("/"))
        if self.root.exists(rel):
            return path
        tail = "-%d-%s.json" % (cp.size, cp.root.hex())
        kept = {"fork": 0, "inconsistent": 0}
        for name in self.root.listdir(d) or ():
            parts = name[:-5].split("-") if name.endswith(".json") else []
            if len(parts) != 4:
                continue
            kind = "fork" if parts[1] == parts[2] else "inconsistent"      # a fork is at the size held
            if kind == reason and parts[0] == kh and name.endswith(tail):
                # this checkpoint was refused before, for this reason, under this trust of the log key, at another
                # size held: the record kept stands for it, and nothing more is spent (WTN-7)
                return os.path.join(self.state, "refusals", escape_origin(st["origin"]), name)
            kept[kind] += 1
        if kept[reason] >= MAX_REFUSALS:
            self.unkept = "this witness already keeps %d %s records for this origin" % (MAX_REFUSALS, reason)
            return None
        ts = self._next_time(st)
        rec = {"format": fmt.REFUSAL_FORMAT, "witness": self.vkey(), "origin": st["origin"], "time": ts,
               "status": status, "reason": reason, "held": fmt.note_field(held), "offered": fmt.note_field(offered),
               "old": old, "proof": [note.b64encode(h) for h in proof], "log_key": log_key}
        # a record it could not write, or could not read back, raises before the clock moves (WTN-3)
        _reads_back(jcs.dumps(rec, ints_only=True), rec, "refusal record")
        st["time"] = ts
        self._save(st)                                         # the checkpoint held is unchanged; only the clock
        rec["sig"] = note.b64encode(self.signer.sign(fmt.refusal_message(rec)))
        data = jcs.dumps(rec, ints_only=True) + b"\n"      # every field is one a checker reads back (JCS-3)
        self.root.write(rel, data, new=True)
        return path

    def refusals(self, origin=None):
        out = []
        for sub in self.root.listdir("refusals") or ():
            if origin is not None and sub != escape_origin(origin):
                continue
            for name in self.root.listdir("refusals/" + sub) or ():
                out.append(os.path.join(self.state, "refusals", sub, name))
        return out


def _reads_back(data, value, what):
    """WTN-3: a witness never writes a state file or a record that it, or a checker, cannot read back. Raises
    ValueError, before anything is written, if `data` does not parse back to `value` as the checker reads it."""
    try:
        back = jcs.loads(data.rstrip(b"\n"), ints_only=True)
    except jcs.JCSError as e:
        raise ValueError("this witness would write a %s it cannot read back (%s); nothing was written" % (what, e))
    if back != value:
        raise ValueError("this witness would write a %s that does not read back as written; nothing was written"
                         % what)


def read_refusal(data):
    """Parse a refusal record and check its own signature. Returns the record (a dict). Raises ValueError. The
    checker (check.py) does the full SPEC.md section 15.4 checks; this is for the witness's own tools."""
    rec = jcs.loads(data.strip(), ints_only=True)
    w = note.Verifier.from_vkey(rec["witness"])
    if not ed25519.verify(w.public, fmt.refusal_message(rec), note.b64decode(rec["sig"], canonical=True)):
        raise ValueError("the refusal record's signature is not valid")
    return rec


# ---------------------------------------------------------------- the submitter's side (holds the rows)

def request_for(disc_path, log, old=0, size=None):
    """The add-checkpoint request for log `log` of a disc (an export or a place): its checkpoint at `size` (default
    the largest), with the consistency proof from `old`. This side needs the rows; the witness never does."""
    from . import check as checker
    if os.path.isdir(disc_path):
        disc, _ = checker.read_place(disc_path)
    else:
        disc, _ = checker.read_export(safeio.read_input(disc_path))
    if disc is None:
        raise ValueError("not a readable disc: %s" % disc_path)
    data = disc.members.get(fmt.log_path(log))
    if data is None:
        raise ValueError("the disc has no log %r" % log)
    sizes = sorted(int(p.split("/")[2][:-5]) for p in disc.members
                   if fmt.allowed_member(p) == "checkpoint" and p.split("/")[1] == log)
    if not sizes:
        raise ValueError("log %r has no checkpoint" % log)
    size = sizes[-1] if size is None else size
    if size not in sizes:
        raise ValueError("log %r has no checkpoint at size %d" % (log, size))
    if old > size:
        raise ValueError("the old size is larger than the checkpoint's")
    # a log whose rows before k were offloaded (SPEC.md OFF-2, OFF-3) begins its tree from the frontier the record
    # log's offloaded row gives: every proof from a size at or above k is made from it and the rows the file holds
    base = checker.log_base(disc.members.get(fmt.log_path("record")), log, data)
    k = base[0] if base else 0
    if 0 < old < k:
        raise ValueError("log %r was cut at %d: a proof from size %d needs rows only its archive holds" % (log, k, old))
    tree = merkle.Tree.from_frontier(k, base[1]) if base else merkle.Tree()
    for ln in data.split(b"\n")[:size - k]:
        tree.append(ln)
    proof = tree.consistency_proof(old, size) if 0 < old < size else []
    return make_request(old, proof, disc.members[fmt.checkpoint_path(log, size)])


def disc_origins(disc_path):
    """[(origin, log verifier key)] for every log a disc's manifest names, with the log key it names. The disc is
    checked first, and refused if its manifest, its keys, the log key's signature on the manifest or the roles
    statements do not hold: a witness takes a log key on first use only from a manifest signed by the log key that
    the disc's roles statements, approved by its owners, name (WTN-1). (A place that has grown since it was last
    signed is not refused for that: its manifest still holds what the log key signed.)"""
    from . import check as checker
    from . import place
    if os.path.isdir(disc_path):
        why = place.place_problem(disc_path, _one_line)   # a folder that holds no disc: an argument (exit 2)
        if why:
            raise ValueError(why)
        disc, rep = checker.read_place(disc_path)
    else:
        disc, rep = checker.read_export(safeio.read_input(disc_path))
    # bytes read that are not a whole container, or a disc with no manifest or no manifest.sig, are a disc that
    # fails a check (EXP-1, MAN-1, MSIG-1), as trigpoint-verify and import say of the same bytes: refused, exit 1;
    # only a file that cannot be read at all is exit 2 (VER-8's rule, here for trust --disc)
    if disc is None:
        first = rep.failures[0] if rep.failures else "the bytes are not a container"
        raise TrustRefused("the disc is not a whole container, so no log key is trusted (SPEC.md EXP-1: %s). Run "
                           "trigpoint-verify on it" % first)
    if disc.manifest is None:
        raise TrustRefused("the disc has no manifest.json, so no log key is trusted (SPEC.md MAN-1). Run "
                           "trigpoint-verify on it")
    if disc.sig is None:
        raise TrustRefused("the disc has no manifest.sig, so its log key is not trusted (SPEC.md MSIG-1). Run "
                           "trigpoint-verify on it")
    checker.check(disc, rep)
    # every failure the checker found on a roles row (ROLE-1 to ROLE-5, ROLE-8, and the decision and approval of
    # section 11, APR-1 to APR-15: an expired or reused roles decision is refused on APR-13 or APR-14)
    on_roles = {id(f) for f in rep.chain.roles_failures} if getattr(rep, "chain", None) is not None else set()
    bad = ([f for f in rep.failures if f.must in MANIFEST_RULES]
           + [f for f in rep.failures if f.must not in MANIFEST_RULES and id(f) in on_roles])
    if bad:
        raise TrustRefused("the disc's manifest, its log key's signature or its roles statements do not check out, so its "
                           "log key is not trusted (SPEC.md WTN-1; the first reason: %s). Run trigpoint-verify on it"
                           % bad[0])
    m = jcs.loads(disc.manifest, ints_only=True)
    pub = note.b64decode(m["keys"]["log"], canonical=True)
    # and positively: the roles chain was read and the roles in force name this log key (WTN-1; ROLE-3, ROLE-7), so a
    # disc with no lock log, or none the checker could read, is refused even if no rule above was cited for it
    chain = rep.chain
    cur = chain.current() if chain is not None else None
    if (cur is None or cur["log"] is None or cur["log"].public != pub or chain.root is None
            or getattr(chain, "agent", None) is None):
        raise TrustRefused("the disc's roles statements were not read, or do not name the manifest's log key, or its "
                           "lock log's row 0 is not its first roles statement (so it has no agent value), so its log "
                           "key is not trusted (SPEC.md WTN-1; ROLE-3, ROLE-7, APR-11: a disc's lock log begins with "
                           "a roles statement its own owner approved, naming the log key). Run trigpoint-verify on it")
    # the logs the disc has are its members logs/L.jsonl (LOG-2); every log the manifest names is checked first, and
    # one that is not among them (or a log it leaves out) refuses the whole disc: all are trusted, or none
    logs = sorted(p[5:-6] for p in disc.members if fmt.allowed_member(p) == "log")
    named = m["parts"]["witness"]["logs"] if isinstance(m.get("parts"), dict) and isinstance(
        m["parts"].get("witness"), dict) and isinstance(m["parts"]["witness"].get("logs"), dict) else {}
    if sorted(named) != logs:
        strange = sorted(set(named) - set(logs)) or sorted(set(logs) - set(named))
        raise TrustRefused("the disc's manifest names the logs %s, but the disc holds the logs %s (SPEC.md PWIT-1; "
                           "for example %r): nothing is trusted" % (", ".join(sorted(named))[:200], ", ".join(logs),
                                                     strange[0][:80] if strange else ""))
    pairs = [(fmt.origin(m["disc"], log), fmt.log_verifier(m["disc"], log, pub).vkey()) for log in logs]
    for origin, _ in pairs:
        if not origin_ok(origin):
            raise TrustRefused("the disc names the origin %r, which this witness cannot hold (an origin is one line, "
                               "at most %d bytes once %%-escaped, holding no character the tools print escaped, "
                               "SPEC.md WTN-1, section 15.1): nothing is trusted"
                               % (origin[:80], MAX_ORIGIN))
    return pairs


# ---------------------------------------------------------------- the command

UNKNOWN_ORIGIN = ("unknown origin %r: this witness does not witness it (SPEC.md WTN-1). If it is a log of a disc "
                  "this witness already trusts (a log the disc gained since), run trigpoint-witness trust <state> "
                  "--disc <the disc> again: that adds the disc's logs it does not yet witness, and keeps what it "
                  "holds for the others")


def _count(s):
    """A size or count on the command line: ASCII digits only (int() alone would take other scripts' digits)."""
    if not re.fullmatch(r"[0-9]+", s):
        raise argparse.ArgumentTypeError("%r is not a number (digits 0 to 9)" % s)
    return int(s)


class KeyRefused(ValueError):
    """A key file that is not a witness key, given to sign a cosignature: refused by WTN-6 (exit 1)."""


class TrustRefused(ValueError):
    """trust refused by a rule of SPEC.md (a disc whose manifest or roles statements do not hold, a second log key
    without --replace, an origin it cannot hold: WTN-1): a refusal, exit 1, one line naming the rule. Every other
    ValueError of trust (an argument that is not a verifier key, a disc it cannot read) is exit 2."""


def _signer(path):
    """The witness's key, from its key file: a signer key of type 0x04 (cosignature/v1), as trigpoint-witness keygen
    writes it. A key of any other type (a log, owner or approver key, which trigpoint-disc keygen writes with type
    0x01) is refused before anything is read or signed: a witness's key signs cosignatures and refusal records only,
    and no other key signs them (WTN-6)."""
    try:
        text = safeio.read_input(path).decode("ascii")
    except UnicodeDecodeError:
        raise ValueError("--key %s holds no witness key: it is not ASCII text" % path) from None
    try:
        s = note.Signer.from_skey(text)
    except note.NoteError as e:
        raise ValueError("--key %s holds no witness key (a signer key, as trigpoint-witness keygen writes it): %s"
                         % (path, e)) from None
    if s.alg != note.ALG_COSIGNATURE_V1:
        raise KeyRefused("--key %s is a key of type %#04x, not a witness key (type 0x04, as trigpoint-witness keygen "
                         "writes it): a log, owner or approver key never signs a cosignature, and a witness's key "
                         "signs nothing else (SPEC.md WTN-6); nothing was signed" % (path, s.alg))
    return s


def main(argv=None):
    from ._args import parse_subcommand_args
    from .verify import quiet_pipe
    with quiet_pipe():                      # a closed pipe ends the command quietly; put back when main returns
        ap = build_parser()
        a = parse_subcommand_args(ap, argv)      # positionals after options too, on 3.11 and 3.12 (see _args)
        return _main(ap, a)


def build_parser():
    ap = argparse.ArgumentParser(prog="trigpoint-witness", description="A C2SP tlog-witness cosigner with extra rules "
                                 "(SPEC.md section 15) for Trigpoint discs: it holds checkpoints, never rows. PREVIEW "
                                 "in v0.1: no promise about its state folder or its commands.",
                                 allow_abbrev=False)
    from . import __version__
    ap.add_argument("--version", action="version", version="trigpoint-witness " + __version__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("init", help="make a new, empty state folder for a new witness (no other command makes one)")
    p.add_argument("state", help="the folder to make; it must not exist, or be empty")
    p = sub.add_parser("keygen", help="write a new witness key (private: keep it safe) and print its verifier key")
    p.add_argument("name", help="the witness's key name, for example witness.example.org")
    p.add_argument("out", help="the file to write the private key to (it must not exist; mode 0600)")
    p = sub.add_parser("trust", help="witness an origin, trusting a log key for it")
    p.add_argument("state", help="the witness's state folder (it must exist: make it with init for a new witness)")
    p.add_argument("origin", nargs="?", help="the origin to witness, trigpoint/<disc>/<log>")
    p.add_argument("vkey", nargs="?", help="the log key's verifier key (type 0x01) to trust for that origin")
    p.add_argument("--disc", help="trust every log of this disc, with the log key its manifest names; its manifest "
                                  "must be signed by that log key, and its roles statements must name it, or nothing "
                                  "is trusted (a check of the manifest and roles, not trigpoint-verify's of the disc). "
                                  "Safe to run again, when the disc gains a log: it adds that log and keeps what it "
                                  "holds for the others")
    p.add_argument("--replace", action="store_true",
                   help="for an origin already held with another log key: replace that key (never added beside it), "
                        "and drop the checkpoint held, so the next cosignature is a first sighting")
    p = sub.add_parser("request", help="write the add-checkpoint request for a log's checkpoint")
    p.add_argument("disc", help="the disc (an export or a place) whose checkpoint to send")
    p.add_argument("--log", required=True, help="the log, for example record")
    p.add_argument("--old", type=_count, default=0,
                   help="the size this witness last cosigned for the log (0 before its first): the proof runs from it")
    p.add_argument("--size", type=_count,
                   help="the size of the checkpoint to send (default: the log's largest, its row count)")
    p = sub.add_parser("cosign", help="check a request and print the cosignature line, or refuse")
    p.add_argument("state", help="the witness's state folder")
    p.add_argument("request", nargs="?", default="-", help="the request file (default -, standard input)")
    p.add_argument("--key", required=True, help="the witness key file")
    p = sub.add_parser("attach", help="add cosignature lines to a place's checkpoint")
    p.add_argument("place", help="the place (a folder) holding the disc")
    p.add_argument("lines", help="a file of cosignature lines")
    p.add_argument("--log", required=True, help="the log the checkpoint belongs to")
    p.add_argument("--size", type=_count,
                   help="the size of the checkpoint to add the lines to: the log's row count when the witness was "
                        "asked (trigpoint-verify --detail prints it on the log's line); default the largest checkpoint "
                        "of the log in the place, the one request sends when it is given no --size. A line that is a "
                        "cosignature on another checkpoint of the log is refused, naming that checkpoint's size")
    p.add_argument("--witness", required=True,
                   help="the witness's verifier key, or a file holding it (as trigpoint-verify --witness takes it): "
                        "each line must be a valid cosignature by it on that checkpoint, or nothing is written")
    p = sub.add_parser("latest", help="print the checkpoint this witness last cosigned for an origin (the log key's "
                                      "signed note, ready for trigpoint-verify --known)")
    p.add_argument("state", help="the witness's state folder")
    p.add_argument("origin", help="the origin, trigpoint/<disc>/<log>")
    p = sub.add_parser("show", help="list the origins held, the size of the checkpoint last cosigned for each, and "
                                    "the refusal records kept")
    p.add_argument("state", help="the witness's state folder")
    return once_each(ap)


_NOT_STATE = ("no witness state folder at %s (a folder init made holds the file " + MARKER + "): check the path, "
              "or, for a new witness, make it first with trigpoint-witness init %s")

LATEST_NOTE = ("note: this is the checkpoint as the log key signed it, with no signature by this witness on it. "
               "It is trusted because of how you got it (from this witness's own state, which you hold), not because "
               "of a witness signature: a copy that reaches someone else by another route proves nothing by itself.")


def _main(ap, a):
    try:
        if a.cmd == "init":
            _outside_places(a.state, "init STATE")
            if os.path.lexists(a.state) and (not os.path.isdir(a.state) or os.path.islink(a.state)
                                             or os.listdir(a.state)):
                raise ValueError("%s exists and is not an empty folder: init makes a new witness's state only"
                                 % a.state)
            make_state(a.state)
            print("made the witness state folder %s" % _one_line(a.state))
        elif a.cmd == "keygen":
            if "\ufeff" in a.name:
                raise ValueError("a witness key name may not hold U+FEFF: no refusal record could hold it (JCS-2)")
            if _one_line(a.name) != a.name or "\\" in a.name:
                # a name the tools would print escaped could not be given back to them as it is printed
                raise ValueError("a witness key name holds no control character, C1 control, bidirectional "
                                 "control or backslash (the name %s): every tool prints it, and must print it as it "
                                 "is" % _one_line(a.name))
            _outside_places(a.out, "keygen OUT")
            # the signer key is written with the cosignature type (0x04) in it, so that no tool takes it for an
            # Ed25519 approver's key file: trigpoint-disc refuses a key of that type for any approval (APR-16, WTN-6)
            s = note.Signer(a.name, os.urandom(32), note.ALG_COSIGNATURE_V1)
            # everything that can refuse is done before the file is made (a name that is not UTF-8 text, say), and
            # a write that fails after it removes it: a refused keygen leaves no file, so it can be run again
            text = (s.skey() + "\n").encode("utf-8")
            vkey = note.Verifier(s.name, s.public, note.ALG_COSIGNATURE_V1).vkey()
            vkey.encode("utf-8")
            safeio.write_output(a.out, text, 0o600)      # never over a file, never through a link at OUT
            print(vkey)
        elif a.cmd == "trust":
            if not a.disc and not (a.origin and a.vkey):
                ap.error("trust needs ORIGIN and LOG-VKEY, or --disc")
            if a.disc and (a.origin is not None or a.vkey is not None):
                # never an argument dropped unseen: --disc takes every origin and log key from the disc
                raise ValueError("trust takes ORIGIN and LOG-VKEY, or --disc, not both: --disc takes every origin and "
                                 "its log key from the disc; nothing is trusted")
            w = _Holder(a.state, write=True)
            w.root.scan()                          # before anything is read: never through a link, never a FIFO
            try:
                pairs = disc_origins(a.disc) if a.disc else [(a.origin, a.vkey)]
                for origin, vkey in pairs:         # every origin is checked first: all are trusted, or none
                    w.check_trust(origin, vkey, replace=a.replace)
            except TrustRefused as e:              # a refusal by a rule (WTN-1): exit 1, one line naming it
                print("trigpoint-witness: refused: %s" % _one_line(e), file=sys.stderr)
                return 1
            for origin, vkey in pairs:
                before = w.load(origin)
                st = w.trust(origin, vkey, replace=a.replace)
                if before is not None and before["keys"] == st["keys"]:
                    # trusting again changes nothing it holds: the size and checkpoint it last cosigned stay
                    print("already witnessing %s with log key %s: kept size %d" % (
                        _one_line(origin), _one_line(vkey), st["size"]))
                else:
                    print("witnessing %s with log key %s" % (_one_line(origin), _one_line(vkey)))
        elif a.cmd == "request":
            _write_data(request_for(a.disc, a.log, a.old, a.size))
        elif a.cmd == "cosign":
            _Holder(a.state)                   # a folder that is not a witness's state is an error, never made here
            if a.request == "-":
                body = sys.stdin.buffer.read()
            else:
                body = safeio.read_input(a.request)
            try:
                signer = _signer(a.key)
            except KeyRefused as e:            # a refusal by a rule (WTN-6): exit 1, one line naming it
                print("trigpoint-witness: refused: %s" % _one_line(e), file=sys.stderr)
                return 1
            w = Witness(a.state, signer, create=False)
            try:
                line = w.add_checkpoint(body)
            except Refused as e:
                # every line escaped as trigpoint-verify escapes its own: a request's key name or origin can send
                # no terminal escape and forge no line (SPEC.md VER-9's rule, here for the operator's terminal)
                print(_one_line(str(e)), file=sys.stderr)
                if e.size is not None:
                    print("size: %d" % e.size, file=sys.stderr)
                if e.why:
                    print("why: %s" % _one_line(e.why), file=sys.stderr)
                if e.record:
                    print("refusal record (%s): %s" % (e.reason, _one_line(e.record)), file=sys.stderr)
                return 1
            _write_data(line)
        elif a.cmd == "attach":
            from . import place
            if not fmt.LOG_NAME.fullmatch(a.log):  # a log name, as everywhere else: never a path out of PLACE
                raise ValueError("--log %r is not a log name (a lowercase letter, then lowercase letters, digits and -)"
                                 % a.log)
            from . import check as checker
            from .verify import pin_text
            # a path that is no place (missing, a file, a folder with no disc) is an argument it cannot use: exit 2,
            # as for every other command (place.place_problem says which)
            why = place.place_problem(a.place, _one_line)
            if why:
                raise ValueError(why)
            verifier = checker._parse_witness(pin_text(a.witness, "--witness"))
            lines = [ln + b"\n" for ln in safeio.read_input(a.lines).split(b"\n") if ln]
            try:
                # a refusal by a rule, before anything is read or written: a link, a FIFO, a socket, a device or a
                # hard link anywhere in the place (MEM-6), or a place imported from a public export (PUB-2, MAN-4)
                p = place.Place(a.place)
                p.writable()
            except place.NotUsable:
                raise
            except place.DiscError as e:
                print("trigpoint-witness: refused: %s" % _one_line(e), file=sys.stderr)
                return 1
            if a.size is None:                     # the log's largest checkpoint, as request sends by default
                sizes = p.checkpoint_sizes(a.log)
                if not sizes:
                    print("trigpoint-witness: refused, nothing written: the place has no checkpoint of log %s"
                          % a.log, file=sys.stderr)
                    return 1
                a.size = sizes[-1]
            refused = attach_refusal(p, a.log, a.size, lines, verifier)
            if refused:                            # every line is checked before any is written
                print("trigpoint-witness: refused, nothing written: %s" % _one_line(refused), file=sys.stderr)
                return 1
            rel = fmt.checkpoint_path(a.log, a.size)
            if p.read(rel) == note.add_signatures(p.read(rel), lines):
                print("%s already holds %s: already there, nothing changed" % (
                    rel, "that line" if len(lines) == 1 else "those lines"))
                return 0
            for ln in lines:
                p.add_cosignature(a.log, a.size, ln)
            print("added %s to %s; sign the manifest again (trigpoint-disc sign --log-key)" % (
                fmt.plural(len(lines), "line"), rel))
        elif a.cmd == "latest":
            w = _Holder(a.state)
            st = w.load(a.origin)
            if st is None:
                print("trigpoint-witness: this witness holds no state for %s" % _one_line(a.origin), file=sys.stderr)
                return 1
            if not st.get("checkpoint"):
                print("trigpoint-witness: this witness has cosigned no checkpoint of %s yet" % _one_line(a.origin),
                      file=sys.stderr)
                return 1
            sys.stdout.flush()
            _write_data(w.held_note(st))
            sys.stdout.buffer.flush()
            print(LATEST_NOTE, file=sys.stderr)
        elif a.cmd == "show":
            w = _Holder(a.state)
            for origin in w.origins():
                st = w.load(origin)
                if st is None:                     # a state file for an origin it no longer holds (section 15.1)
                    print("%s: not an origin this witness can hold (section 15.1)" % _one_line(origin))
                    continue
                # one log key per origin (WTN-1)
                print("%s: size %d, %s, %s" % (_one_line(origin), st["size"], fmt.plural(len(st["keys"]), "log key"),
                                               fmt.plural(len(w.refusals(origin)), "refusal record")))
    except Exception as e:                     # a bad file or argument: say what, never a traceback
        from .verify import os_words
        print("trigpoint-witness: %s" % _one_line(os_words(e)), file=sys.stderr)
        return 2
    return 0


def attach_refusal(p, log, size, lines, verifier):
    """Why `trigpoint-witness attach` refuses these cosignature lines for the checkpoint of `log` at `size` in place
    `p`, or None: each line must be a valid cosignature/v1 by `verifier` on that checkpoint. A line that is one on
    another checkpoint of the log is named with that checkpoint's size, the size the line expects."""
    rel = fmt.checkpoint_path(log, size)
    cur = p.read(rel)
    if cur is None:
        sizes = p.checkpoint_sizes(log)
        return "the place has no checkpoint %s (log %s has checkpoints of sizes %s)" % (
            rel, log, ", ".join(map(str, sizes)) or "none")
    text, held = note.parse_note(cur)
    if not lines:
        return "no cosignature line to add"
    if len(lines) > 1:
        # the lines are checked against each other too, not only against the lines held: a checkpoint holds one line
        # per key (WIT-5), and attach takes one witness's lines (--witness), so a file of two is refused whole
        return ("the file holds %d lines by %s for one checkpoint, and a checkpoint holds one line per key (WIT-5): "
                "nothing was written" % (len(lines), verifier.name))
    for ln in lines:
        try:
            _, (sig,) = note.parse_note(text + b"\n" + ln)
        except (note.NoteError, ValueError, UnicodeDecodeError) as e:
            return "a line is not one signature line: %s" % e
        if sig.name != verifier.name or sig.kid != verifier.cosig_key_id:
            return ("a line is signed under the key name %r, which is not a cosignature by the witness key you gave "
                    "with --witness (%s)" % (sig.name, verifier.name))
        if note.check_cosignature(text, sig, verifier) is not None:
            if any(h.name == sig.name and h.kid == sig.kid and h.raw != sig.raw for h in held):
                return ("%s already holds a cosignature by %s, and a checkpoint holds one line per key (WIT-5)"
                        % (rel, verifier.name))
            continue
        for other in p.checkpoint_sizes(log):
            data = p.read(fmt.checkpoint_path(log, other)) if other != size else None
            try:
                if data and note.check_cosignature(note.parse_note(data)[0], sig, verifier) is not None:
                    return ("the line by %s is not a valid cosignature on %s, the checkpoint of size %d; it is one on "
                            "the checkpoint of size %d, so attach it with --size %d" % (
                                verifier.name, rel, size, other, other))
            except note.NoteError:
                continue
        return ("the line by %s is not a valid cosignature on %s, the checkpoint of size %d, nor on any other "
                "checkpoint of log %s: ask the witness to cosign the checkpoint of size %d (trigpoint-verify --detail "
                "prints each log's row count)" % (verifier.name, rel, size, log, size))
    return None


class _Holder(Witness):
    """The state alone, for commands that sign nothing. It never makes the state folder: a path that names no folder
    is an error, so a mistyped path is said to be one, and never becomes a new, empty witness. write: the command
    writes state (trust), so the folders inside it are made; latest and show write nothing."""

    def __init__(self, state, write=False):
        self.state = state
        self.root = state_root(state)
        if not is_state(state):
            raise ValueError(_NOT_STATE % (state, state))
        # write (trust): the folders inside it are made by trust itself, once every check has held, so a refused
        # trust leaves the state folder as it was


def _write_data(data):
    """Signed bytes (a request, a cosignature line, a checkpoint) to standard output: byte for byte into a file or
    a pipe, where a program reads them; to a terminal, where a person reads them, each line escaped as the checker
    escapes its own, so that a key name or an origin can send no terminal escape (control, C1 and bidirectional
    characters)."""
    if sys.stdout.isatty():
        text = data.decode("utf-8", "surrogateescape")
        sys.stdout.write("\n".join(_one_line(ln) for ln in text.split("\n")))
        sys.stdout.flush()
        return
    sys.stdout.buffer.write(data)


def _outside_places(path, what):
    """An output path inside a place (a folder holding a disc) is an argument the command cannot use (exit 2)."""
    from . import place
    why = place.output_problem(path, what, _one_line)
    if why:
        raise ValueError(why)


def _one_line(e):
    from .verify import one_line
    return one_line(e)


if __name__ == "__main__":
    sys.exit(main())
