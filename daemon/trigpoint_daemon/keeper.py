# SPDX-License-Identifier: Apache-2.0
"""The keeper: the daemon's one way into the disc.

It holds the disc's log key and nothing else. Every owner decision is built by the disc's own writer (a Propose:
the decision object, nothing written), shown, approved elsewhere, and recorded by the same writer as Given, exactly
as approved (SPEC APR-16). The keeper's own events (refusals, pauses, lifts) are rows of the daemon log, a log the
format leaves free (SPEC LOG-2). After every write it checkpoints the logs that grew and signs the manifest.
"""
import base64
import json
import contextlib
import os
import threading
import time

from .keyfile import is_key_file  # noqa: F401 (the daemon's callers use keeper.is_key_file)
from trigpoint_disc import approval as A
from trigpoint_disc import ed25519, fmt, jcs, note, place
from trigpoint_disc import roles as R

DAEMON_LOG = "daemon"
TTL_MINUTES = 10                 # a decision shown on a surface expires after this, by the daemon's clock
ROLES_TTL_MINUTES = 60           # a roles decision goes to another machine for the owner key: an hour
LIFT_FIELDS = ("v", "agent", "item", "action", "target", "pause_row", "lock_row", "issued_at", "expires_at", "nonce")
DEVICE_REFUSALS_AN_HOUR = 20
FLUSH_S = float(os.environ.get("TRIGPOINT_FLUSH_S") or 300)   # rows written with append_later are signed within this (and at a clean stop):
#                                  each signing adds members to the place for good, and a disc holds 100,000 (round 16
#                                  red team H2), so a busy agent's calls are signed in batches, not every two seconds;
#                                  five minutes, so a busy day adds hundreds of members, not thousands (round 19 M3)
FLUSH_ROWS = 500                 # or as soon as this many wait
DISC_RESERVE = 0.9               # past this share of the disc's members, calls stop: the rest is the owner's
CALL_FIELDS = ("v", "agent", "item", "action", "target", "lock_row", "issued_at", "expires_at", "nonce")
# what each kind of daemon decision needs in an approver's scope (the disc's ROLE-9 names the words)
SCOPE_WORD = {"lift": "lift_once", "keep": "keep_paused", "call": "call"}


class Refused(Exception):
    """A refusal a surface shows: an HTTP-like code, a plain sentence, and a short reason code for the record."""

    def __init__(self, code, msg, why=None):
        super().__init__(msg)
        self.code, self.msg, self.why = code, msg, why or "refused"


def b64(b):
    """Canonical standard base64, as the disc writes keys and approvals."""
    return base64.b64encode(b).decode("ascii")


def unb64u(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _head(path, plusses):
    """The start of a key file's first line, up to its plusses-th '+', read one character at a time, and never past
    the first line or 120 characters: what names the key, and none of the key itself."""
    out = []
    # unbuffered: each read(1) is one byte from the file, so the OS reads nothing past where this stops (round 5 H2)
    with open(path, "rb", buffering=0) as f:
        lead = 0
        while len(out) < 120:
            b = f.read(1)
            c = b.decode("ascii", "replace") if b else ""
            if not out and c and c.isspace() and lead < 4096:
                lead += 1                                # leading whitespace, as the disc's loader strips it (L8)
                continue
            if not c or c == "\n":
                break
            out.append(c)
            if c == "+" and out.count("+") == plusses:
                break
            if len(out) == 11 and "".join(out) == "-----BEGIN ":
                break                                    # a key in the disc's other form: its first line names it
    return "".join(out)


def read_log_key(path, disc, log_public):
    """The log key's seed from its key file. The file's name and key ID are read first, without the key: a file that
    names another key (the owner's, an approver's) is refused before any key in it is read (D13)."""
    if is_key_file(path) and not _head(path, 4).startswith("PRIVATE+KEY+"):
        raise Refused(400, "That file holds a private key in another form (an es256 key, say), never a log key. The "
                           "daemon holds only the log key; keep that key where it is.", "owner-key-refused")
    head = _head(path, 4)
    parts = head.split("+")
    if len(parts) != 5 or parts[0] != "PRIVATE" or parts[1] != "KEY":
        raise Refused(400, "That file is not a log key.", "not-a-log-key")
    name, hex8 = parts[2], parts[3]
    want = "trigpoint/%s/log" % disc
    if name != want:
        raise Refused(400, "That key file holds the key named %r, not this disc's log key (%s). The daemon holds "
                           "only the log key; keep any other key where it is." % (name[:80], want),
                      "owner-key-refused" if name.endswith("/owner") else "not-the-log-key")
    if hex8 != note.key_id(name, note.ALG_ED25519, log_public).hex():
        raise Refused(400, "That key file names the log key, but not the log key this disc's roles name.",
                      "not-the-log-key")
    with open(path, encoding="ascii") as f:
        try:
            s = note.Signer.from_skey(f.read().strip())
        except note.NoteError as e:
            raise Refused(400, "That file is not a log key: %s." % e, "not-a-log-key") from None
    if s.alg != note.ALG_ED25519 or ed25519.public_key(s.seed) != log_public:
        raise Refused(400, "That key file is not this disc's log key.", "not-the-log-key")
    return s.seed


class Keeper:
    def __init__(self, place_path, log_key_path, ttl_minutes=TTL_MINUTES, marker=None):
        self.path = place_path
        self.ttl = ttl_minutes
        self.marker = marker             # a file that exists while the daemon is between a row and its signature
        self._writing = 0
        self._own_fp = None
        self._mend_torn_files()                          # before the roles are read: a cut lock row (round 19 L1)
        P = self.P()
        roles = P.roles_in_force()
        if roles is None:
            raise Refused(400, "The disc has no roles statement.", "no-roles")
        self._seed = read_log_key(log_key_path, P.disc, roles["log"].public)
        self.lock = threading.RLock()
        self._load_checked()
        self._heal(P)
        self._own_fp = self.fingerprint()
        self.open = {}                   # decision hash (hex) -> {"decision", "op", "args", "content", "expires"}
        self.used = set()                # decision hashes recorded or refused as used
        self._lifts_seen = {}            # lift row digest -> its approval holds
        self._decisions_seen = {}        # growth decision row digest -> its approval holds
        self.local_pause = None          # a pause the place couldn't take a row for
        self._dirty = 0                  # rows written and not yet signed (append_later): signed by flush()
        self._trusted = False
        self.ask_open = None             # the daemon's: is this ask still waiting for the owner?
        self.on_lift = None              # the daemon's: a lift was recorded
        self.on_pause_end = None         # the gate's: a lift or a keep was recorded (inside H1)
        self.on_recorded = None          # the daemon's: any approval recorded, by any route (round 9 review, M1)

    def _heal(self, P):
        """A stop between a row and its checkpoint leaves a log ahead of the manifest: checkpointed and signed at
        start, so the disc holds before anything else happens (round 3 M4). Only that: when every failure the disc's
        checker finds is a log's rows not yet checkpointed or listed, and nothing else. A place that fails for any
        other reason (a row that doesn't hold, a member changed by hand) is never signed over (round 4 H2); the
        daemon then refuses calls until the owner looks (self.unsound)."""
        self.unsound = None
        if self._left_as_is():
            self._note_signed()
            return                                       # exactly as a clean stop left it (round 19 state M3)
        try:
            from trigpoint_disc import check as checker
            disc, rep = checker.read_place(self.path)
            rep = checker.check(disc, rep)
        except Exception as e:
            self.unsound = "the disc's checker couldn't read the place (%s)" % type(e).__name__
            return
        if not rep.failures:
            if self.marker and os.path.exists(self.marker) and self._marker_says()[0] == "idle":
                past = self._beyond_marker()
                if past:
                    # every waiting row taken back off while the daemon was down: the checker can't see it, the
                    # marker can (round 22 fixes L3)
                    self.unsound = ("rows the daemon wrote before it stopped are gone from log %s (something took them "
                                    "off, or a power cut lost them before they reached the disk)" % past)
                    return
            self._note_signed()
            self._clear_marker()
            return
        if not getattr(self, "_tidied", False):
            self._tidied = True
            self._tidy()
            self._unstash()
            if any(f.cls == "manifest-edited" for f in rep.failures):
                self._finish_manifest(P)
            return self._heal(P)                         # judged again as the writer's stop left it (round 19 M1, M2)
        if self._mend_torn(rep):
            return self._heal(P)                         # once more, on the log as it stood before the cut row
        own = self._changed_by_last_row()
        if all(_healable(f) or _own_member(f, own) for f in rep.failures):
            if not (self.marker and os.path.exists(self.marker)):
                # rows not signed, and the daemon wasn't writing when it stopped: someone else wrote them, and
                # the daemon never signs them (round 5 M1)
                self.unsound = "the place holds rows the daemon didn't write: %s" % str(rep.failures[0])[:200]
                return
            past = self._beyond_marker()
            if past:
                self.unsound = ("the place holds rows the daemon didn't write: log %s isn't what the daemon wrote "
                                "before it stopped" % past)
                return
            try:
                # the heal's own signing is a write in flight: a stop inside it is tidied at the next start
                # (round 21 fixes M3)
                self._mark("writing")
                self._sign(P)
                if own:
                    # signed over a change's own member: the place must now hold whole, or nothing is trusted
                    d2, r2 = checker.read_place(self.path)
                    if checker.check(d2, r2).failures:
                        self.unsound = "the place fails its own checker after signing a change's row"
                        return
                self._clear_marker()
                return
            except Exception as e:
                self.unsound = "signing the rows left unsigned failed (%s: %s)" % (type(e).__name__, str(e)[:300])
                return
        bad = [f for f in rep.failures if not (_healable(f) or _own_member(f, own))]
        self.unsound = "the place fails its own checker: %s" % str(bad[0])[:200]

    def _left_path(self):
        return os.path.join(os.path.dirname(self.marker), "left.fp") if self.marker else None

    def _fp_digest(self):
        import hashlib
        return hashlib.sha256(repr(self.fingerprint()).encode("utf-8", "surrogatepass")).hexdigest()

    def _left_as_is(self):
        """True when the place is exactly as this daemon's last clean stop left it, signed and checked (every file's
        size, inode and change time the same, and no write in progress): then the start needn't run the disc's
        whole checker over it, which grows with every checkpoint. The note is the daemon's own state, used once."""
        p = self._left_path()
        if not p or not os.path.exists(p):
            return False
        try:
            with open(p) as f:
                was = f.read().strip()
            os.remove(p)
        except OSError:
            return False
        if self.marker and os.path.exists(self.marker):
            return False
        import hmac
        return hmac.compare_digest(was, self._state_mac(self._fp_digest().encode()).hex())

    def leave(self):
        """A clean stop: every row signed, then a note of the place as it is left, for the next start."""
        with self.lock:
            self.guard()                                 # judged first: a change since the last write is never noted
            self.flush()                                 # as the daemon's own (round 20 L2)
            p = self._left_path()
            if not p or self.unsound or (self.marker and os.path.exists(self.marker)):
                return
            try:
                fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
                with os.fdopen(fd, "w") as f:
                    f.write(self._state_mac(self._fp_digest().encode()).hex())
                os.replace(p + ".tmp", p)
            except OSError:
                pass

    def _mend_torn_files(self):
        """Every log whose last row a stop cut part-way, mended as _mend_torn does, read from the files themselves so
        it runs before anything reads the place's rows. Only while a write was in flight."""
        if not (self.marker and os.path.exists(self.marker)) or self._marker_says()[0] != "writing":
            return
        d = os.path.join(self.path, "logs")
        for n in sorted(os.listdir(d)) if os.path.isdir(d) else []:
            if not n.endswith(".jsonl"):
                continue
            fp = os.path.join(d, n)
            with open(fp, "rb") as fh:
                b = fh.read()
            if not b or b.endswith(b"\n"):
                continue
            cut = b.rfind(b"\n") + 1
            keep = os.path.join(os.path.dirname(self.marker), "torn-%s-%d.part" % (n[:-6], int(time.time())))
            with open(keep, "wb") as fh:
                fh.write(b[cut:])
            with open(fp, "r+b") as fh:
                fh.truncate(cut)
                os.fsync(fh.fileno())

    def _mend_torn(self, rep):
        """A stop in the middle of writing a row leaves part of it at the end of its log, after every complete row.
        Only while the daemon was writing (its marker is there): the part row is moved to the state folder, kept,
        never deleted, and the log ends at its last whole row. The call it was for was never answered (round 18 red
        team L4). Anything else about the log is the checker's to judge."""
        if not (self.marker and os.path.exists(self.marker)) or self._marker_says()[0] != "writing":
            return False                                 # a cut row only from a write in flight (round 19 M5)
        mended = False
        for f in rep.failures:
            msg = getattr(f, "msg", "")
            if (f.cls, f.must) != ("row-changed", "LOG-1") or "does not end in a newline" not in msg:
                continue
            log = msg.split("log ", 1)[1].split(":", 1)[0] if msg.startswith("log ") else None
            if not log or not all(c.isalnum() or c in "-_" for c in log):
                continue
            fp = os.path.join(self.path, fmt.log_path(log))
            with open(fp, "rb") as fh:
                b = fh.read()
            cut = b.rfind(b"\n") + 1
            keep = os.path.join(os.path.dirname(self.marker), "torn-%s-%d.part" % (log, int(time.time())))
            with open(keep, "wb") as fh:
                fh.write(b[cut:])
            with open(fp, "r+b") as fh:
                fh.truncate(cut)
                os.fsync(fh.fileno())
            mended = True
        return mended

    def _stash(self, b):
        """The bytes an approved change will write, kept in the daemon's state first: the disc's writer writes the
        change's row before its member, so a stop between the two leaves a row naming bytes held nowhere else; a
        start writes them from here (round 19 state M2)."""
        if not self.marker:
            return
        p = os.path.join(os.path.dirname(self.marker), "change.pending")
        fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(b)
            f.flush()
            os.fsync(f.fileno())
        os.replace(p + ".tmp", p)

    def _unstash(self):
        """The last change row's member, written from the stash when the row names exactly its bytes and the member
        doesn't hold them: only while a write was in flight."""
        if not self.marker or self._marker_says()[0] != "writing":
            return
        p = os.path.join(os.path.dirname(self.marker), "change.pending")
        try:
            with open(p, "rb") as f:
                b = f.read()
            with open(os.path.join(self.path, fmt.log_path("lock")), "rb") as f:
                row = jcs.loads(f.read().rstrip(b"\n").rsplit(b"\n", 1)[-1])
        except (OSError, jcs.JCSError, ValueError):
            return
        data = row.get("data") or {} if isinstance(row, dict) else {}
        t = data.get("target") if isinstance(data, dict) else None
        if row.get("type") != "change" or not isinstance(t, str) or data.get("to") != fmt.digest(b):
            return
        name = t[6:] if t.startswith("paper:") else None
        if t != "caps" and not (name and fmt.PAPER_NAME.fullmatch(name)):
            return
        member = "lock/caps.json" if t == "caps" else "papers/" + name
        fp = os.path.join(self.path, *member.split("/"))
        try:
            with open(fp, "rb") as f:
                if f.read() == b:
                    return
        except OSError:
            pass
        if os.path.exists(fp):
            # what was there is kept, never lost: an owner's own edit while the daemon was down (round 21 L7)
            keep = os.path.join(os.path.dirname(self.marker), "torn")
            os.makedirs(keep, 0o700, exist_ok=True)
            import shutil
            shutil.copy2(fp, os.path.join(keep, "%d-%s" % (int(time.time()), member.replace("/", "_"))))
        os.makedirs(os.path.dirname(fp), exist_ok=True)
        with open(fp + ".heal", "wb") as f:
            f.write(b)
            f.flush()
            os.fsync(f.fileno())
        os.replace(fp + ".heal", fp)

    def _finish_manifest(self, P):
        """A stop between manifest.json and manifest.sig: the signature the daemon made for exactly that manifest,
        while it was writing it, kept in its state first (manifest.pending, MACed), is written now, when manifest.json
        holds exactly the bytes it was made for. Nothing is signed at the start: a manifest the daemon didn't build and
        sign before the stop is never finished (the disc's ROLE-7; round 21 H1, round 22 fixes H1). Only while a write
        was in flight."""
        if not self.marker or self._marker_says()[0] != "writing":
            return
        import hashlib
        import hmac
        try:
            with open(os.path.join(os.path.dirname(self.marker), "manifest.pending"), "rb") as f:
                b = f.read()
            body, mac = b[:-32], b[-32:]
            if len(b) < 32 or not hmac.compare_digest(mac, self._state_mac(body)):
                return
            d = json.loads(body)
            with open(os.path.join(self.path, "manifest.json"), "rb") as f:
                if hashlib.sha256(f.read()).hexdigest() != d["manifest_sha256"]:
                    return
            p = os.path.join(self.path, "manifest.sig")
            with open(p + ".heal", "wb") as f:
                f.write(bytes.fromhex(d["sig"]))
                f.flush()
                os.fsync(f.fileno())
            os.replace(p + ".heal", p)
        except Exception:
            return

    def _stash_manifest(self, mb, sig):
        """Before the disc writes manifest.json and manifest.sig: both kept in the daemon's state (MACed), so a stop
        between the two is finished without signing again."""
        import hashlib
        if not self.marker:
            return
        body = json.dumps({"manifest_sha256": hashlib.sha256(mb).hexdigest(), "sig": bytes(sig).hex()}).encode()
        p = os.path.join(os.path.dirname(self.marker), "manifest.pending")
        fd = os.open(p + ".tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(body + self._state_mac(body))
            f.flush()
            os.fsync(f.fileno())
        os.replace(p + ".tmp", p)

    def _tidy(self):
        """What the disc's writer leaves when a stop cuts a write short, moved out of the place into the state
        folder (kept, never deleted): a `~tmp-` file (a whole write not yet renamed, or the second name of a log
        written by link), an empty folder, and a proposal file whose growth row was never written. Only while a write
        was in flight; the checker then judges the place as the writer left it (round 19 state M1)."""
        if not self.marker or self._marker_says()[0] != "writing":
            return
        keep = os.path.join(os.path.dirname(self.marker), "torn")
        for root, dirs, files in os.walk(self.path, topdown=False):
            for n in files:
                if n.startswith("~tmp-"):
                    fp = os.path.join(root, n)
                    if os.lstat(fp).st_nlink > 1:
                        os.unlink(fp)                    # a second name of a file the place keeps: nothing is lost
                        continue
                    os.makedirs(keep, 0o700, exist_ok=True)
                    os.replace(fp, os.path.join(keep, "%d-%s" % (int(time.time()), n)))
            if root != self.path:
                try:
                    if not os.listdir(root):
                        os.rmdir(root)
                except OSError:
                    pass
        try:
            from trigpoint_disc import place as PL
            listed = set(PL.Place(self.path)._proposals(strict=False))
        except Exception:
            return
        g = os.path.join(self.path, "growth")
        for n in (os.listdir(g) if os.path.isdir(g) else []):
            if n not in listed and os.path.isfile(os.path.join(g, n)):
                os.makedirs(keep, 0o700, exist_ok=True)
                os.replace(os.path.join(g, n), os.path.join(keep, "%d-growth-%s" % (int(time.time()), n)))
        if os.path.isdir(g) and not os.listdir(g):
            os.rmdir(g)

    def _changed_by_last_row(self):
        """The member the lock log's last row changed, if that row is a change and the member now holds exactly the
        bytes the row's `to` names: a stop between a limits or paper change and its signature leaves that member
        ahead of the manifest, and nothing else (round 18 red team M2). The row's approval is the checker's to judge,
        like any other row's: one that doesn't hold is its own failure, never healed."""
        try:
            from trigpoint_disc import fmt
            with open(os.path.join(self.path, fmt.log_path("lock")), "rb") as f:
                last = f.read().rstrip(b"\n").rsplit(b"\n", 1)[-1]
            row = jcs.loads(last)
            data = row.get("data") or {}
            if row.get("type") != "change" or not isinstance(data.get("target"), str):
                return None
            t = data["target"]
            member = "lock/caps.json" if t == "caps" else "papers/" + t[6:] if t.startswith("paper:") else None
            if member is None:
                return None
            fp = os.path.join(self.path, *member.split("/"))
            if data.get("to") is None:
                return (member, None) if not os.path.lexists(fp) else None
            with open(fp, "rb") as f:
                return (member, data["to"]) if fmt.digest(f.read()) == data["to"] else None
        except Exception:
            return None

    # ------------------------------------------------------------------ the place
    def P(self):
        P = place.Place(self.path)
        if self._writing and getattr(self, "_trusted", False):
            # inside a write whose guard found the place exactly as the daemon's own last checked write left it
            # (or judged a change by the disc's whole checker and took it): that check is the state the writer has
            # checked (SPEC ROLE-7), so the writer isn't asked to read every checkpoint again for each row, which made
            # a write's cost grow with the log (round 6 red team M3)
            P._trust_place = True
        return P

    def commit(self, P=None):
        """Checkpoint every log that grew, then sign the manifest, with the log key: only inside writing(), whose
        guard has found the place as the daemon left it (or whole and signed) before the write began, so what is
        signed is the daemon's own write and nothing else (round 5 H1, M1)."""
        self._sign(P or self.P())
        self._dirty = 0

    def refusal_counts(self):
        """At an hour's end (the next refusal, or the daemon's watch every few seconds): a row with the number of a
        phone's refusals that were counted and not written (round 7 reader L1)."""
        hour = int(time.time() // 3600)
        seen = self.__dict__.setdefault("_device_refusals", {})
        for k in [k for k in seen if k[1] < hour]:
            over = seen.pop(k) - DEVICE_REFUSALS_AN_HOUR
            if over > 0:
                self.append_later(DAEMON_LOG, "refused", {"why": "more-from-device", "surface": "phone",
                                                         "device": k[0], "count": over, "hour": k[1]})

    def append_later(self, log, type_, data):
        """A row written now and signed with its batch, within FLUSH_S (flush): for the calls log, where a row per tool call would
        otherwise wait on a checkpoint and a signature each (DAEMON_SPEC D17). The marker stays until it is signed, so
        a stop in between is healed at start like any write of the daemon's."""
        with self.lock, self.writing():
            seq = self.P().append(log, type_, data, fmt.now())
            if not self._dirty:
                self._dirty_since = time.time()
            self._dirty += 1
        if self._dirty >= FLUSH_ROWS:
            self.flush()
        elif not getattr(self, "_flush_due", False):
            self._flush_due = True
            t = threading.Timer(FLUSH_S, self._timed_flush)
            t.daemon = True
            t.start()
        return seq

    def _timed_flush(self):
        self._flush_due = False
        try:
            if not self._dirty:
                return
            wait = FLUSH_S - (time.time() - getattr(self, "_dirty_since", 0))
            if wait > 0.05:
                # another write signed the batch this timer was for: the rows waiting now are a new batch, given its
                # own FLUSH_S (round 18 reader L8)
                self._flush_due = True
                t = threading.Timer(wait, self._timed_flush)
                t.daemon = True
                t.start()
                return
            self.flush()
        except Exception:
            pass                                         # the next write, or the daemon's watch, signs them

    def flush_due(self):
        """The watch's flush: only rows waiting FLUSH_S or longer, so each signing (a member for good) holds a batch
        (round 17 reader M1)."""
        if self._dirty and time.time() - getattr(self, "_dirty_since", 0) >= FLUSH_S:
            self.flush()

    def flush(self):
        """Sign the rows append_later wrote: within FLUSH_S of the first (the timer and the watch), at FLUSH_ROWS, at
        a run's end, at a clean stop, and before anything reads the disc as a whole (an export, a check)."""
        with self.lock:
            if self._dirty:
                with self.writing():
                    self.commit()

    def disc_full(self):
        """(members, limit) when the place holds more than DISC_RESERVE of the members a disc may hold, else None:
        past it the agent's calls stop, so the owner's approvals, lifts and an export can still be recorded (round
        16 red team H2). Counted at most once a minute."""
        now = time.time()
        if now - getattr(self, "_members_at", 0) > 60:
            try:
                self._members_n = len(self.P().member_files(read=False))
            except Exception:
                self._members_n = getattr(self, "_members_n", 0)
            self._members_at = now
        n = getattr(self, "_members_n", 0)
        return (n, fmt.MAX_MEMBERS) if n > DISC_RESERVE * fmt.MAX_MEMBERS else None

    def _sign(self, P):
        P.checkpoint(self._seed)
        try:
            P.sign(self._seed, before_write=self._stash_manifest)
        except TypeError:
            P.sign(self._seed)                           # a disc library from before before_write
        self._note_signed()
        self._keep_checked()

    # the signature checks that held, kept in the daemon's own state between runs, so a place of many checkpoints
    # isn't checked whole again at each start (round 19 state M3). Digests of exactly what was checked, never texts.
    def _state_mac(self, b):
        """A MAC over a state note, keyed from the log key, so a note the daemon didn't write never carries trust:
        only the log key's holder makes one (round 21 L6)."""
        import hashlib
        import hmac
        k = hashlib.sha256(b"trigpoint-daemon state note\x00" + bytes(self._seed)).digest()
        return hmac.new(k, b, hashlib.sha256).digest()

    def _checked_path(self):
        return os.path.join(os.path.dirname(self.marker), "checked.bin") if self.marker else None

    def _load_checked(self):
        p = self._checked_path()
        if not (p and os.path.exists(p)):
            return
        try:
            with open(p, "rb") as f:
                b = f.read(32 * 400001)
            import hmac
            body, mac = b[:-32], b[-32:]
            if len(b) < 32 or len(body) % 32 or not hmac.compare_digest(mac, self._state_mac(body)):
                return                                   # not the daemon's own note: every check is made afresh
            place.remember_checked(body[i:i + 32] for i in range(0, len(body), 32))
        except OSError:
            pass

    def _keep_checked(self):
        p = self._checked_path()
        if not p or not hasattr(place, "checked_held"):
            return
        held = place.checked_held()
        if len(held) < getattr(self, "_checked_kept", 0) + 200 and getattr(self, "_checked_kept", 0):
            return                                       # written again once 200 more have held
        try:
            tmp = p + ".tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "wb") as f:
                body = b"".join(held[-400000:])
                f.write(body + self._state_mac(body))
            os.replace(tmp, p)
            self._checked_kept = len(held)
        except OSError:
            pass

    # ------------------------------------------------------------------ who writes the place
    def fingerprint(self):
        """Every file of the place, with its size, inode and change time (ctime: set by the system on every write, and
        not put back by setting a file's times, as mtime is) and its folders' too: what the daemon last left it as
        (round 6 red team L2)."""
        out = []
        for root, dirs, files in os.walk(self.path):
            dirs.sort()
            for f in sorted(files) + ["."]:
                p = os.path.join(root, f)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                out.append((os.path.relpath(p, self.path), st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_ino,
                            st.st_mode))
        return tuple(out)

    def guard(self):
        """Called before every call the door asks about, before every write, and by the watcher: if anything but
        the daemon changed the place since its last write, the disc's checker judges it. Still whole and signed
        (the owner's own tools, with the log key): taken as it is. Anything else (rows not signed, a member deleted
        or changed, a row that doesn't hold): the place is unsound, and every call is refused until the owner looks
        (round 5 H1, M1)."""
        with self.lock:
            if self._writing:
                return
            try:
                fp = self.fingerprint()
            except OSError as e:
                self._transient(e)
                return
            if fp == self._own_fp:
                if getattr(self, "_unsound_transient", False):
                    self.unsound = None                  # readable again, as the daemon left it (round 15 red M1)
                    self._unsound_transient = False
                return
            if self.unsound and fp == getattr(self, "_unsound_fp", None):
                return                                   # judged as it stands already
            # changed again (the owner finishing a checkpoint and sign with the disc's own tools, or putting the
            # place back from an export): judged afresh, and a place that holds again is taken (round 6 M4)
            from trigpoint_disc import check as checker
            try:
                disc, rep = checker.read_place(self.path)
                fails = checker.check(disc, rep).failures
            except OSError as e:
                self._transient(e)                       # too many files open, a disk hiccup: not a changed place
                return
            except Exception as e:
                self.unsound = "the place was changed and the checker couldn't read it (%s)" % type(e).__name__
                self._unsound_fp = fp
                self._unsound_transient = False
                return
            if fails:
                self.unsound = "the place was changed by something other than the daemon: %s" % str(fails[0])[:200]
                self._unsound_fp = fp
                self._unsound_transient = False
            else:
                self.unsound = None
                self._own_fp = fp

    def _transient(self, e):
        """The place couldn't be read just now (no file handles left, a disk hiccup): calls are refused while that
        lasts, and it clears by itself when the place reads again as the daemon left it (round 15 red team M1)."""
        if not self.unsound or getattr(self, "_unsound_transient", False):
            self.unsound = "the place couldn't be read just now (%s); calls wait until it can" % type(e).__name__
            self._unsound_transient = True

    @contextlib.contextmanager
    def writing(self):
        """Every write of the daemon's: the place checked first, a marker kept while rows wait for their signature
        (so a stop mid-write is healed at start, and nothing else is), the place's new state remembered after."""
        with self.lock:
            outer = self._writing == 0
            if outer:
                self.guard()
                self._trusted = self._own_fp is not None and not self.unsound and self.fingerprint() == self._own_fp
                if self.unsound:
                    raise Refused(409, "The place isn't sound (%s), so the daemon writes nothing to it until you look."
                                  % self.unsound, "unsound")
                self._mark("writing")
            self._writing += 1
            ok = False
            try:
                yield
                ok = True
            finally:
                self._writing -= 1
                if outer:
                    self._trusted = False
                    self._own_fp = self.fingerprint()
                    if ok and not self.unsound and not self._dirty:
                        self._clear_marker()     # a write that failed keeps it: its rows are healed at start (L1)
                    elif ok:
                        # rows wait for their batch, and no write is in flight: the marker names how far each log
                        # is the daemon's, so a start signs those rows and nothing anyone added after (r19 M5)
                        self._mark("idle")

    def _log_tails(self):
        """Each log's [start, size, digest of its bytes from start]: start is its size when last signed, so the digest
        covers exactly the rows waiting for their batch (round 21 fixes M1)."""
        out = {}
        signed = getattr(self, "_signed", {})
        d = os.path.join(self.path, "logs")
        try:
            names = os.listdir(d)
        except OSError:
            return out
        for n in names:
            if not n.endswith(".jsonl"):
                continue
            fp = os.path.join(d, n)
            start = signed.get(n[:-6], 0)
            try:
                with open(fp, "rb") as f:
                    f.seek(start)
                    tail = f.read()
            except OSError:
                continue
            import hashlib
            out[n[:-6]] = [start, start + len(tail), hashlib.sha256(tail).hexdigest()]
        return out

    def _note_signed(self):
        self._signed = self._log_sizes()

    def _log_sizes(self):
        d = os.path.join(self.path, "logs")
        out = {}
        try:
            for n in os.listdir(d):
                if n.endswith(".jsonl"):
                    out[n[:-6]] = os.lstat(os.path.join(d, n)).st_size
        except OSError:
            pass
        return out

    def _mark(self, state):
        """The marker: "writing" while a write is in flight (its rows may run past what the marker names, and a row
        may be cut), "idle" while rows only wait for their batch (nothing past what it names is the daemon's)."""
        if not self.marker:
            return
        # written whole and synced, then put in place: a marker cut part-way never reads as some other state
        # (round 21 fixes M2)
        tmp = self.marker + ".tmp"
        with open(tmp, "w") as f:
            f.write(json.dumps({"state": state, "tails": self._log_tails()}))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.marker)

    def _marker_says(self):
        """(state, {log: [start, size, digest]}) from the marker; an empty or old marker reads as a write in flight,
        naming no tails."""
        try:
            with open(self.marker) as f:
                m = json.loads(f.read() or "{}")
            tails = {k: [int(v[0]), int(v[1]), str(v[2])] for k, v in (m.get("tails") or {}).items()}
            return m.get("state", "writing"), tails
        except (OSError, ValueError, TypeError, AttributeError, IndexError, KeyError):
            return "writing", {}

    def _marker_legacy(self):
        try:
            with open(self.marker) as f:
                m = json.loads(f.read() or "{}")
            return "logs" in m and "tails" not in m      # round 22 fixes L4
        except (OSError, ValueError, TypeError):
            return False

    def _beyond_marker(self):
        """A log whose waiting rows aren't exactly what the daemon wrote: changed, dropped or added to while it was
        down. Idle: the waiting rows must be byte for byte what the marker's digest names, and nothing past them.
        Writing: the same for the rows before the write in flight, and past them at most what one write adds (three
        rows a log). Such rows are never signed (round 19 state M5; round 21 fixes M1, M2)."""
        import hashlib
        state, tails = self._marker_says()
        if not tails:
            # a marker from before tails (an upgrade) or an empty one: nothing to hold the rows to, as before tails
            return None if state == "writing" or self._marker_legacy() else "the marker"
        for log, size in self._log_sizes().items():
            t = tails.get(log)
            if t is None:
                if state == "idle":
                    return log
                # a log the write in flight began: as bounded as any other (round 22 fixes M2)
                t = [0, 0, hashlib.sha256(b"").hexdigest()]
            start, was, dg = t
            try:
                with open(os.path.join(self.path, "logs", log + ".jsonl"), "rb") as f:
                    f.seek(start)
                    tail = f.read()
            except OSError:
                return log
            if len(tail) < was - start or hashlib.sha256(tail[:was - start]).hexdigest() != dg:
                return log
            extra = tail[was - start:]
            if state == "idle" and extra:
                return log
            if extra.count(b"\n") > 3:
                return log
        return None

    def _clear_marker(self):
        if self.marker:
            try:
                os.remove(self.marker)
            except OSError:
                pass

    def agent(self):
        return self.P().agent()

    def roles(self):
        return self.P().roles_in_force()

    def approvers(self):
        return self.roles()["approvers"]

    def approver_by_credential(self, credential_id):
        for k in self.approvers().values():
            if k.kind == "webauthn-es256" and k.credential_id == credential_id:
                return k
        return None

    def tail(self, log):
        P = self.P()
        try:
            return P._tail(log)[1]
        except place.NotUsable:
            return fmt.GENESIS

    def rows(self, log):
        """The log's rows; a line that isn't a row is no row, and never stops the owner's surfaces (round 5 L2)."""
        try:
            return self.P().rows(log, strict=False)
        except place.NotUsable:
            return []
        except Exception:
            out = []
            for ln in (self.P().read(fmt.log_path(log)) or b"").split(b"\n")[:-1]:
                try:
                    r = jcs.loads(ln)
                except Exception:
                    continue
                if isinstance(r, dict) and isinstance(r.get("type"), str) and isinstance(r.get("data"), dict):
                    out.append(r)
            return out

    # ------------------------------------------------------------------ proposals
    def proposals(self):
        """[{id, target, sha256, status, decided}] from the growth log, oldest first."""
        out, by = [], {}
        for r, dg in self._growth_rows_with_digests():
            d = r.get("data") or {}
            if r.get("type") == "propose" and "id" in d:
                by[d["id"]] = {"id": d["id"], "target": d.get("target"), "sha256": d.get("sha256"), "status": "waiting",
                               "proposed_at": r.get("time"), "via": d.get("via")}
                out.append(by[d["id"]])
            elif r.get("type") in ("accept", "decline") and d.get("id") in by and self._decided_by_owner(dg, r):
                # only a decision an approver's approval holds for is the owner's (round 4 H2)
                by[d["id"]].update(status="accepted" if r["type"] == "accept" else "declined", decided_at=r["time"])
                if r["type"] == "decline":
                    by[d["id"]].update(reason=r["data"]["decision"].get("reason"),
                                       line=r["data"]["decision"].get("line"))
        return out

    def _decided_by_owner(self, dg, r):
        hit = self._decisions_seen.get(dg)
        if hit is None:
            try:
                d = r["data"]["decision"]
                roles = self.P().roles_in_force(d["lock_row"])
                hit = roles is not None and R.approval_problem(r["data"]["approval"], A.decision_hash(d),
                                                               roles["approvers"]) is None
            except Exception:
                hit = False
            self._decisions_seen[dg] = hit
        return hit

    def proposal_text(self, pid):
        b = self.P().read("growth/" + pid)
        if b is None:
            raise Refused(404, "No such proposal.", "no-such-proposal")
        return b

    # ------------------------------------------------------------------ decisions
    def _call(self, op, args, source, time_=None):
        P = self.P()
        if op == "accept":
            return P.decide(args["id"], True, source, time_)
        if op == "decline":
            return P.decide(args["id"], False, source, time_, reason=args["reason"], line=args.get("line", ""))
        if op == "caps":
            self._stash(jcs.dumps(args["caps"]))
            return P.change_caps(args["caps"], source, time_, args.get("growth"), args.get("note"))
        if op == "paper":
            if args["content"] is not None:
                self._stash(args["content"] if isinstance(args["content"], bytes) else
                            str(args["content"]).encode("utf-8"))
            return P.change_paper(args["name"], args["content"], source, time_, args.get("growth"), args.get("note"))
        if op == "roles":
            return P.change_roles(args["log"], args["owners"], args["approvers"], source, time_)
        raise Refused(400, "Unknown decision.", "unknown-op")

    def propose(self, op, args, content=b"", ttl=None):
        """Build the decision for op with the disc's writer, nothing written. Returns (decision, H hex, signers).
        One open decision per op and args at a time, made again once it expires or its place moves on."""
        ttl = ttl or self.ttl
        with self.lock:
            now = time.time()
            for h, od in list(self.open.items()):
                if od["expires"] < now - 3600:
                    del self.open[h]                     # long gone: an hour after it expired
                elif od["op"] == op and od["key"] == _key(op, args) and h not in self.used and \
                        od["expires"] > now and self._still_placed(od["decision"]):
                    return od["decision"], h, od["signers"]
            # an older decision for the same thing stays known, so its approval, if it comes, is refused as expired
            # or overtaken, never as unknown (pass lines 5, 12)
            issued = fmt.now()
            expires = R.later(issued, ttl)
            try:
                self._call(op, args, R.Propose(issued, expires, R.random_nonce()))
            except place.Proposed as e:
                h = A.decision_hash(e.decision).hex()
                self.open[h] = {"decision": e.decision, "op": op, "args": args, "key": _key(op, args),
                                "content": content, "expires": now + ttl * 60, "signers": e.signers,
                                "statement": getattr(e, "statement", None)}
                return e.decision, h, e.signers
            except (place.DiscError, R.KeyProblem, ValueError) as e:
                raise Refused(409, "That can't be decided now: %s" % e, "not-decidable") from None
            raise Refused(500, "The disc's writer made no decision.", "no-decision")

    def roles_change(self, add=(), remove=()):
        """The decision for a roles statement adding or removing approvers (D6), for an owner key to approve
        elsewhere. add: Keys; remove: (kind, fingerprint) ids. Owners and the log key stay as they are."""
        r = self.roles()
        approvers = dict(r["approvers"])
        for kid in remove:
            approvers.pop(tuple(kid), None)
        for k in add:
            approvers[k.id] = k
        if not approvers:
            raise Refused(409, "A disc keeps at least one approver.", "no-approvers")
        return self.propose("roles", self._roles_args(add, remove), ttl=ROLES_TTL_MINUTES)

    def _roles_args(self, add, remove):
        r = self.roles()
        approvers = dict(r["approvers"])
        for kid in remove:
            approvers.pop(tuple(kid), None)
        for k in add:
            approvers[k.id] = k
        return {"log": r["log"], "owners": list(r["owners"].values()), "approvers": list(approvers.values()),
                "ids": sorted("%s:%s" % k for k in approvers)}

    def adopt_roles(self, decision, add, remove):
        """A roles decision made before a restart, brought back to record an owner's approval of it: its statement
        is made again from the same change, and the disc's writer judges the decision and the approval as made."""
        h = A.decision_hash(decision).hex()
        if h in self.open or h in self.used:
            return h
        signers = sorted("%s:%s" % k for k in self.roles()["owners"])
        # it keeps the time it was made to expire at, so an approval after that is refused as expired (L13)
        self.open[h] = {"decision": decision, "op": "roles", "args": self._roles_args(add, remove), "key": "adopted",
                        "content": b"", "expires": fmt.time_seconds(decision["expires_at"]) or 0, "signers": signers}
        return h

    def withdraw(self, h):
        """An open decision taken back by the daemon (a pending phone unpaired): its approval is then refused as not
        open."""
        with self.lock:
            self.open.pop(h, None)

    def recorded(self, h):
        """True if a row of the disc already holds the decision with hash h (a replay after a restart)."""
        for log in ("growth", "lock", DAEMON_LOG):
            for r in self.rows(log):
                d = r["data"].get("lift") if r["type"] == "lift" else r["data"].get("decision")
                if isinstance(d, dict):
                    try:
                        if A.decision_hash(d).hex() == h:
                            return True
                    except Exception:
                        pass
        return False

    def decision_file(self, h):
        """What an owner's signing tool takes (trigpoint-disc approve): the decision, its hash, and the facts a
        tool needs to refuse a key it must not sign with (SPEC APR-16)."""
        od = self.view(h)
        return {"decision": od["decision"], "h": h, "challenge": A.b64url(bytes.fromhex(h)),
                "roles": {"log_key": [R.label("ed25519", self.roles()["log"].fingerprint)],
                          "may_approve": od["signers"]}}

    def _still_placed(self, d):
        """The decision's place is still the disc's: its log has not moved on, nor the logs it names. A roles
        decision's growth_row is overtaken only by a growth decision (an accept or a decline) after it, as the disc's
        writer judges it (SPEC ROLE-8): a proposal doesn't overtake it (round 4 M2)."""
        if d["after_row"] != self._after_row(d) or d.get("lock_row", self.tail("lock")) != self.tail("lock"):
            return False
        if "growth_row" not in d:
            return True
        seen = d["growth_row"] == fmt.GENESIS
        for r, dg in self._growth_rows_with_digests():
            if seen and r["type"] in ("accept", "decline"):
                return False
            if dg == d["growth_row"]:
                seen = True
        return seen

    def _growth_rows_with_digests(self):
        try:
            lines = (self.P().read(fmt.log_path("growth")) or b"").split(b"\n")[:-1]
        except place.NotUsable:
            return []
        out = []
        for ln in lines:
            try:
                r = jcs.loads(ln)
            except Exception:
                continue
            if isinstance(r, dict) and isinstance(r.get("data"), dict):
                out.append((r, fmt.digest(ln)))
        return out

    def _after_row(self, decision):
        item = decision["item"]
        return self.tail("growth" if item.startswith(R.ITEM_PROPOSAL) else "lock")

    def view(self, h):
        od = self.open.get(h)
        if not od:
            raise Refused(404, "That decision isn't open. Look again.", "not-open")
        return od

    def record(self, h, approval, surface, device=None):
        """An approval recorded (any route: the page, the command line's approval, a key file), then the daemon told,
        outside every lock, so the allowlist's ticks follow the caps (round 9 review, M1)."""
        out = self._record(h, approval, surface, device)
        if self.on_recorded:
            try:
                self.on_recorded(out.get("op"))
            except Exception:
                pass
        return out

    def _record(self, h, approval, surface, device=None):
        """Record an approved decision. approval: the disc's approval object (SPEC 11), made elsewhere. Every
        refusal is a row of the daemon log; none writes a disc row."""
        _hash_form(h)
        with self.lock:
            dh = "sha256:" + h
            od = self.open.get(h)
            if h in self.used or (not od and self.recorded(h)):
                self.refuse("already-used", dh, surface, device)
                raise Refused(409, "Already used. That decision has been made.", "already-used")
            if not od:
                self.refuse("not-open", dh, surface, device)
                raise Refused(404, "That decision isn't open. Look again.", "not-open")
            if od["expires"] < time.time():
                self.refuse("expired", dh, surface, device)
                raise Refused(410, "Expired. Look at it again and decide afresh.", "expired")
            if not self._still_placed(od["decision"]):
                self.refuse("overtaken", dh, surface, device)
                raise Refused(409, "Something else happened first. Look again and approve.", "overtaken")
            appr_key = (approval.get("kind"), approval.get("key")) if isinstance(approval, dict) else None
            if appr_key not in [("%s" % k[0], k[1]) for k in self._may(od)]:
                sk = self.approvers().get(appr_key) if appr_key else None
                if sk is not None and getattr(sk, "scope", None) is not None:
                    # an approver whose scope doesn't hold this row: the disc never names it a signer (ROLE-9)
                    self.refuse("out-of-scope", dh, surface, device)
                    raise Refused(403, "That approver's scope (%s) doesn't let it approve this." % ", ".join(sk.scope),
                                  "out-of-scope")
                self.refuse("not-an-approver", dh, surface, device)
                raise Refused(403, "That key isn't one the disc lets approve this, so it can't.", "not-an-approver")
            problem = R.approval_problem(approval, bytes.fromhex(h), self._may_keys(od))
            if problem:
                self.refuse("does-not-hold", dh, surface, device, rule=problem[0])
                raise Refused(403, "The approval didn't check out (%s)." % problem[0], "does-not-hold")
            scope = getattr(R, "scope_problem", None)
            row_type = {"accept": "accept", "decline": "decline", "roles": "roles"}.get(od["op"], "change")
            sp = scope(self._may_keys(od)[appr_key], row_type) if scope else None
            if sp is not None:
                # a scoped approver (a standby) approves only what its scope holds (the disc's ROLE-9, D22)
                self.refuse("out-of-scope", dh, surface, device, rule=sp[0])
                raise Refused(403, "That approver's scope doesn't let it approve this: %s." % sp[1], "out-of-scope")
            with self.writing():
                try:
                    seq = self._call(od["op"], od["args"], R.Given(od["decision"], approval), fmt.now())
                except (place.DiscError, ValueError) as e:
                    self.refuse("writer-refused", dh, surface, device)
                    raise Refused(409, "The disc refused it: %s" % e, "writer-refused") from None
                self.used.add(h)
                del self.open[h]
                self.commit()
            return {"log": "growth" if od["op"] in ("accept", "decline") else "lock", "seq": seq, "hash": h,
                    "op": od["op"], "args": {k: v for k, v in od["args"].items() if k in ("id", "name")}}

    def _may(self, od):
        """The (kind, fingerprint) of each key the roles at the decision's place authorise for it."""
        return [tuple(s.split(":", 1)) for s in od["signers"]]

    def _may_keys(self, od):
        d = od["decision"]
        P = self.P()
        if od["op"] == "roles":
            pool = P.roles_in_force()["owners"]
        elif "lock_row" in d:
            pool = P.roles_in_force(d["lock_row"])["approvers"]
        else:
            pool = P.roles_in_force()["approvers"]
        return pool

    # ------------------------------------------------------------------ the daemon log
    def append(self, type_, data):
        with self.lock, self.writing():
            P = self.P()
            seq = P.append(DAEMON_LOG, type_, data, fmt.now())
            self.commit(P)
            return seq, self.tail(DAEMON_LOG)

    def refuse(self, why, decision_hash, surface, device=None, rule=None):
        if device:
            # a phone's refusals are rows up to 20 an hour; past that they are counted, not written, so a lost phone
            # sending again and again can't fill the record (round 6 red team M4)
            self.refusal_counts()
            hour = int(time.time() // 3600)
            seen = self.__dict__.setdefault("_device_refusals", {})
            n = seen.get((device, hour), 0) + 1
            seen[(device, hour)] = n
            if n == DEVICE_REFUSALS_AN_HOUR + 1:
                # the first one not written says so at once, so a stop before the hour ends still leaves a row
                # (round 8 reader L4)
                self.append_later(DAEMON_LOG, "refused", {"why": "more-from-device", "surface": surface,
                                                         "device": device, "hour": hour, "count": "counted"})
            if n > DEVICE_REFUSALS_AN_HOUR:
                return None, None
        data = {"why": why, "surface": surface}
        if decision_hash:
            data["decision"] = decision_hash
        if device:
            data["device"] = device
        if rule:
            data["rule"] = rule
        # signed with the next write, or within seconds: a run of refusals is one checkpoint, not one each (round 6
        # red team M3, M4)
        seq = self.append_later(DAEMON_LOG, "refused", data)
        return seq, None

    # ------------------------------------------------------------------ pause and lift (DAEMON_SPEC D4)
    def pause(self, by, surface, reason, job=None, limit=None, period=None, signed=None):
        """A pause row. reason is the whole line the agent gets too (D12): lines are kept under 400 characters where
        they are made. limit and period name a limit's pause: a lift of it waives that limit for that period."""
        data = {"by": by, "surface": surface, "reason": reason[:400]}
        if job:
            data["job"] = job
        if limit:
            data["limit"], data["period"] = limit, period
            if signed is not None:
                # whether the owner had signed this limit when it paused: a standby lifts only those, whatever is
                # signed after (round 14 stranger M1)
                data["signed"] = 1 if signed else 0
        return self.append("pause", data)

    def waived(self):
        """{(limit, period)} for pauses of a limit that an approver lifted: the owner chose to let that period go
        past that limit (D12, "lift once"); a standby's lift of a burst (calls_per_min) counts the same (D22, Amendment
        11). A limits change the owner signs after the lift ends it: the owner's latest word on the limits holds from
        then (round 4 stranger M4)."""
        caps_at = max([r["time"] for r in self.rows("lock") if r["type"] == "change" and
                       r["data"].get("target") == "caps"] or [""])
        from . import standby as SB
        out, by = set(), {}
        for dg, r in self._daemon_rows():
            if r.get("type") == "pause" and isinstance(r.get("data"), dict):
                by[dg] = dict(r["data"], _at=str(r.get("time", "")))
            elif r.get("type") == "lift" and isinstance(r.get("data"), dict) and \
                    isinstance(r["data"].get("lift"), dict) and self._lift_holds(dg, r):
                d = by.get(r["data"]["lift"].get("pause_row")) or {}
                if r["data"].get("standby") and d.get("limit") not in SB.ONE_SHOT:
                    continue                             # a standby lifts a burst only: nothing else it lifted waives
                # a standby's lift of a burst waives it for the rest of its period, the run (or the UTC day with no
                # run open), as an owner's lift does: the agent carries on to the end of its run (Amendment 11)
                # a lift waives the limit that paused, as it stood then: limits signed since the pause (the owner
                # changing the limit, then lifting to go on) are never waived by it (round 6 M2)
                if d.get("limit") and d["_at"] > caps_at:
                    out.add((d["limit"], d.get("period")))
        return out

    def _lift_holds(self, dg, r):
        """A lift row counts only if its lift object is in form and approved by an approver of the roles as of its
        lock_row (check_lift), cached by the row's digest: a row written into the place by anyone else lifts nothing
        (round 4 H1)."""
        hit = self._lifts_seen.get(dg)
        if hit is None:
            try:
                hit = check_lift(r["data"]["lift"], r["data"].get("approval"), self.P(), want="lift") is None
            except Exception:
                hit = False
            self._lifts_seen[dg] = hit
        return hit

    def _daemon_rows(self):
        try:
            lines = (self.P().read(fmt.log_path(DAEMON_LOG)) or b"").split(b"\n")[:-1]
        except place.NotUsable:
            lines = []
        out = []
        for ln in lines:
            try:
                r = jcs.loads(ln)
            except Exception:
                continue                                 # a line that isn't a row is no row (round 4 H1)
            if isinstance(r, dict):
                out.append((fmt.digest(ln), r))
        return out

    def latch(self):
        """{"paused": bool, "pause_row": digest or None, "reason", "since"} from the daemon log."""
        state = {"paused": False, "pause_row": None, "reason": "", "since": None, "job": None}
        P = self.P()
        try:
            lines = (P.read(fmt.log_path(DAEMON_LOG)) or b"").split(b"\n")[:-1]
        except place.NotUsable:
            lines = []
        for ln in lines:
            try:
                r = jcs.loads(ln)
                t, data = r["type"], r["data"]
            except Exception:
                continue
            if t == "pause" and not state["paused"] and isinstance(data, dict):
                state = {"paused": True, "pause_row": fmt.digest(ln), "reason": str(data.get("reason", "")),
                         "since": r.get("time"), "job": data.get("job"), "limit": data.get("limit"),
                         "period": data.get("period"), "signed": data.get("signed"), "line": ln.decode("utf-8")}
            elif t == "lift" and state["paused"] and isinstance(data, dict) and isinstance(data.get("lift"), dict) \
                    and data["lift"].get("pause_row") == state["pause_row"] and self._lift_holds(fmt.digest(ln), r):
                state = {"paused": False, "pause_row": None, "reason": "", "since": None, "job": None}
        if self.local_pause and not state["paused"]:
            state = {"paused": True, "pause_row": None, "reason": self.local_pause, "since": None, "job": None}
        return state

    def lift_object(self, item="lift"):
        """The lift object for the pause in force: built here, approved elsewhere (D4). item "keep": the same object
        for keeping the pause (a standby's other answer, D22): recorded, and it lifts nothing."""
        with self.lock:
            st = self.latch()
            if not st["paused"]:
                raise Refused(409, "It isn't paused.", "not-paused")
            if st["pause_row"] is None:
                raise Refused(409, "This pause holds in the running daemon only (the place won't take a row), so "
                              "nothing can lift it until the place is sound and the daemon restarts.", "local-pause")
            for h, od in list(self.open.items()):
                if od["op"] == item and h not in self.used:
                    d = od["decision"]
                    if od["expires"] > time.time() and d["pause_row"] == st["pause_row"] and \
                            d["lock_row"] == self.tail("lock"):
                        return d, h
                    if od["expires"] < time.time() - 3600:
                        del self.open[h]
            issued = fmt.now()
            d = {"v": 1, "agent": self.agent(), "item": item, "action": "approve", "target": "latch",
                 "pause_row": st["pause_row"], "lock_row": self.tail("lock"), "issued_at": issued, "expires_at": R.later(issued, self.ttl), "nonce": R.random_nonce()}
            h = A.decision_hash(d).hex()
            signers = sorted("%s:%s" % k for k in self.approvers())
            self.open[h] = {"decision": d, "op": item, "args": {}, "key": item, "content": b"",
                            "expires": time.time() + self.ttl * 60, "signers": signers}
            return d, h

    def call_object(self, ask_id, target):
        """The decision for one call a tool marked "ask every time" asks for (D17): it binds the lock row, like a
        lift, and expires in ten minutes. Its item names the ask (call:<id>), its target the tool and destination."""
        with self.lock:
            for h, od in list(self.open.items()):
                if od["op"] == "call" and od["args"].get("ask") == ask_id and h not in self.used:
                    d = od["decision"]
                    if od["expires"] > time.time() and d["lock_row"] == self.tail("lock"):
                        return d, h
            issued = fmt.now()
            d = {"v": 1, "agent": self.agent(), "item": "call:" + ask_id, "action": "approve", "target": target,
                 "lock_row": self.tail("lock"), "issued_at": issued, "expires_at": R.later(issued, self.ttl),
                 "nonce": R.random_nonce()}
            h = A.decision_hash(d).hex()
            signers = sorted("%s:%s" % k for k in self.approvers())
            self.open[h] = {"decision": d, "op": "call", "args": {"ask": ask_id}, "key": "call:" + ask_id,
                            "content": b"", "expires": time.time() + self.ttl * 60, "signers": signers}
            return d, h

    def record_call(self, h, approval, surface, device=None):
        """Record the approval of one asked call: a `call` row of the daemon log. Its ask is then allowed, once."""
        _hash_form(h)
        with self.lock:
            dh = "sha256:" + h
            od = self.open.get(h)
            if h in self.used:
                self.refuse("already-used", dh, surface, device)
                raise Refused(409, "Already used.", "already-used")
            if not od or od["op"] != "call" or (self.ask_open and not self.ask_open(od["args"]["ask"])):
                # an ask the agent was already told no to (declined, or unanswered ten minutes) can't be approved
                # after (round 7 red team L4)
                self.refuse("not-open", dh, surface, device)
                raise Refused(404, "That call isn't waiting. Look again.", "not-open")
            d = od["decision"]
            if od["expires"] < time.time() or d["expires_at"] < fmt.now():
                self.refuse("expired", dh, surface, device)
                del self.open[h]
                raise Refused(410, "Expired. The agent was told no.", "expired")
            if d["lock_row"] != self.tail("lock"):
                self.refuse("overtaken", dh, surface, device)
                del self.open[h]
                raise Refused(409, "Something else happened first. Look again and approve.", "overtaken")
            why = check_lift(d, approval, self.P(), want="call")
            if why and why[0] == "scope":
                # a standby's signature on an asked call: out of its scope, as on its own route (round 20 L4)
                self.refuse("out-of-scope", dh, surface, device, rule="ROLE-9")
                raise Refused(403, "The approval didn't check out (%s)." % why[1], "out-of-scope")
            if why:
                self.refuse("does-not-hold", dh, surface, device, rule=why[0])
                raise Refused(403, "The approval didn't check out (%s)." % why[1], "does-not-hold")
            self.used.add(h)
            del self.open[h]
            seq, _ = self.append("call", {"call": d, "approval": approval, "surface": surface})
            return {"log": DAEMON_LOG, "seq": seq, "hash": h, "ask": od["args"]["ask"]}

    def standby_reason(self, item, approval, now=None):
        """For a lift or keep approved by a scoped approver (a standby, D22): why it may act now, or Refused. An
        approver with no scope (a person's passkey or key) needs no reason. The rules are the owner's, in the signed
        limits' standby block; with none, the standby never acts."""
        key = self.approvers().get((approval.get("kind"), approval.get("key"))) if isinstance(approval, dict) else None
        if key is None or getattr(key, "scope", None) is None:
            return None
        from . import standby as SB
        caps = jcs.loads(self.P().read("lock/caps.json") or b"{}")
        st = self.latch()
        pause = self.standby_pause(st)
        if pause.get("held_by_hand"):
            raise Refused(403, "Someone paused by hand on top of this pause, so the standby leaves it for a person.",
                          "held-by-hand")
        if pause["kept_by_owner"]:
            raise Refused(403, "The owner signed to keep this pause, so the standby leaves it.", "kept-by-owner")
        if item == "keep" and pause.get("kept_by_standby"):
            raise Refused(409, "The standby kept this pause already.", "kept-already")   # once a pause (L3)
        why = SB.due(caps.get("standby"), pause, now or time.time())
        if why is None:
            raise Refused(403, "The standby may not act on this pause now: the owner's hand-over rules (quiet hours, "
                          "time unanswered, urgent jobs) don't hand it over, or no standby is set.", "standby-not-due")
        if item == "lift" and not SB.liftable(pause, caps):
            raise Refused(403, "The standby may lift only a pause the limits made, for a limit the owner signed, once "
                          "for that limit in its period; this one waits for a person.", "standby-not-liftable")
        if item == "keep":
            # why it kept rather than lifted, beside why it acted (round 14 stranger L5)
            not_lift = ("it lifted this limit once already in its period" if pause.get("lifted_before") else
                        "the limit was a default when it paused" if pause.get("signed_at_pause") == 0 else
                        "a pause by hand waits for a person" if str(pause.get("reason", "")).startswith(
                            "paused by hand") else
                        "a lift can't help a limit that adds up" if pause.get("limit") not in SB.ONE_SHOT else None)
            if not_lift:
                why = "%s; kept: %s" % (why, not_lift)
        return why

    def standby_pause(self, st=None):
        """The pause in force, as the standby's rules read it: when, which job, which limit and period, whether the
        owner signed to keep it, and whether a standby already lifted that limit this period (round 7 M2, M4)."""
        st = st or self.latch()
        kept = lifted = kept_standby = held = False
        for dg, r in self._daemon_rows():
            d = r.get("data") if isinstance(r.get("data"), dict) else {}
            if r.get("type") == "held" and d.get("pause_row") == st.get("pause_row"):
                held = True                              # a person paused by hand on top of it (round 9 red team M2)
            if r.get("type") == "kept" and isinstance(d.get("keep"), dict) and \
                    d["keep"].get("pause_row") == st.get("pause_row"):
                if d.get("standby"):
                    kept_standby = True                  # kept once by the standby: it doesn't sign it again (M4)
                else:
                    kept = True
            if r.get("type") == "lift" and d.get("standby") and isinstance(d.get("lift"), dict):
                pr = next((x for g, x in self._daemon_rows() if g == d["lift"].get("pause_row")), None)
                pd = pr.get("data") if pr and isinstance(pr.get("data"), dict) else {}
                if pd.get("limit") == st.get("limit") and pd.get("period") == st.get("period"):
                    lifted = True
        return {"since": fmt.time_seconds(st["since"]) if st.get("since") else time.time(), "job": st.get("job"),
                "signed_at_pause": st.get("signed"),
                "limit": st.get("limit"), "period": st.get("period"), "reason": st.get("reason"),
                "kept_by_owner": kept, "lifted_before": lifted, "kept_by_standby": kept_standby,
                "held_by_hand": held}                    # unsigned, so never shown as the owner's keep (round 10 M2)

    def lift(self, h, approval, surface, device=None):
        _hash_form(h)
        with self.lock:
            dh = "sha256:" + h
            od = self.open.get(h)
            if h in self.used:
                self.refuse("already-used", dh, surface, device)
                raise Refused(409, "Already used.", "already-used")
            if not od or od["op"] not in ("lift", "keep"):
                self.refuse("not-open", dh, surface, device)
                raise Refused(404, "That lift isn't open. Look again.", "not-open")
            d = od["decision"]
            if od["expires"] < time.time() or d["expires_at"] < fmt.now():
                self.refuse("expired", dh, surface, device)
                del self.open[h]
                raise Refused(410, "Expired. Look again.", "expired")
            # a lift binds the pause it lifts and the roles it is judged by: other daemon rows (a refusal, say) don't
            # overtake it (M2); a new lock row does (L4)
            if d["pause_row"] != self.latch()["pause_row"] or d["lock_row"] != self.tail("lock"):
                self.refuse("overtaken", dh, surface, device)
                del self.open[h]
                raise Refused(409, "Something else happened first. Look again and approve.", "overtaken")
            why = check_lift(d, approval, self.P(), want=od["op"])
            if why:
                self.refuse("does-not-hold", dh, surface, device, rule=why[0])
                raise Refused(403, "The approval didn't check out (%s)." % why[1], "does-not-hold")
            try:
                standby = self.standby_reason(od["op"], approval)
            except Refused as e:
                self.refuse(e.why, dh, surface, device)
                raise
            self.used.add(h)
            del self.open[h]
            row = {"lift" if od["op"] == "lift" else "keep": d, "approval": approval, "surface": surface}
            if standby:
                row["standby"] = standby                 # on the record as the standby's, with its reason (D22)
            seq, _ = self.append("lift" if od["op"] == "lift" else "kept", row)
            if od["op"] == "lift":
                self.lift_seq = getattr(self, "lift_seq", 0) + 1   # read by the gate under the keeper's lock (r17 L2)
            out = {"log": DAEMON_LOG, "seq": seq, "hash": h, "op": od["op"], "standby": standby}
        # outside the keeper's lock: on_lift takes the gate's, and the gate takes the keeper's to judge a call, so
        # holding both in this order deadlocked a lift landing during a call (round 16 reader H1)
        if out["op"] == "lift" and self.on_lift:
            self.on_lift()
        if self.on_pause_end:
            try:
                self.on_pause_end(out["op"])             # what was tried again while paused, counted onto the record
            except Exception:
                pass
        return out


def _healable(f):
    """A checker failure that a stop between a row and its signature leaves, and nothing else: a log's file is new or
    longer than the manifest says, its rows have no checkpoint yet, or the manifest's time and log list are behind."""
    msg = getattr(f, "msg", "")
    if (f.cls, f.must) == ("bad-growth", "GROW-4") and "manifest's growth.proposals" in msg:
        return True                                      # the manifest's list of proposals is behind, nothing more
    if f.cls == "manifest-edited":
        return True                                      # manifest.json written, manifest.sig not yet (round 19 M1)
    return (f.cls, f.must) in (("unsigned-rows", "WIT-4"), ("bad-manifest", "MAN-3"), ("bad-manifest", "PWIT-1")) or \
        (f.cls, f.must) in (("added-member", "MEM-3"), ("changed-member", "MEM-4")) and \
        ("'logs/" in msg or "'witness/" in msg or "'growth/" in msg)


def _own_member(f, own):
    """The checker's failures for the member the last change row wrote, and for that member only: the member ahead
    of the manifest, and the manifest's caps or papers behind the ledger's replay at that one place (round 18 M2)."""
    if not own:
        return False
    member = own[0]
    msg = getattr(f, "msg", "")
    if member == "lock/caps.json":
        named = "'lock/caps.json'" in msg or msg.startswith("lock/caps.json ")
        replay = "manifest's caps:" in msg
    else:
        name = member[len("papers/"):]
        named = ("'%s'" % member) in msg or ("paper %r " % name) in msg
        replay = "manifest's papers (differs at %s)" % name in msg
    if (f.cls, f.must) == ("bad-lock", "LOCK-3"):
        return replay
    if own[1] is None:
        return named and f.cls == "removed-member"
    return named and (f.cls, f.must) in (("added-member", "MEM-3"), ("changed-member", "MEM-4"),
                                         ("changed-member", "LOCK-1"), ("changed-member", "MAN-4"),
                                         ("added-member", "MAN-4"))


def _hash_form(h):
    """A decision hash is 64 lowercase hex digits; anything else is refused with no row (D5: rows hold digests)."""
    if not isinstance(h, str) or len(h) != 64 or any(c not in "0123456789abcdef" for c in h):
        raise Refused(400, "That isn't a decision hash.", "bad-form")


def _key(op, args):
    return jcs.dumps({k: (v if isinstance(v, (str, int, dict, list)) or v is None else repr(v))
                      for k, v in args.items() if k not in ("content", "log", "owners", "approvers")}).decode()


def check_lift(d, approval, P, want=None):
    """None if d is a lift object in form approved by an approver of the roles as of its lock_row, else
    (code, why). Used when recording, and by check_lifts on an export."""
    item = d.get("item") if isinstance(d, dict) else None
    kind = "call" if isinstance(item, str) and item.startswith("call:") else item
    fields = CALL_FIELDS if kind == "call" else LIFT_FIELDS
    if not isinstance(d, dict) or set(d) != set(fields) or d.get("v") != 1 or kind not in SCOPE_WORD or \
            d.get("action") != "approve" or (kind != "call" and d.get("target") != "latch") or \
            (kind == "call" and not (isinstance(d.get("target"), str) and 0 < len(d["target"]) <= 300)):
        return ("form", "the decision object is not in form")
    if want is not None and kind != want:
        # a lift row carries a lift, a kept row a keep, a call row a call: a keep signed by an approver never lifts
        # (round 8 reader M3)
        return ("form", "the decision is a %s, not a %s" % (kind, want))
    if d["agent"] != P.agent():
        return ("agent", "the lift is for another disc")
    if not (isinstance(d["nonce"], str) and R.NONCE.fullmatch(d["nonce"])) or not d["issued_at"] < d["expires_at"]:
        return ("form", "the lift's nonce or times are not in form")
    roles = P.roles_in_force(d["lock_row"])
    if roles is None:
        return ("lock_row", "the lift names no lock row with roles in force")
    problem = R.approval_problem(approval, A.decision_hash(d), roles["approvers"])
    if problem:
        return problem
    key = roles["approvers"][(approval["kind"], approval["key"])]
    if getattr(key, "scope", None) is not None and SCOPE_WORD[kind] not in key.scope:
        return ("scope", "the approver's scope (%s) doesn't hold %s (the disc's ROLE-9)" % (", ".join(key.scope),
                                                                                             SCOPE_WORD[kind]))
    return None


def check_lifts(path):
    """[(seq, None or (code, why))] for every lift row of a disc's daemon log (a place, or an exported .disc file):
    each lift object approved by an approver of the roles as of its lock_row, that lock row being the lock log's last
    when the lift was recorded; lifting a pause that was in force (the latest pause, not lifted before); used once."""
    if os.path.isfile(path):
        import shutil
        import tempfile
        tmp = tempfile.mkdtemp(prefix="tpd-check-")
        try:                                             # the imported copy holds papers: it goes when checked (L14)
            place.import_disc(path, os.path.join(tmp, "place"))
            return check_lifts(os.path.join(tmp, "place"))
        finally:
            shutil.rmtree(tmp, True)
    P = place.Place(path)
    data = P.read(fmt.log_path(DAEMON_LOG)) or b""
    # a lift is judged by the roles in the lock log: only a place that passes the disc's own checker has roles worth
    # judging by, so on one that fails, every lift fails with it (round 5 L2)
    from trigpoint_disc import check as checker
    try:
        disc, rep = checker.read_place(path)
        fails = checker.check(disc, rep).failures
    except Exception as e:
        fails = ["the checker couldn't read it (%s)" % type(e).__name__]
    unsound = ("place", "the place fails its own checker, so no lift in it can be trusted: %s" % str(fails[0])[:200]) \
        if fails else None
    lines = data.split(b"\n")[:-1]
    digests = [fmt.digest(x) for x in lines]
    lock = []
    for ln in (P.read(fmt.log_path("lock")) or b"").split(b"\n")[:-1]:
        try:
            lock.append((jcs.loads(ln)["time"], fmt.digest(ln)))
        except Exception:
            continue
    out, nonces, open_pause = [], set(), None
    pauses, standby_lifted, held = {}, set(), set()
    for i, ln in enumerate(lines):
        try:
            r = jcs.loads(ln)
        except Exception:
            continue                                     # a line that isn't a row is no row (round 5 L2)
        if not isinstance(r, dict) or not isinstance(r.get("data"), dict):
            continue                                     # nor is JSON that isn't a row's object (round 6 L2)
        if r["type"] == "pause":
            pauses[digests[i]] = r["data"]
        if r["type"] == "held":
            held.add(r["data"].get("pause_row"))
        if r["type"] == "pause" and open_pause is None:
            open_pause = digests[i]
        if r["type"] in ("kept", "call"):
            # a keep and an asked call's approval are checked from the export too (round 8 red team L6)
            want = "keep" if r["type"] == "kept" else "call"
            obj, ap = r["data"].get(want), r["data"].get("approval")
            why = unsound or (check_lift(obj, ap, P, want=want) if isinstance(obj, dict) else
                              ("form", "the %s row holds no decision object" % r["type"]))
            if why is None and r["time"] > obj["expires_at"]:
                why = ("expired", "recorded after it expired")
            if why is None and obj["nonce"] in nonces:
                why = ("nonce", "its nonce was used before")
            if isinstance(obj, dict) and isinstance(obj.get("nonce"), str):
                nonces.add(obj["nonce"])
            out.append((i, why))
            continue
        if r["type"] != "lift":
            continue
        d, appr = r["data"].get("lift"), r["data"].get("approval")
        why = unsound or (check_lift(d, appr, P, want="lift") if isinstance(d, dict) else
                          ("form", "the lift row holds no lift object"))
        if why is None and isinstance(appr, dict):
            k = (P.roles_in_force(d["lock_row"]) or {}).get("approvers", {}).get((appr.get("kind"), appr.get("key")))
            if k is not None and getattr(k, "scope", None) is not None and not r["data"].get("standby"):
                why = ("standby", "a lift by a scoped approver (a standby) carries the reason it was handed over")
            elif k is not None and getattr(k, "scope", None) is not None:
                # what a standby may lift, checked from the export too (round 11 red team L3): a burst of a limit,
                # not a pause by hand or held by hand, once for that limit in its period
                from . import standby as SB
                pd = pauses.get(d.get("pause_row")) or {}
                lp = (pd.get("limit"), pd.get("period"))
                if pd.get("limit") not in SB.ONE_SHOT or pd.get("by") != "the limits" or pd.get("signed") == 0:
                    why = ("standby-lift", "a standby lifted a pause it may not lift (only a burst the limits made)")
                elif d.get("pause_row") in held:
                    why = ("standby-lift", "a standby lifted a pause someone held by hand")
                elif lp in standby_lifted:
                    why = ("standby-lift", "a standby lifted that limit a second time in its period")
                else:
                    standby_lifted.add(lp)
        if why is None and d["pause_row"] != open_pause:
            why = ("pause_row", "the lift names no pause in force when it was recorded")
        last_lock = [dg for t, dg in lock if t <= r["time"]]
        if why is None and d["lock_row"] != (last_lock[-1] if last_lock else fmt.GENESIS):
            why = ("lock_row", "the lift was judged by roles other than those in force when it was recorded")
        if why is None:
            open_pause = None
        if why is None and d["nonce"] in nonces:
            why = ("nonce", "the lift's nonce was used before")
        if why is None and r["time"] > d["expires_at"]:
            why = ("expired", "the lift was recorded after it expired")
        if isinstance(d, dict) and isinstance(d.get("nonce"), str):
            nonces.add(d["nonce"])
        out.append((i, why))
    return out


def webauthn_approval(key, assertion):
    """The disc's approval object (SPEC 11) for a WebAuthn assertion from a surface: {credentialId,
    authenticatorData, clientDataJSON, signature}, each base64url as the browser gives it."""
    try:
        return {"kind": "webauthn-es256", "key": key.fingerprint,
                "sig": b64(unb64u(assertion["signature"])),
                "credential_id": b64(unb64u(assertion.get("credentialId") or assertion["cred"])),
                "authenticator_data": b64(unb64u(assertion["authenticatorData"])),
                "client_data_json": b64(unb64u(assertion["clientDataJSON"]))}
    except (KeyError, TypeError, ValueError):
        raise Refused(400, "That approval is not in the form a passkey gives.", "bad-form") from None
