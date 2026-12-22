# SPDX-License-Identifier: Apache-2.0
"""Headless passes: an opaque 256-bit bearer, one per agent and harness, for this broker's address only, 30 days by
default, revocable. Only its SHA-256 is kept (STATE/passes.json, 0600); the pass itself is written once, to a file the
owner names, and never printed or kept.

A running broker reads the file again whenever it changes, so a pass revoked or granted from the command line counts
on its next call."""
import base64
import fcntl
import hashlib
import hmac
import os
import re
import threading
import time

from . import fsutil

DAY = 86400
DEFAULT_DAYS = 30
NOTICE_DAYS = 7                 # a pass's expiry is said this many days ahead: in status and the journal (J8 BX-L14)
PREFIX = "tpp_"
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
PASS_SHAPE = re.compile(r"tpp_[A-Za-z0-9_-]{43}")


def digest(p):
    return hashlib.sha256(p.encode("ascii", "replace")).hexdigest()


class PassBook:
    def __init__(self, state_dir, clock=time.time):
        self.path = os.path.join(state_dir, "passes.json")
        self.lock_path = os.path.join(state_dir, "passes.lock")
        self.clock = clock
        self._seen = None
        self._passes = {}
        self._mu = threading.Lock()

    # ------------------------------------------------------------------ reading
    def _load(self):
        st = fsutil.mtime(self.path)
        with self._mu:
            if st != self._seen:
                j = fsutil.read_json(self.path, {"passes": {}}) or {"passes": {}}
                self._passes = j.get("passes") or {}
                self._seen = st
            return dict(self._passes)

    def check(self, bearer, address):
        """The pass's entry, or (None, why). address: host:port the request came to (its Host header)."""
        if not isinstance(bearer, str) or not PASS_SHAPE.fullmatch(bearer):
            return None, "no pass, or not one this broker makes"
        d = digest(bearer)
        found = None
        for pid, e in self._load().items():
            if hmac.compare_digest(e.get("sha256", ""), d):
                found = dict(e, id=pid)
        if found is None:
            return None, "that pass isn't one this broker granted"
        if found.get("revoked"):
            return None, "that pass was revoked"
        if self.clock() >= found.get("expires", 0):
            return None, "that pass expired"
        if not same_address(found.get("address"), address):
            return None, "that pass is for another broker's address"
        return found, None

    def still(self, pid):
        """None while the pass with this id is good; else why not ("was revoked", "expired", "is gone"): a call
        held after its verdict is checked again with it before it is sent (J6 item 10)."""
        e = self._load().get(pid)
        if e is None:
            return "is gone"
        if e.get("revoked"):
            return "was revoked"
        if self.clock() >= e.get("expires", 0):
            return "expired"
        return None

    def list(self):
        now = self.clock()
        out = []
        for pid, e in sorted(self._load().items(), key=lambda x: x[1].get("created", 0)):
            state = "revoked" if e.get("revoked") else "expired" if now >= e.get("expires", 0) else \
                "expires soon" if e.get("expires", 0) - now < NOTICE_DAYS * DAY else "good"
            out.append({"id": pid, "agent": e.get("agent"), "harness": e.get("harness"),
                        "address": e.get("address"), "created": e.get("created"), "expires": e.get("expires"),
                        "state": state})
        return out

    # ------------------------------------------------------------------ changing (the owner's side)
    def _change(self, fn):
        fsutil.private_dir(os.path.dirname(self.path))
        fd = os.open(self.lock_path, os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX)
            j = fsutil.read_json(self.path, {"passes": {}}) or {"passes": {}}
            out = fn(j.setdefault("passes", {}))
            fsutil.write_json(self.path, j)
            return out
        finally:
            os.close(fd)

    @staticmethod
    def new_secret():
        return PREFIX + base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode()

    def grant(self, agent, harness, address, days=DEFAULT_DAYS, secret=None):
        """A new pass for one agent and harness at this broker's address: (pass, id). Any pass that agent and harness
        held here before is revoked: one per agent and harness. secret: one made (new_secret) and written out
        already, so a pass is never granted (and the old one revoked) before it is somewhere (J25 generalist G-L2)."""
        if not NAME.fullmatch(agent or "") or not NAME.fullmatch(harness or ""):
            raise ValueError("an agent's and a harness's names are 1 to 64 of letters, digits, _ . and -")
        if not isinstance(days, int) or not 1 <= days <= 90:
            raise ValueError("a pass lasts 1 to 90 days")
        secret = secret or self.new_secret()
        now = int(self.clock())

        def fn(passes):
            # v0 runs one agent on a box: the wall's rows, the walled set and broker.pass's group are that one
            # agent's (DEPLOY.md), so a live pass for another agent refuses the grant (J8 item 17)
            others = sorted({e.get("agent") for e in passes.values() if e.get("agent") != agent and
                             not e.get("revoked") and e.get("expires", 0) > now})
            if others:
                raise ValueError("v0 runs one agent on a box, and %s holds a live pass here: revoke it first (pass "
                                 "revoke ID, or pass revoke --all)" % ", ".join(map(str, others)))
            for e in passes.values():
                if e.get("agent") == agent and e.get("harness") == harness and not e.get("revoked"):
                    e["revoked"] = now
            pid = os.urandom(4).hex()
            passes[pid] = {"sha256": digest(secret), "agent": agent, "harness": harness, "address": address,
                           "created": now, "expires": now + days * DAY, "revoked": None}
            return pid
        return secret, self._change(fn)

    def revoke_all(self):
        """Every pass not yet revoked is revoked: the step after restoring the broker's state from a backup, whose
        passes.json may hold passes revoked since (J8 item 12). How many it revoked."""
        def fn(passes):
            n = 0
            for e in passes.values():
                if not e.get("revoked"):
                    e["revoked"] = int(self.clock())
                    n += 1
            return n
        return self._change(fn)

    def revoke(self, pid):
        def fn(passes):
            e = passes.get(pid)
            if e is None:
                return False
            if not e.get("revoked"):
                e["revoked"] = int(self.clock())
            return True
        return self._change(fn)


def same_address(a, b):
    """127.0.0.1:783 and localhost:783 are the same broker; nothing else is."""
    def norm(x):
        if not isinstance(x, str) or ":" not in x:
            return None
        host, _, port = x.rpartition(":")
        if host in ("localhost", "127.0.0.1"):
            host = "127.0.0.1"
        return host, port
    na, nb = norm(a), norm(b)
    return na is not None and na == nb


def write_pass_file(path, secret):
    """The pass, written once to a new file only its writer can read; the owner then installs it for the agent."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(secret + "\n")
