# SPDX-License-Identifier: Apache-2.0
"""The door's link to the Trigpoint daemon, which holds the owner's limits (the disc's caps).

Before the door forwards a call it asks the daemon, which holds an amount for the call and counts it. After a paid
reply the door settles the hold with what the reply cost and how long it was; a call that never left the door
releases its hold. The daemon decides which job a call is (the one run its runner marked open, else "default"): the
lane, which the agent picks, plays no part.

Fail closed: if the daemon can't be asked, the call is refused with a line that says so. A settlement the daemon
hasn't heard yet is kept in a file in the door's folder and sent before the next call, so neither a daemon restart
nor a door restart loses spend; one the daemon refuses as malformed is logged and dropped, never retried forever.

Config: "daemon": {"url": "http://127.0.0.1:7781", "token_file": "/etc/trigpoint-door/daemon.token",  # its own copy
                   "timeout_s": 2}
"""
import hashlib
import hmac
import http.client
import json
import os
import threading
import time
import urllib.parse


class DaemonLink:
    def __init__(self, cfg, folder):
        u = urllib.parse.urlsplit(cfg.get("url", "http://127.0.0.1:7781"))
        if u.scheme != "http" or u.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("the daemon link is to this machine only, over http to 127.0.0.1")
        self.port = u.port or 80
        with open(cfg["token_file"]) as f:
            self.token = f.read().strip()
        self.timeout = float(cfg.get("timeout_s", 2))
        self.owed_path = os.path.join(folder, "daemon_owed.json")
        self.lock = threading.Lock()
        self.dropped = 0
        try:
            with open(self.owed_path) as f:
                self.owed = [x for x in json.load(f) if isinstance(x, dict)]
        except (OSError, ValueError):
            self.owed = []

    def _post(self, path, body):
        """One call to the daemon. The token never leaves the door: the request carries a fresh nonce and an HMAC of
        it, the path and the body under the token, and the answer counts only if it carries the HMAC of the same
        nonce and the answer's body. Whatever else listens on the port (the daemon stopped, something took its port)
        learns nothing and can't say yes (round 4 M5)."""
        raw = json.dumps(body).encode()
        nonce = "%010d" % int(time.time()) + os.urandom(11).hex()     # its time first: never good after a restart
        mac = hmac.new(self.token.encode(), b"door-ask\n%s\n%s\n" % (nonce.encode(), path.encode()) + raw,
                       hashlib.sha256).hexdigest()
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=self.timeout)
        try:
            c.request("POST", "/api/door/" + path, body=raw,
                      headers={"Host": "localhost:%d" % self.port, "X-TP-Door-Nonce": nonce, "X-TP-Door-Mac": mac,
                               "Content-Type": "application/json"})
            r = c.getresponse()
            data = r.read(65536)
            want = hmac.new(self.token.encode(), b"daemon-answer\n%s\n" % nonce.encode() + data,
                            hashlib.sha256).hexdigest()
            if not hmac.compare_digest(want, r.getheader("X-TP-Daemon-Mac") or ""):
                raise OSError("the answer isn't the daemon's")      # any answer, a 400 too (round 5 L1)
            if r.status == 400:
                return None                              # malformed, the daemon says: never retried
            if r.status != 200:
                raise OSError("the daemon answered %d" % r.status)
            return json.loads(data)
        finally:
            c.close()

    def _save(self):
        tmp = self.owed_path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(self.owed, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.owed_path)

    def _flush(self):
        """Send what is owed, oldest first. False if the daemon can't be reached."""
        with self.lock:
            while self.owed:
                item = self.owed[0]
                try:
                    out = self._post(item["what"], item["body"])
                except (OSError, ValueError, http.client.HTTPException):
                    return False
                if out is None:
                    self.dropped += 1
                self.owed.pop(0)
                self._save()
            return True

    def check(self, model, max_out):
        """(hold, None) if the daemon lets the call through, else (None, the one line the agent and the owner get)."""
        if not self._flush():
            return None, "refused: the daemon can't be reached to count the last call, so no call goes out"
        mt = max_out if isinstance(max_out, (int, float)) and not isinstance(max_out, bool) else None
        try:
            # how long this door waits, so the daemon holds nothing for a call it has already refused (daemon r19 M4)
            out = self._post("check", {"model": model, "max_tokens": mt, "wait_s": self.timeout})
        except (OSError, ValueError, http.client.HTTPException):
            return None, "refused: the daemon that holds the limits can't be reached, so no call goes out"
        if out is None:
            return None, "refused: the daemon did not read the call's facts"
        if out.get("ok"):
            return out.get("hold"), None
        return None, str(out.get("line") or "refused by the daemon")[:400]

    def peek(self):
        """None if the daemon is reachable, not paused and its place sound, else the line: for a free request (count
        tokens) that must not go out while the agent is stopped, and must never pause it either (round 6 L10)."""
        try:
            out = self._post("peek", {})
        except (OSError, ValueError, http.client.HTTPException):
            return "refused: the daemon that holds the limits can't be reached, so no call goes out"
        if out is None:
            return "refused: the daemon did not read the request"
        return None if out.get("ok") else str(out.get("line") or "refused by the daemon")[:400]

    def settle(self, hold, usd, out_tokens, cut=None):
        """usd None: the reply wasn't read (it may have reached the upstream): the daemon counts the call at its hold.
        cut: why the door cut the reply (too big, too slow): the daemon counts it and pauses, its length unknown."""
        if not hold:
            return
        body = {"hold": hold, "usd": None if usd is None else round(float(usd), 6),
                "out_tokens": out_tokens if isinstance(out_tokens, int) else None}
        if cut:
            body["cut"] = str(cut)[:80]
        with self.lock:
            self.owed.append({"what": "settle", "body": body})
            self._save()
        self._flush()

    def release(self, hold):
        if not hold:
            return
        with self.lock:
            self.owed.append({"what": "release", "body": {"hold": hold}})
            self._save()
        self._flush()
