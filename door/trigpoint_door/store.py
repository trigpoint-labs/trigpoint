# SPDX-License-Identifier: Apache-2.0
"""The door's event log: one append-only events.jsonl per door, chained with a key the body never sees.

Rows hold hashes and counts only: no message text, no tool arguments, no results.
Each row: {"seq", "ts", "agent", "type", ...fields, "prev", "h"} where
  h = HMAC-SHA256(chain_key, prev || canonical(row without h)).
A head file (head.json) holds the last seq and h, also keyed, so a truncated tail shows.
State is whatever replaying the log gives. There is no other state file.
"""
import hashlib, hmac, json, os, threading, time

GENESIS = "0" * 64


def sha256_hex(b):
    return hashlib.sha256(b if isinstance(b, bytes) else str(b).encode()).hexdigest()


def canon(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def mac(key, *parts):
    m = hmac.new(key, digestmod=hashlib.sha256)
    for p in parts:
        m.update(p if isinstance(p, bytes) else str(p).encode())
        m.update(b"\x1f")
    return m.hexdigest()


def load_or_make_key(path):
    try:
        with open(path, "rb") as f:
            k = f.read()
        if len(k) >= 32:
            return k
    except FileNotFoundError:
        pass
    k = os.urandom(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(k)
    return k


class EventLog:
    def __init__(self, dirpath, chain_key, fsync=True):
        self.fsync = fsync
        self.dir = dirpath
        os.makedirs(dirpath, mode=0o700, exist_ok=True)
        self.path = os.path.join(dirpath, "events.jsonl")
        self.head_path = os.path.join(dirpath, "head.json")
        self.key = chain_key
        self.lock = threading.RLock()
        self.seq, self.last = -1, GENESIS
        if os.path.exists(self.path):
            ok, why, n, last = self.verify_stream()
            if last:
                self.seq, self.last = last["seq"], last["h"]
            self.opened_clean = ok
            self.open_problem = why
        else:
            self.opened_clean, self.open_problem = True, None

    def append(self, agent, type_, **fields):
        with self.lock:
            row = {"seq": self.seq + 1, "ts": round(time.time(), 3), "agent": agent, "type": type_}
            for k, v in fields.items():
                if k in row or k in ("prev", "h"):
                    k = "f_" + k
                row[k] = v
            row["prev"] = self.last
            row["h"] = mac(self.key, self.last, canon({k: v for k, v in row.items() if k != "h"}))
            line = canon(row) + "\n"
            with open(self.path, "a") as f:
                f.write(line)
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
            self.seq, self.last = row["seq"], row["h"]
            head = {"seq": self.seq, "h": self.last}
            head["mac"] = mac(self.key, "head", canon(head))
            tmp = self.head_path + ".tmp"
            with open(tmp, "w") as f:
                f.write(canon(head))
            os.replace(tmp, self.head_path)
            return row

    def rows(self):
        out = []
        if not os.path.exists(self.path):
            return out
        with open(self.path) as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
        return out

    def verify(self):
        """(ok, problem or None, rows). Detects edits, deletions, inserts, reorders and a cut tail. Holds every row:
        for the door's own start-up and checks use verify_stream (B49)."""
        rows = []
        ok, why, _, _ = self.verify_stream(rows.append)
        return ok, why, rows

    def verify_stream(self, on_row=None):
        """(ok, problem or None, count, last row). Reads the log one line at a time and hands each checked row to
        on_row, so a long log is never held in memory (B49). Rows before a break are still handed on."""
        prev, want, last = GENESIS, 0, None
        if os.path.exists(self.path):
            try:
                f = open(self.path)
            except Exception as e:
                return False, f"unreadable: {type(e).__name__}", 0, None
            with f:
                i = 0
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    i += 1
                    try:
                        r = json.loads(line)
                    except Exception as e:
                        return False, f"unreadable: {type(e).__name__}", want, last
                    if not isinstance(r, dict) or r.get("seq") != want:
                        return False, f"gap or reorder at line {i}", want, last
                    if r.get("prev") != prev:
                        return False, f"broken link at seq {want}", want, last
                    body = {k: v for k, v in r.items() if k != "h"}
                    if not hmac.compare_digest(str(r.get("h")), mac(self.key, prev, canon(body))):
                        return False, f"bad mac at seq {want}", want, last
                    prev, want, last = r["h"], want + 1, r
                    if on_row is not None:
                        on_row(r)
        try:
            with open(self.head_path) as f:
                head = json.loads(f.read())
            hm = head.pop("mac", "")
            if not hmac.compare_digest(str(hm), mac(self.key, "head", canon(head))):
                return False, "bad head mac", want, last
            if head.get("seq") != want - 1 or head.get("h") != (prev if want else head.get("h")):
                return False, f"tail cut: head says seq {head.get('seq')}, log ends at {want - 1}", want, last
        except FileNotFoundError:
            if want:
                return False, "head missing", want, last
        except Exception as e:
            return False, f"head unreadable: {type(e).__name__}", want, last
        return True, None, want, last
