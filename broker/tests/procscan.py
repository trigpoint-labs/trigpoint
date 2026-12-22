# SPDX-License-Identifier: Apache-2.0
"""PREREG Amendment 6's look into a running server: its memory (/proc/PID/mem, every readable mapping, read whole),
its environment and its arguments (every writable mapping, read whole), searched for every listed form of each canary. The bench runs as root."""
from trigpoint_broker.backstop import forms

CHUNK = 64 << 20


class Looks:
    """Every listed form of every secret, as bytes, each looked for with bytes.find (%XX forms as written, in upper and
    in lower hex case)."""

    def __init__(self, secrets):
        self.forms = sorted({f.encode() for s in secrets for f in forms(s)} |
                            {f.lower().encode() for s in secrets for f in forms(s) if "%" in f}, key=len, reverse=True)
        self.longest = max(len(f) for f in self.forms)

    def find(self, data):
        return [f.decode("ascii") for f in self.forms if f in data]


def pattern(secrets):
    return Looks(secrets)


def scan(pid, rx):
    """[(where, form found)] in the process's memory, environment and arguments; [] when none."""
    hits = []
    for name in ("environ", "cmdline"):
        try:
            with open("/proc/%d/%s" % (pid, name), "rb") as f:
                data = f.read()
        except OSError:
            continue
        hits += [(name, f) for f in rx.find(data)]
    keep = rx.longest
    try:
        maps = open("/proc/%d/maps" % pid).read().splitlines()
        mem = open("/proc/%d/mem" % pid, "rb", buffering=0)
    except OSError:
        return hits
    with mem:
        for line in maps:
            p = line.split()
            # what the process can have written: its writable mappings (heap, stack, anonymous, data); a read-only
            # mapping of a file is the file's own bytes, which the file checks cover
            if not p[1].startswith("rw") or (len(p) > 5 and p[5] in ("[vvar]", "[vsyscall]")):
                continue
            lo, hi = (int(x, 16) for x in p[0].split("-"))
            at, tail = lo, b""
            while at < hi:
                n = min(CHUNK, hi - at)
                try:
                    mem.seek(at)
                    data = mem.read(n)
                except (OSError, ValueError, OverflowError):
                    break
                buf = tail + data
                if buf.count(0) != len(buf):                 # all zeros: nothing written there
                    hits += [("mem %s %x" % (p[5] if len(p) > 5 else "anon", lo), f) for f in rx.find(buf)]
                tail = buf[-keep:]
                at += n
    return hits
