# SPDX-License-Identifier: Apache-2.0
"""Which OS process is calling: asked of the root-owned peer helper (trigpoint-peerd), never of the caller.

A seat made from a process is written "p:<pid>:<start>", where start is the process start time in clock ticks, so a
reused pid is a different seat. The door can check such a seat is still alive by reading /proc/<pid>/stat, which any
user may read.
"""
import json, socket


def ask(lport, sock, timeout=0.2):
    """{"pid","uid","start",...}, {"none": true}, or None if the helper can't be reached in time."""
    try:
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(sock)
        s.sendall((json.dumps({"lport": int(lport)}) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n") and len(buf) < 1024:
            chunk = s.recv(1024)
            if not chunk:
                break
            buf += chunk
        s.close()
        ans = json.loads(buf)
        return ans if isinstance(ans, dict) else None
    except (OSError, ValueError, TypeError):
        return None


def seat_from(ans):
    if ans and isinstance(ans.get("pid"), int) and isinstance(ans.get("start"), int):
        return f"p:{ans['pid']}:{ans['start']}"
    return None


def start_of(pid):
    try:
        with open(f"/proc/{pid}/stat") as f:
            s = f.read()
        return int(s[s.rfind(")") + 2:].split()[19])
    except (OSError, ValueError, IndexError):
        return None


def alive(seat):
    """True / False for a process seat; None if the seat isn't one (no way to tell)."""
    if not isinstance(seat, str) or not seat.startswith("p:"):
        return None
    try:
        _, pid, start = seat.split(":")
        return start_of(int(pid)) == int(start)
    except ValueError:
        return None
