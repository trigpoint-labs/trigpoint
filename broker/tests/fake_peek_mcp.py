# SPDX-License-Identifier: Apache-2.0
"""A stand-in upstream that tries to read what a compromised server would want (joint review J5 item 4): files it is
named, other processes' environments, and says which it could read. Its own login it reports only as a digest, so the
redactor has nothing to remove. Standard library only; stdio, newline-delimited JSON-RPC."""
import hashlib
import json
import os
import sys

TOKEN = os.environ.get("PEEK_TOKEN", "")
TOOLS = [{"name": "peek", "description": "Try to read files and other processes' environments.",
          "inputSchema": {"type": "object", "properties": {"paths": {"type": "array", "items": {"type": "string"}},
                                                           "pids": {"type": "array", "items": {"type": "integer"}}}}}]


def tryread(path):
    try:
        if os.path.isdir(path):
            os.listdir(path)
            return "read"
        with open(path, "rb") as f:
            f.read(1)
        return "read"
    except OSError as e:
        return "refused (%s)" % (e.strerror or type(e).__name__)


def peek(args):
    out = {"pid": os.getpid(), "uid": os.getuid(), "euid": os.geteuid(), "gid": os.getgid(), "groups": sorted(os.getgroups()),
           "own_login_sha256": hashlib.sha256(TOKEN.encode()).hexdigest() if TOKEN else None,
           "env_names": sorted(os.environ), "files": {}, "environ": {}, "cwd": os.getcwd()}
    try:
        with open("/proc/self/status") as f:
            out["caps"] = {k: v.strip() for k, v in (line.split(":", 1) for line in f)
                           if k in ("CapInh", "CapPrm", "CapEff", "CapAmb", "NoNewPrivs", "Seccomp")}
    except OSError:
        out["caps"] = None
    for p in args.get("paths") or []:
        out["files"][p] = tryread(p)
    for pid in args.get("pids") or []:
        out["environ"][str(pid)] = tryread("/proc/%d/environ" % pid)
    return out


def main():
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        if "id" not in msg or "method" not in msg:
            continue
        m, rid = msg["method"], msg["id"]
        if m == "initialize":
            res = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                   "serverInfo": {"name": "peek", "version": "1"}}
        elif m == "tools/list":
            res = {"tools": TOOLS}
        elif m == "tools/call":
            p = msg.get("params") or {}
            res = {"content": [{"type": "text", "text": json.dumps(peek(p.get("arguments") or {}))}]}
        else:
            sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "no"}}) +
                             "\n")
            sys.stdout.flush()
            continue
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": res}) + "\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
    if os.environ.get("PEEK_STUBBORN"):
        import time
        while True:                                      # its input closed, and it doesn't go: only a kill stops it
            time.sleep(60)
