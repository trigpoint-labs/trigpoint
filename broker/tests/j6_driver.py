# SPDX-License-Identifier: Apache-2.0
"""Run by test_review_j6 as the broker's test user with its unit's capabilities (setpriv): does one thing a broker
does, and prints what came of it as one JSON line. argv[1]: the checkout; argv[2]: a JSON spec.

  {"do": "start", "conf": {...upstream...}}           start the peek stand-in as the broker would, and peek
  {"do": "confine", "config": {...}, "server_uid": N, "server_gid": N, "other_uid": N, "root_file": PATH,
   "other_file": PATH}             set the filter as serve does, then try what a broker taken over would
  {"do": "serve", "config_path": PATH, "machine": "x"}  run serve on a machine the filter doesn't know: refused?"""
import json
import os
import sys

sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
spec = json.loads(sys.argv[2])
out = {}


def attempt(fn):
    """fn run in a child process: "worked", or "refused: why"."""
    r, w = os.pipe()
    pid = os.fork()
    if pid == 0:
        os.close(r)
        try:
            fn()
            os.write(w, b"worked")
        except OSError as e:
            os.write(w, ("refused: %s" % (e.strerror or e)).encode())
        os._exit(0)
    os.close(w)
    os.waitpid(pid, 0)
    got = os.read(r, 1000).decode()
    os.close(r)
    return got


if spec["do"] == "start":
    from trigpoint_broker.upstream import StartError, Upstream
    up = Upstream("peek", spec["conf"], spec.get("token"), None, None, None, spec.get("broker_home"))
    try:
        up.start()
    except StartError as e:
        out = {"started": False, "why": str(e)}
    else:
        r = up.call("peek", {"paths": [], "pids": []}, 10)
        out = dict(json.loads(r["content"][0]["text"]), started=True)
        up.stop()
elif spec["do"] == "confine":
    from trigpoint_broker import confine
    out["set"] = confine.confine(spec["config"])
    with open("/proc/self/status") as f:
        out["status"] = {k: v.strip() for k, v in (line.split(":", 1) for line in f) if k in ("Seccomp", "NoNewPrivs")}

    def become(uid, gid, path):
        def fn():
            os.setgroups([])
            os.setresgid(gid, gid, gid)
            os.setresuid(uid, uid, uid)
            if path:
                with open(path) as f:
                    f.read()
        return fn
    out["root"] = attempt(become(0, 0, spec["root_file"]))
    out["other"] = attempt(become(spec["other_uid"], spec["other_uid"], spec["other_file"]))
    out["server"] = attempt(become(spec["server_uid"], spec["server_gid"], None))
    out["userns"] = attempt(lambda: os.unshare(os.CLONE_NEWUSER))
    out["groups"] = attempt(lambda: os.setgroups([0]))
elif spec["do"] == "serve":
    import contextlib
    import io
    from trigpoint_broker import cli, confine
    confine.platform.machine = lambda: spec["machine"]
    with contextlib.redirect_stderr(io.StringIO()) as err:
        rc = cli.main(["serve", "--config", spec["config_path"]])
    out = {"rc": rc, "err": err.getvalue()}
print(json.dumps(out), flush=True)
