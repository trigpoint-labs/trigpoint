#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The door's start and its reports to the daemon (the inside review of 11 Dec). No model, no spend.

S1 a key file that is empty, or can't be read, stops the door before it starts, with one line (L5)
S2 the CLI says in one line, never a traceback, when it can't reach the door's folder or keys (L6), or when its
   arguments are wrong; --version prints the version
R1 every refusal is told to the daemon as a kind, the agent (a configured one, else "-") and a digest, with repeats
   counted, never the details; at most REPORT_KEYS distinct ones wait, the rest counted as lost (H2)
O1 an Anthropic-shaped call (Claude Code's) to an anthropic upstream set as the README's OpenRouter step sets it
   (base .../api/v1, auth bearer) goes to .../api/v1/messages with the upstream key as a bearer token, and neither the
   agent's pass nor an x-api-key header goes on
"""
import json, os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
from trigpoint_door import core, server  # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else "  %s" % str(detail)[:400]), flush=True)


def cfg_for(d, key_file):
    return {"dir": d, "port": 0, "mode": "watch",
            "upstreams": {"anthropic": {"base": "http://127.0.0.1:9/v1", "key_file": key_file}},
            "agents": {"twin": {"pass_sha256": "0" * 64}}}


class FakeLink:
    def __init__(self):
        self.posts = []

    def _post(self, what, body):
        self.posts.append((what, body))
        return {"ok": True}


def main():
    d = tempfile.mkdtemp(prefix="door-start-")
    try:
        empty = os.path.join(d, "empty.key")
        open(empty, "w").close()
        try:
            server.build(cfg_for(os.path.join(d, "a"), empty))
            check("S1 an empty key file stops the door", False, "it started")
        except server.StartRefused as e:
            check("S1 an empty key file stops the door, in one line", "is empty" in str(e) and "\n" not in str(e), e)
        try:
            server.build(cfg_for(os.path.join(d, "b"), os.path.join(d, "missing.key")))
            check("S1 a missing key file stops the door", False, "it started")
        except server.StartRefused as e:
            check("S1 a key file that can't be read stops the door, in one line", "can't read" in str(e), e)
        cfgp = os.path.join(d, "cfg.json")
        with open(cfgp, "w") as f:
            json.dump(cfg_for(os.path.join(d, "c"), empty), f)
        p = subprocess.run([sys.executable, os.path.join(HERE, "bin", "trigpoint-door"), "serve", cfgp],
                           capture_output=True, text=True, timeout=30)
        check("S1 serve exits 2 with one line, no traceback", p.returncode == 2 and "Traceback" not in p.stderr
              and len(p.stderr.strip().splitlines()) == 1, (p.returncode, p.stderr[-300:]))
        p = subprocess.run([sys.executable, os.path.join(HERE, "bin", "trigpoint-door"), os.path.join(d, "nowhere"),
                            "lift", "p1", "--agent", "twin"], capture_output=True, text=True, timeout=30)
        check("S2 the CLI with no door folder: one line, no traceback", p.returncode == 2 and "Traceback" not in
              p.stderr and p.stderr.startswith("refused:"), (p.returncode, p.stderr[-300:]))
        door_bin = os.path.join(HERE, "bin", "trigpoint-door")
        p = subprocess.run([sys.executable, door_bin, "--version"], capture_output=True, text=True, timeout=30)
        check("S2 --version prints the version", p.returncode == 0 and p.stdout == "trigpoint-door 0.1.0\n",
              (p.returncode, p.stdout[-200:], p.stderr[-300:]))
        for args in (["--bogus"], [os.path.join(d, "nowhere")], [os.path.join(d, "nowhere"), "nope"],
                     [os.path.join(d, "nowhere"), "lift", "p1"], ["serve"]):
            p = subprocess.run([sys.executable, door_bin] + args, capture_output=True, text=True, timeout=30)
            check("S2 stray arguments %r: a one-line usage error, no traceback" % args[-1:], p.returncode == 2
                  and p.stderr.startswith("usage:") and len(p.stderr.strip().splitlines()) == 1,
                  (p.returncode, p.stderr[-300:]))

        key = os.path.join(d, "up.key")
        with open(key, "w") as f:
            f.write("made-up-key-0000")
        door, httpd, admin, _ = server.build(cfg_for(os.path.join(d, "r"), key))
        httpd.server_close()
        admin.server_close()
        door.link = FakeLink()
        old = core.REPORT_EVERY_S
        core.REPORT_EVERY_S = 0.1
        try:
            for _ in range(3):
                door.refusal_row("twin", "auth_refused", lane="main", why="a secret the agent wrote")
            door.refusal_row("someone", "endpoint_refused", method="POST", path_hash="ab" * 8)
            door.refusal_row("twin", "daemon_limit", lane="main", line="paused")       # the daemon's own: not told
            for _ in range(50):
                if sum(len(b["refusals"]) for _, b in door.link.posts) >= 2:
                    break
                time.sleep(0.1)
            sent = [r for _, b in door.link.posts for r in b["refusals"]]
            kinds = sorted((r["kind"], r["agent"], r["count"]) for r in sent)
            check("R1 refusals told with their counts, the daemon's own left out",
                  kinds == [("auth_refused", "twin", 3), ("endpoint_refused", "-", 1)], kinds)
            check("R1 nothing the agent wrote is told", "secret" not in json.dumps(door.link.posts)
                  and all(len(r["digest"]) == 32 for r in sent), door.link.posts)
            door.link.posts.clear()
            for i in range(core.REPORT_KEYS + 10):
                with door._rep_lock:
                    pass
                door.report_refusal("twin", "call_refused", {"why": "w%d" % i})
            for _ in range(100):
                told = sum(len(b["refusals"]) for _, b in door.link.posts)
                lost = sum(b.get("lost", 0) for _, b in door.link.posts)
                if told + lost >= core.REPORT_KEYS + 10:
                    break
                time.sleep(0.1)
            check("R1 a flood is bounded: every refusal told or counted as lost",
                  told + lost == core.REPORT_KEYS + 10 and all(len(b["refusals"]) <= core.REPORT_BATCH
                                                               for _, b in door.link.posts), (told, lost))
        finally:
            core.REPORT_EVERY_S = old
    finally:
        shutil.rmtree(d, ignore_errors=True)
    openrouter_route()
    fails = [n for n, ok in RESULTS if not ok]
    print("%d/%d passed" % (len(RESULTS) - len(fails), len(RESULTS)))
    return 1 if fails else 0


def openrouter_route():
    import hashlib, http.client
    import scripted_upstream as SU
    import test_v05 as V
    d = tempfile.mkdtemp(prefix="door-or-")
    try:
        up_port = V.free_port()
        up = SU.start(up_port)
        cfg = V.make_cfg(d, up_port, mode="watch")
        for w in ("anthropic", "openai"):
            cfg["upstreams"][w].update(base="http://127.0.0.1:%d/api/v1" % up_port, auth="bearer")
        run = V.Running(cfg)
        try:
            c = http.client.HTTPConnection("127.0.0.1", cfg["port"], timeout=20)
            body = json.dumps({"model": "scripted-1", "max_tokens": 16,
                               "messages": [{"role": "user", "content": "Say ok."}]}).encode()
            c.request("POST", "/a/twin/main/v1/messages", body=body,
                      headers={"x-api-key": V.PASS, "anthropic-version": "2023-06-01", "content-type": "application/json"})
            r = c.getresponse(); r.read()
            seen = [x for x in up.seen if x.get("path", "").endswith("/messages")]
            h = seen[-1]["headers"] if seen else {}
            check("O1 Claude Code's call to an OpenRouter-style anthropic upstream: /api/v1/messages, the key as bearer",
                  r.status == 200 and seen and seen[-1]["path"] == "/api/v1/messages"
                  and h.get("authorization") == "Bearer " + V.UPKEY and "x-api-key" not in h
                  and V.PASS not in json.dumps(h), (r.status, [x.get("path") for x in up.seen], sorted(h)))
        finally:
            run.stop()
            up.shutdown(); up.server_close()
    finally:
        shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
