#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The day ledger, end to end through a running door and the scripted upstream (no spend).

P1 calls on the aux lane count toward the day limit: once it is spent the agent is paused, and the ledger is the
   same after a restart
P2 a streamed reply whose caller disconnects early is still recorded, with its cost, in the day ledger
P3 the live request path lets at most max_inflight calls per agent reach the upstream at the same time
"""
import json, os, shutil, socket, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402

RESULTS = []
USAGE = {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120, "cost": 0.60}


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:300]}"), flush=True)


def p1(root, up, up_port):
    d = tempfile.mkdtemp(dir=root)
    cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_day_usd": 1.0}})
    run = V.Running(cfg)
    went = []
    for i in range(4):
        n0 = len(up.seen)
        V.post(cfg["port"], "aux", V.oai([{"role": "user", "content": "q%d" % i}]), headers=V.spec_hdr({"text": "t", "usage": USAGE}))
        went.append(len(up.seen) > n0)
    paused = [r for r in run.door.log.rows() if r["type"] == "pause"]
    day = {k: dict(v) for k, v in run.door.env.day.items()}
    run.stop()
    run2 = V.Running(cfg)
    day2 = {k: dict(v) for k, v in run2.door.env.day.items()}
    run2.stop()
    check("P1 aux calls count toward the day limit; once spent, the agent is paused and later calls stay home",
          went[:2] == [True, True] and not any(went[2:]) and paused, (went, len(paused)))
    check("P1 the day ledger is the same after a restart", day and day == day2, (day, day2))


def p2(root, up, up_port):
    d = tempfile.mkdtemp(dir=root)
    cfg = V.make_cfg(d, up_port)
    run = V.Running(cfg)
    body = json.dumps(V.oai([{"role": "user", "content": "s"}], stream=True)).encode()
    spec = {"text": "word " * 200, "usage": USAGE, "stream": True, "piece_delay": 0.3}
    hdrs = {"Content-Type": "application/json", "Authorization": "Bearer " + V.PASS, "Content-Length": str(len(body))}
    hdrs.update(V.spec_hdr(spec))
    req = ("POST /a/twin/main/v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1\r\n"
           + "".join(f"{k}: {v}\r\n" for k, v in hdrs.items()) + "\r\n").encode() + body
    s = socket.create_connection(("127.0.0.1", cfg["port"]), timeout=10)
    s.sendall(req)
    first = s.recv(256)                       # take the start of the reply, then leave
    s.close()
    time.sleep(2.5)                           # the door finishes reading the upstream on its own
    resp = [r for r in run.door.log.rows() if r["type"] == "response"]
    day = sum(v["cost"] for v in run.door.env.day.values())
    run.stop()
    check("P2 a reply the caller left early is still recorded with its cost",
          first and resp and abs(resp[-1].get("cost", 0) - 0.60) < 1e-6 and abs(day - 0.60) < 1e-6, (len(first), resp[-1:] if resp else None, day))


def p3(root, up, up_port):
    d = tempfile.mkdtemp(dir=root)
    cfg = V.make_cfg(d, up_port, agent_extra={"max_inflight": 4})
    run = V.Running(cfg)
    up.max_active = 0
    out = []

    def one(i):
        try:
            code, data = V.post(cfg["port"], "main", V.oai([{"role": "user", "content": "p%d" % i}]),
                                headers=V.spec_hdr({"text": "t", "delay": 1.0}))
            out.append(b"[trigpoint-door]" in data)
        except Exception as e:
            out.append(type(e).__name__)
    th = [threading.Thread(target=one, args=(i,)) for i in range(12)]
    for t in th:
        t.start()
    for t in th:
        t.join(30)
    run.stop()
    check("P3 at most 4 calls per agent reach the upstream at once; the rest are told so",
          up.max_active <= 4 and out.count(True) >= 1 and len(out) == 12, (up.max_active, out))


def main():
    root = tempfile.mkdtemp(prefix="b49p-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        for f in (p1, p2, p3):
            try:
                f(root, up, up_port)
            except Exception as e:
                check(f"{f.__name__} ran without error", False, f"{type(e).__name__}: {e}")
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
