#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Memory and the day's count with large calls in flight. A running door (in a child process where memory or a kill is measured) and the
scripted upstream; no spend.

D5a four large calls in flight hold under 100 MiB more than one (the door's resident memory, sampled while in flight)
D5b a door killed with calls in flight restarts with each of them counted on the day
D5c a normal call counts exactly once with its real cost, before and after a restart
D5d a request to a route with no upstream writes no request or sensor rows; a fifth request while four are in flight
    writes none
D5e 600 model-refused requests: at most the cap per window in rows, the rest counted; no conversations made
D5f 500 made-up conversations leave 200; the Claude Code agent-id table stays bounded
"""
import json, os, shutil, signal, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
from trigpoint_door import core                                      # noqa: E402

RESULTS = []
MiB = 1024 * 1024


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:300]}"), flush=True)


def post(*a, **k):
    try:
        return V.post(*a, **k)
    except Exception as e:
        return None, ("CLIENT-ERROR " + type(e).__name__).encode()


def rows(door, kind):
    return [r for r in door.log.rows() if r["type"] == kind]


def child(cfg_path):
    return subprocess.Popen([sys.executable, "-I", "-c",
                             "import sys; sys.path.insert(0, %r); from trigpoint_door import server; server.main(%r)" % (HERE, cfg_path)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def wait_up(port, s=15):
    import socket
    end = time.time() + s
    while time.time() < end:
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
            return True
        except OSError:
            time.sleep(0.1)
    return False


def rss(pid):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def big_body(i):
    # about 7.5 MiB on the wire that parse to a few hundred MiB: one tiny object per three bytes, in a tool schema
    # (D6 note) under D6's 300,000-container cap, so it is parsed and forwarded; a long string fills the rest
    pad = {"type": "object", "x-pad": [{}] * 290_000, "x-fill": "f" * 6_500_000}
    return V.oai([{"role": "user", "content": "m%d" % i}],
                 tools=[{"type": "function", "function": {"name": "pad", "parameters": pad}}])


def long_post(port, body, headers):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=120)
    h = {"Content-Type": "application/json", "Authorization": "Bearer " + V.PASS}
    h.update(headers)
    try:
        c.request("POST", "/a/twin/main/v1/chat/completions", body=json.dumps(body, separators=(",", ":")).encode(), headers=h)
        r = c.getresponse()
        return r.status, r.read()
    except Exception as e:
        return None, type(e).__name__.encode()


def in_flight_peak(port, pid, n, delay):
    peak = [0]
    stop = []
    def sample():
        while not stop:
            peak[0] = max(peak[0], rss(pid)); time.sleep(0.05)
    out = []
    th = [threading.Thread(target=lambda i=i: out.append(long_post(port, big_body(i), dict(V.spec_hdr({"text": "t", "delay": delay}),
                                                                                         **{"x-stack-session": "big%d" % i}))))
          for i in range(n)]
    s = threading.Thread(target=sample); s.start()
    for t in th:
        t.start()
    for t in th:
        t.join(120)
    stop.append(1); s.join()
    return peak[0], out


def main():
    root = tempfile.mkdtemp(prefix="sp9d5-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        # D5a
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, fsync=False)
        cp = os.path.join(d, "cfg.json"); json.dump(cfg, open(cp, "w"))
        p = child(cp)
        try:
            wait_up(cfg["port"])
            n0 = len(up.seen)
            one, o1 = in_flight_peak(cfg["port"], p.pid, 1, 6)       # warms the allocator to one parse, then one in flight
            one2, o2 = in_flight_peak(cfg["port"], p.pid, 1, 6)
            one = max(one, one2)
            four, o4 = in_flight_peak(cfg["port"], p.pid, 4, 25)
            went = len(up.seen) - n0
        finally:
            p.kill(); p.wait()
        check("D5a four large calls in flight hold under 100 MiB more than one",
              went == 6 and four - one < 100 * MiB, {"forwarded": went, "one_MiB": round(one / MiB), "four_MiB": round(four / MiB),
               "codes": [o[0] for o in o1 + o2 + o4], "first": (o1 + o2 + o4)[0][1][:120] if o1 else None})

        # D5b
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, fsync=False, agent_extra={"envelope": {"per_day_usd": 100}})
        cp = os.path.join(d, "cfg.json"); json.dump(cfg, open(cp, "w"))
        p = child(cp)
        wait_up(cfg["port"])
        n0 = len(up.seen)
        th = [threading.Thread(target=post, args=(cfg["port"], "main", V.oai([{"role": "user", "content": "k%d" % i}])),
                               kwargs={"headers": dict(V.spec_hdr({"text": "t", "delay": 8}), **{"x-stack-session": "k%d" % i})})
              for i in range(3)]
        for t in th:
            t.start()
        end = time.time() + 10
        while len(up.seen) - n0 < 3 and time.time() < end:
            time.sleep(0.05)
        os.kill(p.pid, signal.SIGKILL); p.wait()
        for t in th:
            t.join(15)
        run = V.Running(cfg)
        day = dict(run.door.env.day.get(("twin", time.strftime("%Y-%m-%d", time.gmtime())), {}))
        run.stop()
        check("D5b a door killed with 3 calls in flight restarts with each counted on the day",
              len(up.seen) - n0 == 3 and day.get("calls") == 3 and abs(day.get("cost", 0) - 0.15) < 1e-6,
              {"reached_upstream": len(up.seen) - n0, "day": day})

        # D5c
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_day_usd": 100}})
        run = V.Running(cfg)
        code, data = post(cfg["port"], "main", V.oai([{"role": "user", "content": "plain"}]))
        resp = rows(run.door, "response")
        real = float(resp[-1]["cost"]) if resp else None
        k = ("twin", time.strftime("%Y-%m-%d", time.gmtime()))
        day1 = dict(run.door.env.day.get(k, {}))
        held1 = dict(run.door.__dict__.get("_held", {}))
        run.stop()
        run = V.Running(cfg)
        day2 = dict(run.door.env.day.get(k, {}))
        run.stop()
        check("D5c a normal call counts once with its real cost, before and after a restart",
              code == 200 and real is not None and day1.get("calls") == 1 and abs(day1.get("cost", -1) - real) < 1e-9
              and day1 == day2 and not held1, {"real": real, "day1": day1, "day2": day2, "held": held1})

        # D5d
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        del cfg["upstreams"]["openai"]
        run = V.Running(cfg)
        r0, s0 = len(rows(run.door, "request")), len(rows(run.door, "sev"))
        msgs = [{"role": "user", "content": "go"},
                {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": "c1", "content": "ok"}]
        code, data = post(cfg["port"], "main", V.oai(msgs))
        no_up = len(rows(run.door, "request")) == r0 and len(rows(run.door, "sev")) == s0 and code == 502
        run.stop()
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"max_inflight": 4})
        run = V.Running(cfg)
        th = [threading.Thread(target=post, args=(cfg["port"], "main", V.oai([{"role": "user", "content": "f%d" % i}])),
                               kwargs={"headers": dict(V.spec_hdr({"text": "t", "delay": 4}), **{"x-stack-session": "f%d" % i})})
              for i in range(4)]
        for t in th:
            t.start()
        time.sleep(1.0)
        r0, s0 = len(rows(run.door, "request")), len(rows(run.door, "sev"))
        code, data = post(cfg["port"], "main", V.oai(msgs), headers={"x-stack-session": "fifth"})
        fifth_none = b"too many calls" in data and len(rows(run.door, "request")) == r0 and len(rows(run.door, "sev")) == s0
        for t in th:
            t.join(15)
        run.stop()
        check("D5d no upstream: no request or sensor rows; a fifth while four are in flight: none either",
              no_up and fifth_none, (no_up, fifth_none, r0))

        # D5e
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"brain": {"allow": ["scripted-1"]}})
        run = V.Running(cfg)
        c0 = len(run.door.lineage.convs)
        t0 = time.time()
        for i in range(600):
            b = V.oai([{"role": "user", "content": "r%d" % i}]); b["model"] = "not-on-the-list"
            post(cfg["port"], "main", b, headers={"x-stack-session": "r%d" % i})
        el = time.time() - t0
        convs_made = len(run.door.lineage.convs) - c0
        time.sleep(max(0.0, core.REFUSAL_WINDOW - (time.time() - t0) % core.REFUSAL_WINDOW) + 0.5)
        b = V.oai([{"role": "user", "content": "flush"}]); b["model"] = "not-on-the-list"
        post(cfg["port"], "main", b)                  # a new window writes the count of the last one
        mr = rows(run.door, "model_refused")
        sup = sum((r.get("kinds") or {}).get("model_refused", 0) for r in rows(run.door, "refusals_suppressed"))
        windows = int(el // core.REFUSAL_WINDOW) + 2
        run.stop()
        check("D5e 600 model-refused requests: rows capped per window, the rest counted, no conversations made",
              len(mr) <= core.REFUSAL_ROWS * windows and len(mr) + sup == 601 and convs_made == 0,
              {"rows": len(mr), "suppressed": sup, "windows": windows, "convs_made": convs_made, "secs": round(el, 1)})

        # D5f
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        for i in range(500):
            post(cfg["port"], "main", V.oai([{"role": "user", "content": "c%d" % i}]),
                 headers={"x-stack-session": "s%d" % i, "x-claude-code-agent-id": "agent-%d" % i})
        L = run.door.lineage
        n_convs = sum(1 for k in L.convs if k[0] == "twin")
        n_cc = sum(1 for k in L.cc_trees if k[0] == "twin")
        n_alias = sum(1 for k in L.alias if k[0] == "twin")
        n_sens = sum(1 for k in run.door.sensors if k[0] == "twin")
        run.stop()
        check("D5f 500 made-up conversations leave 200; agent ids, aliases and sensors bounded too",
              core.CONV_MAX == 200 and n_convs <= 200 and n_cc <= 200 and n_alias <= 200 and n_sens <= 200,
              {"CONV_MAX": core.CONV_MAX, "convs": n_convs, "cc_trees": n_cc, "alias": n_alias, "sensors": n_sens})
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
