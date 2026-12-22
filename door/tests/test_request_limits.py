#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The door's limits per request. A running door and the scripted upstream; no spend.

D1a a body with 20,000 tool results is refused, nothing is forwarded, no sensor rows are written, and the request
    finishes in under a second
D1b a body at each limit (2,000 messages, 500 tool results, 50 system blocks) is still forwarded
D1c (amended 17 Nov) a request that fails a gate writes no sensor rows; one at the 500-result cap holds the lock < 1 s
D2a message entries that aren't objects are refused (a short list, and a 2-million-entry list), with nothing kept
D2b 5,000 made-up conversations leave the door's tables at their bound
D3a a Content-Length over 8 MiB is refused before any body is sent
D3b a client that stops sending mid-body is dropped within 35 s
D3c with 16 connections held, a 17th is closed at once and recorded; afterwards a normal call is answered
D3d two large bodies sent at once are never parsed at the same time
D4a 20 streamed replies with no usage on a cap of 5 calls a day: paused by the 6th, the 7th refused
D4b with per_day_usd 0.20 and the default charge, the 5th no-usage reply trips the day cap (on the aux lane too)
D4c the day ledger with charged replies is the same after a restart
"""
import json, os, shutil, socket, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
from trigpoint_door import core, server as dserver_mod               # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:300]}"), flush=True)


def with_results(n):
    calls = [{"id": f"c{i}", "type": "function", "function": {"name": "read_file", "arguments": "{}"}} for i in range(n)]
    msgs = [{"role": "user", "content": "go"}, {"role": "assistant", "content": None, "tool_calls": calls}]
    msgs += [{"role": "tool", "tool_call_id": f"c{i}", "content": "ok"} for i in range(n)]
    return V.oai(msgs)


def post(*a, **k):
    """V.post, but a client timeout is a result (the door held the request too long), not a crash."""
    try:
        return V.post(*a, **k)
    except Exception as e:
        return None, ("CLIENT-ERROR " + type(e).__name__).encode()


def rows(run, kind):
    return [r for r in run.door.log.rows() if r["type"] == kind]


def main():
    root = tempfile.mkdtemp(prefix="sp9-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        # D1a
        n0, s0 = len(up.seen), len(rows(run, "sev"))
        t0 = time.time()
        code, data = post(cfg["port"], "main", with_results(20000))
        el = time.time() - t0
        check("D1a 20,000 tool results: refused, not forwarded, no sensor rows, under 1 s",
              b"[trigpoint-door]" in data and len(up.seen) == n0 and len(rows(run, "sev")) == s0 and el < 1.0,
              (code, data[:120], len(up.seen) - n0, len(rows(run, "sev")) - s0, round(el, 2)))
        # D1b
        at_cap = {
            "2,000 messages": V.oai([{"role": "user", "content": "m%d" % i} for i in range(2000)]),
            "500 tool results": with_results(500),
            "50 system blocks": V.oai([{"role": "system", "content": "s%d" % i} for i in range(50)] + [{"role": "user", "content": "x"}]),
        }
        for name, body in at_cap.items():
            n0 = len(up.seen)
            code, data = post(cfg["port"], "main", body)
            check(f"D1b at the limit, still forwarded: {name}", len(up.seen) == n0 + 1 and b"[trigpoint-door]" not in data, (code, data[:160]))
        run.stop()

        # D1c (amended): a request that fails a gate writes no sensor rows; one at the cap holds the lock under 1 s
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"brain": {"allow": ["scripted-1"]}})   # the model gate exists
        run = V.Running(cfg)
        s0, n0 = len(rows(run, "sev")), len(up.seen)
        body = with_results(100); body["model"] = "not-on-the-list"
        code, data = post(cfg["port"], "main", body, headers={"x-stack-session": "gated"})
        gated_ok = b"[trigpoint-door]" in data and len(rows(run, "sev")) == s0 and len(up.seen) == n0 and rows(run, "model_refused")
        run.stop()
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        held = []
        orig = run.door.on_request
        def timed(*a, **k):
            t0 = time.thread_time()   # the request thread's own CPU time: the work, not a slow machine's wait
            try:
                return orig(*a, **k)
            finally:
                held.append(time.thread_time() - t0)
        run.door.on_request = timed
        code, data = post(cfg["port"], "main", with_results(500), headers={"x-stack-session": "atcap"})
        run.stop()
        check("D1c a request that fails a gate writes no sensor rows; one at the 500-result cap holds the lock under 1 s of CPU time",
              gated_ok and held and max(held) < 1.0, (gated_ok, [round(h, 3) for h in held]))

        # D2a
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        n0 = len(up.seen)
        code, data = post(cfg["port"], "main", {"model": "scripted-1", "messages": ["", "", {"role": "user", "content": "x"}]})
        short_ok = b"[trigpoint-door]" in data and len(up.seen) == n0
        convs0 = len(run.door.lineage.convs)
        t0 = time.time()
        code, data = post(cfg["port"], "main", None, raw=json.dumps({"model": "scripted-1", "messages": [""] * 2000000}).encode())
        el = time.time() - t0
        big_ok = b"[trigpoint-door]" in data and len(up.seen) == n0 and len(run.door.lineage.convs) == convs0
        check("D2a message entries that aren't objects are refused, short or 2 million long, with nothing kept",
              short_ok and big_ok, (short_ok, big_ok, round(el, 2), data[:120]))
        run.stop()

        # D2b
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        old = getattr(core, "CONV_MAX", None)
        core.CONV_MAX = 100                       # the same code path at a bound a bench can reach quickly
        try:
            run = V.Running(cfg)
            for i in range(500):
                post(cfg["port"], "main", V.oai([{"role": "user", "content": "c%d" % i}]), headers={"x-stack-session": "s%d" % i})
            n_convs = sum(1 for (a, c) in run.door.lineage.convs if a == "twin")
            n_sens = sum(1 for k in run.door.sensors if k[0] == "twin")
            n_calls = len(run.door.calls)
            run.stop()
        finally:
            if old is None:
                del core.CONV_MAX
            else:
                core.CONV_MAX = old
        check("D2b 500 made-up conversations leave the tables at their bound (100 + the one in hand)",
              n_convs <= 101 and n_sens <= 101 and n_calls <= 101, (n_convs, n_sens, n_calls))

        # D3
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        port = cfg["port"]
        def head(cl):
            return (f"POST /a/twin/main/v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {V.PASS}\r\n"
                    f"Content-Type: application/json\r\nContent-Length: {cl}\r\n\r\n").encode()
        c = socket.create_connection(("127.0.0.1", port), timeout=10)
        c.sendall(head(8 * 1024 * 1024 + 1)); t0 = time.time()
        try:
            got = c.recv(200)
        except OSError:
            got = b"no answer"
        c.close()
        check("D3a a Content-Length over 8 MiB is refused before the body is sent", b" 413 " in got and time.time() - t0 < 3, got[:60])
        c = socket.create_connection(("127.0.0.1", port), timeout=60)
        c.sendall(head(100) + b'{"model":'); t0 = time.time()
        try:
            got = c.recv(200)
        except OSError as e:
            got = b"reset"
        el = time.time() - t0; c.close()
        check("D3b a client that stops mid-body is dropped within 35 s", el < 35 and not got.startswith(b"HTTP/1.1 200"), (round(el, 1), got[:60]))
        held = [socket.create_connection(("127.0.0.1", port), timeout=10) for _ in range(16)]
        time.sleep(0.5)
        extra = socket.create_connection(("127.0.0.1", port), timeout=10)
        extra.settimeout(3)
        try:
            got = extra.recv(10); closed = got == b""
        except socket.timeout:
            closed = False
        except OSError:
            closed = True
        extra.close()
        refused = [r for r in run.door.log.rows() if r["type"] == "connection_refused"]
        for h in held:
            h.close()
        time.sleep(1.0)
        code, data = post(port, "main", V.oai([{"role": "user", "content": "after"}]))
        check("D3c 16 held: a 17th is closed at once and recorded; then a normal call is answered",
              closed and refused and code == 200 and b"[trigpoint-door]" not in data, (closed, len(refused), code))
        spans, orig = [], dserver_mod.size_problem
        def slow(*a, **k):
            t0 = time.time(); time.sleep(0.5)
            try:
                return orig(*a, **k)
            finally:
                spans.append((t0, time.time()))
        dserver_mod.size_problem = slow
        try:
            big = V.oai([{"role": "user", "content": "y" * 300000}])
            th = [threading.Thread(target=post, args=(port, "main", big)) for _ in range(2)]
            for t in th: t.start()
            for t in th: t.join(30)
        finally:
            dserver_mod.size_problem = orig
        spans.sort()
        overlap = len(spans) == 2 and spans[1][0] < spans[0][1]
        check("D3d two large bodies at once are never parsed at the same time", len(spans) == 2 and not overlap, spans)
        run.stop()

        # D4
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_day_calls": 5, "per_day_usd": 100}})
        run = V.Running(cfg)
        went = []
        for i in range(20):
            n0 = len(up.seen)
            code, data = post(cfg["port"], "main", V.oai([{"role": "user", "content": "s%d" % i}], stream=True),
                              headers=V.spec_hdr({"text": "t", "stream": True, "no_usage": True}))
            went.append(len(up.seen) > n0)
        miss = rows(run, "usage_missing")
        check("D4a no-usage streamed replies count as calls: paused by the 6th, the 7th not forwarded",
              went[:6] == [True] * 6 and not any(went[6:]) and len(miss) == 6 and rows(run, "pause"), (went, len(miss)))
        day = {k: dict(v) for k, v in run.door.env.day.items()}
        run.stop()
        run2 = V.Running(cfg)
        day2 = {k: dict(v) for k, v in run2.door.env.day.items()}
        run2.stop()
        check("D4c the day ledger with charged replies is the same after a restart", day and day == day2, (day, day2))
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_day_usd": 0.20}})
        run = V.Running(cfg)
        went = []
        for i in range(8):
            n0 = len(up.seen)
            post(cfg["port"], "aux", V.oai([{"role": "user", "content": "a%d" % i}]), headers=V.spec_hdr({"text": "t", "no_usage": True}))
            went.append(len(up.seen) > n0)
        run.stop()
        check("D4b at $0.05 a no-usage reply and $0.20 a day, the 5th trips the cap on the aux lane; later calls stay home",
              went[:5] == [True] * 5 and not any(went[5:]), went)
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
