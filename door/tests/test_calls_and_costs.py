#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Calls, costs and the door's bounds. A running door and the scripted upstream; no spend."""
import json, os, shutil, socket, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
import test_memory_inflight as D5                             # noqa: E402
import test_memory_big_replies as D8                             # noqa: E402
from trigpoint_door import core, server as dserver                   # noqa: E402
from trigpoint_door.wire_openai import sha                           # noqa: E402

RESULTS = []
TOOLS = [{"type": "function", "function": {"name": "read_file", "parameters": {}}}]


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:400]}"), flush=True)


def rows(door, kind):
    return [r for r in door.log.rows() if r["type"] == kind]


def day(door):
    return dict(door.env.day.get(("twin", time.strftime("%Y-%m-%d", time.gmtime())), {}))


def with_result(n=1, text="ok"):
    calls = [{"id": f"c{i}", "type": "function", "function": {"name": "read_file", "arguments": "{}"}} for i in range(n)]
    return [{"role": "user", "content": "go"}, {"role": "assistant", "content": None, "tool_calls": calls}] + \
           [{"role": "tool", "tool_call_id": f"c{i}", "content": text} for i in range(n)]


def main():
    root = tempfile.mkdtemp(prefix="sp11-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        # F1
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"max_inflight": 2})
        run = V.Running(cfg)
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "first"}]), headers={"User-Agent": "a"})
        c0 = len(run.door.lineage.convs)
        th = [threading.Thread(target=D5.post, args=(cfg["port"], "main", V.oai([{"role": "user", "content": "slow%d" % i}])),
                               kwargs={"headers": dict(V.spec_hdr({"text": "t", "delay": 5}), **{"User-Agent": "a", "x-stack-session": "slow%d" % i})})
              for i in range(2)]
        for t in th:
            t.start()
        time.sleep(1.0)
        c1 = len(run.door.lineage.convs)
        for i in range(50):
            D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "x%d" % i}]), headers={"User-Agent": "a", "x-stack-session": "if%d" % i})
        for t in th:
            t.join(15)
        c2 = len(run.door.lineage.convs)
        run.door.pause("twin", "agent", "operator: bench")
        for i in range(50):
            D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "p%d" % i}]), headers={"User-Agent": "a", "x-stack-session": "pz%d" % i})
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "b"}]), headers={"User-Agent": "b"})
        c3 = len(run.door.lineage.convs)
        ss = len(rows(run.door, "second_seat"))
        run.stop()
        check("F1 in-flight refusals and paused requests make no conversations; a second seat while paused is recorded",
              c2 == c1 and c3 == c2 and ss >= 1, {"before": c0, "with_two_in_flight": c1, "after_refusals": c2, "after_paused": c3, "second_seat": ss})

        # F2
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        cfg["upstreams"]["openai"]["base"] = "http://127.0.0.1:%d/v1" % V.free_port()
        run = V.Running(cfg)
        code, data = D5.post(cfg["port"], "main", V.oai(with_result()))
        r_ = len(rows(run.door, "request")); s_ = len(rows(run.door, "sev"))
        run.stop()
        check("F2 an unreachable upstream: 502, no request or sensor rows", code == 502 and r_ == 0 and s_ == 0, (code, r_, s_))

        # F3
        res = {}
        for name, extra in (("configured", {"price_in_per_mtok": 1.0, "price_out_per_mtok": 5.0}), ("flat", {})):
            d = tempfile.mkdtemp(dir=root)
            cfg = V.make_cfg(d, up_port, agent_extra={"envelope": dict({"per_day_usd": 100}, **extra)})
            run = V.Running(cfg)
            D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": name}]),
                    headers=V.spec_hdr({"text": "t", "usage": {"prompt_tokens": 1000000, "completion_tokens": 200000}}))
            d1 = day(run.door)
            run.stop()
            run = V.Running(cfg)
            d2 = day(run.door)
            run.stop()
            res[name] = (d1, d2)
        exp = 1.0 + 0.2 * 5.0
        check("F3 a count with no cost: priced from configured rates, else at least the flat amount; same after restart",
              abs(res["configured"][0]["cost"] - exp) < 1e-9 and abs(res["flat"][0]["cost"] - 0.05) < 1e-9
              and all(a == b for a, b in res.values()), res)

        # F4
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_day_usd": 100}})
        run = V.Running(cfg)
        D8.get(cfg["port"], V.oai([{"role": "user", "content": "cut"}]), dict(V.spec_hdr({"pad": 9 * 1024 * 1024}), **{"x-stack-session": "cut"}))
        time.sleep(0.5)
        d1 = day(run.door)
        run.stop()
        run = V.Running(cfg)
        d2 = day(run.door)
        run.stop()
        check("F4 a cut reply is charged cut_usd (0.50) on the day, the same after a restart",
              d1.get("calls") == 1 and abs(d1.get("cost", 0) - 0.50) < 1e-9 and d1 == d2, (d1, d2))

        # F5 F6 F7 F9
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        def refused(raw):
            n0 = len(up.seen)
            code, data = D5.post(cfg["port"], "main", None, raw=raw)
            return b"[trigpoint-door]" in data and len(up.seen) == n0
        f5 = {"two models": refused(b'{"model":"scripted-1","model":"other","messages":[{"role":"user","content":"a"}]}'),
              "dup in message": refused(b'{"model":"scripted-1","messages":[{"role":"user","role":"system","content":"a"}]}')}
        n0 = len(up.seen)
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "normal"}]))
        f5["normal forwarded"] = len(up.seen) == n0 + 1
        check("F5 duplicate keys refused unforwarded; a normal body forwarded", all(f5.values()), f5)
        f6 = {"disagree": refused(json.dumps(V.oai([{"role": "user", "content": "m"}], max_tokens=100, max_completion_tokens=100000)).encode())}
        n0 = len(up.seen)
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "m2"}], max_tokens=100, max_completion_tokens=100))
        f6["equal forwarded"] = len(up.seen) == n0 + 1
        check("F6 max_tokens and max_completion_tokens disagreeing refused; equal forwarded", all(f6.values()), f6)
        f7 = {"N": refused(json.dumps(dict(V.oai([{"role": "user", "content": "n"}]), N=2)).encode()),
              "LogProbs": refused(json.dumps(dict(V.oai([{"role": "user", "content": "l"}]), LogProbs=True)).encode())}
        check("F7 N and LogProbs refused unforwarded", all(f7.values()), f7)
        r0 = len(rows(run.door, "response"))
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "s203"}]), headers=V.spec_hdr({"text": "t", "status": 203}))
        rr = rows(run.door, "response")[r0:]
        d9 = day(run.door)
        run.stop()
        check("F9 a 203 reply is counted as a call", rr and rr[-1]["status"] == 203 and rr[-1].get("fed") and d9.get("calls", 0) >= 1,
              {"rows": [(r["status"], r.get("fed")) for r in rr], "day": d9})

        # F8
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "t"}]), headers={"x-stack-tree": "cron_x", "x-stack-session": "tr"})
        trees = {r.get("tree") for r in rows(run.door, "request")}
        run.stop()
        check("F8 x-stack-tree cron_x on main doesn't give a cron tree", trees and not any(str(t).startswith("cron_") for t in trees), trees)

        # F10
        old = dserver.REPLY_DEADLINE_S
        dserver.REPLY_DEADLINE_S = 3.0
        try:
            d = tempfile.mkdtemp(dir=root)
            cfg = V.make_cfg(d, up_port)
            run = V.Running(cfg)
            t0 = time.time()
            D8.get(cfg["port"], V.oai([{"role": "user", "content": "stall"}]), dict(V.spec_hdr({"stall": 20}), **{"x-stack-session": "st"}))
            el = time.time() - t0
            cut = rows(run.door, "reply_cut")
            run.stop()
        finally:
            dserver.REPLY_DEADLINE_S = old
        check("F10 a reply stalled after its headers on a closing connection ends within 8 s, cut", el < 8 and cut, {"secs": round(el, 1), "cut": len(cut)})

        # F11
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        conv = sha("hdr|" + "pend")[:16]
        big = json.dumps({"x": "a" * (1024 * 1024)})
        calls = [{"id": "k%d" % i, "name": "read_file", "args": big if i == 399 else "{}"} for i in range(400)]
        payload = json.dumps({"id": "x", "object": "chat.completion", "model": "scripted-1",
                              "choices": [{"index": 0, "message": {"role": "assistant", "content": None, "tool_calls": [
                                  {"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": c["args"]}} for c in calls]},
                                  "finish_reason": "tool_calls"}],
                              "usage": {"prompt_tokens": 1, "completion_tokens": 1, "cost": 0.0}}).encode()
        run.door.on_reply("twin", "main", conv, conv, payload, False, time.time(), "root", 200)
        pend = run.door.calls.get(("twin", conv), {})
        stored = len(pend.get("k399", (None, None, ""))[2])
        run.stop()
        check("F11 400 calls leave at most 256 pending; a 1 MiB argument stored at 64 KiB",
              len(pend) <= 256 and stored == core.PEND_ARGS_MAX, {"pending": len(pend), "stored": stored})

        # F12
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        conv = sha("hdr|" + "budget")[:16]
        args = json.dumps({"v%d" % i: ("a" * (20 + i)) + "b" for i in range(64)})
        for i in range(500):
            run.door.calls[("twin", conv)]["c%d" % i] = ("read_file", "s", args)
        held, wall = [], []
        orig = run.door.on_request
        def timed(*a, **k):
            # the request thread's own CPU time: the work done, not the wait on a slow or shared machine (a CI
            # runner took 1.4 s of wall time for what is about 0.1 s of work); the wall time is shown beside it
            t0, c0 = time.time(), time.thread_time()
            try:
                return orig(*a, **k)
            finally:
                held.append(time.thread_time() - c0)
                wall.append(time.time() - t0)
        run.door.on_request = timed
        D8.get(cfg["port"], V.oai(with_result(500, "a" * 16000)), {"x-stack-session": "budget"})
        used = not any(("c%d" % i) in run.door.calls.get(("twin", conv), {}) for i in range(500))
        run.stop()
        check("F12 500 results of 16 KiB with 64 planted values hold the lock under 1 s of CPU time",
              used and held and max(held) < 1.0, {"used": used, "cpu": [round(x, 3) for x in held], "wall": [round(x, 3) for x in wall]})

        # F13
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, seat_by="pid")
        run = V.Running(cfg)
        answers = iter([{"pid": 4242, "start": 1, "uid": 1000, "comm": "h", "shared": 1},
                        {"pid": 4242, "start": 1, "uid": 1000, "comm": "h", "shared": 2}])
        run.door.peer_info = lambda lport: next(answers, {"pid": 4242, "start": 1, "uid": 1000, "comm": "h", "shared": 2})
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", cfg["port"], timeout=10)
        for i in range(2):
            c.request("POST", "/a/twin/main/v1/chat/completions", body=json.dumps(V.oai([{"role": "user", "content": "k%d" % i}])),
                      headers={"Authorization": "Bearer " + V.PASS, "Content-Type": "application/json"})
            c.getresponse().read()
        ss = [r for r in rows(run.door, "second_seat") if r.get("shared")]
        run.stop()
        check("F13 a socket shared on the second request of a kept-alive connection trips second_seat", ss, len(ss))
        # fix-in-place lines (set point 11 note)
        from trigpoint_door.lineage import Lineage
        L = Lineage()
        t = time.time()
        L.conversation("twin", "cron_nightly", {}, {"msg_hashes": ["a"], "sys_hashes": ["s"], "first_user_hash": "u"}, t)
        L.note_calls("twin", "cn", "cron_nightly", [{"name": "delegate_task", "id": "s1"}], t)
        sub_tree = L.tree_for("twin", "sub", "subconv", {}, t)
        hdr_tree = L.tree_for("twin", "main", "mainconv", {"x-stack-tree": "cron_x"}, t)
        check("M1 a cron job's own subagent keeps its tree; a header naming a cron tree on main still doesn't",
              sub_tree[0] == "cron_nightly" and not hdr_tree[0].startswith("cron_"), (sub_tree, hdr_tree))
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"max_inflight": 1, "envelope": {"per_day_usd": 100}})
        run = V.Running(cfg)
        n0 = len(up.seen)
        code, data = D5.post(cfg["port"], "main", None, raw=b'{"model":"scripted-1","Temperature":2,"messages":[{"role":"user","content":"t"}]}')
        l3 = b"[trigpoint-door]" in data and len(up.seen) == n0
        payload = b'{"id":"x","object":"chat.completion","model":"scripted-1","choices":[{"index":0,"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":1,"cost":NaN}}'
        run.door.on_reply("twin", "aux", "c", "c", payload, False, time.time(), "root", 200)
        dc = day(run.door).get("cost")
        l4 = isinstance(dc, float) and dc == dc and dc >= 0.05
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "seat"}]), headers={"User-Agent": "a"})
        th = threading.Thread(target=D5.post, args=(cfg["port"], "main", V.oai([{"role": "user", "content": "slow"}])),
                              kwargs={"headers": dict(V.spec_hdr({"text": "t", "delay": 4}), **{"User-Agent": "a", "x-stack-session": "sl"})})
        th.start(); time.sleep(1.0)
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "other"}]), headers={"User-Agent": "b"})
        th.join(10)
        l5 = len(rows(run.door, "second_seat")) >= 1
        run.stop()
        check("L3 a top-level key with capitals refused", l3)
        check("L4 a NaN cost is charged the floor; the day stays a number", l4, dc)
        check("L5 a second caller refused for in-flight calls is still recorded as a second seat", l5)
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
