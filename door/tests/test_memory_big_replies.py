#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Memory under very large replies. A door child process (memory measured) or an in-process door, and the scripted
upstream; no spend.

D8a four 32 MiB replies in flight keep the door under 150 MiB resident; each is cut at the cap, the agent is paused,
    and the day holds each call
D8b `n: 2` and `logprobs: true` (and top_logprobs) are refused unforwarded
D8c 2,000 count_tokens requests in 10 s write at most the row cap per window
D8d 16 connections with no pass declaring 8 MiB bodies and trickling them hold the door under 100 MiB; 100 KB of
    headers is answered 431
D8e a 7 MiB result for a call with 2,500 argument values holds the lock under 1 s of CPU time
"""
import base64, json, os, shutil, socket, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
import test_memory_inflight as D5                             # noqa: E402
import test_memory_error_replies as D6                             # noqa: E402
from trigpoint_door import core                                      # noqa: E402

RESULTS = []
MiB = 1024 * 1024


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:400]}"), flush=True)


def rows(door, kind):
    return [r for r in door.log.rows() if r["type"] == kind]


def get(port, body, headers, path="/a/twin/main/v1/chat/completions", timeout=120):
    import http.client
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    h = {"Content-Type": "application/json", "Authorization": "Bearer " + V.PASS}
    h.update(headers)
    try:
        c.request("POST", path, body=json.dumps(body).encode(), headers=h)
        r = c.getresponse()
        n = 0
        while True:
            p = r.read(1 << 20)
            if not p:
                break
            n += len(p)
        return r.status, n, None
    except Exception as e:
        return None, 0, type(e).__name__


def main():
    root = tempfile.mkdtemp(prefix="sp9d8-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        # D8a
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, fsync=False, agent_extra={"envelope": {"per_day_usd": 100}})
        cp = os.path.join(d, "cfg.json"); json.dump(cfg, open(cp, "w"))
        p = D5.child(cp)
        try:
            D5.wait_up(cfg["port"])
            r0 = D5.rss(p.pid)
            peak, stop = [r0], []
            def sample():
                while not stop:
                    peak[0] = max(peak[0], D5.rss(p.pid)); time.sleep(0.05)
            sm = threading.Thread(target=sample); sm.start()
            out = []
            th = [threading.Thread(target=lambda i=i: out.append(get(cfg["port"], V.oai([{"role": "user", "content": "big%d" % i}]),
                                    dict(V.spec_hdr({"pad": 32 * MiB}), **{"x-stack-session": "big%d" % i}))))
                  for i in range(4)]
            for t in th:
                t.start()
            for t in th:
                t.join(180)
            stop.append(1); sm.join()
        finally:
            p.kill(); p.wait()
        run = V.Running(cfg)
        cut = rows(run.door, "reply_cut")
        paused = bool(rows(run.door, "pause"))
        k = ("twin", time.strftime("%Y-%m-%d", time.gmtime()))
        day = dict(run.door.env.day.get(k, {}))
        run.stop()
        got = [o[1] for o in out]
        check("D8a four 32 MiB replies: door under 150 MiB, each cut, agent paused, each call held on the day",
              peak[0] < 150 * MiB and len(cut) == 4 and paused and day.get("calls") == 4 and all(g < 9 * MiB for g in got),
              {"peak_MiB": round(peak[0] / MiB), "cut": len(cut), "paused": paused, "day": day, "client_bytes": got})

        # D8b
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        res = {}
        for name, extra in (("n2", {"n": 2}), ("logprobs", {"logprobs": True}), ("top_logprobs", {"top_logprobs": 5})):
            n0 = len(up.seen)
            code, data = D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": name}], **extra))
            res[name] = b"[trigpoint-door]" in data and len(up.seen) == n0
        n0 = len(up.seen)
        code, data = D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "n1"}], n=1))
        res["n1_forwarded"] = len(up.seen) == n0 + 1 and b"[trigpoint-door]" not in data
        run.stop()
        check("D8b n 2, logprobs and top_logprobs refused unforwarded (n 1 still forwarded)", all(res.values()), res)

        # D8c
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        t0 = time.time(); sent = 0
        def flood():
            nonlocal sent
            while time.time() - t0 < 10:
                D5.post(cfg["port"], "main", {"model": "scripted-1", "messages": [{"role": "user", "content": "c"}]},
                        path="messages/count_tokens", anth_auth=True)
                sent += 1
        th = [threading.Thread(target=flood) for _ in range(8)]
        for t in th:
            t.start()
        for t in th:
            t.join(30)
        el = time.time() - t0
        ct = len(rows(run.door, "count_tokens"))
        windows = int(el // core.REFUSAL_WINDOW) + 2
        run.stop()
        check("D8c count_tokens rows capped per window", ct <= core.REFUSAL_ROWS * windows and sent >= 200,
              {"sent": sent, "rows": ct, "windows": windows})

        # D8d
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, fsync=False)
        cp = os.path.join(d, "cfg.json"); json.dump(cfg, open(cp, "w"))
        p = D5.child(cp)
        try:
            D5.wait_up(cfg["port"])
            r0 = D5.rss(p.pid)
            peak, stop = [r0], []
            def sample2():
                while not stop:
                    peak[0] = max(peak[0], D5.rss(p.pid)); time.sleep(0.05)
            sm = threading.Thread(target=sample2); sm.start()
            def nopass():
                try:
                    s = socket.create_connection(("127.0.0.1", cfg["port"]), timeout=40)
                    s.sendall(b"POST /a/twin/main/v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer wrong\r\n"
                              + b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (8 * MiB - 1))
                    chunk = b"x" * 65536
                    for _ in range(127):
                        s.sendall(chunk)
                    t1 = time.time()
                    while time.time() - t1 < 15:
                        s.sendall(b"x"); time.sleep(0.5)
                except OSError:
                    pass
            th = [threading.Thread(target=nopass) for _ in range(16)]
            for t in th:
                t.start()
            for t in th:
                t.join(60)
            stop.append(1); sm.join()
            s = socket.create_connection(("127.0.0.1", cfg["port"]), timeout=20)
            big = b"".join(b"X-Pad-%d: %s\r\n" % (i, b"y" * 2000) for i in range(50))   # under the stdlib's 100-header count
            s.sendall(b"POST /a/twin/main/v1/chat/completions HTTP/1.1\r\nHost: x\r\n" + big + b"Content-Length: 2\r\n\r\n{}")
            try:
                first = s.recv(200).split(b"\r\n")[0]
            except OSError as e:
                first = type(e).__name__.encode()
            s.close()
        finally:
            p.kill(); p.wait()
        check("D8d 16 passless 8 MiB senders hold the door under 100 MiB; 100 KB of headers answered 431",
              peak[0] < 100 * MiB and b" 431 " in first + b" ", {"peak_MiB": round(peak[0] / MiB), "first": first})

        # D8e
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        args = {"v%d" % i: "val%05d" % i for i in range(2500)}
        call = {"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": json.dumps(args)}}
        from trigpoint_door.wire_openai import sha
        conv = sha("hdr|" + "norm")[:16]                     # the conversation the session header names
        run.door.calls[("twin", conv)]["c1"] = ("read_file", "s", json.dumps(args))
        held, wall = [], []
        orig = run.door.on_request
        def timed(*a, **k):
            # the request thread's own CPU time: the work done, not the wait on a slow or shared machine; the wall
            # time is shown beside it
            t0, c0 = time.time(), time.thread_time()
            try:
                return orig(*a, **k)
            finally:
                held.append(time.thread_time() - c0)
                wall.append(time.time() - t0)
        run.door.on_request = timed
        text = ("val01234 some text " * 400000)[:7 * MiB - 200000]
        msgs = [{"role": "user", "content": "go"}, {"role": "assistant", "content": None, "tool_calls": [call]},
                {"role": "tool", "tool_call_id": "c1", "content": text}]
        sess = {"x-stack-session": "norm"}
        code = get(cfg["port"], V.oai(msgs), sess)[0]
        popped = "c1" not in run.door.calls.get(("twin", conv), {})
        run.stop()
        check("D8e a 7 MiB result for a call with 2,500 argument values holds the lock under 1 s of CPU time",
              popped and held and max(held) < 1.0, {"pending_call_used": popped, "cpu": [round(h, 3) for h in held], "wall": [round(h, 3) for h in wall], "code": code})
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
