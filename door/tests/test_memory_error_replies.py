#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Memory and the day's count under error replies. A running door (a child process where memory is measured) and the scripted
upstream; no spend.

D6a 30 requests the upstream answers 400, each with 500 tool results, on per_day_calls 5: at most 6 forwarded, the
    agent paused, at most 6 x 500 sev rows; the day ledger is the same after a restart
D6b nested-list bodies (depth 3, 12, 400) are refused unparsed; 16 connections sending them at once keep the door under
    300 MiB resident; a sender trickling a large body is dropped within 65 s and the next large call is answered
D6c 5 calls whose client resets right after sending each get a response row with the real cost; nothing is left held
D6d 300 requests from a second live caller while paused, and 300 in watch mode after the day is spent: rows capped
"""
import json, os, shutil, socket, struct, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
import test_memory_inflight as D5                             # noqa: E402
from trigpoint_door import core                                      # noqa: E402
from trigpoint_door.progress import money as core_money                # noqa: E402

RESULTS = []
MiB = 1024 * 1024


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:400]}"), flush=True)


def rows(door, kind):
    return [r for r in door.log.rows() if r["type"] == kind]


def head(port, cl, extra=""):
    return (f"POST /a/twin/main/v1/chat/completions HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {V.PASS}\r\n"
            f"Content-Type: application/json\r\nContent-Length: {cl}\r\n{extra}\r\n").encode()


def nested(depth, size=8 * MiB - 4096):
    unit = b"[" * depth + b"]" * depth + b","
    pre = b'{"model":"scripted-1","messages":[{"role":"user","content":"n"}],"x":['
    k = (size - len(pre) - 2) // len(unit)
    return pre + unit * (k - 1) + unit[:-1] + b"]}"


def send_raw(port, raw, timeout=120):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    try:
        s.sendall(head(port, len(raw)) + raw)
        got = b""
        while b"\r\n\r\n" not in got:
            p = s.recv(65536)
            if not p:
                break
            got += p
        return got
    except OSError as e:
        return ("ERR " + type(e).__name__).encode()
    finally:
        s.close()


def main():
    root = tempfile.mkdtemp(prefix="sp9d6-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        # D6a
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_day_calls": 5, "per_day_usd": 100}})
        run = V.Running(cfg)
        calls = [{"id": f"c{i}", "type": "function", "function": {"name": "read_file", "arguments": "{}"}} for i in range(500)]
        msgs = [{"role": "user", "content": "go"}, {"role": "assistant", "content": None, "tool_calls": calls}]
        msgs += [{"role": "tool", "tool_call_id": f"c{i}", "content": "ok"} for i in range(500)]
        n0, s0 = len(up.seen), len(rows(run.door, "sev"))
        for i in range(30):
            D5.post(cfg["port"], "main", V.oai(msgs + [{"role": "user", "content": "q%d" % i}]),
                    headers=dict(V.spec_hdr({"status": 400}), **{"x-stack-session": "e%d" % i}))
        went = len(up.seen) - n0
        sev = len(rows(run.door, "sev")) - s0
        paused = bool(rows(run.door, "pause"))
        k = ("twin", time.strftime("%Y-%m-%d", time.gmtime()))
        day1 = dict(run.door.env.day.get(k, {}))
        run.stop()
        run = V.Running(cfg)
        day2 = dict(run.door.env.day.get(k, {}))
        run.stop()
        check("D6a 30 upstream-refused requests on per_day_calls 5: at most 6 forwarded, paused, sev rows bounded, same after restart",
              went <= 6 and paused and sev <= 6 * 500 and day1 == day2 and day1.get("calls", 0) >= 6,
              {"forwarded": went, "paused": paused, "sev": sev, "day1": day1, "day2": day2})

        # D6b
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, fsync=False)
        cp = os.path.join(d, "cfg.json"); json.dump(cfg, open(cp, "w"))
        p = D5.child(cp)
        try:
            D5.wait_up(cfg["port"])
            n0 = len(up.seen)
            refused = {}
            for depth in (3, 12, 400):
                got = send_raw(cfg["port"], nested(depth))
                refused[depth] = got.split(b"\r\n")[0][:40]
            # the door writes "[trigpoint-door]" refusals as 200s with the refusal text; read the log for the reason
            peak, stop = [0], []
            def sample():
                while not stop:
                    peak[0] = max(peak[0], D5.rss(p.pid)); time.sleep(0.05)
            sm = threading.Thread(target=sample); sm.start()
            bodies = [nested((3, 12, 100, 400)[i % 4]) for i in range(16)]
            th = [threading.Thread(target=send_raw, args=(cfg["port"], b)) for b in bodies]
            for t in th:
                t.start()
            for t in th:
                t.join(180)
            stop.append(1); sm.join()
            forwarded_nested = len(up.seen) - n0
            # trickle
            s = socket.create_connection(("127.0.0.1", cfg["port"]), timeout=90)
            s.sendall(head(cfg["port"], 1 * MiB))
            t0 = time.time(); dropped_at = None
            try:
                while time.time() - t0 < 90:
                    s.sendall(b" ")
                    s.settimeout(20)
                    try:
                        if s.recv(4096) == b"":
                            dropped_at = time.time() - t0; break
                        dropped_at = time.time() - t0; break      # any answer ends the trickle
                    except socket.timeout:
                        continue
            except OSError:
                dropped_at = time.time() - t0
            s.close()
            okbody = json.dumps(V.oai([{"role": "user", "content": "z" * 300000}])).encode()
            m0 = len(up.seen)
            after = send_raw(cfg["port"], okbody)
            after_ok = b" 200 " in after.split(b"\r\n")[0] and len(up.seen) == m0 + 1
        finally:
            p.kill(); p.wait()
        run = V.Running(cfg)                  # read the child's log
        why = [r.get("why", "") for r in rows(run.door, "call_refused")]
        run.stop()
        nested_refusals = sum("nested" in w for w in why)
        check("D6b nested bodies refused unparsed; 16 at once stay under 300 MiB; a trickler dropped within 65 s",
              forwarded_nested == 0 and nested_refusals == 19 and peak[0] < 300 * MiB
              and dropped_at is not None and dropped_at < 65 and after_ok,
              {"forwarded": forwarded_nested, "nested_refusals": nested_refusals, "peak_MiB": round(peak[0] / MiB),
               "dropped_at_s": None if dropped_at is None else round(dropped_at, 1), "after": after[:30], "first": refused})

        # D6c
        d = tempfile.mkdtemp(dir=root)
        # the 5 calls overlap (each reply takes 1 s): room for all 5 in flight, past the door's default cap of 4, which
        # refused the fifth ("too many calls at once") on a slow runner, where the first was still in flight
        cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_day_usd": 100}, "max_inflight": 8})
        run = V.Running(cfg)
        n0 = len(up.seen)
        for i in range(5):
            raw = json.dumps(V.oai([{"role": "user", "content": "r%d" % i}])).encode()
            s = socket.create_connection(("127.0.0.1", cfg["port"]))
            s.sendall(head(cfg["port"], len(raw), "x-stack-session: r%d\r\nx-test-reply: %s\r\n"
                           % (i, V.spec_hdr({"text": "t", "delay": 1})["x-test-reply"])) + raw)
            # reset once the call has reached the upstream (its reply takes 1 s): a reset before the door sends it is
            # another case, never sent and never counted (forward_unsent), which a slow runner hit after a fixed 0.3 s
            t_wait = time.monotonic() + 15
            while len(up.seen) - n0 < i + 1 and time.monotonic() < t_wait:
                time.sleep(0.02)
            time.sleep(0.1)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0)); s.close()
        time.sleep(3)
        resp = [r for r in rows(run.door, "response") if r.get("settles")]
        unsent = rows(run.door, "forward_unsent") + rows(run.door, "call_refused")
        real = sum(float(r["cost"]) for r in resp)
        k = ("twin", time.strftime("%Y-%m-%d", time.gmtime()))
        day = dict(run.door.env.day.get(k, {}))
        held = dict(run.door.__dict__.get("_held", {}))
        run.stop()
        check("D6c 5 calls reset after sending: each has a response row with the real cost, nothing held",
              len(up.seen) - n0 == 5 and len(resp) == 5 and not held and not unsent and day.get("calls") == 5
              and day.get("cost") == core_money(real),
              {"reached": len(up.seen) - n0, "responses": len(resp), "unsent or refused": len(unsent), "held": len(held), "day": day,
               "real": real})

        # D6d
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "first"}]), headers={"User-Agent": "seat-a"})
        run.door.pause("twin", "agent", "operator: bench")
        t0 = time.time()
        for i in range(300):
            D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "b%d" % i}]), headers={"User-Agent": "seat-b"})
        el = time.time() - t0
        ss = rows(run.door, "second_seat")
        windows = int(el // core.REFUSAL_WINDOW) + 2
        run.stop()
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port, mode="watch", agent_extra={"envelope": {"per_day_calls": 1, "per_day_usd": 100}})
        run = V.Running(cfg)
        for i in range(2):
            D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "w%d" % i}]))
        e0 = len(rows(run.door, "envelope"))
        t1 = time.time()
        for i in range(300):
            D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "x%d" % i}]))
        el2 = time.time() - t1
        env = len(rows(run.door, "envelope")) - e0
        windows2 = int(el2 // core.REFUSAL_WINDOW) + 2
        run.stop()
        check("D6d second-seat rows while paused, and watch-mode envelope rows, are capped per window",
              0 < len(ss) <= core.REFUSAL_ROWS * windows and env <= core.REFUSAL_ROWS * windows2,
              {"second_seat": len(ss), "windows": windows, "envelope": env, "windows2": windows2})
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
