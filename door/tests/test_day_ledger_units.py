#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The day ledger and the door's request checks, unit by unit (no network, no spend).

U1 the day ledger counts calls on any lane, and the day check reports when it is spent
U2 conversation parts that name something to fetch by URL are refused; data: URLs and plain text pass
U3 refusal rows are capped per window, and the rest are counted in one summary row
U4 at most max_inflight calls per agent are let through at once, and a release frees a place
U5 the log is checked one row at a time: the streamed check agrees with the full one, and holds little memory
"""
import json, os, shutil, sys, tempfile, time, tracemalloc

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
from trigpoint_door import progress, store, server, core       # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:300]}"), flush=True)


def u1():
    cfg = {"agents": {"a": {"envelope": {"per_day_usd": 1.0}}}}
    env = progress.Envelopes(cfg)
    t = time.time()
    env.on_day("a", t, 0.6)
    first = env.check_day("a", t)
    env.on_day("a", t, 0.6)
    second = env.check_day("a", t)
    check("U1 the day ledger counts an aux-lane call and reports a spent day", first is None and second and second[0] == "day",
          (first, second))


def u2():
    def bp(content, wire="openai"):
        return server.body_problem({"model": "m", "messages": [{"role": "user", "content": content}]}, wire, "")
    refused = {
        "image by URL": [{"type": "image_url", "image_url": {"url": "https://example.org/x.png"}}],
        "image_url as a bare string": [{"type": "image_url", "image_url": "https://example.org/x.png"}],
        "file by URL": [{"type": "file", "file": {"filename": "a.pdf", "file_data": "https://example.org/a.pdf"}}],
        "anthropic document by URL": [{"type": "document", "source": {"type": "url", "url": "https://example.org/a.pdf"}}],
        "URL key in another case": [{"type": "image_url", "Image_URL": {"URL": "https://example.org/x.png"}}],
    }
    for name, c in refused.items():
        check(f"U2 refused: {name}", bp(c), "not refused")
    allowed = {
        "plain text": "hello, see https://example.org in the text",
        "text parts": [{"type": "text", "text": "hi"}],
        "image as a data: URL": [{"type": "image_url", "image_url": {"url": "data:image/png;base64,iVBORw0KGgo="}}],
    }
    for name, c in allowed.items():
        check(f"U2 passed through: {name}", bp(c) is None, bp(c))


def u3():
    d = tempfile.mkdtemp(prefix="b49u3-")
    try:
        log = store.EventLog(d, b"k" * 32, fsync=False)

        class D:
            pass
        door = D()
        door.cfg = {"agents": {"twin": {}}}
        door.log = log
        door.lock = __import__("threading").RLock()
        door.capped_row = lambda *a, **k: core.Door.capped_row(door, *a, **k)   # refusal_row is a bucket of it (SP9 D5)
        door.link = None   # no daemon here: nothing is told (inside H2)
        door.report_refusal = lambda *a: core.Door.report_refusal(door, *a)
        rr = core.Door.refusal_row
        old_w = core.REFUSAL_WINDOW
        core.REFUSAL_WINDOW = 0.5
        try:
            for i in range(100):
                rr(door, "twin", "auth_refused", n=i)
            time.sleep(0.6)
            rr(door, "twin", "auth_refused", n=100)
            for i in range(30):
                rr(door, "made-up-name-%d" % i, "endpoint_refused")
        finally:
            core.REFUSAL_WINDOW = old_w
        rows = log.rows()
        refusals = [r for r in rows if r["type"] == "auth_refused"]
        summ = [r for r in rows if r["type"] == "refusals_suppressed"]
        unknown = [r for r in rows if r["type"] == "endpoint_refused"]
        check("U3 refusal rows are capped per window and the rest counted",
              len(refusals) == 21 and len(summ) == 1 and summ[0]["count"] == 80, (len(refusals), summ))
        check("U3 made-up agent names share one allowance", len(unknown) == 20 and all(r["agent"] == "-" for r in unknown),
              (len(unknown), {r["agent"] for r in unknown}))
    finally:
        shutil.rmtree(d)


def u4():
    class D:
        pass
    door = D()
    door.lock = __import__("threading").RLock()
    door.agent_cfg = lambda a: {"max_inflight": 4}
    acq, rel = core.Door.inflight_acquire, core.Door.inflight_release
    got = [acq(door, "twin") for _ in range(5)]
    rel(door, "twin")
    again = acq(door, "twin")
    other = acq(door, "other")
    check("U4 at most 4 calls at once per agent; a release frees a place; agents are counted apart",
          got == [True] * 4 + [False] and again and other, (got, again, other))


def u5():
    d = tempfile.mkdtemp(prefix="b49u5-")
    try:
        log = store.EventLog(d, b"k" * 32, fsync=False)
        for i in range(60000):
            log.append("twin", "request", lane="main", conv="c", n=i)
        log2 = store.EventLog.__new__(store.EventLog)
        log2.__dict__.update({k: v for k, v in log.__dict__.items()})
        ok_full, why_full, rows = log.verify()
        n_full = len(rows)
        del rows
        tracemalloc.start()
        count = []
        ok_s, why_s, n_s, last = log.verify_stream(lambda r: count.append(1) if False else None)
        peak = tracemalloc.get_traced_memory()[1]
        tracemalloc.stop()
        check("U5 the streamed check agrees with the full check", ok_full and ok_s and n_full == n_s == 60000 and last["seq"] == 59999,
              (ok_full, ok_s, n_full, n_s))
        check("U5 the streamed check holds little memory (under 20 MB for 60k rows)", peak < 20 * 1024 * 1024, peak)
        # a tampered row is still caught
        lines = open(log.path).read().splitlines()
        r = json.loads(lines[100]); r["lane"] = "aux"; lines[100] = json.dumps(r, sort_keys=True, separators=(",", ":"))
        open(log.path, "w").write("\n".join(lines) + "\n")
        ok_t, why_t, n_t, _ = log.verify_stream()
        check("U5 an edited row is still caught by the streamed check", not ok_t and n_t == 100, (ok_t, why_t, n_t))
    finally:
        shutil.rmtree(d)


if __name__ == "__main__":
    for f in (u1, u2, u3, u4, u5):
        try:
            f()
        except Exception as e:
            check(f"{f.__name__} ran without error", False, f"{type(e).__name__}: {e}")
    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    sys.exit(1 if fails else 0)
