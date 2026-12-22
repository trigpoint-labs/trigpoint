#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Result hashing and usage estimates. A running door and the scripted upstream; no spend.

E1a 20,000 unique values then 4,096 equal ones, eight such calls and eight 64 KiB results in one request: lock < 1 s
E1b arguments nested 5,000 deep: a result hash, no error, the request forwarded
E1c results within bounds hash exactly as the sensor's normalise_result (fixed vectors)
E2a a streamed openai request without include_usage is refused unforwarded; with it, forwarded
E2b per_call_out 8000: a no-usage reply of 40,000 characters pauses the agent with the estimate recorded; 4,000 doesn't
E2f-E2i (amendment): output in other fields is estimated; a usage block with no output count is "no usage"; a stream
    that isn't a bool is refused; a cut honest stream doesn't pause, dense script does
"""
import json, os, shutil, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
import test_memory_inflight as D5                             # noqa: E402
import test_memory_big_replies as D8                             # noqa: E402
from trigpoint_door import core                                      # noqa: E402
from trigpoint_door.wire_openai import sha                           # noqa: E402
from trigpoint_door.sensor import h as ks_h, normalise_result   # noqa: E402

RESULTS = []


def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok)))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:400]}"), flush=True)


def rows(door, kind):
    return [r for r in door.log.rows() if r["type"] == kind]


def timed_door(run):
    held = []
    orig = run.door.on_request
    def timed(*a, **k):
        t0 = time.thread_time()   # the request thread's own CPU time: the work, not a slow machine's wait
        try:
            return orig(*a, **k)
        finally:
            held.append(time.thread_time() - t0)
    run.door.on_request = timed
    return held


def main():
    root = tempfile.mkdtemp(prefix="sp10-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    try:
        # E1a
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        conv = sha("hdr|" + "steer")[:16]
        args = json.dumps(list(range(100000, 120000)) + [111] * 4096)
        calls, msgs = [], [{"role": "user", "content": "go"}]
        for i in range(8):
            run.door.calls[("twin", conv)]["c%d" % i] = ("read_file", "s", args)
            calls.append({"id": "c%d" % i, "type": "function", "function": {"name": "read_file", "arguments": "{}"}})
        msgs.append({"role": "assistant", "content": None, "tool_calls": calls})
        digits = ("1000001000011000021000031" * 3000)[:64 * 1024]
        msgs += [{"role": "tool", "tool_call_id": "c%d" % i, "content": digits} for i in range(8)]
        held = timed_door(run)
        D8.get(cfg["port"], V.oai(msgs), {"x-stack-session": "steer"})
        used = not any(("c%d" % i) in run.door.calls.get(("twin", conv), {}) for i in range(8))
        run.stop()
        check("E1a steered arguments, eight 64 KiB results: the lock held under 1 s of CPU time",
              used and held and max(held) < 1.0, {"calls_used": used, "held": [round(x, 3) for x in held]})

        # E1b
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        conv = sha("hdr|" + "deep")[:16]
        deep = "[" * 5000 + '"abc"' + "]" * 5000
        run.door.calls[("twin", conv)]["c1"] = ("read_file", "s", deep)
        msgs = [{"role": "user", "content": "go"},
                {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "read_file", "arguments": "{}"}}]},
                {"role": "tool", "tool_call_id": "c1", "content": "abc result"}]
        n0, e0 = len(up.seen), len(rows(run.door, "sensor_error"))
        code, n, err = D8.get(cfg["port"], V.oai(msgs), {"x-stack-session": "deep"})
        res = [r for r in rows(run.door, "sev") if (r.get("ev") or {}).get("type") == "result"]
        run.stop()
        check("E1b arguments nested 5,000 deep: hashed, no error, forwarded",
              code == 200 and len(up.seen) == n0 + 1 and res and res[-1]["ev"].get("out_hash"),
              {"code": code, "err": err, "forwarded": len(up.seen) - n0, "result_rows": len(res)})

        # E1c
        vecs = [("error: /tmp/a.txt not found", {"path": "/tmp/a.txt"}),
                ('{"ok": true, "data": "hello world"}', {"q": "hello", "n": 3}),
                ("plain text with nothing to strip", {}),
                ("x" * 60000 + " /srv/file", {"path": "/srv/file", "mode": "r", "n": [1, 2, 3, "abcd"]}),
                ("list echo alpha beta", ["alpha", "beta", None, True, 12345])]
        same = [core.result_hash(t, a) == ks_h(normalise_result(t, a)) for t, a in vecs]
        check("E1c results within bounds hash exactly as before", all(same), same)

        # E2a
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        n0 = len(up.seen)
        code, data = D5.post(cfg["port"], "main", {"model": "scripted-1", "stream": True,
                                                   "messages": [{"role": "user", "content": "s"}]})
        no_ask = b"[trigpoint-door]" in data and len(up.seen) == n0
        code, data = D5.post(cfg["port"], "main", {"model": "scripted-1", "stream": True, "stream_options": {"include_usage": True},
                                                   "messages": [{"role": "user", "content": "s"}]})
        ask = len(up.seen) == n0 + 1 and b"[trigpoint-door]" not in data
        run.stop()
        check("E2a a stream that doesn't ask for usage is refused; one that asks is forwarded", no_ask and ask, (no_ask, ask))

        # E2b
        res = {}
        for size in (40000, 4000):
            d = tempfile.mkdtemp(dir=root)
            cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_call_out": 8000, "uncapped_ok": True, "per_day_usd": 100}})
            run = V.Running(cfg)
            D5.post(cfg["port"], "main", V.oai([{"role": "user", "content": "e%d" % size}]),
                    headers=V.spec_hdr({"pad": size, "no_usage": True}))
            um = rows(run.door, "usage_missing")
            res[size] = {"paused": bool(rows(run.door, "pause")), "est": um[-1].get("est_out") if um else None}
            run.stop()
        check("E2b no-usage replies: 40,000 characters pauses with the estimate recorded; 4,000 doesn't",
              res[40000]["paused"] and res[40000]["est"] == 10000 and not res[4000]["paused"] and res[4000]["est"] == 1000, res)

        # E2f-E2i, through the door's reply path with crafted replies
        X = "w" * 40000
        def ev(o):
            return b"data: " + json.dumps(o).encode() + b"\n\n"
        def oai_stream(delta, usage=None):
            b_ = ev({"id": "x", "object": "chat.completion.chunk", "model": "scripted-1",
                     "choices": [{"index": 0, "delta": delta, "finish_reason": None}]})
            if usage is not None:
                b_ += ev({"id": "x", "object": "chat.completion.chunk", "model": "scripted-1", "choices": [], "usage": usage})
            return b_ + b"data: [DONE]\n\n"
        def oai_full(msg, usage="omit"):
            o = {"id": "x", "object": "chat.completion", "model": "scripted-1",
                 "choices": [{"index": 0, "message": msg, "finish_reason": "stop"}]}
            if usage != "omit":
                o["usage"] = usage
            return json.dumps(o).encode()
        def anth_stream(block_start, delta, final_usage=False):
            b_ = ev({"type": "message_start", "message": {"model": "scripted-1", "usage": {"input_tokens": 10, "output_tokens": 1}}})
            b_ += ev({"type": "content_block_start", "index": 0, "content_block": block_start})
            b_ += ev({"type": "content_block_delta", "index": 0, "delta": delta})
            if final_usage:
                b_ += ev({"type": "message_delta", "delta": {"stop_reason": "end_turn"}, "usage": {"output_tokens": 10}})
            return b_
        cases = {
            "f stream reasoning": ("openai", True, oai_stream({"reasoning": X})),
            "f stream reasoning_content": ("openai", True, oai_stream({"reasoning_content": X})),
            "f full reasoning": ("openai", False, oai_full({"role": "assistant", "content": "", "reasoning": X})),
            "f legacy function_call": ("openai", True, oai_stream({"function_call": {"name": "f", "arguments": X}})),
            "f content parts": ("openai", True, oai_stream({"content": [{"type": "text", "text": X}]})),
            "f anthropic thinking": ("anthropic", True, anth_stream({"type": "thinking", "thinking": ""}, {"type": "thinking_delta", "thinking": X})),
            "g usage without output": ("openai", False, oai_full({"role": "assistant", "content": X}, {"prompt_tokens": 5})),
            "g usage n/a": ("openai", False, oai_full({"role": "assistant", "content": X}, "n/a")),
            "g anthropic no message_delta": ("anthropic", True, anth_stream({"type": "text", "text": ""}, {"type": "text_delta", "text": X})),
            "i dense script": ("openai", False, oai_full({"role": "assistant", "content": "\u6f22" * 10000})),
        }
        honest = oai_stream({"content": "word " * 200})          # ~250 tokens, then cut 40 bytes early, no usage
        honest = honest[:-40]
        out = {}
        for name, (wire, st, payload) in list(cases.items()) + [("i honest cut", ("openai", True, honest))]:
            d = tempfile.mkdtemp(dir=root)
            cfg = V.make_cfg(d, up_port, agent_extra={"envelope": {"per_call_out": 8000, "uncapped_ok": True, "per_day_usd": 100}})
            run = V.Running(cfg)
            run.door.on_reply("twin", "main", "c", "c", payload, st, time.time(), "root", 200, wire=wire)
            um = rows(run.door, "usage_missing")
            resp = rows(run.door, "response")
            out[name] = {"paused": bool(rows(run.door, "pause")), "est": um[-1].get("est_out") if um else None,
                         "cost": resp[-1].get("cost") if resp else None}
            run.stop()
        fg = all(v["paused"] and (v["cost"] or 0) >= 0.05 for k, v in out.items() if k[0] in "fg")
        check("E2f/g output in other fields, and usage with no output count: each pauses, charged at least the flat amount",
              fg, {k: v for k, v in out.items() if k[0] in "fg"})
        check("E2i a cut honest stream doesn't pause; 10,000 CJK characters does (estimate 10,000)",
              not out["i honest cut"]["paused"] and out["i dense script"]["paused"] and out["i dense script"]["est"] == 10000,
              {k: v for k, v in out.items() if k[0] == "i"})
        d = tempfile.mkdtemp(dir=root)
        cfg = V.make_cfg(d, up_port)
        run = V.Running(cfg)
        n0 = len(up.seen); res = {}
        for val in (1, "true"):
            code, data = D5.post(cfg["port"], "main", {"model": "scripted-1", "stream": val, "messages": [{"role": "user", "content": "h"}]})
            res[repr(val)] = b"[trigpoint-door]" in data
        run.stop()
        check("E2h stream 1 and \"true\" refused unforwarded", all(res.values()) and len(up.seen) == n0, res)
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    fails = sum(not ok for _, ok in RESULTS)
    print(f"{len(RESULTS) - fails}/{len(RESULTS)} passed")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
