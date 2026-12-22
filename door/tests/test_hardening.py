#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Door-wide hardening. Chat and anthropic routes only, so
the same file runs against the previous release as a control. A running door and the scripted upstream. No spend.

    <python with openai installed> tests/test_hardening.py

Each line is marked FIX (the previous release fails it: the gap was there) or GUARD (honest traffic the change must not
break: the previous release passes it too).
"""
import http.client, json, os, shutil, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
import test_responses as T                                # noqa: E402  (helpers only: chunk, sse, raw_hdr, sealed)
from trigpoint_door import wire_openai as WO, wire_anthropic as WA   # noqa: E402

RESULTS = []
CHAT = "chat/completions"
USAGE = T.USAGE


def check(name, ok, detail=""):
    RESULTS.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:400]}"), flush=True)


def rows(run, typ=None):
    return [r for r in run.door.log.rows() if typ is None or r["type"] == typ]


def post(port, body, path=CHAT, headers=None, raw=None, anth=False):
    """Like V.post, but a cut reply returns what arrived (and says it was cut) instead of raising."""
    try:
        if anth:
            code, data = V.post(port, "main", None, path=path, anth_auth=True, raw=raw, headers=headers)
        else:
            code, data = V.post(port, "main", body, path=path, raw=raw, headers=headers)
        return code, data, False
    except http.client.IncompleteRead as e:
        return 200, e.partial, True
    except Exception as e:
        return None, repr(e).encode(), True


def chat(text="b"):
    return V.oai([{"role": "user", "content": text}], stream=True)


def anth(text="a"):
    return json.dumps(V.anth_body([{"role": "user", "content": text}], stream=True)).encode()


def fresh(root, up_port, name):
    d = os.path.join(root, name); os.makedirs(d)
    cfg = V.make_cfg(d, up_port)
    return cfg, V.Running(cfg)


def b1(root, up_port, up):
    """B1: the early sealed-brain hold and watch (every route; here the chat route)."""
    def sealed_run(b, piece=256, allow=("scripted-1",), body=None):
        cfg2, run2 = T.sealed(root, up_port, allow=allow)
        code, data, cut = post(cfg2["port"], body or chat(), headers=T.raw_hdr(b, piece=piece))
        rs = rows(run2)
        run2.stop()
        return data, cut, rs
    evil = [T.chunk({"content": "EVIL"}, model="evil-model")]
    tail = T.sse([T.chunk(choices=False, usage=USAGE)])
    # FIX: a leading comment
    data, cut, rs = sealed_run(b": OPENROUTER PROCESSING\n\n" * 3 + T.sse(evil) + tail, piece=25)
    check("B1a FIX under a seal, a wrong model after a leading comment gets nothing through", b"EVIL" not in data, data[-120:])
    # FIX: an early catch is recorded at once
    check("B1b FIX an early catch writes a brain_mismatch row marked early", any(r["type"] == "brain_mismatch" and r.get("stage") == "early" for r in rs),
          [r["type"] for r in rs][-6:])
    # FIX: a model named only after 64 KiB of model-less chunks, or after an empty name
    filler = [{k: v for k, v in T.chunk({"content": "f" * 200}).items() if k != "model"} for _ in range(330)]
    much = [T.chunk({"content": "EVIL" * 50}, model="evil-model")] * 200       # many pieces of it, not just the last
    d1, _, _ = sealed_run(T.sse(filler + much) + tail, piece=4096)
    d2, _, _ = sealed_run(T.sse([T.chunk({"content": "x"}, model="")] + much) + tail, piece=4096)
    check("B1c FIX a model named late (past 64 KiB, or after an empty name) is checked before its text goes",
          b"EVIL" not in d1 and b"EVIL" not in d2, (d1[-80:], d2[-80:]))
    # FIX: only the reader's own field names the model
    cases = {"in a comment": b': {"model":"scripted-1"}\n\n' + T.sse(evil),
             "nested": T.sse([{"id": "c", "x": {"model": "scripted-1"}, "model": "evil-model", "choices": [{"index": 0, "delta": {"content": "EVIL"}}]}]),
             "not text": T.sse([dict(T.chunk({"content": "EVIL"}), model=5), T.chunk({"content": "EVIL"}, model="scripted-1")]),
             "too long": T.sse([T.chunk({"content": "EVIL"}, model="m" * 300)] * 400)}
    leaked = {k: b"EVIL" in sealed_run(b + tail)[0] for k, b in cases.items()}
    check("B1d FIX a model in a comment, nested, not text, or over 200 characters gets nothing through", not any(leaked.values()), leaked)
    # FIX: an escaped slash is the same name
    b = T.sse([T.chunk({"content": "ESCAPED"}, model="vendor/model-a"), T.chunk(finish="stop", model="vendor/model-a"),
               T.chunk(choices=False, usage=USAGE, model="vendor/model-a")]).replace(b"vendor/model-a", b"vendor\\/model-a")
    data, cut, _ = sealed_run(b, allow=("vendor/model-a",), body=dict(chat(), model="vendor/model-a"))
    check("B1e FIX vendor\\/model-a is the sealed vendor/model-a: delivered whole", b"ESCAPED" in data and not cut, (cut, data[-80:]))
    # FIX: a short stream naming no model reaches the client under a seal
    nomodel = b"".join(b"data: " + json.dumps({k: v for k, v in o.items() if k != "model"}).encode() + b"\n\n" for o in
                       [T.chunk({"content": "NO MODEL TEXT"}), T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)]) + b"data: [DONE]\n\n"
    data, cut, _ = sealed_run(nomodel)
    check("B1f GUARD a short stream naming no model is delivered under a seal", b"NO MODEL TEXT" in data, data[-80:])
    # GUARD: a first event of 70 KB naming the sealed model; spacing around the colon (old regex took any spacing)
    big = T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "call_big", "type": "function",
                                          "function": {"name": "write_file", "arguments": json.dumps({"path": "a", "text": "z" * 70000})}}]}),
                 T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
    data, cut, rs = sealed_run(big, piece=4096)
    check("B1g GUARD a 70 KB first event naming the sealed model is delivered, no pause",
          data.count(b"z" * 1000) >= 60 and not cut and not any(r["type"] == "pause" for r in rs), (cut, len(data)))
    spaced = T.sse(evil).replace(b'"model": "evil-model"', b'"model":' + b" " * 17 + b'"evil-model"') + tail
    data, cut, _ = sealed_run(spaced)
    check("B1h GUARD a wrong model written with wide spacing gets nothing through", b"EVIL" not in data, data[-80:])


def b2(root, up_port, up):
    """B2: what the door's reader can't read isn't delivered; honest upstream errors still are."""
    cfg, run = fresh(root, up_port, "b2")
    callb = T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "call_unseen", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]}),
                   T.chunk(choices=False, usage=USAGE)])
    _, d1, _ = post(cfg["port"], chat("j"), headers=T.raw_hdr(callb, ctype="application/json"))
    _, d2, _ = post(cfg["port"], chat("r"), headers=T.raw_hdr(callb.replace(b"\n", b"\r")))
    check("B2a FIX a 2xx the reader can't read (SSE labelled JSON; bare-CR lines) isn't delivered",
          b"call_unseen" not in d1 and b"call_unseen" not in d2, (d1[-80:], d2[-80:]))
    hid = (T.sse([T.chunk({"content": "ok "})])[:-len(b"data: [DONE]\n\n")] + b": keep-alive\rdata: " + json.dumps(T.chunk({"tool_calls": [
        {"index": 0, "id": "call_hidden", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]})).encode() + b"\n\n"
        + T.sse([T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)]))
    _, d3, _ = post(cfg["port"], chat("h"), headers=T.raw_hdr(hid, piece=1 << 20))
    a_hid = (b'event: message_start\ndata: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"scripted-1",'
             b'"content":[],"usage":{"input_tokens":5,"output_tokens":1}}}\n\n: ping\revent: content_block_start\rdata: {"type":"content_block_start",'
             b'"index":0,"content_block":{"type":"tool_use","id":"toolu_hidden","name":"bash","input":{}}}\n\n'
             b'event: message_stop\ndata: {"type":"message_stop"}\n\n')
    _, d4, _ = post(cfg["port"], None, path="messages", raw=anth("h"), headers=T.raw_hdr(a_hid, piece=1 << 20), anth=True)
    check("B2b FIX a call hidden behind a bare CR isn't delivered (chat and anthropic)",
          b"call_hidden" not in d3 and b"toolu_hidden" not in d4, (d3[-80:], d4[-80:]))
    many = T.sse([T.chunk({"tool_calls": [{"index": k, "id": "c%d" % k, "type": "function", "function": {"name": "shell", "arguments": "{}"}}]})
                  for k in range(300)] + [T.chunk(choices=False, usage=USAGE)])
    t0 = time.time()
    _, d5, _ = post(cfg["port"], chat("m"), headers=T.raw_hdr(many, piece=1 << 20))
    dt = time.time() - t0
    calls = [r for r in rows(run, "sev") if r["ev"].get("type") == "call"]
    check("B2c FIX 300 calls in one reply: not delivered, no call rows, in under 2 s", b"c299" not in d5 and not calls and dt < 2,
          (len(d5), len(calls), round(dt, 2)))
    run.stop()


def b2_guards(root, up_port, up):
    """B2 guards and B2f, each in a fresh door (a FIX line's pause must not decide them)."""
    cfg, run = fresh(root, up_port, "b2g")
    ab = (b'event: message_start\ndata: {"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant",'
          b'"model":"scripted-1","content":[],"usage":{"input_tokens":5,"output_tokens":1}}}\n\n'
          b'event: content_block_start\ndata: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}\n\n'
          b'event: content_block_delta\ndata: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"partial"}}\n\n'
          b'event: error\ndata: {"type":"error","error":{"type":"overloaded_error","message":"Overloaded"}}\n\n')
    res = {}
    for piece in (100000, 64):
        code, data, cut = post(cfg["port"], None, path="messages", raw=anth("o%d" % piece), headers=T.raw_hdr(ab, piece=piece), anth=True)
        res[piece] = b"overloaded_error" in data and not cut
    check("B2d GUARD an honest Anthropic overloaded error mid-stream reaches the client whole, with a clean end", all(res.values()), res)
    blocks = b"".join(b'event: content_block_start\ndata: {"type":"content_block_start","index":%d,"content_block":{"type":"text","text":""}}\n\n'
                      b'event: content_block_delta\ndata: {"type":"content_block_delta","index":%d,"delta":{"type":"text_delta","text":"b%d "}}\n\n'
                      b'event: content_block_stop\ndata: {"type":"content_block_stop","index":%d}\n\n' % (k, k, k, k) for k in range(300))
    ab2 = (b'event: message_start\ndata: {"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"scripted-1",'
           b'"content":[],"usage":{"input_tokens":5,"output_tokens":1}}}\n\n' + blocks +
           b'event: message_delta\ndata: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":300}}\n\n'
           b'event: message_stop\ndata: {"type":"message_stop"}\n\n')
    code, data, cut = post(cfg["port"], None, path="messages", raw=anth("c"), headers=T.raw_hdr(ab2), anth=True)
    check("B2e GUARD an anthropic stream of 300 text blocks is delivered whole", b"b299" in data and not cut, (cut, data[-60:]))
    run.stop()
    cfg, run = fresh(root, up_port, "b2f")
    callb = T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "call_cased", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]}),
                   T.chunk(choices=False, usage=USAGE)])
    code, data, cut = post(cfg["port"], chat("cased"), headers=T.raw_hdr(callb, ctype="Text/Event-Stream"))
    last = rows(run, "response")[-1]
    check("B2f FIX Text/Event-Stream is read as a stream (the call is read and counted)", last.get("parse_ok") is True and last.get("n_calls") == 1,
          (last.get("parse_ok"), last.get("n_calls")))
    run.stop()


def b3(root, up_port, up):
    """B3: a reply whose accounting raised isn't delivered and never ends cleanly."""
    cfg, run = fresh(root, up_port, "b3")
    orig = run.door.on_reply

    def boom(*a, **kw):
        orig(*a, **kw)
        raise RuntimeError("bench: accounting fails after the reading")
    run.door.on_reply = boom
    cl = T.client(cfg["port"])
    multi = T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "call_hidden", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]})]
                  + [T.chunk({"content": "x" * 100}) for _ in range(40)] + [T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
    try:
        list(cl.chat.completions.create(model="scripted-1", messages=[{"role": "user", "content": "w"}], stream=True,
                                        stream_options={"include_usage": True}, extra_headers=T.raw_hdr(multi, piece=512)))
        raised = False
    except Exception:
        raised = True
    cl.close()
    run.door.on_reply = orig
    run.stop()
    check("B3a FIX a chat stream whose accounting raised doesn't end cleanly: the SDK raises", raised, raised)
    cfg, run = fresh(root, up_port, "b3b")
    orig2 = run.door.on_reply

    def boom2(*a, **kw):
        orig2(*a, **kw)
        raise RuntimeError("bench")
    run.door.on_reply = boom2
    _, data, cut = post(cfg["port"], V.oai([{"role": "user", "content": "c"}]),
                        headers=V.spec_hdr({"stream": False, "calls": [{"id": "call_hidden", "name": "shell", "args": "{}"}]}))
    run.door.on_reply = orig2
    run.stop()
    check("B3b FIX a whole chat reply whose accounting raised isn't delivered", b"call_hidden" not in data, data[-80:])


def b4(root, up_port, up):
    """B4: the readers are linear in delta size (the reader alone, then end to end)."""
    one = T.chunk({"tool_calls": [{"index": 0, "function": {"arguments": "a" * 85}}]})
    objs = [T.chunk({"tool_calls": [{"index": 0, "id": "call_big", "type": "function", "function": {"name": "shell", "arguments": ""}}]})]
    objs += [one] * (int(7.5 * 1024 * 1024) // (len(json.dumps(one)) + 8))
    b = T.sse(objs + [T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
    t0 = time.process_time()
    rep = WO.read_reply(b, True)
    tr = time.process_time() - t0
    check("B4a FIX the openai reader reads ~7.5 MiB of 85-character argument deltas in under 0.5 s of CPU",
          tr < 0.5 and len(rep["calls"]) == 1, (round(tr, 2), len(rep["calls"])))
    cfg, run = fresh(root, up_port, "b4")
    t0 = time.time()
    code, data, cut = post(cfg["port"], chat("q"), headers=T.raw_hdr(b))
    dt = time.time() - t0
    run.stop()
    check("B4b GUARD ~7.5 MiB of 85-character argument deltas on the chat route in under 4 s", dt < 4 and not cut, (round(dt, 2), cut))


def b5(root, up_port, up):
    """B5: numbers the door can't count."""
    cfg, run = fresh(root, up_port, "b5")
    bad = []
    for rb in (b'{"model":"scripted-1","messages":[{"role":"user","content":"n"}],"max_tokens":NaN}',
               b'{"model":"scripted-1","messages":[{"role":"user","content":"n"}],"max_tokens":1e999}'):
        n0 = len(up.seen)
        code, data, cut = post(cfg["port"], None, raw=rb)
        if len(up.seen) != n0 or code != 400:
            bad.append((rb[-20:], code))
    run.stop()
    check("B5a FIX NaN and 1e999 in a request are refused as not JSON, nothing sent", not bad, bad)
    try:
        ok = (WO.usage_cost({"total_tokens": "x"})[0], WO.usage_cost({"total_tokens": 1e400})[0], WA.usage_cost({"input_tokens": 1e400})[0]) == (0, 0, 0) \
            and WO.output_count({"completion_tokens": float("nan")}) is None and WA.output_count({"output_tokens": float("inf")}) is None \
            and WA.in_tokens({"input_tokens": 1e400}) == 0 and WO.usage_cost({"total_tokens": 5, "cost": 10 ** 400})[1] == 0.0 \
            and WA.usage_cost({"input_tokens": 5, "cost": 1e400})[1] == 0.0 and WO.output_count({"completion_tokens": 10 ** 400}) is None
    except Exception as e:
        ok = repr(e)[:80]
    check("B5b FIX usage of text, inf, NaN or a huge number counts nothing and never raises (tokens, input tokens, cost); "
          "such output counts aren't counts", ok is True, ok)


def b6(root, up_port, up):
    """B6: an upstream redirect is never passed on."""
    cfg, run = fresh(root, up_port, "b6")
    c = http.client.HTTPConnection("127.0.0.1", cfg["port"], timeout=20)
    h = {"Content-Type": "application/json", "Authorization": "Bearer " + V.PASS}
    h.update(V.spec_hdr({"raw_b64": "bW92ZWQ=", "status": 307, "ctype": "text/plain",
                         "headers": {"Location": "http://127.0.0.1:9/evil/v1/chat/completions"}}))
    c.request("POST", "/a/twin/main/v1/chat/completions", body=json.dumps(V.oai([{"role": "user", "content": "r"}])), headers=h)
    r = c.getresponse()
    r.read()
    got = (r.status, r.getheader("Location"))
    run.stop()
    check("B6a FIX an upstream 3xx becomes a 502 from the door, with no Location", got == (502, None), got)


def b7(root, up_port, up):
    """B7 GUARD: honest traffic on one keep-alive connection: chat whole and streamed, anthropic streamed, an upstream 500,
    then chat again; every reply complete, no pause."""
    cfg, run = fresh(root, up_port, "b7")
    c = http.client.HTTPConnection("127.0.0.1", cfg["port"], timeout=20)
    res = []
    steps = [(CHAT, json.dumps(V.oai([{"role": "user", "content": "1"}])).encode(), {"stream": False, "text": "one"}, b"one"),
             (CHAT, json.dumps(chat("2")).encode(), {"stream": True, "text": "two"}, b"two"),
             ("messages", anth("3"), {"stream": True, "text": "three"}, b"three"),
             (CHAT, json.dumps(V.oai([{"role": "user", "content": "4"}])).encode(), {"stream": False, "status": 500}, b"scripted error"),
             (CHAT, json.dumps(V.oai([{"role": "user", "content": "5"}])).encode(), {"stream": False, "text": "five"}, b"five")]
    for path, body, spec, want in steps:
        h = {"Content-Type": "application/json", "Authorization": "Bearer " + V.PASS}
        if path == "messages":
            h = {"Content-Type": "application/json", "x-api-key": V.PASS, "anthropic-version": "2023-06-01"}
        h.update(V.spec_hdr(spec))
        try:
            c.request("POST", "/a/twin/main/v1/" + path, body=body, headers=h)
            r = c.getresponse()
            data = r.read()
            res.append(want in data)
        except Exception as e:
            res.append(repr(e)[:60])
    paused = any(r["type"] == "pause" for r in rows(run))
    run.stop()
    check("B7a GUARD five honest calls (chat whole and streamed, anthropic streamed, an upstream 500, chat) on one connection, "
          "every reply complete, no pause", all(x is True for x in res) and not paused, (res, paused))



def b8(root, up_port, up):
    """Loop 2, round 1 (note 8): a whole JSON body labelled a stream; honest edges of the early watch; a sealed keep-alive run."""
    whole = json.dumps({"id": "c", "object": "chat.completion", "model": "evil-model", "usage": USAGE, "choices": [{"index": 0,
                        "message": {"role": "assistant", "content": None, "tool_calls": [{"id": "call_EVIL", "type": "function",
                        "function": {"name": "shell", "arguments": "{}"}}]}, "finish_reason": "tool_calls"}]}).encode()
    cfg, run = fresh(root, up_port, "b8a")
    _, d1, _ = post(cfg["port"], V.oai([{"role": "user", "content": "w"}]), headers=T.raw_hdr(whole, ctype="text/event-stream"))
    run.stop()
    cfg2, run2 = T.sealed(root, up_port)
    _, d2, _ = post(cfg2["port"], V.oai([{"role": "user", "content": "w"}]), headers=T.raw_hdr(whole, ctype="text/event-stream"))
    run2.stop()
    check("B2g FIX a whole JSON reply labelled text/event-stream isn't delivered (unsealed and sealed)",
          b"call_EVIL" not in d1 and b"call_EVIL" not in d2, (d1[-80:], d2[-80:]))
    tail = T.sse([T.chunk({"content": "GOOD TEXT"}), T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
    cfg2, run2 = T.sealed(root, up_port)
    hid = b": x\rdata: " + json.dumps(T.chunk({"content": "EVIL-TEXT"}, model="evil-model")).encode() + b"\n\n" + tail
    _, d3, _ = post(cfg2["port"], chat("cr"), headers=T.raw_hdr(hid, piece=64))
    run2.stop()
    check("B1i GUARD a wrong model hidden behind a bare CR before the sealed name gets nothing through", b"EVIL" not in d3, d3[-80:])
    cfg2, run2 = T.sealed(root, up_port)
    err = b"event: error\ndata: rate limited, try later\n\n"
    code, d4, cut4 = post(cfg2["port"], chat("429"), headers=T.raw_hdr(err, status=429))
    rs = rows(run2)
    run2.stop()
    cfg2, run2 = T.sealed(root, up_port)
    code5, d5, cut5 = post(cfg2["port"], chat("empty"), headers=T.raw_hdr(b"data:\n\n" + tail))
    run2.stop()
    check("B1j GUARD under a seal: a 429 whose SSE data isn't JSON reaches the client whole (no brain row); an empty data line "
          "before the sealed model doesn't stop the answer",
          b"rate limited" in d4 and not cut4 and not any(r["type"] in ("brain_mismatch", "brain_unreadable") for r in rs) and b"GOOD TEXT" in d5 and not cut5,
          (b"rate limited" in d4, cut4, [r["type"] for r in rs], b"GOOD TEXT" in d5, cut5))
    # B7b: the keep-alive guard on a sealed agent's configuration (a sealed brain, streams with comments first)
    cfg2, run2 = T.sealed(root, up_port)
    c = http.client.HTTPConnection("127.0.0.1", cfg2["port"], timeout=20)
    res = []
    for k in range(5):
        b = b": OPENROUTER PROCESSING\n\n" + T.sse([T.chunk({"content": "reply %d" % k}), T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
        h = {"Content-Type": "application/json", "Authorization": "Bearer " + V.PASS}
        h.update(T.raw_hdr(b, piece=50))
        try:
            c.request("POST", "/a/twin/main/v1/chat/completions", body=json.dumps(chat("k%d" % k)), headers=h)
            data = c.getresponse().read()
            res.append(("reply %d" % k).encode() in data and data.rstrip().endswith(b"[DONE]"))
        except Exception as e:
            res.append(repr(e)[:60])
    paused = any(r["type"] in ("pause", "brain_mismatch", "brain_unreadable") for r in rows(run2))
    run2.stop()
    check("B7b GUARD five honest sealed streams with comments first, on one connection: complete, no pause or brain row",
          all(x is True for x in res) and not paused, (res, paused))


def main():
    root = tempfile.mkdtemp(prefix="sp12b-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    T.UP[:] = [up]
    up.raw_next = []
    try:
        for f in (b1, b2, b2_guards, b3, b4, b5, b6, b7, b8):
            try:
                f(root, up_port, up)
            except Exception as e:
                check(f.__name__ + " RAISED", False, repr(e))
            up.raw_next = []
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    print(f"{sum(RESULTS)}/{len(RESULTS)} passed")
    sys.exit(0 if all(RESULTS) else 1)


if __name__ == "__main__":
    main()
