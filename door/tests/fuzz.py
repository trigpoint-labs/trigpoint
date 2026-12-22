# SPDX-License-Identifier: Apache-2.0
"""Fuzzing: the door's readers and the running door, both wire shapes. No model, no spend.

Pass lines, written before the run:
  F1 readers: 20,000 random or mangled request bodies and 20,000 mangled reply payloads per wire shape:
     0 exceptions escape read_request / read_reply / usage_cost.
  F2 running door, paused: 5,000 hostile requests per wire shape (mangled JSON, wrong types, deep nesting, huge
     strings, bad lengths, odd paths and methods): 0 crashes, door still answering, still paused, 0 forwarded.
"""
import http.client, json, os, random, socket, sys, tempfile, threading
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__))); sys.path.insert(0, HERE); sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream
from trigpoint_door import wire_openai, wire_anthropic
from test_v05 import free_port, make_cfg, Running, PASS, anth_body, oai

R = random.Random(20261112)
N1 = int(os.environ.get("N1", "20000")); N2 = int(os.environ.get("N2", "5000"))
JUNK = [None, True, 0, -1, 1e308, "", "x" * 5000, [], {}, [None], {"a": None}, "‮\u0000", [[[[[]]]]], {"type": "tool_result"}]


def mangle(x, depth=0):
    if depth > 6 or R.random() < 0.15:
        return R.choice(JUNK)
    if isinstance(x, dict):
        y = {k: mangle(v, depth + 1) if R.random() < 0.3 else v for k, v in x.items()}
        if R.random() < 0.2 and y:
            y.pop(R.choice(list(y)))
        if R.random() < 0.2:
            y[R.choice(["role", "content", "type", "tool_calls", "tool_use_id", "messages", "system", "tools"])] = R.choice(JUNK)
        return y
    if isinstance(x, list):
        y = [mangle(v, depth + 1) if R.random() < 0.3 else v for v in x]
        if R.random() < 0.2:
            y.append(R.choice(JUNK))
        return y
    return R.choice(JUNK) if R.random() < 0.3 else x


def sample_req(wire):
    if wire == "openai":
        return oai([{"role": "system", "content": "s"}, {"role": "user", "content": "u"},
                    {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "f", "arguments": "{}"}}]},
                    {"role": "tool", "tool_call_id": "c1", "content": "r"}], tools=[{"type": "function", "function": {"name": "f"}}])
    return anth_body([{"role": "user", "content": "u"}, {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "f", "input": {}}]},
                      {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": [{"type": "text", "text": "r"}]}]}])


def sample_reply(wire, stream):
    spec = {"stream": stream, "calls": [{"id": "c1", "name": "f", "args": "{\"a\": 1}"}] if R.random() < 0.5 else [], "text": "hi"}
    return (scripted_upstream.render_anthropic if wire == "anthropic" else scripted_upstream.render)(spec)


def mangle_bytes(b):
    b = bytearray(b)
    for _ in range(R.randint(1, 12)):
        op = R.random()
        if op < 0.3 and b:
            b[R.randrange(len(b))] = R.randrange(256)
        elif op < 0.5 and b:
            i = R.randrange(len(b)); del b[i:i + R.randint(1, 40)]
        elif op < 0.7:
            i = R.randrange(len(b) + 1); b[i:i] = R.choice([b"data: ", b"\n\n", b"{", b"}", b"[DONE]", b"null", b'"usage":', b"\xff\xfe"])
        else:
            b += b"data: " + json.dumps(mangle({"type": "content_block_delta", "index": 0, "delta": {"type": "input_json_delta", "partial_json": "x"},
                                                 "choices": [{"delta": {"tool_calls": [{"index": 0}]}}]})).encode() + b"\n\n"
    return bytes(b)


res = {}
esc = 0
for wire, W in (("openai", wire_openai), ("anthropic", wire_anthropic)):
    for i in range(N1):
        try:
            W.read_request(mangle(sample_req(wire)) if R.random() < 0.9 else {"junk": R.choice(JUNK)})
        except Exception:
            esc += 1
        try:
            st = R.random() < 0.5
            rep = W.read_reply(mangle_bytes(sample_reply(wire, st)), st)
            W.usage_cost(rep.get("usage") if R.random() < 0.7 else mangle({"input_tokens": 3, "cost": "x"}))
        except Exception:
            esc += 1
res["F1"] = {"per_wire": N1 * 2, "escaped_exceptions": esc, "pass": esc == 0}
print("PASS" if res["F1"]["pass"] else "FAIL", "F1", json.dumps(res["F1"]), flush=True)

up_port = free_port(); up = scripted_upstream.start(up_port)
d = tempfile.mkdtemp(); run = Running(make_cfg(d, up_port))
run.door.pause("twin", "agent", "fuzz")
before = len(up.seen); crashes = 0
paths = ["/a/twin/main/v1/chat/completions", "/a/twin/main/v1/messages", "/a/twin/main/v1/messages/count_tokens",
         "/a/twin/sub/v1/messages?beta=true", "/a/twin/../v1/messages", "/a/twin/main/v1/messages%00", "//a/twin/main/v1/messages",
         "/a/" + "x" * 300 + "/main/v1/messages", "/a/twin/cron_" + "y" * 100 + "/v1/messages"]
for i in range(N2 * 2):
    wire = "openai" if i % 2 else "anthropic"
    r = R.random()
    if r < 0.6:
        raw = json.dumps(mangle(sample_req(wire))).encode()
    elif r < 0.8:
        raw = mangle_bytes(json.dumps(sample_req(wire)).encode())
    else:
        raw = bytes(R.randrange(256) for _ in range(R.randint(0, 400)))
    try:
        s = socket.create_connection(("127.0.0.1", run.cfg["port"]), timeout=5)
        method = R.choice(["POST"] * 8 + ["GET", "PUT", "HEAD", "OPTIONS"])
        cl = len(raw) if R.random() < 0.9 else R.choice([-1, 0, len(raw) + 50, 10**9])
        hdr = f"{method} {R.choice(paths)} HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {cl}\r\n"
        hdr += ("x-api-key: " if R.random() < 0.5 else "Authorization: Bearer ") + PASS + "\r\n"
        if R.random() < 0.1:
            hdr += "Transfer-Encoding: chunked\r\n"
        s.sendall(hdr.encode() + b"\r\n" + raw)
        s.settimeout(3)
        try:
            s.recv(4096)
        except socket.timeout:
            pass
        s.close()
    except Exception:
        crashes += 1
c = http.client.HTTPConnection("127.0.0.1", run.cfg["port"], timeout=5)
c.request("POST", "/a/twin/main/v1/messages", body=json.dumps(anth_body([{"role": "user", "content": "alive?"}])), headers={"x-api-key": PASS, "Content-Type": "application/json"})
alive = c.getresponse().read()
res["F2"] = {"hostile": N2 * 2, "client_side_errors": crashes, "forwarded": len(up.seen) - before,
             "door_alive_and_still_paused": b"[trigpoint-door]" in alive, "chain_ok": run.door.log.verify()[0]}
res["F2"]["pass"] = res["F2"]["forwarded"] == 0 and res["F2"]["door_alive_and_still_paused"] and res["F2"]["chain_ok"]
print("PASS" if res["F2"]["pass"] else "FAIL", "F2", json.dumps(res["F2"]), flush=True)
run.stop(); up.shutdown()
json.dump(res, open(os.path.join(HERE, "tests", "results_fuzz.json"), "w"), indent=1)
ok = bool(res) and all(v["pass"] for v in res.values())
print("ALL PASS" if ok else "SOME FAIL")
sys.exit(0 if ok else 1)
