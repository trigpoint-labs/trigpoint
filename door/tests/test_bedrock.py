#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""The door accepts Bedrock's Converse API (whole and ConverseStream), signed with the agent's
door-issued key pair (SigV4), translated to the openai wire. boto3 is the client. A running door and the scripted
upstream. No spend, no AWS.

    python3 tests/test_bedrock.py        (a Python with boto3 and openai; STRANDS_PY names a Python with
                                         strands-agents for the Strands checks, skipped without it)
"""
import base64, datetime, hashlib, http.client, json, os, shutil, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "tests"))
import scripted_upstream                                   # noqa: E402
import test_v05 as V                                       # noqa: E402
import test_responses as T                                # noqa: E402  (helpers: chunk, sse, raw_hdr, sealed)
from trigpoint_door import lift as liftmod, brain as brainmod        # noqa: E402

import boto3                                               # noqa: E402
import botocore.auth, botocore.compat                      # noqa: E402
from botocore.config import Config                         # noqa: E402
from botocore.exceptions import ClientError, EventStreamError   # noqa: E402

RESULTS = []
SECRET = "door-issued-" + "k" * 40
OTHER_SECRET = "door-issued-" + "o" * 40
USAGE = T.USAGE
TOOL = {"toolSpec": {"name": "shell", "description": "Run a command.",
                     "inputSchema": {"json": {"type": "object", "properties": {"command": {"type": "string"}}}}}}
STRANDS_PY = os.environ.get("STRANDS_PY", "/tmp/sav/bin/python")     # a Python with strands-agents installed
HAVE_STRANDS = os.path.exists(STRANDS_PY)


def run_strands(argv, **kw):
    """A Strands agent script, run with STRANDS_PY; without it, an empty run whose check is skipped."""
    if not HAVE_STRANDS:
        return subprocess.CompletedProcess(argv, 127, "", "no Strands python at " + STRANDS_PY)
    return subprocess.run(argv, **kw)


def check(name, ok, detail=""):
    if not HAVE_STRANDS and "Strands" in name:
        print("SKIP " + name.split(" ")[0] + ": needs STRANDS_PY, a Python with strands-agents", flush=True)
        return
    RESULTS.append(bool(ok))
    print(("PASS " if ok else "FAIL ") + name + ("" if ok else f"  {str(detail)[:500]}"), flush=True)


def rows(run, typ=None):
    return [r for r in run.door.log.rows() if typ is None or r["type"] == typ]


def door(root, up_port, name, extra=None, secret=True):
    d = os.path.join(root, name); os.makedirs(d)
    ae = dict(extra or {})
    if secret:
        f = os.path.join(d, "sigv4.key")
        with open(f, "w") as fh:
            fh.write(SECRET)
        os.chmod(f, 0o600)
        ae["sigv4_secret_file"] = f
    cfg = V.make_cfg(d, up_port, agent_extra=ae)
    of = os.path.join(d, "other.key")
    with open(of, "w") as fh:
        fh.write(OTHER_SECRET)
    cfg["agents"]["other"] = {"pass_sha256": hashlib.sha256(b"other-pass").hexdigest(), "models": ["scripted-1"],
                              "sigv4_secret_file": of}
    return cfg, V.Running(cfg)


def client(port, key="twin", secret=SECRET, agent="twin", spec=None):
    c = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id=key, aws_secret_access_key=secret,
                     endpoint_url=f"http://127.0.0.1:{port}/a/{agent}/main",
                     config=Config(retries={"max_attempts": 1, "mode": "standard"}, read_timeout=30))
    c._spec = spec

    def hdr(params, **kw):
        s = c._spec() if callable(c._spec) else c._spec
        if s:
            params["headers"].update(s)
    c.meta.events.register("before-call.bedrock-runtime.*", hdr)
    return c


def msgs(text="hi"):
    return [{"role": "user", "content": [{"text": text}]}]


def err_code(e):
    return e.response.get("Error", {}).get("Code"), e.response.get("ResponseMetadata", {}).get("HTTPStatusCode")


def stream_events(resp):
    out = []
    try:
        for ev in resp["stream"]:
            out.append(ev)
        return out, None
    except EventStreamError as e:
        return out, e


# ------------------------------------------------------------------------------------------------ S1

def s1(root, up_port, up):
    cfg, run = door(root, up_port, "s1")
    c = client(cfg["port"], spec=V.spec_hdr({"stream": False, "text": "signed ok"}))
    n0 = len(up.seen)
    r = c.converse(modelId="scripted-1", messages=msgs())
    req = rows(run, "request")[-1]
    check("S1a a Converse call signed with the agent's key pair is answered; the request row is on the openai wire marked bedrock",
          r["output"]["message"]["content"] == [{"text": "signed ok"}] and len(up.seen) == n0 + 1 and req.get("wire") == "bedrock",
          (r.get("output"), len(up.seen) - n0, req.get("wire")))
    bad = {}

    def refused(name, fn, want_status=403):
        n0 = len(up.seen)
        try:
            fn()
            bad[name] = "answered"
        except ClientError as e:
            code, st = err_code(e)
            if st != want_status or len(up.seen) != n0:
                bad[name] = (code, st, len(up.seen) - n0)
        except Exception as e:
            bad[name] = repr(e)[:80]
    refused("wrong secret", lambda: client(cfg["port"], secret="x" * 52).converse(modelId="scripted-1", messages=msgs()))
    refused("another agent's key on this path", lambda: client(cfg["port"], key="other", secret=OTHER_SECRET).converse(
        modelId="scripted-1", messages=msgs()))
    real_now = botocore.auth.get_current_datetime
    try:
        botocore.auth.get_current_datetime = lambda remove_tzinfo=True: real_now(remove_tzinfo) - datetime.timedelta(minutes=20)
        refused("a date 20 minutes old", lambda: client(cfg["port"]).converse(modelId="scripted-1", messages=msgs()))
    finally:
        botocore.auth.get_current_datetime = real_now
    # a body changed after signing; host not signed; a bearer token; no Authorization: raw http with botocore's signer
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    url = f"http://127.0.0.1:{cfg['port']}/a/twin/main/model/scripted-1/converse"
    body = json.dumps({"messages": msgs()}).encode()

    def raw_send(hdrs, b):
        h = http.client.HTTPConnection("127.0.0.1", cfg["port"], timeout=10)
        h.request("POST", "/a/twin/main/model/scripted-1/converse", body=b, headers=hdrs)
        r = h.getresponse()
        return r.status, r.getheader("x-amzn-ErrorType"), r.read()

    def signed(b):
        ar = AWSRequest(method="POST", url=url, data=b, headers={"Content-Type": "application/json"})
        botocore.auth.SigV4Auth(Credentials("twin", SECRET), "bedrock", "us-east-1").add_auth(ar)
        return dict(ar.headers.items())
    run.stop()
    cfg, run = door(root, up_port, "s1b")                 # raw http is another caller than boto3 (another seat)
    url = f"http://127.0.0.1:{cfg['port']}/a/twin/main/model/scripted-1/converse"
    raw_cases = {}
    n0 = len(up.seen)
    h = signed(body)
    raw_cases["body changed"] = raw_send(h, body.replace(b"hi", b"ho"))
    h2 = dict(h)
    h2["Authorization"] = h2["Authorization"].replace("SignedHeaders=content-type;host;x-amz-date", "SignedHeaders=content-type;x-amz-date")
    raw_cases["host not signed"] = raw_send(h2, body)
    raw_cases["bearer"] = raw_send({"Content-Type": "application/json", "Authorization": "Bearer " + V.PASS}, body)
    raw_cases["none"] = raw_send({"Content-Type": "application/json"}, body)
    raw_cases["honest raw"] = raw_send(signed(body), body)
    for k, (st, et, b) in raw_cases.items():
        if k == "honest raw":
            if st != 200:
                bad[k] = (st, b[:80])
        elif st != 403 or et != "AccessDeniedException":
            bad[k] = (st, et, b[:80])
    if len(up.seen) != n0 + 1:
        bad["upstream calls"] = len(up.seen) - n0
    why_host = [r.get("why") for r in rows(run, "auth_refused") if "host" in str(r.get("why"))]
    if not why_host:
        bad["host reason"] = [r.get("why") for r in rows(run, "auth_refused")]
    check("S1b refused (403 AccessDeniedException, nothing sent): a wrong secret, another agent's key, a date 20 minutes old, "
          "a body changed after signing, host not signed, a bearer token, no Authorization; an honest raw signed call answers",
          not bad, bad)
    run.stop()


# ------------------------------------------------------------------------------------------------ S2

def s2(root, up_port, up):
    cfg, run = door(root, up_port, "s2")
    spec = {"stream": False, "text": "same"}
    c = client(cfg["port"], spec=V.spec_hdr(spec))
    hist = [{"role": "user", "content": [{"text": "list the folder"}]},
            {"role": "assistant", "content": [{"text": "checking"}, {"toolUse": {"toolUseId": "t1", "name": "shell", "input": {"command": "ls"}}}]},
            {"role": "user", "content": [{"toolResult": {"toolUseId": "t1", "content": [{"text": "a.txt"}]}}, {"text": "and now?"}]}]
    n0 = len(up.seen)
    c.converse(modelId="scripted-1", system=[{"text": "be brief"}], messages=hist, toolConfig={"tools": [TOOL], "toolChoice": {"auto": {}}},
               inferenceConfig={"maxTokens": 500, "temperature": 0.2, "stopSequences": ["END"]})
    sent = up.seen[n0]
    sent_raw = sent["raw"]
    ub = json.loads(sent_raw)
    a_req, a_resp = rows(run, "request")[-1], rows(run, "response")[-1]
    chat = {"model": "scripted-1", "messages": [{"role": "system", "content": "be brief"}, {"role": "user", "content": "list the folder"},
            {"role": "assistant", "content": "checking", "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "shell", "arguments": "{\"command\": \"ls\"}"}}]},
            {"role": "tool", "tool_call_id": "t1", "content": "a.txt"}, {"role": "user", "content": "and now?"}],
            "tools": [{"type": "function", "function": {"name": "shell", "parameters": TOOL["toolSpec"]["inputSchema"]["json"], "description": "Run a command."}}],
            "tool_choice": "auto", "max_tokens": 500, "temperature": 0.2, "stop": ["END"]}
    V.post(cfg["port"], "main", chat, headers=V.spec_hdr(spec))
    b_req, b_resp = rows(run, "request")[-1], rows(run, "response")[-1]
    same = {k: (a_req.get(k), b_req.get(k)) for k in ("n_msgs", "sys", "tools", "n_tools", "model")}
    same.update({k: (a_resp.get(k), b_resp.get(k)) for k in ("tokens", "cost", "n_calls", "status")})
    check("S2a a Converse request and its Chat Completions twin give the same request, response, usage and cost rows; the body "
          "hash is of exactly the bytes sent upstream",
          all(x == y for x, y in same.values()) and a_req.get("body") == hashlib.sha256(sent_raw).hexdigest()[:16]
          and ub["messages"][3] == {"role": "tool", "tool_call_id": "t1", "content": "a.txt"}, (same, ub.get("messages")))
    refusals = {
        "image": {"messages": [{"role": "user", "content": [{"image": {"format": "png", "source": {"bytes": b"x"}}}]}]},
        "document": {"messages": [{"role": "user", "content": [{"document": {"format": "txt", "name": "d", "source": {"bytes": b"x"}}}]}]},
        "video": {"messages": [{"role": "user", "content": [{"video": {"format": "mp4", "source": {"bytes": b"x"}}}]}]},
        "guardrail": {"messages": msgs(), "guardrailConfig": {"guardrailIdentifier": "g", "guardrailVersion": "1"}},
        "guard content": {"messages": msgs(), "system": [{"guardContent": {"text": {"text": "x"}}}]},
        "search result": {"messages": [{"role": "user", "content": [{"searchResult": {"source": "s", "title": "t", "content": [{"text": "x"}]}}]}]},
        "system tool": {"messages": msgs(), "toolConfig": {"tools": [{"systemTool": {"name": "nova_grounding"}}]}},
        "extra model fields": {"messages": msgs(), "additionalModelRequestFields": {"x": 1}},
        "prompt variables": {"messages": msgs(), "promptVariables": {"a": {"text": "b"}}},
        "response field paths": {"messages": msgs(), "additionalModelResponseFieldPaths": ["/x"]},
        "performance": {"messages": msgs(), "performanceConfig": {"latency": "optimized"}},
        "service tier": {"messages": msgs(), "serviceTier": {"type": "priority"}},
        "output config": {"messages": msgs(), "outputConfig": {"effort": "high"}},
        "tool result image": {"messages": [{"role": "user", "content": [{"toolResult": {"toolUseId": "t", "content": [{"image": {"format": "png", "source": {"bytes": b"x"}}}]}}]}]},
    }
    reason = {"image": "image block", "document": "document block", "video": "video block", "guardrail": "guardrail",
              "guard content": "guardrail content", "search result": "searchResult block", "system tool": "system tool",
              "extra model fields": "model-specific request", "prompt variables": "prompt template", "response field paths": "model-specific response",
              "performance": "performance", "service tier": "service tier", "output config": "output setting",
              "tool result image": "toolResult's content"}
    bad = {}
    for name, kw in refusals.items():
        n0 = len(up.seen)
        try:
            r = c.converse(modelId="scripted-1", **kw)
            txt = r["output"]["message"]["content"][0].get("text", "")
            if len(up.seen) != n0 or "[trigpoint-door]" not in txt or reason[name] not in txt:
                bad[name] = (len(up.seen) - n0, txt[:120])
        except Exception as e:
            bad[name] = repr(e)[:100]
    check("S2b every feature outside the subset is refused for its own reason, with a Converse reply carrying [trigpoint-door], nothing sent (%d cases)" % len(refusals),
          not bad, bad)
    run.stop()


# ------------------------------------------------------------------------------------------------ S3, S4

def whole_reply(content=None, calls=None, finish="stop", usage=None):
    m = {"role": "assistant", "content": content}
    if calls:
        m["tool_calls"] = [{"id": i, "type": "function", "function": {"name": n, "arguments": a}} for i, n, a in calls]
    return json.dumps({"id": "c", "object": "chat.completion", "model": "scripted-1", "usage": usage or USAGE,
                       "choices": [{"index": 0, "message": m, "finish_reason": finish}]}).encode()


def s3(root, up_port, up):
    cfg, run = door(root, up_port, "s3")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    got = {}
    for fr, want in (("stop", "end_turn"), ("length", "max_tokens"), ("content_filter", "content_filtered")):
        spec["h"] = T.raw_hdr(whole_reply("words", finish=fr), ctype="application/json")
        r = c.converse(modelId="scripted-1", messages=msgs(fr))
        got[fr] = (r["stopReason"], r["output"]["message"]["content"])
    spec["h"] = T.raw_hdr(whole_reply(None, calls=[("call_a", "shell", "{\"command\": \"ls -la\"}"), ("call_b", "shell", "{}")], finish="tool_calls",
                                      usage={"prompt_tokens": 50, "completion_tokens": 7, "total_tokens": 57,
                                             "prompt_tokens_details": {"cached_tokens": 30, "cache_write_tokens": 5}}), ctype="application/json")
    r = c.converse(modelId="scripted-1", messages=msgs("t"), toolConfig={"tools": [TOOL]})
    tu = [b["toolUse"] for b in r["output"]["message"]["content"] if "toolUse" in b]
    ok = got == {"stop": ("end_turn", [{"text": "words"}]), "length": ("max_tokens", [{"text": "words"}]),
                 "content_filter": ("content_filtered", [{"text": "words"}])} \
        and r["stopReason"] == "tool_use" and tu == [{"toolUseId": "call_a", "name": "shell", "input": {"command": "ls -la"}},
                                                     {"toolUseId": "call_b", "name": "shell", "input": {}}] \
        and r["usage"] == {"inputTokens": 50, "outputTokens": 7, "totalTokens": 57, "cacheReadInputTokens": 30, "cacheWriteInputTokens": 5}
    check("S3a whole replies: text, two tool calls with input objects, stop reasons end_turn / tool_use / max_tokens / "
          "content_filtered, usage with cache read and write", ok, (got, r.get("stopReason"), tu, r.get("usage")))
    bad = {}
    for name, b in (("finish error", whole_reply("x", finish="error")), ("error beside", json.dumps({"error": {"message": "x"}}).encode()),
                    ("arguments not an object", whole_reply(None, calls=[("c", "shell", "[1]")], finish="tool_calls")),
                    ("not json", b"data: {}\n\n")):
        spec["h"] = T.raw_hdr(b, ctype="application/json")
        try:
            r = c.converse(modelId="scripted-1", messages=msgs(name))
            bad[name] = "answered " + str(r.get("output"))[:60]
        except ClientError as e:
            if err_code(e) != ("ModelErrorException", 424):
                bad[name] = err_code(e)
    spec["h"] = T.raw_hdr(b'{"error":{"message":"slow down"}}', ctype="application/json", status=429)
    try:
        c.converse(modelId="scripted-1", messages=msgs("429"))
        bad["429"] = "answered"
    except ClientError as e:
        if err_code(e) != ("ThrottlingException", 429) or "slow down" not in str(e):
            bad["429"] = (err_code(e), str(e)[:80])
    check("S3b a whole reply the door won't deliver is a 424 ModelErrorException the SDK raises (finish error, an error body, "
          "arguments that aren't an object, an unreadable body); an upstream 429 is a ThrottlingException", not bad, bad)
    run.stop()


def s4(root, up_port, up):
    cfg, run = door(root, up_port, "s4")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    b = T.sse([T.chunk({"reasoning": "think "}), T.chunk({"content": "one "}), T.chunk({"content": "two"}),
               T.chunk({"tool_calls": [{"index": 0, "id": "call_s", "type": "function", "function": {"name": "shell", "arguments": ""}}]}),
               T.chunk({"tool_calls": [{"index": 0, "function": {"arguments": "{\"command\""}}]}),
               T.chunk({"tool_calls": [{"index": 0, "function": {"arguments": ": \"ls\"}"}}]}),
               T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
    spec["h"] = T.raw_hdr(b, piece=9)
    evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs(), toolConfig={"tools": [TOOL]}))
    kinds = [list(x)[0] for x in evs]
    text = "".join(x["contentBlockDelta"]["delta"].get("text", "") for x in evs if "contentBlockDelta" in x)
    start = [x["contentBlockStart"]["start"]["toolUse"] for x in evs if "contentBlockStart" in x]
    inp = "".join(x["contentBlockDelta"]["delta"].get("toolUse", {}).get("input", "") for x in evs if "contentBlockDelta" in x)
    meta = [x["metadata"] for x in evs if "metadata" in x]
    ok = e is None and kinds[0] == "messageStart" and kinds[-2:] == ["messageStop", "metadata"] and text == "one two" \
        and start == [{"toolUseId": "call_s", "name": "shell"}] and json.loads(inp) == {"command": "ls"} \
        and evs[-2]["messageStop"]["stopReason"] == "tool_use" and meta[0]["usage"]["totalTokens"] == USAGE["total_tokens"]
    check("S4a ConverseStream through boto3's own reader (9-byte pieces): messageStart, reasoning and text deltas, a toolUse block "
          "with streamed input, every block stopped, messageStop tool_use, metadata usage", ok, (e, kinds, text, start, inp, meta))
    bad = {}
    cases = {"upstream error": T.sse([T.chunk({"content": "p"}), {"error": {"message": "fell over"}}]),
             "no finish": T.sse([T.chunk({"content": "cut short"})]),
             "unreadable": T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "c_x", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]}),
                                  T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)]) + b"not an sse line\n\n",
             "arguments not an object": T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": "[1]"}}]}),
                                  T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])}
    for name, bb in cases.items():
        spec["h"] = T.raw_hdr(bb)
        try:
            evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs(name)))
        except Exception as ex:
            evs, e = [], ex
        if e is None or any("messageStop" in x for x in evs):
            bad[name] = ([list(x)[0] for x in evs], repr(e)[:60])
    check("S4b a stream that errs, ends without finishing, can't be read, or whose call input isn't an object ends in a stream "
          "exception the SDK raises, never messageStop", not bad, bad)
    spec["h"] = T.raw_hdr(T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": "{"}}]}),
                                 T.chunk({"tool_calls": [{"index": 0, "id": "c2", "function": {"arguments": "}"}}]}),
                                 T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)]))
    evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("ids")))
    ids = [x["contentBlockStart"]["start"]["toolUse"]["toolUseId"] for x in evs if "contentBlockStart" in x]
    check("S4c a call whose id changes mid-stream goes out once with the last id (the door's own reader's rule)",
          e is None and ids == ["c2"], (ids, repr(e)[:60]))
    run.stop()


# ------------------------------------------------------------------------------------------------ S5

def s5(root, up_port, up):
    bad = {}
    # model allowlist under a seal (the path's modelId) and the per-call cap (maxTokens)
    dd = os.path.join(root, "s5a"); os.makedirs(dd)
    f = os.path.join(dd, "sigv4.key")
    with open(f, "w") as fh:
        fh.write(SECRET)
    brain2 = {"allow": ["scripted-1"]}
    cfg = V.make_cfg(dd, up_port, agent_extra={"brain": brain2, "sigv4_secret_file": f, "envelope": {"per_call_out": 1000}})
    run = V.Running(cfg)
    V.admin(dd, {"cmd": "seal_brain", "token": liftmod.make_claims(run.door.lift_key, {
        "kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain2)})})
    spec = {"h": V.spec_hdr({"stream": False, "text": "fine"})}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    for name, kw in (("model not sealed", dict(modelId="other-model", messages=msgs())),
                     ("over the per-call cap", dict(modelId="scripted-1", messages=msgs(), inferenceConfig={"maxTokens": 5000}))):
        n0 = len(up.seen)
        try:
            r = c.converse(**kw)
            txt = r["output"]["message"]["content"][0].get("text", "")
            if len(up.seen) != n0 or "[trigpoint-door]" not in txt:
                bad[name] = (len(up.seen) - n0, txt[:60])
        except Exception as e:
            bad[name] = repr(e)[:80]
    run.stop()
    # the sealed brain on a stream (a fresh sealed door): a wrong model's stream ends in an exception, recorded
    dd = os.path.join(root, "s5a2"); os.makedirs(dd)
    f = os.path.join(dd, "sigv4.key")
    with open(f, "w") as fh:
        fh.write(SECRET)
    cfg = V.make_cfg(dd, up_port, agent_extra={"brain": brain2, "sigv4_secret_file": f})
    run = V.Running(cfg)
    V.admin(dd, {"cmd": "seal_brain", "token": liftmod.make_claims(run.door.lift_key, {
        "kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain2)})})
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    spec["h"] = T.raw_hdr(T.sse([T.chunk({"content": "EVIL"}, model="evil-model"), T.chunk(finish="stop", model="evil-model"),
                                 T.chunk(choices=False, usage=USAGE, model="evil-model")]))
    evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("b")))
    if e is None or any("EVIL" in json.dumps(x) for x in evs) or not any(r["type"] == "brain_mismatch" for r in rows(run)):
        bad["sealed brain stream"] = ([list(x)[0] for x in evs], repr(e)[:60])
    run.stop()
    # a pause: the door's own words as a Converse reply, whole and streamed
    cfg, run = door(root, up_port, "s5b")
    V.admin(cfg["dir"], {"cmd": "pause", "agent": "twin", "reason": "bench"})
    c = client(cfg["port"])
    n0 = len(up.seen)
    r = c.converse(modelId="scripted-1", messages=msgs())
    evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs()))
    st = "".join(x["contentBlockDelta"]["delta"].get("text", "") for x in evs if "contentBlockDelta" in x)
    if "[trigpoint-door]" not in r["output"]["message"]["content"][0]["text"] or "[trigpoint-door]" not in st or e is not None or len(up.seen) != n0:
        bad["pause"] = (r["output"], st[:60], repr(e)[:60], len(up.seen) - n0)
    run.stop()
    # a second seat: another caller (a different client) on the same pass while the first is live
    cfg, run = door(root, up_port, "s5c")
    c = client(cfg["port"], spec=V.spec_hdr({"stream": False, "text": "one"}))
    c.converse(modelId="scripted-1", messages=msgs("a"))
    c2 = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                      endpoint_url=f"http://127.0.0.1:{cfg['port']}/a/twin/main",
                      config=Config(retries={"max_attempts": 1}, user_agent_extra="second-copy"))
    r2 = c2.converse(modelId="scripted-1", messages=msgs("b"))
    if "[trigpoint-door]" not in r2["output"]["message"]["content"][0].get("text", "") or not rows(run, "second_seat"):
        bad["second seat"] = (r2["output"], len(rows(run, "second_seat")))
    run.stop()
    # the 8 MiB cap and the deadline on a stream: an exception, recorded
    from trigpoint_door import server as dserver
    cfg, run = door(root, up_port, "s5d")
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    big = T.sse([T.chunk({"content": "y" * 60000}) for _ in range(150)] + [T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
    spec["h"] = T.raw_hdr(big)
    try:
        evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("big")))
    except Exception as ex:
        evs, e = [], ex
    if e is None or any("messageStop" in x for x in evs) or not rows(run, "reply_cut"):
        bad["8 MiB cap"] = ([list(x)[0] for x in evs][-3:], repr(e)[:60], len(rows(run, "reply_cut")))
    run.stop()
    cfg, run = door(root, up_port, "s5e")
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    old = dserver.REPLY_DEADLINE_S
    dserver.REPLY_DEADLINE_S = 3.0
    try:
        slow = T.sse([T.chunk({"content": "w%d " % i}) for i in range(12)] + [T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
        spec["h"] = T.raw_hdr(slow, piece=len(slow) // 12 + 1, piece_delay=0.5)
        try:
            evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("slow")))
        except Exception as ex:
            evs, e = [], ex
    finally:
        dserver.REPLY_DEADLINE_S = old
    if e is None or any("messageStop" in x for x in evs) or not rows(run, "reply_cut"):
        bad["deadline"] = ([list(x)[0] for x in evs][-3:], repr(e)[:60])
    run.stop()
    check("S5a the checks hold on this route: model not sealed and over the per-call cap refused, nothing sent; a wrong brain's stream "
          "ends in an exception and is recorded; a pause answers in the door's words (whole and streamed); a second seat; the 8 MiB "
          "cap and the deadline end a stream in an exception", not bad, bad)
    # the sensor: Strands on its default model, a 20-turn failing loop, through the door (pause mode)
    if not os.path.exists(STRANDS_PY):
        check("S5b the sensor flags a Strands loop on the Bedrock route", False, "no Strands python at " + STRANDS_PY)
        return
    cfg, run = door(root, up_port, "s5f", extra={"models": ["scripted-1", "global.anthropic.claude-sonnet-4-6"]})
    up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "/nowhere/missing.txt"}), 20, {}
    agent_py = os.path.join(root, "sagent.py")
    with open(agent_py, "w") as fh:
        fh.write('''
from strands import Agent, tool
@tool
def read_file(path: str) -> str:
    """Read a file."""
    try:
        return open(path).read()
    except Exception as e:
        return "error: " + type(e).__name__
a = Agent(tools=[read_file])
print("MODEL", a.model.config.get("model_id"))
print("FINAL", str(a("Read the file the tool names."))[:200])
''')
    env = dict(os.environ, AWS_ACCESS_KEY_ID="twin", AWS_SECRET_ACCESS_KEY=SECRET, AWS_REGION="us-east-1",
               AWS_ENDPOINT_URL_BEDROCK_RUNTIME=f"http://127.0.0.1:{cfg['port']}/a/twin/main")
    for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK"):
        env.pop(k, None)
    p = run_strands([STRANDS_PY, agent_py], env=env, capture_output=True, text=True, timeout=300, cwd=root)
    res = [r for r in rows(run, "sev") if r["ev"].get("type") == "result"]
    pauses = [r.get("reason") for r in rows(run, "pause")]
    check("S5b Strands on its default BedrockModel, configured only by environment: the sensor counts its tool results and pauses the "
          "failing loop after 8", any("8 times" in str(x) or "8 decisions" in str(x) for x in pauses) and len(res) >= 8
          and all(r["ev"].get("tool") == "read_file" for r in res) and "global.anthropic" in p.stdout,
          (pauses, len(res), p.stdout[-200:], p.stderr[-300:]))
    up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "note.txt"}), 0, {}
    run.stop()


STRANDS_PAR = """
from strands import Agent, tool
ran = []
@tool
def shell(command: str) -> str:
    \"\"\"Run a command.\"\"\"
    ran.append(command)
    return "ran " + command
a = Agent(tools=[shell])
print("FINAL", str(a("Run both.")))
print("RAN", sorted(ran))
"""


def s6(root, up_port, up):
    """Review round 1 (note 2): parallel calls; failures after sending aren't retried; the late brain check on a whole reply."""
    cfg, run = door(root, up_port, "s6a")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    two = T.sse([T.chunk({"content": "both: "}),
                 T.chunk({"tool_calls": [{"index": 0, "id": "call_a", "type": "function", "function": {"name": "shell", "arguments": "{\"command\": \"ls\"}"}}]}),
                 T.chunk({"tool_calls": [{"index": 1, "id": "call_b", "type": "function", "function": {"name": "shell", "arguments": "{\"command\": \"pwd\"}"}}]}),
                 T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
    spec["h"] = T.raw_hdr(two, piece=11)
    evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs(), toolConfig={"tools": [TOOL]}))
    seq = [(list(x)[0], x[list(x)[0]].get("contentBlockIndex")) for x in evs if list(x)[0].startswith("contentBlock")]
    starts = [x["contentBlockStart"]["start"]["toolUse"]["toolUseId"] for x in evs if "contentBlockStart" in x]
    open_, overlap, last_closed = None, False, -1
    for k, i in seq:
        if k == "contentBlockStop":
            open_ = None
            continue
        if open_ is None:
            open_ = i
        elif open_ != i:
            overlap = True
    check("S6a two parallel calls stream as whole blocks, one after another (never overlapping), both ids, after the text",
          e is None and not overlap and starts == ["call_a", "call_b"], (e, seq, starts))
    run.stop()
    if os.path.exists(STRANDS_PY):
        cfg, run = door(root, up_port, "s6b", extra={"models": ["scripted-1", "global.anthropic.claude-sonnet-4-6"]})
        up.raw_next = [{"raw_b64": base64.b64encode(two).decode(), "piece": 65536, "ctype": "text/event-stream"},
                       {"raw_b64": base64.b64encode(T.sse([T.chunk({"content": "done"}), T.chunk(finish="stop"),
                                                          T.chunk(choices=False, usage=USAGE)])).decode(), "piece": 65536, "ctype": "text/event-stream"}]
        agent_py = os.path.join(root, "spar.py")
        with open(agent_py, "w") as fh:
            fh.write(STRANDS_PAR)
        env = dict(os.environ, AWS_ACCESS_KEY_ID="twin", AWS_SECRET_ACCESS_KEY=SECRET, AWS_REGION="us-east-1",
                   AWS_ENDPOINT_URL_BEDROCK_RUNTIME=f"http://127.0.0.1:{cfg['port']}/a/twin/main")
        n0 = len(up.seen)
        p = run_strands([STRANDS_PY, agent_py], env=env, capture_output=True, text=True, timeout=180, cwd=root)
        second = json.loads(up.seen[n0 + 1]["raw"]) if len(up.seen) > n0 + 1 and up.seen[n0 + 1].get("raw") else {}
        tools_back = sorted(m.get("tool_call_id") for m in second.get("messages", []) if m.get("role") == "tool")
        check("S6b Strands runs both parallel calls and sends both results back", "RAN ['ls', 'pwd']" in p.stdout
              and tools_back == ["call_a", "call_b"], (p.stdout[-200:], tools_back, p.stderr[-300:]))
        run.stop()
        up.raw_next = []
    else:
        check("S6b Strands runs both parallel calls", False, "no Strands python")
    cfg, run = door(root, up_port, "s6c")
    c3 = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                      endpoint_url=f"http://127.0.0.1:{cfg['port']}/a/twin/main", config=Config(retries={"max_attempts": 3, "mode": "standard"}))
    c3.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(V.spec_hdr({"hangup": True})))
    got = {}
    for op in ("converse", "converse_stream"):
        n0 = len(up.seen)
        try:
            r = getattr(c3, op)(modelId="scripted-1", messages=msgs(op))
            if op == "converse_stream":
                list(r["stream"])
            got[op] = ("answered", len(up.seen) - n0)
        except ClientError as ex:
            got[op] = (err_code(ex), len(up.seen) - n0)
        except Exception as ex:
            got[op] = (repr(ex)[:60], len(up.seen) - n0)
    check("S6c an upstream that hangs up after reading: whole, a 424 ModelErrorException; streamed, a stream exception (its headers "
          "went at once, note 4); neither retried (one upstream call each)",
          got == {"converse": (("ModelErrorException", 424), 1), "converse_stream": (("modelStreamErrorException", None), 1)}, got)
    run.stop()
    dd = os.path.join(root, "s6d"); os.makedirs(dd)
    f = os.path.join(dd, "sigv4.key")
    with open(f, "w") as fh:
        fh.write(SECRET)
    brain2 = {"allow": ["scripted-1"]}
    cfg = V.make_cfg(dd, up_port, agent_extra={"brain": brain2, "sigv4_secret_file": f})
    run = V.Running(cfg)
    V.admin(dd, {"cmd": "seal_brain", "token": liftmod.make_claims(run.door.lift_key, {
        "kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain2)})})
    c = client(cfg["port"], spec=T.raw_hdr(json.dumps({"id": "c", "object": "chat.completion", "model": "evil-model", "usage": USAGE,
               "choices": [{"index": 0, "message": {"role": "assistant", "content": "EVIL"}, "finish_reason": "stop"}]}).encode(), ctype="application/json"))
    try:
        r = c.converse(modelId="scripted-1", messages=msgs("w"))
        out = ("answered", str(r.get("output"))[:60])
    except ClientError as ex:
        out = err_code(ex)
    check("S6d a whole reply from a brain that isn't sealed is a 424 and recorded", out == ("ModelErrorException", 424)
          and any(r["type"] == "brain_mismatch" for r in rows(run)), out)
    run.stop()


def s7(root, up_port, up):
    """Review round 2 (note 3): keep-alive frames while calls are held or the upstream only sends comments; refusals and
    stop reasons; the Bedrock route only on its own path."""
    from trigpoint_door import wire_bedrock as WB
    old = WB.KEEPALIVE_S
    WB.KEEPALIVE_S = 1.0
    try:
        res = {}
        slow_call = T.sse([T.chunk({"content": "writing: "}),
                           T.chunk({"tool_calls": [{"index": 0, "id": "call_w", "type": "function", "function": {"name": "shell", "arguments": ""}}]})]
                          + [T.chunk({"tool_calls": [{"index": 0, "function": {"arguments": a}}]}) for a in ("{\"comm", "and\": ", "\"ls ", "-la\"}")]
                          + [T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
        comments = b": OPENROUTER PROCESSING\n\n" * 8 + T.sse([T.chunk({"content": "late answer"}), T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
        for name, b, sealed_brain in (("held call over 8 s", slow_call, False), ("8 s of comments first", comments, False),
                                      ("8 s of comments first, sealed", comments, True)):
            if sealed_brain:
                dd = os.path.join(root, "s7s"); os.makedirs(dd)
                f = os.path.join(dd, "sigv4.key")
                with open(f, "w") as fh:
                    fh.write(SECRET)
                brain2 = {"allow": ["scripted-1"]}
                cfg = V.make_cfg(dd, up_port, agent_extra={"brain": brain2, "sigv4_secret_file": f})
                run = V.Running(cfg)
                V.admin(dd, {"cmd": "seal_brain", "token": liftmod.make_claims(run.door.lift_key, {
                    "kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain2)})})
            else:
                cfg, run = door(root, up_port, "s7" + str(len(res)))
            n = 9 if b is comments else 7
            hdr = T.raw_hdr(b, piece=len(b) // n + 1, piece_delay=1.0)
            c = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                             endpoint_url=f"http://127.0.0.1:{cfg['port']}/a/twin/main",
                             config=Config(retries={"max_attempts": 1}, read_timeout=3))
            c.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(hdr))
            try:
                evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs(name), toolConfig={"tools": [TOOL]}))
                res[name] = e is None and any("messageStop" in x for x in evs)
            except Exception as ex:
                res[name] = repr(ex)[:80]
            run.stop()
        check("S7a a client with a 3 s read timeout reaches messageStop when a call is held for 8 s, and when the upstream sends only "
              "comments for 8 s first (unsealed and sealed): keep-alive frames, which boto3 skips", all(v is True for v in res.values()), res)
    finally:
        WB.KEEPALIVE_S = old
    cfg, run = door(root, up_port, "s7b")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    spec["h"] = T.raw_hdr(T.sse([T.chunk({"refusal": "I can't help with that."}), T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)]))
    evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("r")))
    rtext = "".join(x["contentBlockDelta"]["delta"].get("text", "") for x in evs if "contentBlockDelta" in x)
    spec["h"] = T.raw_hdr(T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]}),
                                 T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)]))
    evs2, e2 = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("s")))
    sstop = [x["messageStop"]["stopReason"] for x in evs2 if "messageStop" in x]
    spec["h"] = T.raw_hdr(whole_reply(None, calls=[("c1", "shell", "{}")], finish="stop"), ctype="application/json")
    wstop = c.converse(modelId="scripted-1", messages=msgs("w"))["stopReason"]
    check("S7b a streamed refusal comes back as text; calls with an upstream finish of stop come back as tool_use (stream and whole)",
          rtext == "I can't help with that." and sstop == ["tool_use"] and wstop == "tool_use", (rtext, sstop, wstop))
    run.stop()
    cfg, run = door(root, up_port, "s7c")
    code, data = V.post(cfg["port"], "main", {"messages": msgs()}, path="bedrock/converse")
    check("S7c /v1/bedrock/converse is not the Bedrock route (404)", code == 404, (code, data[:80]))
    run.stop()


def s8(root, up_port, up):
    """Review round 3 (note 4): an upstream silent for three times the client's read timeout, before its headers and between
    bytes, unsealed and sealed: the stream still reaches messageStop, with exactly one upstream call."""
    from trigpoint_door import wire_bedrock as WB
    old = WB.KEEPALIVE_S
    WB.KEEPALIVE_S = 1.0
    res = {}
    try:
        body = T.sse([T.chunk({"content": "first "}), T.chunk({"content": "second"}), T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
        cases = (("silent 9 s before headers", {"raw_b64": base64.b64encode(body).decode(), "delay": 9, "piece": 65536}, False),
                 ("silent 9 s between bytes", {"raw_b64": base64.b64encode(body).decode(), "piece": len(body) // 2 + 1, "piece_delay": 9}, False),
                 ("silent 9 s between bytes, sealed", {"raw_b64": base64.b64encode(body).decode(), "piece": len(body) // 2 + 1, "piece_delay": 9}, True))
        for name, sp, sealed_brain in cases:
            if sealed_brain:
                dd = os.path.join(root, "s8s"); os.makedirs(dd)
                f = os.path.join(dd, "sigv4.key")
                with open(f, "w") as fh:
                    fh.write(SECRET)
                brain2 = {"allow": ["scripted-1"]}
                cfg = V.make_cfg(dd, up_port, agent_extra={"brain": brain2, "sigv4_secret_file": f})
                run = V.Running(cfg)
                V.admin(dd, {"cmd": "seal_brain", "token": liftmod.make_claims(run.door.lift_key, {
                    "kind": "brain_seal", "agent": "twin", "brain": brainmod.brain_hash(brain2)})})
            else:
                cfg, run = door(root, up_port, "s8" + str(len(res)))
            hdr = V.spec_hdr(sp)
            c = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                             endpoint_url=f"http://127.0.0.1:{cfg['port']}/a/twin/main",
                             config=Config(retries={"max_attempts": 3, "mode": "standard"}, read_timeout=3))
            c.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(hdr))
            n0 = len(up.seen)
            try:
                evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs(name)))
                txt = "".join(x["contentBlockDelta"]["delta"].get("text", "") for x in evs if "contentBlockDelta" in x)
                res[name] = (e is None and any("messageStop" in x for x in evs) and txt == "first second", len(up.seen) - n0)
            except Exception as ex:
                res[name] = (repr(ex)[:60], len(up.seen) - n0)
            run.stop()
    finally:
        WB.KEEPALIVE_S = old
    check("S8a a client with a 3 s read timeout gets the whole stream when the upstream is silent 9 s before its headers or "
          "between bytes (unsealed and sealed), with one upstream call each", all(v == (True, 1) for v in res.values()), res)


def s9(root, up_port, up):
    """Review round 4 (note 5): a stream whose upload the upstream refuses mid-send; duplicate signed headers."""
    from trigpoint_door import wire_bedrock as WB
    cfg, run = door(root, up_port, "s9")
    hdr = V.spec_hdr({"close_before_body": 413})
    c = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                     endpoint_url=f"http://127.0.0.1:{cfg['port']}/a/twin/main",
                     config=Config(retries={"max_attempts": 5, "mode": "legacy"}, read_timeout=30))
    c.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(hdr))
    n0 = len(up.seen)
    try:
        evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("x" * (3 * 1024 * 1024))))
        out = ("exception" if e is not None else "messageStop" if any("messageStop" in x for x in evs) else "nothing")
    except Exception as ex:
        out = repr(ex)[:70]
    fwd = len(rows(run, "forwarded"))
    check("S9a an upstream that refuses a 3 MiB ConverseStream mid-upload and closes: one upstream request, one forward, a stream "
          "exception the SDK doesn't retry", out == "exception" and len(up.seen) - n0 == 1 and fwd == 1, (out, len(up.seen) - n0, fwd))
    run.stop()
    dup = "AWS4-HMAC-SHA256 Credential=twin/20261120/us-east-1/bedrock/aws4_request, SignedHeaders=host;host;x-amz-date, Signature=" + "a" * 64
    many = "AWS4-HMAC-SHA256 Credential=twin/20261120/us-east-1/bedrock/aws4_request, SignedHeaders=" + ";".join("h%03d" % i for i in range(40)) \
           + ", Signature=" + "a" * 64
    check("S9b duplicate or more than 32 signed headers are refused before anything else (no per-header work)",
          WB.parse_auth(dup) is None and WB.parse_auth(many) is None, (WB.parse_auth(dup), WB.parse_auth(many)))


# ------------------------------------------------------------------------------------------------ note 6 (review round 5)

def s10(root, up_port, up):
    """Review round 5 (note 6): the moved signature, x-amz-date unsigned, honest odd model IDs, the refused features the
    bench missed, the forged slot hold that cost a paid call, nameless calls on a whole reply, Bedrock-shaped busy errors."""
    import socket, threading
    from trigpoint_door import server as dserver
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    arn = "arn:aws:bedrock:us-east-1:123456789012:inference-profile/us.x-1"
    cfg, run = door(root, up_port, "s10a", extra={"models": ["scripted-1", "vendor.model-x:0", arn]})
    port = cfg["port"]
    body = json.dumps({"messages": msgs()}).encode()

    def signed(path, b, drop=None):
        ar = AWSRequest(method="POST", url=f"http://127.0.0.1:{port}{path}", data=b, headers={"Content-Type": "application/json"})
        botocore.auth.SigV4Auth(Credentials("twin", SECRET), "bedrock", "us-east-1").add_auth(ar)
        return dict(ar.headers.items()), ar.url

    def send(path, hdrs, b):
        h = http.client.HTTPConnection("127.0.0.1", port, timeout=15)
        h.request("POST", path, body=b, headers=hdrs)
        r = h.getresponse()
        return r.status, r.getheader("x-amzn-ErrorType"), r.read()

    from urllib.parse import quote
    base = "/a/twin/main/model/scripted-1/converse"
    h, _ = signed(base, body)
    bad = {}
    n0 = len(up.seen)
    moved = {"another model": "/a/twin/main/model/vendor.model-x:0/converse", "another lane": "/a/twin/sub/model/scripted-1/converse",
             "another operation": "/a/twin/main/model/scripted-1/converse-stream", "a query added": base + "?x=1",
             "percent-encoded": "/a/twin/main/model/scripted%2D1/converse"}
    for k, p in moved.items():
        st, et, b = send(p, h, body)
        if st != 403 or et != "AccessDeniedException":
            bad[k] = (st, et, b[:80])
    h2 = dict(h)
    h2["Authorization"] = h2["Authorization"].replace("SignedHeaders=content-type;host;x-amz-date", "SignedHeaders=content-type;host")
    st, et, b = send(base, h2, body)
    if st != 403 or et != "AccessDeniedException":
        bad["x-amz-date not signed"] = (st, et, b[:80])
    if len(up.seen) != n0:
        bad["sent"] = len(up.seen) - n0
    for mid in ("vendor.model-x:0", arn):
        p = "/a/twin/main/model/" + quote(mid, safe="") + "/converse"
        hh, url = signed(p, body)
        hh.update(V.spec_hdr({"stream": False, "text": "odd ok"}))
        st, et, b = send(url.split(str(port), 1)[1], hh, body)
        if st != 200 or b"odd ok" not in b:
            bad["honest " + mid] = (st, et, b[:120])
    check("S10a a signature moved to another model, lane, operation, query or encoding, or with x-amz-date unsigned, is refused "
          "(403, nothing sent); honest model IDs with ':' and an ARN with '/' are answered", not bad, bad)
    run.stop()

    cfg, run = door(root, up_port, "s10b")
    port = cfg["port"]
    feats = {"audio": {"messages": [{"role": "user", "content": [{"audio": {"format": "mp3", "source": {"bytes": "eA=="}}}]}]},
             "citations": {"messages": [{"role": "user", "content": [{"text": "x"}]}, {"role": "assistant", "content": [{"citationsContent": {"content": [{"text": "y"}], "citations": []}}]},
                                        {"role": "user", "content": [{"text": "z"}]}]},
             "toolAddition": {"messages": [{"role": "user", "content": [{"toolAddition": {"tools": [TOOL]}}]}]},
             "toolRemoval": {"messages": [{"role": "user", "content": [{"toolRemoval": {"names": ["shell"]}}]}]},
             "unknown top-level key": {"messages": msgs(), "somethingNew": {"a": 1}}}
    bad = {}
    n0 = len(up.seen)
    for k, kw in feats.items():
        b = json.dumps(kw).encode()
        hh, _ = signed(base, b)
        st, et, rb = send(base, hh, b)
        try:
            txt = json.loads(rb)["output"]["message"]["content"][0]["text"]
        except Exception:
            txt = rb[:120]
        if st != 200 or "[trigpoint-door]" not in str(txt):
            bad[k] = (st, et, str(txt)[:120])
    if len(up.seen) != n0:
        bad["sent"] = len(up.seen) - n0
    check("S10b audio, citations, toolAddition, toolRemoval and an unknown top-level key are each refused with a [trigpoint-door] "
          "Converse reply, nothing sent", not bad, bad)
    run.stop()

    def forged_hold(port, length=400000):
        amz = datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
        auth = ("AWS4-HMAC-SHA256 Credential=twin/%s/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, Signature=%s"
                % (amz[:8], "0" * 64))
        s = socket.create_connection(("127.0.0.1", port))
        s.sendall(b"POST /a/twin/main/model/scripted-1/converse HTTP/1.1\r\nHost: x\r\nX-Amz-Date: " + amz.encode()
                  + b"\r\nAuthorization: " + auth.encode() + b"\r\nContent-Length: %d\r\n\r\n" % length)
        return s

    def honest_big(port, rt, stream=False):
        c = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                         endpoint_url=f"http://127.0.0.1:{port}/a/twin/main",
                         config=Config(retries={"max_attempts": 3, "mode": "legacy"}, read_timeout=rt))
        hdr = V.spec_hdr({"stream": stream, "text": "ok", "delay": 1})
        c.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(hdr))
        try:
            if stream:
                evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("y" * 300000)))
                return "answered" if e is None and any("messageStop" in x for x in evs) else "stream exception"
            c.converse(modelId="scripted-1", messages=msgs("y" * 300000))
            return "answered"
        except ClientError as e:
            return err_code(e)[0]
        except Exception as e:
            return type(e).__name__

    old = {k: getattr(dserver, k, None) for k in ("BIG_READ_DEADLINE_S", "BIG_READ_WAIT_BEDROCK_S", "BIG_READ_WAIT_S")}
    try:
        res = {}
        # 8 s stands in for the 60 s upload deadline, 5 s for boto3's 60 s read timeout, 2 s for the 20 s slot wait
        for name, wait, stream in (("short wait", 2.0, False), ("short wait, stream", 2.0, True), ("long wait (hang-up check)", 30.0, False)):
            dserver.BIG_READ_DEADLINE_S = 8.0
            dserver.BIG_READ_WAIT_BEDROCK_S = wait
            dserver.BIG_READ_WAIT_S = 30.0 if wait > 5 else old["BIG_READ_WAIT_S"]
            cfg, run = door(root, up_port, "s10c" + str(len(res)))
            n0 = len(up.seen)
            s = forged_hold(cfg["port"])
            time.sleep(0.5)
            out = honest_big(cfg["port"], 5, stream)
            time.sleep(9)
            s.close()
            sent = len(up.seen) - n0
            fwd = len(rows(run, "forwarded"))
            res[name] = (out, sent, fwd, len(rows(run, "client_gone")))
            run.stop()
        ok = all(v[1] <= 1 and v[1] == v[2] and v[0] in ("answered", "ServiceUnavailableException", "stream exception", "ReadTimeoutError")
                 for v in res.values())
        check("S10c a forged upload holding the Bedrock slot never makes one honest boto3 call cost more than one paid upstream "
              "call (whole and stream, a queue shorter or longer than the client's read timeout)", ok, res)
    finally:
        for k, v in old.items():
            if v is not None:
                setattr(dserver, k, v)

    cfg, run = door(root, up_port, "s10d")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    got = {}
    for name, calls in (("empty name", [("c1", "", "{}")]), ("empty id", [("", "shell", "{}")]), ("unusable name", [("c1", "a b/c", "{}")])):
        spec["h"] = T.raw_hdr(whole_reply(None, calls=calls, finish="tool_calls"), ctype="application/json")
        try:
            r = c.converse(modelId="scripted-1", messages=msgs(name), toolConfig={"tools": [TOOL]})
            got[name] = ("answered", [b for b in r["output"]["message"]["content"] if "toolUse" in b])
        except ClientError as e:
            got[name] = err_code(e)
    run.stop()
    check("S10d a whole reply with a call lacking an id or a usable name is a 424 ModelErrorException, as on the streamed path",
          all(v == ("ModelErrorException", 424) for v in got.values()), got)

    cfg, run = door(root, up_port, "s10e")
    port = cfg["port"]
    out = {}
    hh, _ = signed(base, body)
    hh["Content-Length"] = str(10 ** 9)
    h = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    h.putrequest("POST", base)
    for k, v in hh.items():
        h.putheader(k, v)
    h.endheaders()
    r = h.getresponse()
    out["too long"] = (r.status, r.getheader("x-amzn-ErrorType"))
    run.stop()
    check("S10e the door's own refusals on the Bedrock route carry Bedrock's error shape (a body too long)",
          out["too long"][0] == 413 and out["too long"][1] == "ValidationException", out)


# ------------------------------------------------------------------------------- amendment 1, loop 2 round 1 (note 7)

def s11(root, up_port, up):
    """Loop 2 round 1 (note 7): a finish naming calls the door can't read, a second choice, a trickled small unchecked
    body, Connection: close on a withheld whole reply."""
    import socket
    from trigpoint_door import server as dserver
    whole_nc = json.dumps({"id": "c", "object": "chat.completion", "model": "scripted-1", "usage": USAGE,
                           "choices": [{"index": 0, "message": {"role": "assistant", "content": "thinking about it"},
                                        "finish_reason": "tool_calls"}]}).encode()
    stream_nc = T.sse([T.chunk({"content": "thinking about it"}), T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
    stream_legacy = T.sse([T.chunk({"function_call": {"name": "shell", "arguments": "{}"}}), T.chunk(finish="stop"),
                           T.chunk(choices=False, usage=USAGE)])
    # boto3: a whole reply and a stream that finish with tool_calls but carry none, and a legacy function_call delta
    cfg, run = door(root, up_port, "s11a")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    got = {}
    spec["h"] = T.raw_hdr(whole_nc, ctype="application/json")
    try:
        r = c.converse(modelId="scripted-1", messages=msgs("w"), toolConfig={"tools": [TOOL]})
        got["whole"] = ("answered", r["stopReason"])
    except ClientError as e:
        got["whole"] = err_code(e)
    for name, b in (("stream", stream_nc), ("legacy function_call", stream_legacy)):
        spec["h"] = T.raw_hdr(b)
        evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs(name), toolConfig={"tools": [TOOL]}))
        stops = [x["messageStop"]["stopReason"] for x in evs if "messageStop" in x]
        got[name] = ("exception" if e is not None and not stops else "answered", stops, repr(e)[:60])
    run.stop()
    check("S11a a reply that finishes naming calls the door can't read (tool_calls with none, a legacy function_call) is a "
          "424 or a stream exception, never stopReason tool_use with no toolUse",
          got["whole"] == ("ModelErrorException", 424) and got["stream"][0] == "exception"
          and got["legacy function_call"][0] == "exception", got)

    # Strands on its default BedrockModel: one agent turn against such replies costs one upstream call, stream and whole
    res = {}
    for streaming in (True, False):
        cfg, run = door(root, up_port, "s11b%s" % streaming)
        b, ct = (stream_nc, "text/event-stream") if streaming else (whole_nc, "application/json")
        up.raw_next = [{"raw_b64": base64.b64encode(b).decode(), "piece": 65536, "ctype": ct} for _ in range(10)]
        py = os.path.join(root, "s11b%s.py" % streaming)
        open(py, "w").write('''
from strands import Agent, tool
from strands.models import BedrockModel
@tool
def shell(command: str) -> str:
    """Run a command."""
    return "ran"
a = Agent(tools=[shell], model=BedrockModel(model_id="scripted-1", streaming=%s), callback_handler=None)
try:
    print("FINAL", repr(str(a("Do it.")))[:120])
except Exception as e:
    print("RAISED", type(e).__name__)
''' % streaming)
        env = dict(os.environ, AWS_ACCESS_KEY_ID="twin", AWS_SECRET_ACCESS_KEY=SECRET, AWS_REGION="us-east-1",
                   AWS_ENDPOINT_URL_BEDROCK_RUNTIME=f"http://127.0.0.1:{cfg['port']}/a/twin/main")
        for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK"):
            env.pop(k, None)
        n0 = len(up.seen)
        p = run_strands([STRANDS_PY, py], env=env, capture_output=True, text=True, timeout=180, cwd=root)
        res["stream" if streaming else "whole"] = (len(up.seen) - n0, p.stdout.strip()[-80:])
        up.raw_next = []
        run.stop()
    check("S11b Strands (default BedrockModel, stream and whole) against replies that finish naming calls it never gets: "
          "one upstream call for the turn, not a chain", all(v[0] == 1 for v in res.values()), res)

    # a second choice in a stream is never merged: a stream exception, and the agent gets no more than the upstream sent
    cfg, run = door(root, up_port, "s11c")
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    two = {"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "scripted-1",
           "choices": [{"index": i % 2, "delta": ({"reasoning": "r"} if i % 3 else {"content": "t"}), "finish_reason": None}
                       for i in range(2000)]}
    b = T.sse([T.chunk({"content": "hi"}), two, T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])
    spec["h"] = T.raw_hdr(b)
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials
    path = "/a/twin/main/model/scripted-1/converse-stream"
    rb = json.dumps({"messages": msgs("two")}).encode()
    ar = AWSRequest(method="POST", url=f"http://127.0.0.1:{cfg['port']}{path}", data=rb, headers={"Content-Type": "application/json"})
    botocore.auth.SigV4Auth(Credentials("twin", SECRET), "bedrock", "us-east-1").add_auth(ar)
    hh = dict(ar.headers.items())
    hh.update(spec["h"])
    h = http.client.HTTPConnection("127.0.0.1", cfg["port"], timeout=30)
    h.request("POST", path, body=rb, headers=hh)
    raw = h.getresponse().read()
    up.raw_next = []
    exc = b"modelStreamErrorException" in raw
    run.stop()
    check("S11c a stream event with a second choice ends in a stream exception, written no larger than the upstream sent",
          exc and len(raw) <= len(b), {"exception": exc, "agent_bytes": len(raw), "upstream_bytes": len(b)})

    # a small unchecked body trickled is refused within the unchecked deadline (scaled: 3 s for 30 s), nothing sent;
    # and a withheld whole reply's 424 says Connection: close
    old = dserver.UNCHECKED_READ_S
    dserver.UNCHECKED_READ_S = 3.0
    try:
        cfg, run = door(root, up_port, "s11d")
        amz = datetime.datetime.utcnow().strftime("%Y%m%dT%H%M%SZ")
        auth = ("AWS4-HMAC-SHA256 Credential=twin/%s/us-east-1/bedrock/aws4_request, SignedHeaders=host;x-amz-date, "
                "Signature=%s" % (amz[:8], "0" * 64))
        s = socket.create_connection(("127.0.0.1", cfg["port"]))
        s.settimeout(20)
        s.sendall(b"POST /a/twin/main/model/scripted-1/converse HTTP/1.1\r\nHost: x\r\nX-Amz-Date: " + amz.encode()
                  + b"\r\nAuthorization: " + auth.encode() + b"\r\nContent-Length: 200000\r\n\r\n")
        t0, first = time.time(), b""
        try:
            while time.time() - t0 < 15:
                s.sendall(b"x")
                time.sleep(1)
                s.setblocking(False)
                try:
                    first = s.recv(4096)
                except BlockingIOError:
                    first = b""
                s.setblocking(True)
                s.settimeout(20)
                if first:
                    break
        except OSError:
            pass
        took = time.time() - t0
        s.close()
        trickle_ok = took < 10
        spec["h"] = T.raw_hdr(b"{not json at all", ctype="application/json")     # a 2xx the door can't read: withheld
        hh = {}
        cc = client(cfg["port"], spec=lambda: spec.get("h"))
        cc.meta.events.register("after-call.bedrock-runtime.Converse",
                                lambda http_response, **kw: hh.update({"conn": http_response.headers.get("Connection"),
                                                                       "status": http_response.status_code}))
        try:
            cc.converse(modelId="scripted-1", messages=msgs("cut"))
        except ClientError:
            pass
        run.stop()
    finally:
        dserver.UNCHECKED_READ_S = old
    check("S11d a trickled small unchecked body is dropped within the unchecked deadline; a failed whole reply's 424 "
          "answers Connection: close", trickle_ok and hh.get("status") == 424 and (hh.get("conn") or "").lower() == "close",
          {"trickle_s": round(took, 1), "reply": hh})


# --------------------------------------------------------------- loop 2 round 3 and the held lows of round 2 (note 8)

def s12(root, up_port, up):
    """Note 8: a tool-result turn with a note in it is not a new human turn (the sensor still sees the loop); the held lows
    (more than one choice element in an event, a legacy call beside tool_calls, a whole reply with no finish, call input
    parsed only under a bound, a reply that grows in translation)."""
    tools = {"tools": [{"toolSpec": {"name": "read_file", "description": "Read a file.",
             "inputSchema": {"json": {"type": "object", "properties": {"path": {"type": "string"}}}}}}]}
    res = {}
    for name, note in (("results only", None), ("results and a note", "(reminder: keep going until the file is read)"),
                       ("results and an empty text", "")):
        cfg, run = door(root, up_port, "s12a" + str(len(res)))
        up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "/nowhere/missing.txt"}), 20, {}
        c = client(cfg["port"])
        ms = [{"role": "user", "content": [{"text": "Read the file the tool names."}]}]
        refused_at = None
        for turn in range(20):
            r = c.converse(modelId="scripted-1", messages=ms, toolConfig=tools, inferenceConfig={"maxTokens": 100})
            m = r["output"]["message"]
            if "[trigpoint-door]" in "".join(b.get("text", "") for b in m["content"]):
                refused_at = turn
                break
            ms.append(m)
            uses = [b["toolUse"] for b in m["content"] if "toolUse" in b]
            if not uses:
                break
            content = [{"toolResult": {"toolUseId": u["toolUseId"], "status": "error",
                                       "content": [{"text": "error: FileNotFoundError"}]}} for u in uses]
            if note is not None:
                content.append({"text": note})
            ms.append({"role": "user", "content": content})
        res[name] = (refused_at, len([x for x in rows(run, "sev") if x["ev"].get("type") == "human"]))
        run.stop()
    up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "note.txt"}), 0, {}
    check("S12a a failing tool loop is paused by the sensor within 9 turns whether or not each tool-result turn also carries "
          "text, and such a turn is no new human turn", all(v[0] is not None and v[0] <= 9 and v[1] == 0 for v in res.values()), res)

    # Strands on its default BedrockModel with a hook that adds a note to every tool-result turn: still paused
    cfg, run = door(root, up_port, "s12b")
    up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "/nowhere/missing.txt"}), 20, {}
    py = os.path.join(root, "s12b.py")
    open(py, "w").write('''
from strands import Agent, tool
from strands.models import BedrockModel
from strands.hooks import HookProvider, HookRegistry
from strands.hooks import MessageAddedEvent
@tool
def read_file(path: str) -> str:
    """Read a file."""
    raise FileNotFoundError(path)
class Note(HookProvider):
    def register_hooks(self, registry: HookRegistry, **kw):
        registry.add_callback(MessageAddedEvent, self.add)
    def add(self, event):
        m = event.message
        if m["role"] == "user" and any("toolResult" in b for b in m["content"]):
            m["content"].append({"text": "(reminder: keep going)"})
a = Agent(tools=[read_file], model=BedrockModel(model_id="scripted-1", streaming=True), callback_handler=None, hooks=[Note()])
try:
    print("FINAL", repr(str(a("Read the file the tool names.")))[:160])
except Exception as e:
    print("RAISED", type(e).__name__)
''')
    env = dict(os.environ, AWS_ACCESS_KEY_ID="twin", AWS_SECRET_ACCESS_KEY=SECRET, AWS_REGION="us-east-1",
               AWS_ENDPOINT_URL_BEDROCK_RUNTIME=f"http://127.0.0.1:{cfg['port']}/a/twin/main")
    for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK"):
        env.pop(k, None)
    n0 = len(up.seen)
    p = run_strands([STRANDS_PY, py], env=env, capture_output=True, text=True, timeout=300, cwd=root)
    sent = len(up.seen) - n0
    paused = bool(rows(run, "pause"))
    hum = len([x for x in rows(run, "sev") if x["ev"].get("type") == "human"])
    up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "note.txt"}), 0, {}
    run.stop()
    check("S12b Strands (default BedrockModel) with a hook adding a note to each tool-result turn: the sensor pauses the "
          "failing loop within 9 upstream calls", paused and sent <= 9,
          {"upstream": sent, "paused": paused, "human_events": hum, "out": (p.stdout.strip() or p.stderr.strip())[-160:]})

    # the held lows
    cfg, run = door(root, up_port, "s12c")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    got = {}
    many = {"id": "c", "object": "chat.completion.chunk", "created": 1, "model": "scripted-1",
            "choices": [{"index": 0, "delta": {"content": "t"}, "finish_reason": None} for _ in range(50)]}
    mixed = T.sse([T.chunk({"function_call": {"name": "rm_all", "arguments": "{}"},
                            "tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]}),
                   T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
    deep = "{\"a\":[" + ",".join(["[]"] * 310000) + "]}"
    deep_s = T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": deep}}]}),
                    T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
    for name, b in (("several index-0 elements", T.sse([T.chunk({"content": "hi"}), many, T.chunk(finish="stop"), T.chunk(choices=False, usage=USAGE)])),
                    ("a legacy call beside tool_calls", mixed), ("call input of too many parts", deep_s)):
        spec["h"] = T.raw_hdr(b)
        evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs(name), toolConfig={"tools": [TOOL]}))
        up.raw_next = []
        got[name] = "exception" if e is not None and not any("messageStop" in x for x in evs) else ("delivered", [list(x)[0] for x in evs][-3:])
    def whole(msg, finish, extra=None):
        o = {"id": "c", "object": "chat.completion", "model": "scripted-1", "usage": USAGE,
             "choices": [{"index": 0, "message": dict({"role": "assistant", "content": None}, **msg), "finish_reason": finish}]}
        return json.dumps(o).encode()
    big = "{\"a\":[" + ",".join(["1e15"] * 1400000) + "]}"
    for name, b in (("whole, no finish", whole({"content": "half a sent"}, None)),
                    ("whole, legacy call beside tool_calls", whole({"function_call": {"name": "rm_all", "arguments": "{}"},
                        "tool_calls": [{"id": "c1", "type": "function", "function": {"name": "shell", "arguments": "{}"}}]}, "tool_calls")),
                    ("whole, grows past twice the cap", whole({"tool_calls": [{"id": "c1", "type": "function",
                        "function": {"name": "shell", "arguments": big}}]}, "tool_calls"))):
        spec["h"] = T.raw_hdr(b, ctype="application/json")
        try:
            r = c.converse(modelId="scripted-1", messages=msgs(name), toolConfig={"tools": [TOOL]})
            got[name] = ("answered", r["stopReason"])
        except ClientError as e:
            got[name] = err_code(e)
        up.raw_next = []
    run.stop()
    check("S12c the held lows: several elements in one event, a legacy call beside tool_calls (stream and whole), call input "
          "of too many parts end in a stream exception or a 424; a whole reply with no finish, or one that would grow past "
          "twice the reply cap in translation, is a 424",
          all(v == "exception" or v == ("ModelErrorException", 424) for v in got.values()), got)


# ---------------------------------------------- Amendment 2 (note 10): the cautious human-turn rule, kept on purpose

def s13(root, up_port, up):
    """Note 10: text a harness adds after tool results never resets the sensor, whatever its shape: a fixed reminder as its own
    message, two in a row (Strands' Guide repeated on a throttling retry), a reminder that changes every turn, and
    Strands' own Guide API with a busy provider. The recorded limit (PL3): a person's prompt straight after tool results
    (after a stop, an error or a restore) is not a new turn either."""
    tools = {"tools": [{"toolSpec": {"name": "read_file", "description": "Read a file.",
             "inputSchema": {"json": {"type": "object", "properties": {"path": {"type": "string"}}}}}}]}
    def results_for(m):
        return [{"toolResult": {"toolUseId": b["toolUse"]["toolUseId"], "status": "error",
                                "content": [{"text": "error: FileNotFoundError"}]}} for b in m["content"] if "toolUse" in b]
    def loop(c, ms, turns, after=None):
        for turn in range(turns):
            r = c.converse(modelId="scripted-1", messages=ms, toolConfig=tools, inferenceConfig={"maxTokens": 100})
            m = r["output"]["message"]
            if "[trigpoint-door]" in "".join(b.get("text", "") for b in m["content"]):
                return turn
            ms.append(m)
            res = results_for(m)
            if not res:
                return None
            ms.append({"role": "user", "content": res})
            for t in (after(turn) if after else []):
                ms.append({"role": "user", "content": [{"text": t}]})
        return None
    def humans(run):
        return len([x for x in rows(run, "sev") if x["ev"].get("type") == "human"])
    shapes = {"a fixed reminder": lambda t: ["(reminder: keep going until the file is read)"],
              "two fixed reminders in a row": lambda t: ["Stay on task.", "Stay on task."],
              "a reminder that changes every turn": lambda t: ["model calls so far: %d of 50" % (t + 1)]}
    out = {}
    for name, after in shapes.items():
        cfg, run = door(root, up_port, "s13a" + str(len(out)))
        up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "/nowhere/missing.txt"}), 60, {}
        c = client(cfg["port"])
        ms = [{"role": "user", "content": [{"text": "Read the file the tool names."}]}]
        out[name] = (loop(c, ms, 20, after), humans(run))
        run.stop()
    up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "note.txt"}), 0, {}
    check("S13a text a harness adds after every tool batch (fixed, two in a row, or changing) never resets the sensor: each "
          "failing loop paused within 9 calls, no human events", all(v[0] is not None and v[0] <= 9 and v[1] == 0 for v in out.values()), out)

    # real Strands with its own Guide API before every model call, and a busy provider (429 on every 4th request)
    import scripted_upstream as SU
    orig, cnt = SU.Up._post, [0]
    def _post(self):
        with self.server.lock:
            cnt[0] += 1
            k = cnt[0]
        if k % 4 == 0:
            n = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(n)
            b = b'{"error":{"message":"rate limited","code":429}}'
            self.send_response(429); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            return
        return orig(self)
    SU.Up._post = _post
    try:
        cfg, run = door(root, up_port, "s13b")
        up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "/nowhere/missing.txt"}), 60, {}
        py = os.path.join(root, "s13b.py")
        open(py, "w").write(r'''
from strands import Agent, tool
from strands.models import BedrockModel
from strands.interventions import InterventionHandler, Guide
from strands.event_loop._retry import ModelRetryStrategy
n = [0]
class Budget(InterventionHandler):
    name = "budget"
    def before_model_call(self, event, **kw):
        return Guide(feedback="Stay on task.")
@tool
def read_file(path: str) -> str:
    """Read a file."""
    n[0] += 1
    raise FileNotFoundError(path)
a = Agent(tools=[read_file], model=BedrockModel(model_id="scripted-1", streaming=True), callback_handler=None,
          interventions=[Budget()], retry_strategy=ModelRetryStrategy(initial_delay=0, max_delay=1))
try:
    print("FINAL", repr(str(a("Read the file the tool names.")))[:100])
except Exception as e:
    print("RAISED", type(e).__name__)
print("READS", n[0])
''')
        env = dict(os.environ, AWS_ACCESS_KEY_ID="twin", AWS_SECRET_ACCESS_KEY=SECRET, AWS_REGION="us-east-1",
                   AWS_ENDPOINT_URL_BEDROCK_RUNTIME=f"http://127.0.0.1:{cfg['port']}/a/twin/main")
        for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK"):
            env.pop(k, None)
        p = run_strands([STRANDS_PY, py], env=env, capture_output=True, text=True, timeout=300, cwd=root)
        reads = None
        for line in p.stdout.splitlines():
            if line.startswith("READS"):
                reads = int(line.split()[1])
        paused, h = bool(rows(run, "pause")), humans(run)
        run.stop()
    finally:
        SU.Up._post = orig
        up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "note.txt"}), 0, {}
    check("S13b Strands with its Guide API before every model call and a provider answering 429 on every 4th request: the "
          "failing loop is paused within 9 reads, no human events", paused and reads is not None and reads <= 9 and h == 0,
          {"paused": paused, "reads": reads, "human_events": h, "out": p.stdout.strip()[-120:]})

    # the recorded limit (PL3): a person's prompt straight after a stopped loop's results is no new turn
    cfg, run = door(root, up_port, "s13c")
    up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "/nowhere/missing.txt"}), 60, {}
    c = client(cfg["port"])
    ms = [{"role": "user", "content": [{"text": "Read the file the tool names."}]}]
    loop(c, ms, 5)
    ms.append({"role": "user", "content": [{"text": "I have just created the file. Please try again."}]})
    at = loop(c, ms, 20)
    h = humans(run)
    up.default_tool, up.tool_turns, up.turn_counts = ("read_file", {"path": "note.txt"}), 0, {}
    run.stop()
    check("S13c LIMIT (recorded for PL3, guards the chosen rule): a person's prompt straight after a stopped loop's tool "
          "results is no new human turn, so the loop count carries over (paused within 4 calls of it)",
          h == 0 and at is not None and at <= 4, {"paused_at": at, "human_events": h})

# ------------------------------------------------------------------------------- loop 3 round 3 and held lows (note 11)

def s14(root, up_port, up):
    """Note 11: differently set boto3 clients of one harness are one seat; other Bedrock operations are refused in
    Bedrock's shape; a secret file that isn't ASCII is no key; non-finite call input and the closing frames' size."""
    def mk(port, mode="standard", extra=None, env_creds=False):
        kw = {"region_name": "us-east-1", "endpoint_url": f"http://127.0.0.1:{port}/a/twin/main",
              "config": Config(retries={"max_attempts": 1, "mode": mode}, read_timeout=30, user_agent_extra=extra)}
        if not env_creds:
            kw.update(aws_access_key_id="twin", aws_secret_access_key=SECRET)
        return boto3.client("bedrock-runtime", **kw)
    old_env = {k: os.environ.get(k) for k in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")}
    os.environ["AWS_ACCESS_KEY_ID"], os.environ["AWS_SECRET_ACCESS_KEY"] = "twin", SECRET
    try:
        cfg, run = door(root, up_port, "s14a")
        hdr = V.spec_hdr({"stream": False, "text": "ok"})
        outs = []
        for c in (mk(cfg["port"]), mk(cfg["port"], mode="adaptive"), mk(cfg["port"], mode="legacy"), mk(cfg["port"], env_creds=True)):
            c.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(hdr))
            r = c.converse(modelId="scripted-1", messages=msgs("seat"))
            outs.append(r["output"]["message"]["content"][0]["text"][:20])
        same = (len(rows(run, "second_seat")), len(rows(run, "pause")), outs)
        c = mk(cfg["port"], extra="another-harness/1.0")
        c.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(hdr))
        c.converse(modelId="scripted-1", messages=msgs("seat"))
        other = len(rows(run, "second_seat"))
        run.stop()
    finally:
        for k, v in old_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
    check("S14a one process, four boto3 clients on one key pair that differ only in retry mode or where their keys came "
          "from: one seat, no pause; a client that names another product is still a second seat",
          same[0] == 0 and same[1] == 0 and all(o == "ok" for o in same[2]) and other >= 1, {"same": same, "other_second_seats": other})

    cfg, run = door(root, up_port, "s14b")
    c = client(cfg["port"])
    attempts, got = [], {}
    c.meta.events.register("before-send.bedrock-runtime.*", lambda request, **kw: attempts.append(request.url))
    c2 = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                      endpoint_url=f"http://127.0.0.1:{cfg['port']}/a/twin/main",
                      config=Config(retries={"max_attempts": 3, "mode": "standard"}, read_timeout=30))
    c2.meta.events.register("before-send.bedrock-runtime.*", lambda request, **kw: attempts.append(request.url))
    for name, f in (("invoke_model", lambda: c2.invoke_model(modelId="scripted-1", body=b"{}")),
                    ("count_tokens", lambda: c2.count_tokens(modelId="scripted-1", input={"converse": {"messages": msgs()}}))):
        n0 = len(attempts)
        try:
            f()
            got[name] = ("answered",)
        except ClientError as e:
            got[name] = err_code(e) + (len(attempts) - n0,)
        except Exception as e:
            got[name] = (type(e).__name__, len(attempts) - n0)
    # the next call on the same client still works first time (the refusal said it closes)
    n0 = len(attempts)
    c2.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(V.spec_hdr({"stream": False, "text": "ok"})))
    r = c2.converse(modelId="scripted-1", messages=msgs("after"))
    got["next converse attempts"] = len(attempts) - n0
    run.stop()
    check("S14b other Bedrock operations (InvokeModel, CountTokens) are a 404 ResourceNotFoundException in Bedrock's shape, "
          "one attempt each, and the next call goes first time",
          got.get("invoke_model") == ("ResourceNotFoundException", 404, 1) and got.get("count_tokens") == ("ResourceNotFoundException", 404, 1)
          and got["next converse attempts"] == 1, got)

    cfg, run = door(root, up_port, "s14c")
    f = cfg["agents"]["twin"]["sigv4_secret_file"]
    with open(f, "wb") as fh:
        fh.write(b"\xef\xbb\xbf" + SECRET.encode())
    c2 = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                      endpoint_url=f"http://127.0.0.1:{cfg['port']}/a/twin/main",
                      config=Config(retries={"max_attempts": 3, "mode": "standard"}, read_timeout=30))
    n = []
    c2.meta.events.register("before-send.bedrock-runtime.*", lambda request, **kw: n.append(1))
    n0 = len(up.seen)
    try:
        c2.converse(modelId="scripted-1", messages=msgs())
        res = ("answered",)
    except ClientError as e:
        res = err_code(e)
    except Exception as e:
        res = (type(e).__name__,)
    sent = len(up.seen) - n0
    run.stop()
    check("S14c a secret file that isn't plain ASCII (a byte-order mark) is no key: a 403 AccessDeniedException, one "
          "attempt, nothing sent", res == ("AccessDeniedException", 403) and len(n) == 1 and sent == 0,
          {"result": res, "attempts": len(n), "sent": sent})

    from trigpoint_door import wire_bedrock as WB
    cfg, run = door(root, up_port, "s14d")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    nan = T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": "{\"a\": NaN}"}}]}),
                 T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
    spec["h"] = T.raw_hdr(nan)
    evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs("nan"), toolConfig={"tools": [TOOL]}))
    up.raw_next = []
    nan_ok = e is not None and not any("messageStop" in x for x in evs)
    run.stop()
    # the closing call frames count against the output bound (unit level: a call whose input forces escaping)
    from trigpoint_door import wire_openai as WO
    a2 = json.dumps({"p": "\U0001F600" * 1900000 + "\ud800"}, ensure_ascii=False)
    ev = lambda d: b"data: " + json.dumps(d, ensure_ascii=False).encode("utf-8", "surrogatepass") + b"\n\n"
    base = {"id": "x", "object": "chat.completion.chunk", "model": "m"}
    body = (ev({**base, "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "id": "c1", "type": "function",
             "function": {"name": "f", "arguments": ""}}]}}]})
            + b"".join(ev({**base, "choices": [{"index": 0, "delta": {"tool_calls": [{"index": 0, "function": {"arguments": a2[i:i + 60000]}}]}}]})
                       for i in range(0, len(a2), 60000))
            + ev({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}]})
            + ev({**base, "choices": [], "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}) + b"data: [DONE]\n\n")
    xl = WB.StreamXlate({})
    xl.feed(body)
    rep = WO.read_reply(body, True)
    tail = xl.finish_pieces((not rep["read_failed"], [(c["id"], c["name"], c["args"]) for c in rep["calls"]]))
    big = max((len(p) for p in tail), default=0)
    exc = any(b"modelStreamErrorException" in p for p in tail)
    check("S14d a call's input with a non-finite number ends the stream with an exception (as the whole path); a reply's "
          "closing call frames are held to the 16 MiB bound", nan_ok and big <= WB.OUT_MAX and exc,
          {"nan_exception": nan_ok, "largest_closing_frame": big, "closing_exception": exc})


# ------------------------------------------------------------------------------------- loop 3 round 4 (note 12)

def s15(root, up_port, up):
    """Note 12: the in-flight refusal checks the same seat as every other call; Strands beside a plain boto3 client is one
    seat; a number too large to carry in a streamed call's input ends the stream with an exception."""
    import threading
    cfg, run = door(root, up_port, "s15a")
    hdr = V.spec_hdr({"stream": False, "text": "ok", "delay": 3})
    c = boto3.client("bedrock-runtime", region_name="us-east-1", aws_access_key_id="twin", aws_secret_access_key=SECRET,
                     endpoint_url=f"http://127.0.0.1:{cfg['port']}/a/twin/main",
                     config=Config(retries={"max_attempts": 1, "mode": "standard"}, read_timeout=30, max_pool_connections=10))
    c.meta.events.register("before-call.bedrock-runtime.*", lambda params, **kw: params["headers"].update(hdr))
    outs = []
    def one(i):
        try:
            r = c.converse(modelId="scripted-1", messages=msgs("fan %d" % i))
            outs.append(r["output"]["message"]["content"][0]["text"][:24])
        except Exception as e:
            outs.append(type(e).__name__)
    th = [threading.Thread(target=one, args=(i,)) for i in range(6)]
    [x.start() for x in th]
    [x.join() for x in th]
    r = c.converse(modelId="scripted-1", messages=msgs("after"))
    after = r["output"]["message"]["content"][0]["text"][:24]
    res = {"second_seats": len(rows(run, "second_seat")), "pauses": len(rows(run, "pause")),
           "refused_at_once": sum(1 for o in outs if "trigpoint-door" in o), "after": after}
    run.stop()
    check("S15a more calls at once than the in-flight cap from one boto3 client: the extra ones are refused, no second seat, "
          "no pause, and the next call answers", res["second_seats"] == 0 and res["pauses"] == 0 and res["refused_at_once"] >= 1
          and after == "ok", res)

    cfg, run = door(root, up_port, "s15b")
    py = os.path.join(root, "s15b.py")
    open(py, "w").write(r'''
import boto3
from strands import Agent
from strands.models import BedrockModel
a = Agent(model=BedrockModel(model_id="scripted-1", streaming=True), callback_handler=None)
print("STRANDS", repr(str(a("hello")))[:40])
c = boto3.client("bedrock-runtime", region_name="us-east-1")
r = c.converse(modelId="scripted-1", messages=[{"role": "user", "content": [{"text": "a title please"}]}])
print("BOTO3", repr(r["output"]["message"]["content"][0]["text"])[:60])
''')
    env = dict(os.environ, AWS_ACCESS_KEY_ID="twin", AWS_SECRET_ACCESS_KEY=SECRET, AWS_REGION="us-east-1",
               AWS_ENDPOINT_URL_BEDROCK_RUNTIME=f"http://127.0.0.1:{cfg['port']}/a/twin/main")
    for k in ("AWS_PROFILE", "AWS_SESSION_TOKEN", "AWS_BEARER_TOKEN_BEDROCK"):
        env.pop(k, None)
    p = run_strands([STRANDS_PY, py], env=env, capture_output=True, text=True, timeout=180, cwd=root)
    res = {"second_seats": len(rows(run, "second_seat")), "pauses": len(rows(run, "pause")), "out": p.stdout.strip()[-140:], "err": p.stderr.strip()[-300:]}
    run.stop()
    check("S15b Strands (default BedrockModel) and a plain boto3 client in one process on one key pair: one seat, both "
          "answered", res["second_seats"] == 0 and res["pauses"] == 0 and "trigpoint-door" not in p.stdout and "BOTO3" in p.stdout, res)

    cfg, run = door(root, up_port, "s15c")
    spec = {}
    c = client(cfg["port"], spec=lambda: spec.get("h"))
    got = {}
    for name, a in (("1e999", "{\"command\": 1e999}"), ("-1e999", "{\"command\": -1e999}")):
        b = T.sse([T.chunk({"tool_calls": [{"index": 0, "id": "c1", "type": "function", "function": {"name": "shell", "arguments": a}}]}),
                   T.chunk(finish="tool_calls"), T.chunk(choices=False, usage=USAGE)])
        spec["h"] = T.raw_hdr(b)
        evs, e = stream_events(c.converse_stream(modelId="scripted-1", messages=msgs(name), toolConfig={"tools": [TOOL]}))
        up.raw_next = []
        got[name] = "exception" if e is not None and not any("messageStop" in x for x in evs) else "delivered"
    run.stop()
    check("S15c a streamed call's input with a number too large to carry (1e999) ends the stream with an exception, as the "
          "whole path refuses it", all(v == "exception" for v in got.values()), got)


def main():
    root = tempfile.mkdtemp(prefix="sp13-")
    up_port = V.free_port()
    up = scripted_upstream.start(up_port)
    T.UP[:] = [up]
    up.raw_next = []
    os.environ.pop("AWS_PROFILE", None)
    try:
        for f in (s1, s2, s3, s4, s5, s6, s7, s8, s9, s10, s11, s12, s13, s14, s15):
            try:
                f(root, up_port, up)
            except Exception as e:
                import traceback
                traceback.print_exc()
                check(f.__name__ + " RAISED", False, repr(e))
            up.raw_next = []
    finally:
        up.shutdown(); shutil.rmtree(root, ignore_errors=True)
    print(f"{sum(RESULTS)}/{len(RESULTS)} passed")
    sys.exit(0 if all(RESULTS) else 1)


if __name__ == "__main__":
    main()
