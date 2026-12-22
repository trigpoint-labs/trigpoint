# SPDX-License-Identifier: Apache-2.0
"""Bedrock's Converse API in, the openai wire upstream (set point 13).

The agent's Converse request (`POST .../model/<modelId>/converse` or `/converse-stream`, signed with the agent's
door-issued key pair) is checked against a stateless subset and translated to a Chat Completions request; every check
of the chat route then runs on the translation. The reply is translated back: a whole Converse reply (JSON), or a
ConverseStream reply in AWS's binary event-stream framing. The door reads and counts the upstream's own bytes exactly
as on the openai wire; a call reaches the agent's SDK only in a stream that ends with messageStop, after the door's
own reading matched it. Nothing here raises into the door.
"""
import binascii, datetime, hashlib, hmac, json, re, struct, time, urllib.parse

from .wire_responses import _dumps, _n, _num, NAME_RE, MAX_EVENT, MAX_OUT_CALLS, _text

TOP_ALLOWED = {"messages", "system", "inferenceConfig", "toolConfig", "requestMetadata"}
TOP_REFUSED = {
    "guardrailConfig": "a Bedrock guardrail: the door can't run one",
    "additionalModelRequestFields": "model-specific request fields the door can't check",
    "promptVariables": "a Bedrock prompt template (promptVariables): the door keeps nothing",
    "additionalModelResponseFieldPaths": "model-specific response fields",
    "performanceConfig": "a Bedrock performance setting",
    "serviceTier": "a Bedrock service tier",
    "outputConfig": "a Bedrock output setting (structured output, effort)",
}
BLOCK_REFUSED = {"image", "document", "video", "audio", "guardContent", "searchResult", "citationsContent",
                 "toolAddition", "toolRemoval"}
MAX_MSGS = 2000
STOP = {"stop": "end_turn", "tool_calls": "tool_use", "function_call": "tool_use", "length": "max_tokens",
        "content_filter": "content_filtered"}
MAX_DATE_SKEW_S = 15 * 60
OUT_MAX = 16 * 1024 * 1024               # the most a reply may become for the agent: twice the reply cap (note 8)
ARG_CONTAINERS = 300000                  # a call's input parsed only under this many parts (as the readers, note 8)
KEEPALIVE_S = 10.0                      # a stream that has said nothing for this long gets a keep-alive frame (note 3)


# ---------------------------------------------------------------- the signature (SigV4, checked by the door)

def parse_auth(value):
    """(key_id, date, region, service, signed_headers list, signature) from an AWS4-HMAC-SHA256 Authorization, or None."""
    if not isinstance(value, str) or not value.startswith("AWS4-HMAC-SHA256 "):
        return None
    parts = {}
    for p in value[len("AWS4-HMAC-SHA256 "):].split(","):
        k, _, v = p.strip().partition("=")
        if k in parts or not v:
            return None
        parts[k] = v
    if set(parts) != {"Credential", "SignedHeaders", "Signature"}:
        return None
    cred = parts["Credential"].split("/")
    if len(cred) != 5 or cred[4] != "aws4_request":
        return None
    sh = parts["SignedHeaders"].split(";")
    if len(sh) > 32 or any(a >= b for a, b in zip(sh, sh[1:])) or any(h != h.lower() or not h for h in sh):
        return None                               # strictly increasing, unique, at most 32 (SP13 note 5)
    if not re.fullmatch(r"[0-9a-f]{64}", parts["Signature"]):
        return None
    return cred[0], cred[1], cred[2], cred[3], sh, parts["Signature"]


def precheck(headers, agent, now=None):
    """Checks that need no body or secret: well formed, this agent's key ID, the bedrock service, host and x-amz-date
    signed, the date within 15 minutes. Returns None or why."""
    a = parse_auth(headers.get("Authorization"))
    if a is None:
        return "a Bedrock request must be signed with this agent's key pair (AWS4-HMAC-SHA256)"
    key_id, date, region, service, sh, sig = a
    if not hmac.compare_digest(key_id.encode(), agent.encode()):
        return "the access key ID is not this agent's"
    if service != "bedrock":
        return "signed for another service"
    if "host" not in sh or "x-amz-date" not in sh:
        return "host and x-amz-date must be signed"
    amz = headers.get("X-Amz-Date") or ""
    try:
        t = datetime.datetime.strptime(amz, "%Y%m%dT%H%M%SZ").replace(tzinfo=datetime.timezone.utc).timestamp()
    except ValueError:
        return "no x-amz-date"
    if not amz.startswith(date) or abs((now or time.time()) - t) > MAX_DATE_SKEW_S:
        return "the signature's date is more than 15 minutes off"
    return None


def _canon_path(raw_path):
    # botocore's own rule for non-S3 services: the path as sent, normalised, then quoted again (so %3A becomes %253A)
    path = urllib.parse.urlsplit(raw_path).path or "/"
    return urllib.parse.quote(path, safe="/~")


def _canon_query(raw_path):
    # botocore's own rule: the query's pairs as sent (already encoded), sorted (SP13 round 1)
    q = urllib.parse.urlsplit(raw_path).query
    if not q:
        return ""
    pairs = [p.partition("=")[::2] for p in q.split("&")]
    return "&".join("%s=%s" % kv for kv in sorted(pairs))


def verify(method, raw_path, headers, body, secret):
    """True if the request's SigV4 signature is the one this secret makes (constant-time compare)."""
    a = parse_auth(headers.get("Authorization"))
    if a is None or not secret:
        return False
    key_id, date, region, service, sh, sig = a
    lines = []
    for h in sh:
        vals = headers.get_all(h) if hasattr(headers, "get_all") else [headers.get(h)]
        vals = [v for v in (vals or []) if v is not None]
        if not vals:
            return False
        lines.append(h + ":" + ",".join(" ".join(v.split()) for v in vals))
    creq = "\n".join([method, _canon_path(raw_path), _canon_query(raw_path), "\n".join(lines) + "\n", ";".join(sh),
                      hashlib.sha256(body).hexdigest()])
    scope = "/".join([date, region, service, "aws4_request"])
    sts = "\n".join(["AWS4-HMAC-SHA256", headers.get("X-Amz-Date") or "", scope, hashlib.sha256(creq.encode()).hexdigest()])
    k = ("AWS4" + secret).encode()
    for part in (date, region, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    want = hmac.new(k, sts.encode(), hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, sig)


# ---------------------------------------------------------------- the request

def _bounded_map(m, n=16, k=256, v=256):
    return isinstance(m, dict) and len(m) <= n and all(isinstance(a, str) and isinstance(b, str) and len(a) <= k
                                                       and len(b) <= v for a, b in m.items())


def problem(body, model_id):
    """None if the door translates this Converse request; otherwise why not (nothing is sent)."""
    if not isinstance(model_id, str) or not (0 < len(model_id) <= 200):
        return "the model ID in the path must be 1 to 200 characters"
    for k in body:
        if k in TOP_REFUSED:
            return TOP_REFUSED[k]
        if k not in TOP_ALLOWED:
            return "a Converse key the door doesn't translate (%s)" % str(k)[:40]
    if "requestMetadata" in body and not _bounded_map(body["requestMetadata"]):
        return "requestMetadata must be at most 16 short text pairs"
    msgs = body.get("messages")
    if not isinstance(msgs, list) or not msgs or len(msgs) > MAX_MSGS:
        return "messages must be a list of 1 to %d messages" % MAX_MSGS
    for m in msgs:
        if not isinstance(m, dict) or set(m) - {"role", "content"} or m.get("role") not in ("user", "assistant"):
            return "a message must be a user or assistant role with content"
        c = m.get("content")
        if not isinstance(c, list) or not c:
            return "a message's content must be a list of blocks"
        for b in c:
            p = _block_problem(b, m["role"])
            if p:
                return p
    sysb = body.get("system")
    if sysb is not None:
        if not isinstance(sysb, list):
            return "system must be a list of blocks"
        for b in sysb:
            if not isinstance(b, dict) or len(b) != 1:
                return "a system block must have one kind"
            if "guardContent" in b:
                return "guardrail content: the door can't run a guardrail"
            if "text" in b and not isinstance(b["text"], str):
                return "a system text block must be text"
            if not ("text" in b or "cachePoint" in b):
                return "only text system blocks are translated"
    ic = body.get("inferenceConfig")
    if ic is not None:
        if not isinstance(ic, dict) or set(ic) - {"maxTokens", "temperature", "topP", "stopSequences"}:
            return "inferenceConfig: only maxTokens, temperature, topP and stopSequences are translated"
        mt = ic.get("maxTokens")
        if mt is not None and not (isinstance(mt, int) and not isinstance(mt, bool) and mt >= 1):
            return "maxTokens must be a whole number of at least 1"
        for k in ("temperature", "topP"):
            if ic.get(k) is not None and not _num(ic[k]):
                return "%s must be a number" % k
        ss = ic.get("stopSequences")
        if ss is not None and not (isinstance(ss, list) and len(ss) <= 4 and all(isinstance(s, str) and len(s) <= 200 for s in ss)):
            return "stopSequences must be at most 4 short texts"
    tc = body.get("toolConfig")
    if tc is not None:
        if not isinstance(tc, dict) or set(tc) - {"tools", "toolChoice"}:
            return "toolConfig: only tools and toolChoice are translated"
        tools = tc.get("tools")
        if not isinstance(tools, list) or len(tools) > 128:
            return "toolConfig.tools must be a list of at most 128 tools"
        for t in tools:
            if not isinstance(t, dict) or len(t) != 1:
                return "a tool must have one kind"
            if "systemTool" in t:
                return "a Bedrock system tool runs past the door"
            if "cachePoint" in t:
                continue
            ts = t.get("toolSpec")
            if not isinstance(ts, dict) or set(ts) - {"name", "description", "inputSchema", "strict"}:
                return "only toolSpec tools are translated"
            if not isinstance(ts.get("name"), str) or not NAME_RE.match(ts["name"]):
                return "a tool name must be 1 to 64 letters, digits, _ or -"
            if ts.get("description") is not None and not isinstance(ts["description"], str):
                return "a tool description must be text"
            sch = ts.get("inputSchema")
            if sch is not None and not (isinstance(sch, dict) and set(sch) == {"json"} and isinstance(sch["json"], dict)):
                return "a tool's inputSchema must be {\"json\": {...}}"
            if ts.get("strict") is not None and not isinstance(ts["strict"], bool):
                return "strict must be true or false"
        ch = tc.get("toolChoice")
        if ch is not None:
            ok = isinstance(ch, dict) and len(ch) == 1 and (
                ch.get("auto") == {} or ch.get("any") == {} or
                (isinstance(ch.get("tool"), dict) and set(ch["tool"]) == {"name"} and isinstance(ch["tool"]["name"], str)
                 and NAME_RE.match(ch["tool"]["name"])))
            if not ok:
                return "toolChoice must be auto, any, or a named tool"
    return None


def _block_problem(b, role):
    if not isinstance(b, dict) or len(b) != 1:
        return "a content block must have exactly one kind"
    (kind, v), = b.items()
    if kind in BLOCK_REFUSED:
        return "a %s block isn't translated (the door takes text and tools only)" % kind
    if kind == "text":
        return None if isinstance(v, str) else "a text block must be text"
    if kind in ("cachePoint", "reasoningContent"):
        return None
    if kind == "toolUse":
        if role != "assistant":
            return "toolUse belongs to the assistant"
        if not isinstance(v, dict) or set(v) - {"toolUseId", "name", "input", "type"} or not isinstance(v.get("toolUseId"), str) \
                or not isinstance(v.get("name"), str) or not NAME_RE.match(v["name"]) or not isinstance(v.get("input"), (dict, list)):
            return "a toolUse block needs toolUseId, a tool name and an input object"
        return None
    if kind == "toolResult":
        if role != "user":
            return "toolResult belongs to the user"
        if not isinstance(v, dict) or set(v) - {"toolUseId", "content", "status", "type"} or not isinstance(v.get("toolUseId"), str):
            return "a toolResult block needs a toolUseId"
        if v.get("status") is not None and v["status"] not in ("success", "error"):
            return "a toolResult status must be success or error"
        cs = v.get("content")
        if not isinstance(cs, list):
            return "a toolResult's content must be a list"
        for c in cs:
            if not isinstance(c, dict) or len(c) != 1 or not ("text" in c or "json" in c):
                return "a toolResult's content is translated only as text or json"
            if "text" in c and not isinstance(c["text"], str):
                return "a toolResult text must be text"
        return None
    return "a content block the door doesn't translate (%s)" % str(kind)[:40]


def to_chat(body, model_id, stream):
    """The Chat Completions request for a Converse request that passed problem()."""
    msgs = []
    st = [b["text"] for b in (body.get("system") or []) if "text" in b]
    if st:
        msgs.append({"role": "system", "content": "\n".join(st)})
    for m in body["messages"]:
        texts = [b["text"] for b in m["content"] if "text" in b]
        if m["role"] == "assistant":
            calls = [{"id": b["toolUse"]["toolUseId"], "type": "function",
                      "function": {"name": b["toolUse"]["name"], "arguments": json.dumps(b["toolUse"]["input"], ensure_ascii=False)}}
                     for b in m["content"] if "toolUse" in b]
            out = {"role": "assistant", "content": "".join(texts) if texts else None}
            if calls:
                out["tool_calls"] = calls
            if out["content"] is None and not calls:
                out["content"] = ""
            msgs.append(out)
        else:
            for b in m["content"]:
                if "toolResult" in b:
                    tr = b["toolResult"]
                    parts = [c["text"] if "text" in c else json.dumps(c["json"], ensure_ascii=False) for c in tr["content"]]
                    txt = "\n".join(parts)
                    if tr.get("status") == "error":
                        txt = "Error: " + txt
                    msgs.append({"role": "tool", "tool_call_id": tr["toolUseId"], "content": txt})
            if texts:
                msgs.append({"role": "user", "content": "\n".join(texts)})
    out = {"model": model_id, "messages": msgs}
    ic = body.get("inferenceConfig") or {}
    if ic.get("maxTokens") is not None:
        out["max_tokens"] = ic["maxTokens"]
    if ic.get("temperature") is not None:
        out["temperature"] = ic["temperature"]
    if ic.get("topP") is not None:
        out["top_p"] = ic["topP"]
    if ic.get("stopSequences"):
        out["stop"] = list(ic["stopSequences"])
    tc = body.get("toolConfig") or {}
    tools = []
    for t in tc.get("tools") or []:
        ts = t.get("toolSpec")
        if not ts:
            continue
        fn = {"name": ts["name"], "parameters": (ts.get("inputSchema") or {}).get("json") or {"type": "object", "properties": {}}}
        if ts.get("description") is not None:
            fn["description"] = ts["description"]
        if ts.get("strict") is not None:
            fn["strict"] = ts["strict"]
        tools.append({"type": "function", "function": fn})
    if tools:
        out["tools"] = tools
        ch = tc.get("toolChoice")
        if ch:
            out["tool_choice"] = "auto" if "auto" in ch else "required" if "any" in ch else \
                {"type": "function", "function": {"name": ch["tool"]["name"]}}
    if stream:
        out["stream"] = True
        out["stream_options"] = {"include_usage": True}
    return out


def new_human(body):
    """Converse keeps tool results in the user turn, as anthropic does, so the anthropic rule: the user turns since the
    last assistant message carry non-blank text and no toolResult. (The chat reader's rule, a user message last, made
    every tool-result turn with a note in it a new human turn, and the sensor never saw the loop: loop 2 round 3.)
    The cautious rule, kept on purpose (Amendment 2): it never lets text a harness adds reset the sensor, and it can pause an
    honest agent early when a person's prompt follows tool results (after a stop, an error or a restore). Telling the
    two apart is PL3's question, for every route."""
    msgs = body.get("messages") or []
    if not msgs or not isinstance(msgs[-1], dict) or msgs[-1].get("role") != "user":
        return False
    texts = results = False
    for m in reversed(msgs):
        if not isinstance(m, dict) or m.get("role") != "user":
            break
        for b in m.get("content") or []:
            if isinstance(b, dict):
                if "toolResult" in b:
                    results = True
                t = b.get("text")
                if isinstance(t, str) and t.strip():
                    texts = True
    return texts and not results


def seat_ua(ua):
    """The User-Agent the seat is decided from. boto3 writes the client's own settings into it: the retry mode, where
    its credentials came from, an endpoint override (the m/ and cfg/ parts), so two differently set clients of one
    harness in one process looked like two seats and tripped a false second seat (loop 3 round 3). Those parts are
    dropped, and so is the "strands-agents" mark Strands' BedrockModel always adds (a library inside the harness, not
    another program: Strands beside the harness's own plain boto3 client is one seat; note 12). The product, its
    version and any other user_agent_extra or app id stay."""
    return " ".join(t for t in (ua or "").split()
                    if not t.startswith(("m/", "cfg/")) and t.split("/")[0] != "strands-agents")[:200]


def echo(model_id, stream, human=False):
    return {"_bedrock": True, "model": model_id, "stream": bool(stream), "human": bool(human)}


# ---------------------------------------------------------------- AWS event-stream framing

def _hdr(name, value):
    n, v = name.encode(), value.encode()
    return struct.pack(">B", len(n)) + n + b"\x07" + struct.pack(">H", len(v)) + v


def frame(headers, payload):
    """One AWS event-stream message: prelude (total length, headers length), its CRC32, headers, payload, CRC32."""
    hb = b"".join(_hdr(k, v) for k, v in headers)
    total = 12 + len(hb) + len(payload) + 4
    prelude = struct.pack(">II", total, len(hb))
    pc = struct.pack(">I", binascii.crc32(prelude) & 0xFFFFFFFF)
    msg = prelude + pc + hb + payload
    return msg + struct.pack(">I", binascii.crc32(msg) & 0xFFFFFFFF)


def event(kind, obj):
    return frame([(":event-type", kind), (":content-type", "application/json"), (":message-type", "event")], _dumps(obj))


def keepalive():
    """A frame boto3 reads as an event of no known kind and skips: bytes on the wire while the model works (note 3)."""
    return frame([(":event-type", "keepAlive"), (":content-type", "application/json"), (":message-type", "event")], b"{}")


def exception(kind, message):
    return frame([(":exception-type", kind), (":content-type", "application/json"), (":message-type", "exception")],
                 _dumps({"message": message[:500]}))


EVENTSTREAM = "application/vnd.amazon.eventstream"


# ---------------------------------------------------------------- replies

def _usage(u):
    u = u if isinstance(u, dict) else {}
    pd = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
    i, o = _n(u.get("prompt_tokens")), _n(u.get("completion_tokens"))
    out = {"inputTokens": i, "outputTokens": o, "totalTokens": _n(u.get("total_tokens")) or i + o}
    if _n(pd.get("cached_tokens")):
        out["cacheReadInputTokens"] = _n(pd.get("cached_tokens"))
    if _n(pd.get("cache_write_tokens")):
        out["cacheWriteInputTokens"] = _n(pd.get("cache_write_tokens"))
    return out


def _no_constant(c):
    raise ValueError("a non-finite number in a call's input")   # as _dumps refuses it on the whole path (note 11)


def _finite(s):
    v = float(s)
    if v != v or v in (float("inf"), float("-inf")):
        raise ValueError("a number too large to carry in a call's input")   # 1e999 (note 12)
    return v


def _input(args):
    """A call's arguments (text) as the input object Bedrock carries, or raises."""
    if args.count("{") + args.count("[") > ARG_CONTAINERS:
        raise ValueError("arguments built of too many parts")     # parsed only under the readers' bound (note 8)
    v = json.loads(args, parse_constant=_no_constant, parse_float=_finite) if args.strip() else {}
    if not isinstance(v, dict):
        raise ValueError("arguments not an object")
    return v


def error_reply(status, upstream_body):
    """An upstream error (non-2xx) in Bedrock's error shape: (status, [(header, value)], body)."""
    msg = "the model upstream answered %d" % status
    try:
        j = json.loads(upstream_body)
        e = j.get("error") if isinstance(j, dict) else None
        if isinstance(e, dict) and isinstance(e.get("message"), str):
            msg += ": " + e["message"][:400]
    except Exception:
        pass
    kind, code = ("ThrottlingException", 429) if status == 429 else ("ValidationException", 400) if status in (400, 422) else \
        ("ServiceUnavailableException", 503) if status in (502, 503, 504) else ("ModelErrorException", 424)
    return code, [("Content-Type", "application/json"), ("x-amzn-ErrorType", kind)], _dumps({"message": msg})


def stream_error(status, upstream_body):
    """An upstream error (non-2xx) as a ConverseStream exception frame (SP13 note 4: the stream's headers have gone)."""
    code, hdrs, b = error_reply(status, upstream_body)
    kind = dict(hdrs).get("x-amzn-ErrorType", "ModelErrorException")
    kind = {"ThrottlingException": "throttlingException", "ValidationException": "validationException",
            "ServiceUnavailableException": "serviceUnavailableException"}.get(kind, "modelStreamErrorException")
    return exception(kind, json.loads(b)["message"])


def failed_whole(why):
    """A whole reply the door won't deliver: an error the SDK raises and doesn't retry (424 ModelErrorException)."""
    return 424, [("Content-Type", "application/json"), ("x-amzn-ErrorType", "ModelErrorException")], _dumps({"message": why})


def reply_whole(payload, seen=None):
    """A whole chat.completion as a Converse reply: (status, headers, body). Never raises."""
    try:
        if seen is None or not seen[0]:
            return failed_whole("the door could not read the model's reply")
        c = json.loads(payload)
        if not isinstance(c, dict) or isinstance(c.get("error"), dict):
            return failed_whole("the model's generation failed")
        ch = c["choices"][0]
        m = ch.get("message") or {}
        if not isinstance(m, dict):
            raise TypeError("message")
        fr = ch.get("finish_reason")
        if fr == "error":
            return failed_whole("the model's generation failed")
        content = []
        r = m.get("reasoning")
        if isinstance(r, str) and r:
            content.append({"reasoningContent": {"reasoningText": {"text": r}}})
        t = m.get("content")
        t = t if isinstance(t, str) else _text(t) if isinstance(t, list) else ""
        if t:
            content.append({"text": t})
        if isinstance(m.get("refusal"), str) and m["refusal"]:
            content.append({"text": m["refusal"]})      # Converse has no refusal block: the model's words as text
        tcs = m.get("tool_calls") or []
        if len(tcs) > MAX_OUT_CALLS:
            raise ValueError("calls")
        mine = []
        for tc in tcs:
            fn = tc.get("function") or {}
            a = fn.get("arguments") or ""
            if not isinstance(a, str):
                raise TypeError("arguments")
            cid, name = str(tc.get("id", "")), str(fn.get("name", ""))
            if not cid or not NAME_RE.match(name):
                raise ValueError("a call without an id or a usable name")   # as on the streamed path (note 6)
            mine.append((cid, name, a))
            content.append({"toolUse": {"toolUseId": cid, "name": name, "input": _input(a)}})
        if fr is None:
            return failed_whole("the model's reply ended without finishing")   # as the streamed path (note 8)
        if m.get("function_call") or (not tcs and fr in ("tool_calls", "function_call")):
            # a finish that names calls the door can't read: never tool_use with no toolUse, which Strands answers by
            # calling the model again, paid, without end (loop 2 round 1)
            return failed_whole("the model's reply names calls the door could not read")
        if sorted(seen[1]) != sorted(mine):
            return failed_whole("the door's own reading of the reply differs from the translation")
        if not content:
            content.append({"text": ""})                 # never an empty message: the agent sends it back next turn
        out = {"output": {"message": {"role": "assistant", "content": content}},
               "stopReason": "tool_use" if tcs and fr != "length" else STOP.get(fr, "end_turn"), "usage": _usage(c.get("usage")),
               "metrics": {"latencyMs": 0}}
        b = _dumps(out)
        if len(b) > OUT_MAX:
            return failed_whole("the model's reply grew past %d bytes in translation" % OUT_MAX)   # note 8
        return 200, [("Content-Type", "application/json")], b
    except Exception as e:
        return failed_whole("the door could not translate the model's reply (%s)" % type(e).__name__)


class StreamXlate:
    """Chat Completions SSE (bytes, in pieces) to ConverseStream event-stream frames (bytes). Text and reasoning stream
    as they come; calls are held and go out at the end, each whole (start, input, stop) one after another, only after
    the door's own reading matched them; then messageStop and metadata. Anything that can't be translated ends in a
    stream exception, never messageStop. Never raises."""

    def __init__(self, req):
        self.req, self.buf, self.scan = req, bytearray(), 0
        self.t0 = time.monotonic()
        self.started, self.done, self.failed, self.err = False, False, None, None
        self.next_index = 0
        self.text = None                 # the open text block's index
        self.reason = None               # the open reasoning block's index
        self.calls = {}                  # chat tool index -> {"idx","id","name","args","open"}
        self.usage, self.finish = None, None
        self.legacy_call = False
        self.out_bytes = 0               # frames written so far, held to OUT_MAX (note 8)         # a legacy function_call delta: unreadable, so the stream fails (loop 2 round 1)

    def _start(self, out):
        if not self.started:
            self.started = True
            out.append(event("messageStart", {"role": "assistant"}))

    def _close(self, which, out):
        i = getattr(self, which)
        if i is not None:
            out.append(event("contentBlockStop", {"contentBlockIndex": i}))
            setattr(self, which, None)

    def _block(self, which, out):
        if getattr(self, which) is None:
            self._close("reason" if which == "text" else "text", out)
            setattr(self, which, self.next_index)
            self.next_index += 1
        return getattr(self, which)

    def _chunk(self, d, out):
        if isinstance(d.get("usage"), dict):
            self.usage = d["usage"]
        chs = d.get("choices") or []
        if not isinstance(chs, list):
            raise TypeError("choices")
        if len(chs) > 1:
            raise ValueError("more than one choice in an event")   # one is asked for; never merged (note 8)
        for ch in chs:
            if not isinstance(ch, dict):
                continue
            if ch.get("index", 0) != 0:
                raise ValueError("a second choice")      # one choice is asked for; more is never merged (loop 2 round 1)
            delta = ch.get("delta") or {}
            if not isinstance(delta, dict):
                raise TypeError("delta")
            if delta.get("function_call"):
                self.legacy_call = True
            r = delta.get("reasoning")
            if isinstance(r, str) and r:
                self._start(out)
                i = self._block("reason", out)
                out.append(event("contentBlockDelta", {"contentBlockIndex": i, "delta": {"reasoningContent": {"text": r}}}))
            t = delta.get("content")
            if isinstance(t, list):
                t = _text(t)
            rf = delta.get("refusal")               # Converse has no refusal block: the model's words as text (note 3)
            for t in (t, rf):
                if isinstance(t, str) and t:
                    self._start(out)
                    i = self._block("text", out)
                    out.append(event("contentBlockDelta", {"contentBlockIndex": i, "delta": {"text": t}}))
            tcs = delta.get("tool_calls") or []
            if not isinstance(tcs, list):
                raise TypeError("tool_calls")
            for tc in tcs:
                if not isinstance(tc, dict):
                    continue
                k = tc.get("index", 0)
                if not isinstance(k, int) or isinstance(k, bool):
                    raise TypeError("index")
                fn = tc.get("function") or {}
                if not isinstance(fn, dict):
                    raise TypeError("function")
                self._start(out)
                c = self.calls.get(k)
                if c is None:
                    if len(self.calls) >= MAX_OUT_CALLS:
                        raise ValueError("calls")
                    self._close("text", out)
                    self._close("reason", out)
                    c = self.calls[k] = {"order": len(self.calls), "id": "", "name": [], "args": []}
                # held whole until the end, with the reader's rule (the last id, names joined): a call goes out once,
                # after the door's own reading matched it, as one block after another (SP13 round 1: overlapping
                # blocks lost every call but the last in Strands)
                if tc.get("id"):
                    c["id"] = str(tc["id"])
                if fn.get("name"):
                    c["name"].append(str(fn["name"]))
                if fn.get("arguments"):
                    c["args"].append(str(fn["arguments"]))
            if ch.get("finish_reason"):
                self.finish = ch["finish_reason"]

    def _event(self, ev, out):
        for line in bytes(ev).split(b"\n"):
            line = line.strip()
            if not line.startswith(b"data:"):
                continue
            data = line[5:].strip()
            if data == b"[DONE]" or not data:
                continue
            try:
                d = json.loads(data)
            except ValueError:
                continue
            if self.err:
                continue
            if isinstance(d, dict) and isinstance(d.get("error"), dict):
                self.err = "the model's stream reported an error: " + str(d["error"].get("message", ""))[:300]
                continue
            if isinstance(d, dict):
                self._chunk(d, out)

    def feed(self, piece):
        """Bytes in, frames out. Never raises. Linear in the bytes fed. When the upstream is still sending but nothing
        translates (a call being held, keep-alive comments), a keep-alive frame at most every KEEPALIVE_S (note 3)."""
        if self.failed or self.done:
            return b""
        b = self._feed(piece)
        now = time.monotonic()
        self.only_keepalive = False
        if b:
            self.last_out = now
        elif now - getattr(self, "last_out", self.t0) >= KEEPALIVE_S:
            self.last_out = now
            self.only_keepalive = True
            return keepalive()
        return b

    def due_keepalive(self):
        """A keep-alive frame if one is due (while the door holds the stream's start), else b""."""
        now = time.monotonic()
        if self.done or now - getattr(self, "last_out", self.t0) < KEEPALIVE_S:
            return b""
        self.last_out = now
        return keepalive()

    def _feed(self, piece):
        out = []
        try:
            buf = self.buf
            buf += piece
            pos, start = 0, max(0, self.scan - 3)
            i = j = -2
            while True:
                if i != -1 and i < start:
                    i = buf.find(b"\n\n", start)
                if j != -1 and j < start:
                    j = buf.find(b"\r\n\r\n", start)
                if i < 0 and j < 0:
                    break
                end, nxt = (j, j + 4) if j >= 0 and (i < 0 or j < i) else (i, i + 2)
                if end - pos > MAX_EVENT:
                    raise ValueError("an upstream event over %d bytes" % MAX_EVENT)
                self._event(buf[pos:end], out)
                pos = start = nxt
            del buf[:pos]
            self.scan = len(buf)
            if len(buf) > MAX_EVENT:
                raise ValueError("an upstream event over %d bytes" % MAX_EVENT)
        except Exception as e:
            self.failed = "the door could not translate the model's stream (%s)" % type(e).__name__
            self.buf = bytearray()
            return b""
        b = b"".join(out)
        self.out_bytes += len(b)
        if self.out_bytes > OUT_MAX:
            self.failed = "the model's stream grew past %d bytes in translation" % OUT_MAX
            return b""
        return b

    def calls_seen(self):
        return sorted((c["id"], "".join(c["name"]), "".join(c["args"])) for c in self.calls.values())

    def fail_pieces(self, why):
        if self.done:
            return []
        self.done = True
        return [exception("modelStreamErrorException", why)]

    def finish_pieces(self, seen=None):
        """The closing frames: every block's stop, messageStop, metadata; or a stream exception. Never raises."""
        if self.done:
            return []
        out = []
        try:
            flushed = False
            if not self.failed and bytes(self.buf).strip():
                out.append(self.feed(b"\n\n"))
                flushed = True
            why = self.failed or self.err
            if not why and (seen is None or not seen[0]):
                why = "the door could not read the model's stream"
            if not why and sorted(seen[1]) != self.calls_seen():
                why = "the door's own reading of the model's stream differs from the translation"
            if not why and self.finish in (None, "error"):
                why = "the model's stream ended without finishing" if self.finish is None else "the model's generation failed"
            if not why and (self.legacy_call or (not self.calls and self.finish in ("tool_calls", "function_call"))):
                why = "the model's stream names calls the door could not read"
            if not why:
                for c in self.calls.values():
                    if not c["id"] or not NAME_RE.match("".join(c["name"])):
                        raise ValueError("a call without an id or name")
                    _input("".join(c["args"]))           # Bedrock carries input as an object: it must be one
            self.done = True
            if why:
                return out + [exception("modelStreamErrorException", why)]
            self._start(out)
            self._close("text", out)
            self._close("reason", out)
            for c in sorted(self.calls.values(), key=lambda c: c["order"]):
                i = self.next_index
                self.next_index += 1
                out.append(event("contentBlockStart", {"contentBlockIndex": i, "start": {"toolUse": {
                    "toolUseId": c["id"], "name": "".join(c["name"])}}}))
                args = "".join(c["args"])
                if args:
                    out.append(event("contentBlockDelta", {"contentBlockIndex": i, "delta": {"toolUse": {"input": args}}}))
                out.append(event("contentBlockStop", {"contentBlockIndex": i}))
            stop = STOP.get(self.finish, "end_turn")
            if self.calls and stop != "max_tokens":
                stop = "tool_use"                          # calls went out: the stop says so (note 3)
            # the closing frames count too (note 11); out[0] may be the last flush, which feed already counted (note 12)
            fresh = out[1:] if (out and flushed) else out
            if self.out_bytes + sum(len(x) for x in fresh) > OUT_MAX:
                self.done = True
                return [exception("modelStreamErrorException", "the model's stream grew past %d bytes in translation" % OUT_MAX)]
            out.append(event("messageStop", {"stopReason": stop}))
            out.append(event("metadata", {"usage": _usage(self.usage),
                                          "metrics": {"latencyMs": int((time.monotonic() - self.t0) * 1000)}}))
            return out
        except Exception as e:
            self.done = True
            return out + [exception("modelStreamErrorException", "the door could not translate the model's stream (%s)" % type(e).__name__)]


def stream_of_whole(payload, req, seen=None):
    """A whole upstream reply to a streamed request, as a ConverseStream: the whole content in one go, then the stop."""
    code, hdrs, b = reply_whole(payload, seen)
    if code != 200:
        try:
            msg = json.loads(b).get("message", "the model's reply failed")
        except Exception:
            msg = "the model's reply failed"
        return [exception("modelStreamErrorException", msg)]
    r = json.loads(b)
    out = [event("messageStart", {"role": "assistant"})]
    for i, blk in enumerate(r["output"]["message"]["content"]):
        if "text" in blk:
            out.append(event("contentBlockDelta", {"contentBlockIndex": i, "delta": {"text": blk["text"]}}))
        elif "reasoningContent" in blk:
            out.append(event("contentBlockDelta", {"contentBlockIndex": i, "delta": {"reasoningContent": {
                "text": blk["reasoningContent"]["reasoningText"]["text"]}}}))
        elif "toolUse" in blk:
            tu = blk["toolUse"]
            out.append(event("contentBlockStart", {"contentBlockIndex": i, "start": {"toolUse": {"toolUseId": tu["toolUseId"], "name": tu["name"]}}}))
            out.append(event("contentBlockDelta", {"contentBlockIndex": i, "delta": {"toolUse": {"input": json.dumps(tu["input"], ensure_ascii=False)}}}))
        out.append(event("contentBlockStop", {"contentBlockIndex": i}))
    out.append(event("messageStop", {"stopReason": r["stopReason"]}))
    out.append(event("metadata", {"usage": r["usage"], "metrics": {"latencyMs": 0}}))
    return out


def refusal(body_facts, text, model="trigpoint-door"):
    """The door's own reply (a pause, a refusal) as a Converse reply, whole or streamed."""
    if not (body_facts.get("bedrock_req") or {}).get("stream") and not body_facts.get("stream"):
        out = {"output": {"message": {"role": "assistant", "content": [{"text": text}]}}, "stopReason": "end_turn",
               "usage": {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0}, "metrics": {"latencyMs": 0}}
        return 200, [("Content-Type", "application/json")], _dumps(out)
    b = b"".join([event("messageStart", {"role": "assistant"}),
                  event("contentBlockDelta", {"contentBlockIndex": 0, "delta": {"text": text}}),
                  event("contentBlockStop", {"contentBlockIndex": 0}),
                  event("messageStop", {"stopReason": "end_turn"}),
                  event("metadata", {"usage": {"inputTokens": 0, "outputTokens": 0, "totalTokens": 0}, "metrics": {"latencyMs": 0}})])
    return 200, [("Content-Type", EVENTSTREAM)], b


def auth_error(status, why):
    """The door's own refusal of a request it won't read, in Bedrock's error shape."""
    kind = {403: "AccessDeniedException", 404: "ResourceNotFoundException", 400: "ValidationException",
            503: "ServiceUnavailableException"}.get(status, "ValidationException")
    return status, [("Content-Type", "application/json"), ("x-amzn-ErrorType", kind)], _dumps({"message": why})
