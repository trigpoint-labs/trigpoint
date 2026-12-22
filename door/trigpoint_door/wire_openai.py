# SPDX-License-Identifier: Apache-2.0
"""OpenAI chat-completions wire shape: read a request and a reply into facts. Never alters bytes.

Everything returned is either a hash, a count, a tool name, or (for the sensor only, in memory) tool
arguments and result text, which are hashed before anything is logged.
"""
import hashlib, json, re, time


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else str(b).encode()).hexdigest()


def _text(c):
    if isinstance(c, list):
        return "".join(p.get("text", "") for p in c if isinstance(p, dict))
    return c if isinstance(c, str) else ("" if c is None else json.dumps(c, sort_keys=True))


def read_request(body):
    """body: parsed JSON dict. Returns facts about the request."""
    if not isinstance(body, dict):
        body = {}
    msgs = body.get("messages") if isinstance(body.get("messages"), list) else []
    sys_blocks = [_text(m.get("content")) for m in msgs if isinstance(m, dict) and m.get("role") in ("system", "developer")]
    tools = body.get("tools") if isinstance(body.get("tools"), list) else []
    tool_names = []
    for t in tools:
        if isinstance(t, dict):
            fn = t.get("function") if isinstance(t.get("function"), dict) else {}
            tool_names.append(str(fn.get("name", "")))
    # tool results since the last assistant message, and the calls that message made
    last_asst = None
    for i in range(len(msgs) - 1, -1, -1):
        if isinstance(msgs[i], dict) and msgs[i].get("role") == "assistant":
            last_asst = i
            break
    results = []
    if last_asst is not None:
        for m in msgs[last_asst + 1:]:
            if isinstance(m, dict) and m.get("role") == "tool":
                results.append({"id": str(m.get("tool_call_id", "")), "text": _text(m.get("content"))})
    first_user = next((_text(m.get("content")) for m in msgs if isinstance(m, dict) and m.get("role") == "user"), "")
    last = msgs[-1] if msgs and isinstance(msgs[-1], dict) else {}
    # both named, one null: the larger the upstream could honour is the one checked, so a null beside a large
    # number never reads as "asked for no limit" (round 5 L5)
    vals = [body[k] for k in ("max_completion_tokens", "max_tokens") if body.get(k) is not None]
    nums = [v for v in vals if isinstance(v, (int, float)) and not isinstance(v, bool)]
    mo = max(nums) if nums and len(nums) == len(vals) else (vals[0] if vals else None)
    return {
        "wire": "openai",
        "msg_hashes": [sha(json.dumps(m, sort_keys=True))[:16] for m in msgs],
        "max_out": mo,
        "params": {k: body.get(k) for k in ("temperature", "top_p", "reasoning_effort", "reasoning", "provider", "seed") if k in body},
        "model": str(body.get("model", ""))[:200],
        "stream": bool(body.get("stream")),
        "n_msgs": len(msgs),
        "sys_hashes": [sha(s)[:16] for s in sys_blocks],
        "tools_hash": sha(json.dumps(sorted(tool_names)))[:16],
        "n_tools": len(tool_names),
        "first_user_hash": sha(first_user)[:16],
        "last_role": str(last.get("role", "")),
        "results": results,
        "new_human": last.get("role") == "user",
    }


OUT_LABELS = {"id", "type", "role", "index", "finish_reason", "object", "model", "system_fingerprint", "signature",
              "created", "stop_reason", "stop_sequence", "tool_call_id", "refusal_type"}


def _count_strings(x, acc, depth=0):
    """Characters in every string under x, except label keys: [ascii, other] (SP10 E2 amendment)."""
    if depth > 64:
        return
    if isinstance(x, str):
        a = len(x.encode("ascii", "ignore"))
        acc[0] += a; acc[1] += len(x) - a
    elif isinstance(x, dict):
        for k, v in x.items():
            if k not in OUT_LABELS:
                _count_strings(v, acc, depth + 1)
    elif isinstance(x, list):
        for v in x:
            _count_strings(v, acc, depth + 1)


def _events(payload):
    """The SSE data events as parsed JSON; a line that fails to parse is skipped, not the whole reply."""
    for line in payload.split(b"\n"):
        line = line.strip()
        if not line.startswith(b"data:"):
            continue
        data = line[5:].strip()
        if not data or data == b"[DONE]":
            continue
        try:
            yield json.loads(data)
        except Exception:
            continue


def output_chars(payload, is_stream):
    """[ascii, other] characters of everything the reply's output carries: content, reasoning, tool and function
    calls, content parts. For the door's estimate when a reply has no usage (SP10 E2)."""
    acc = [0, 0]
    try:
        if not is_stream:
            j = json.loads(payload)
            for ch in (j.get("choices") or []) if isinstance(j, dict) else []:
                if isinstance(ch, dict):
                    _count_strings(ch.get("message"), acc)
            return acc
        for j in _events(payload):
            for ch in (j.get("choices") or []) if isinstance(j, dict) else []:
                if isinstance(ch, dict):
                    _count_strings(ch.get("delta"), acc)
        return acc
    except Exception:
        return [len(payload), 0]


def output_count(usage, is_stream=False, final=True):
    """The reply's real output token count, or None (SP10 E2)."""
    if not isinstance(usage, dict):
        return None
    v = usage.get("completion_tokens", usage.get("output_tokens"))
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not (0 <= v < 1e12):   # beyond any real count (and float() of it can't overflow)
        return None                          # NaN and inf aren't counts: the estimate is used instead (SP12 note 5)
    return v


def has_cost(usage):
    """Does the usage block carry a real cost? (SP11 F3)"""
    c = usage.get("cost") if isinstance(usage, dict) else None
    return isinstance(c, (int, float)) and not isinstance(c, bool) and c >= 0 and c == c and c != float("inf")


def in_tokens(usage):
    if not isinstance(usage, dict):
        return 0
    try:
        return max(0, int(usage.get("prompt_tokens") or 0))
    except (TypeError, ValueError, OverflowError):
        return 0


BARE_CR = re.compile(rb"\r(?!\n)")      # JSON can't hold a raw CR: in an honest stream it only ends lines as CRLF
SSE_FIELDS = (b"data", b"event", b"id", b"retry")
MAX_LINE_PARTS = 300000                   # one data line built of more parts than this isn't read (as a whole reply)


def sse_data(payload):
    """The data lines of an SSE stream, in order. A line that is neither blank, a comment nor an SSE field, a bare CR, a
    data line of more than 300,000 parts, or a stream with no data at all makes it unreadable: raises ValueError
    (SP12b round 1: a whole JSON body labelled as a stream read as an empty stream)."""
    if BARE_CR.search(payload):
        raise ValueError("a bare CR")
    n = 0
    for line in payload.split(b"\n"):
        line = line.strip()
        if not line or line.startswith(b":"):
            continue
        field = line.split(b":", 1)[0]
        if field not in SSE_FIELDS:
            raise ValueError("not an SSE line")
        if field != b"data":
            continue
        data = line[5:].strip()
        n += 1
        if len(data) > 65536 and data.count(b"{") + data.count(b"[") > MAX_LINE_PARTS:
            raise ValueError("too many parts")
        yield data
    if not n:
        raise ValueError("no data")


MAX_READ_CALLS = 256                      # a reply with more calls than this isn't read: unreadable (SP12 note 6)
MAX_WHOLE_CONTAINERS = 300000             # nor a whole reply built of more parts than this (as SP9 D6 for requests)


def read_reply(payload, is_stream):
    """payload: the full reply bytes as relayed. Returns usage, tool calls, finish reason, text length.
    read_failed: the reader itself couldn't read it (what the door can't read, it doesn't deliver: SP12 notes 5, 6)."""
    out = {"usage": None, "calls": [], "finish": None, "model": None, "text": "", "parse_ok": True, "read_failed": False}
    try:
        if not is_stream:
            if payload.count(b"{") + payload.count(b"[") > MAX_WHOLE_CONTAINERS:
                raise ValueError("too many parts")
            j = json.loads(payload)
            ch = (j.get("choices") or [{}])[0]
            msg = ch.get("message") or {}
            out["finish"] = ch.get("finish_reason")
            out["model"] = j.get("model")
            out["text"] = _text(msg.get("content"))
            for tc in msg.get("tool_calls") or []:
                fn = tc.get("function") or {}
                out["calls"].append({"id": str(tc.get("id", "")), "name": str(fn.get("name", "")), "args": fn.get("arguments") or ""})
            if len(out["calls"]) > MAX_READ_CALLS:
                raise ValueError("too many calls")
            out["usage"] = j.get("usage")
            return out
        calls = {}
        text = []
        for data in sse_data(payload):         # unreadable framing raises (SP12 notes 7, 8)
            if data == b"[DONE]" or not data:
                continue
            j = json.loads(data)
            out["model"] = out["model"] or j.get("model")
            if j.get("usage"):
                out["usage"] = j["usage"]
            for ch in j.get("choices") or []:
                d = ch.get("delta") or {}
                if ch.get("finish_reason"):
                    out["finish"] = ch["finish_reason"]
                if isinstance(d.get("content"), str):
                    text.append(d["content"])
                for tc in d.get("tool_calls") or []:
                    i = tc.get("index", 0)
                    c = calls.get(i)
                    if c is None:
                        if len(calls) >= MAX_READ_CALLS:
                            raise ValueError("too many calls")
                        c = calls[i] = {"id": "", "name": [], "args": []}      # pieces, joined once (SP12 note 5)
                    if tc.get("id"):
                        c["id"] = str(tc["id"])
                    fn = tc.get("function") or {}
                    if fn.get("name"):
                        c["name"].append(str(fn["name"]))
                    if fn.get("arguments"):
                        c["args"].append(str(fn["arguments"]))
        out["calls"] = [{"id": c["id"], "name": "".join(c["name"]), "args": "".join(c["args"])} for i, c in sorted(calls.items())]
        out["text"] = "".join(text)
    except Exception:
        out["parse_ok"] = False
        out["read_failed"] = True
    return out


def usage_cost(u):
    """(tokens, cost_usd or 0). Takes OpenRouter's usage.cost when given."""
    if not isinstance(u, dict):
        return 0, 0.0
    def n(k):                              # text, inf or NaN counts as nothing, never an error (SP12 note 4)
        try:
            return max(0, int(u.get(k) or 0))
        except (TypeError, ValueError, OverflowError):
            return 0
    tokens = n("total_tokens") or (n("prompt_tokens") + n("completion_tokens"))
    cost = u.get("cost")
    try:
        cost = float(cost) if cost is not None else 0.0
        if cost != cost or cost in (float("inf"), float("-inf")):
            cost = 0.0
    except (TypeError, ValueError, OverflowError):
        cost = 0.0
    return tokens, cost


def refusal(body_facts, text, model="trigpoint-door"):
    """An ordinary assistant reply, never an error, in the stream mode the body asked for. (status, headers, bytes)."""
    now = int(time.time())
    cid = "chatcmpl-door-paused"
    if not body_facts.get("stream"):
        b = json.dumps({"id": cid, "object": "chat.completion", "created": now, "model": model,
                        "choices": [{"index": 0, "message": {"role": "assistant", "content": text}, "finish_reason": "stop"}],
                        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}).encode()
        return 200, [("Content-Type", "application/json")], b
    base = {"id": cid, "object": "chat.completion.chunk", "created": now, "model": model}
    parts = [
        {**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]},
        {**base, "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": None}]},
        {**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]},
        {**base, "choices": [], "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}},
    ]
    b = b"".join(b"data: " + json.dumps(p).encode() + b"\n\n" for p in parts) + b"data: [DONE]\n\n"
    return 200, [("Content-Type", "text/event-stream"), ("Cache-Control", "no-cache")], b
