# SPDX-License-Identifier: Apache-2.0
"""Anthropic Messages wire shape (/v1/messages): read a request and a reply into facts. Never alters bytes.

Same contract as wire_openai: hashes, counts and tool names go to the log; tool arguments and result text
are used in memory by the sensor only and hashed before anything is written.
"""
import json, re, time

from .wire_openai import sha, sse_data


def _text(c):
    """Text of a content field: a string, or a list of blocks (text and tool_result content are flattened)."""
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        out = []
        for b in c:
            if not isinstance(b, dict):
                continue
            if b.get("type") == "text":
                out.append(str(b.get("text", "")))
            elif b.get("type") == "tool_result":
                out.append(_text(b.get("content")))
        return "".join(out)
    return "" if c is None else json.dumps(c, sort_keys=True)


def _blocks(c):
    return [b for b in c if isinstance(b, dict)] if isinstance(c, list) else []


def read_request(body):
    if not isinstance(body, dict):
        body = {}
    msgs = body.get("messages") if isinstance(body.get("messages"), list) else []
    system = body.get("system")
    if isinstance(system, list):
        sys_blocks = [str(b.get("text", "")) for b in system if isinstance(b, dict) and b.get("type") == "text"]
    elif isinstance(system, str):
        sys_blocks = [system]
    else:
        sys_blocks = []
    tools = body.get("tools") if isinstance(body.get("tools"), list) else []
    tool_names = [str(t.get("name", "")) for t in tools if isinstance(t, dict)]
    # tool results in the user turn(s) after the last assistant turn
    last_asst = None
    for i in range(len(msgs) - 1, -1, -1):
        if isinstance(msgs[i], dict) and msgs[i].get("role") == "assistant":
            last_asst = i
            break
    results, human_text = [], False
    tail = msgs[last_asst + 1:] if last_asst is not None else msgs[-1:]
    for m in tail:
        if not isinstance(m, dict) or m.get("role") != "user":
            continue
        c = m.get("content")
        if isinstance(c, str):
            human_text = human_text or bool(c.strip())
            continue
        for b in _blocks(c):
            if b.get("type") == "tool_result":
                txt = _text(b.get("content"))
                if b.get("is_error"):
                    txt = "Error: " + txt
                results.append({"id": str(b.get("tool_use_id", "")), "text": txt})
            elif b.get("type") == "text" and str(b.get("text", "")).strip():
                human_text = True
    first_user = next((_text(m.get("content")) for m in msgs if isinstance(m, dict) and m.get("role") == "user"), "")
    last = msgs[-1] if msgs and isinstance(msgs[-1], dict) else {}
    return {
        "wire": "anthropic",
        "model": str(body.get("model", ""))[:200],
        "stream": bool(body.get("stream")),
        "n_msgs": len(msgs),
        "sys_hashes": [sha(s)[:16] for s in sys_blocks],
        "tools_hash": sha(json.dumps(sorted(tool_names)))[:16],
        "n_tools": len(tool_names),
        "first_user_hash": sha(first_user)[:16],
        "last_role": str(last.get("role", "")),
        "results": results,
        "new_human": last.get("role") == "user" and human_text and not results,
        "msg_hashes": [sha(json.dumps(m, sort_keys=True))[:16] for m in msgs],
        "max_out": body.get("max_tokens"),
        "params": {k: body.get(k) for k in ("temperature", "top_p", "top_k", "thinking", "service_tier") if k in body},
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
    """[ascii, other] characters of every content block and delta, thinking included (SP10 E2)."""
    acc = [0, 0]
    try:
        if not is_stream:
            j = json.loads(payload)
            if isinstance(j, dict):
                _count_strings(j.get("content"), acc)
            return acc
        for j in _events(payload):
            if not isinstance(j, dict):
                continue
            if j.get("type") == "content_block_start":
                _count_strings(j.get("content_block"), acc)
            elif j.get("type") == "content_block_delta":
                _count_strings(j.get("delta"), acc)
        return acc
    except Exception:
        return [len(payload), 0]


def output_count(usage, is_stream=False, final=True):
    """The real output token count, or None. A stream's count is real only once message_delta has carried usage:
    message_start's output_tokens is a placeholder (SP10 E2)."""
    if not isinstance(usage, dict) or (is_stream and not final):
        return None
    v = usage.get("output_tokens")
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not (0 <= v < 1e12):   # beyond any real count (and float() of it can't overflow)
        return None                          # NaN and inf aren't counts (SP12 note 5)
    return v


def has_cost(usage):
    """Does the usage block carry a real cost? (SP11 F3)"""
    c = usage.get("cost") if isinstance(usage, dict) else None
    return isinstance(c, (int, float)) and not isinstance(c, bool) and c >= 0 and c == c and c != float("inf")


def in_tokens(usage):
    if not isinstance(usage, dict):
        return 0
    n = 0
    for k in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"):
        try:
            n += max(0, int(usage.get(k) or 0))
        except (TypeError, ValueError, OverflowError):
            pass
    return n


BARE_CR = re.compile(rb"\r(?!\n)")
MAX_READ_BLOCKS = 4096                    # content blocks of any kind (citations make many text blocks)
MAX_READ_CALLS = 256                      # a reply with more blocks than this isn't read: unreadable (SP12 note 6)
MAX_WHOLE_CONTAINERS = 300000


def read_reply(payload, is_stream):
    """read_failed: the reader itself couldn't read the reply. An upstream `error` event is read fine (parse_ok False,
    as before, but delivered: Anthropic sends one mid-stream when overloaded, SP12 note 6)."""
    out = {"usage": None, "calls": [], "finish": None, "model": None, "text": "", "parse_ok": True, "usage_final": False,
           "read_failed": False}
    try:
        if not is_stream:
            if payload.count(b"{") + payload.count(b"[") > MAX_WHOLE_CONTAINERS:
                raise ValueError("too many parts")
            j = json.loads(payload)
            out["usage_final"] = True
            out["model"] = j.get("model")
            out["finish"] = j.get("stop_reason")
            out["usage"] = j.get("usage")
            text = []
            for b in _blocks(j.get("content")):
                if b.get("type") == "text":
                    text.append(str(b.get("text", "")))
                elif b.get("type") == "tool_use":
                    out["calls"].append({"id": str(b.get("id", "")), "name": str(b.get("name", "")),
                                         "args": json.dumps(b.get("input"), sort_keys=True)})
            out["text"] = "".join(text)
            if len(out["calls"]) > MAX_READ_CALLS:
                raise ValueError("too many calls")
            return out
        blocks, text, usage = {}, [], {}
        n_tool = 0
        for data in sse_data(payload):         # unreadable framing raises (SP12 notes 7, 8)
            if not data:
                continue
            j = json.loads(data)
            t = j.get("type")
            if t == "message_start":
                m = j.get("message") or {}
                out["model"] = m.get("model")
                usage.update(m.get("usage") or {})
            elif t == "content_block_start":
                cb = j.get("content_block") or {}
                if j.get("index", 0) not in blocks:
                    n_tool += cb.get("type") == "tool_use"
                    if len(blocks) >= MAX_READ_BLOCKS or n_tool > MAX_READ_CALLS:
                        raise ValueError("too many blocks")
                blocks[j.get("index", 0)] = {"type": cb.get("type"), "id": str(cb.get("id", "")),
                                            "name": str(cb.get("name", "")), "args": []}
            elif t == "content_block_delta":
                d = j.get("delta") or {}
                if j.get("index", 0) not in blocks and len(blocks) >= MAX_READ_BLOCKS:
                    raise ValueError("too many blocks")
                b = blocks.setdefault(j.get("index", 0), {"type": "text", "id": "", "name": "", "args": []})
                if d.get("type") == "text_delta":
                    text.append(str(d.get("text", "")))
                elif d.get("type") == "input_json_delta":
                    b["args"].append(str(d.get("partial_json", "")))   # joined once at the end (SP12 note 5)
            elif t == "message_delta":
                d = j.get("delta") or {}
                if d.get("stop_reason"):
                    out["finish"] = d["stop_reason"]
                if isinstance(j.get("usage"), dict) and j["usage"].get("output_tokens") is not None:
                    out["usage_final"] = True
                for k, v in (j.get("usage") or {}).items():
                    if v is not None:
                        usage[k] = v
            elif t == "error":
                out["parse_ok"] = False
        out["calls"] = [{"id": b["id"], "name": b["name"], "args": "".join(b["args"])}
                        for i, b in sorted(blocks.items()) if b.get("type") == "tool_use"]
        out["text"] = "".join(text)
        out["usage"] = usage or None
    except Exception:
        out["parse_ok"] = False
        out["read_failed"] = True
    return out


def usage_cost(u):
    """(tokens, cost_usd or 0). Tokens include cache reads and writes."""
    if not isinstance(u, dict):
        return 0, 0.0
    def n(k):
        try:
            return max(0, int(u.get(k) or 0))
        except (TypeError, ValueError, OverflowError):
            return 0
    tokens = n("input_tokens") + n("output_tokens") + n("cache_read_input_tokens") + n("cache_creation_input_tokens")
    try:
        cost = float(u.get("cost")) if u.get("cost") is not None else 0.0
        if cost != cost or cost in (float("inf"), float("-inf")):
            cost = 0.0
    except (TypeError, ValueError, OverflowError):
        cost = 0.0
    return tokens, cost


def refusal(body_facts, text, model="trigpoint-door"):
    """An ordinary assistant message (status 200), in the stream mode the body asked for."""
    mid = "msg_door_paused"
    usage = {"input_tokens": 0, "output_tokens": 0}
    if not body_facts.get("stream"):
        b = json.dumps({"id": mid, "type": "message", "role": "assistant", "model": model,
                        "content": [{"type": "text", "text": text}], "stop_reason": "end_turn",
                        "stop_sequence": None, "usage": usage}).encode()
        return 200, [("Content-Type", "application/json")], b
    ev = [
        ("message_start", {"type": "message_start", "message": {"id": mid, "type": "message", "role": "assistant", "model": model,
                                                                "content": [], "stop_reason": None, "stop_sequence": None, "usage": usage}}),
        ("content_block_start", {"type": "content_block_start", "index": 0, "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0, "delta": {"type": "text_delta", "text": text}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
        ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn", "stop_sequence": None}, "usage": {"output_tokens": 0}}),
        ("message_stop", {"type": "message_stop"}),
    ]
    b = b"".join(b"event: " + n.encode() + b"\ndata: " + json.dumps(d).encode() + b"\n\n" for n, d in ev)
    return 200, [("Content-Type", "text/event-stream"), ("Cache-Control", "no-cache")], b


def count_tokens_local(raw):
    """While paused, count_tokens is answered by the door (nothing is forwarded): a rough local estimate."""
    return 200, [("Content-Type", "application/json")], json.dumps({"input_tokens": max(1, len(raw) // 4)}).encode()
