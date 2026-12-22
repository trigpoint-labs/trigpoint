# SPDX-License-Identifier: Apache-2.0
"""OpenAI Responses API, stateless subset (set point 12): the agent speaks Responses; the door translates the
request to Chat Completions for the openai wire it already serves, and the reply (whole or streamed) back.

Nothing is stored. Everything that would need server state, or a tool that reaches past the door, is refused.
"""
import json, re, time, uuid

ALLOWED_KEYS = {"model", "input", "instructions", "tools", "tool_choice", "parallel_tool_calls", "max_output_tokens",
                "temperature", "top_p", "stream", "store", "reasoning", "text", "metadata", "user", "truncation",
                "service_tier", "stream_options", "max_tool_calls", "safety_identifier", "prompt_cache_key"}
REFUSED_KEYS = {"previous_response_id": "a stored conversation (previous_response_id): the door keeps nothing",
                "conversation": "a stored conversation (conversation): the door keeps nothing",
                "prompt": "a stored prompt: the door keeps nothing",
                "background": "a background response: the door keeps nothing",
                "include": "extra server-side output (include)",
                "top_logprobs": "log-probabilities aren't forwarded (top_logprobs)"}
MSG_ROLES = {"user", "system", "developer", "assistant"}
TEXT_PARTS = {"input_text", "output_text", "text"}
MAX_ITEMS = 2000
TOOL_KEYS = {"type", "name", "description", "parameters", "strict"}
FORMAT_KEYS = {"type", "name", "schema", "strict", "description"}
MAX_EVENT = 1024 * 1024                 # one upstream stream event bigger than this is not translated (a broken stream)
ECHO_INSTRUCTIONS = 4096                # instructions longer than this are not echoed back (the call isn't changed)
NAME_RE = re.compile(r"[A-Za-z0-9_-]{1,64}\Z")   # OpenAI's own rule for function names (SP12 note 4)
KEEPALIVE_S = 10.0
MAX_OUT_CALLS = 256                     # a reply with more function calls than this isn't translated (failed)
MAX_OUT_PARTS = 256                     # nor one whose message switches between text and refusal more often


def _num(x):
    return isinstance(x, (int, float)) and not isinstance(x, bool)


def _dumps(o):
    """JSON bytes, unescaped where it can be; escaped when the text holds a lone surrogate (SP12 note 3)."""
    try:
        return json.dumps(o, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()
    except UnicodeEncodeError:
        return json.dumps(o, separators=(",", ":"), allow_nan=False).encode()


def _pid():
    return uuid.uuid4().hex[:24]


def problem(body):
    """Why this Responses request isn't forwarded, or None (checked before translation, keys in lower case only)."""
    for k in body:
        if not isinstance(k, str):
            return "a request key that isn't text"
        if k != k.lower():
            return "a request key with capitals (%s): keys are lower case" % k[:40]      # as the chat route (SP11 F7)
        if k in REFUSED_KEYS and body[k] not in (None, False, [], ""):
            return REFUSED_KEYS[k]
        if k not in ALLOWED_KEYS and k not in REFUSED_KEYS:
            return "a Responses key the door doesn't translate (%s)" % k[:40]
    ins = body.get("instructions")
    if ins is not None and not isinstance(ins, str):
        return "instructions must be text"
    m = body.get("model")
    if m is not None and not (isinstance(m, str) and len(m) <= 200):
        return "model must be a name of at most 200 characters"
    mo = body.get("max_output_tokens")
    if mo is not None and not (isinstance(mo, int) and not isinstance(mo, bool) and mo >= 1):
        return "max_output_tokens must be a whole number of at least 1"
    for k in ("temperature", "top_p"):
        if body.get(k) is not None and not _num(body[k]):
            return "%s must be a number" % k
    if body.get("parallel_tool_calls") is not None and not isinstance(body["parallel_tool_calls"], bool):
        return "parallel_tool_calls must be true or false"
    md = body.get("metadata")
    if md is not None:                                 # OpenAI's own limits: it is echoed back, never forwarded
        if not isinstance(md, dict) or len(md) > 16 or any(
                not isinstance(a, str) or not isinstance(b, str) or len(a) > 64 or len(b) > 512 for a, b in md.items()):
            return "metadata must be at most 16 text pairs (keys up to 64 characters, values up to 512)"
    if body.get("background") is True:
        return REFUSED_KEYS["background"]
    tools = body.get("tools")
    if tools is not None and not isinstance(tools, list):
        return "tools must be a list"
    for t in tools or []:
        if not isinstance(t, dict) or t.get("type") != "function":
            return "only plain function tools are forwarded (got %r)" % str((t or {}).get("type") if isinstance(t, dict) else t)[:40]
        if not isinstance(t.get("name"), str) or not NAME_RE.match(t["name"]):
            return "a function tool name must be 1 to 64 letters, digits, _ or -"
        if set(t) - TOOL_KEYS:
            return "a function tool with keys the door doesn't translate"
    inp = body.get("input")
    if inp is None:
        return "no input"
    if isinstance(inp, list):
        if len(inp) > MAX_ITEMS:
            return "more than %d input items in one request" % MAX_ITEMS
        for it in inp:
            p = _item_problem(it)
            if p:
                return p
    elif not isinstance(inp, str):
        return "input must be text or a list of items"
    tc = body.get("tool_choice")
    if tc is not None and not (tc in ("auto", "none", "required") or
                               (isinstance(tc, dict) and tc.get("type") == "function" and isinstance(tc.get("name"), str)
                                and NAME_RE.match(tc["name"]) and not set(tc) - {"type", "name"})):
        return "only auto, none, required or a named function tool_choice is forwarded"
    tx = body.get("text")
    if tx is not None:
        if not isinstance(tx, dict) or set(tx) - {"format", "verbosity"}:
            return "only text.format is translated"
        f = tx.get("format")
        if f is not None and not (isinstance(f, dict) and f.get("type") in ("text", "json_object", "json_schema")
                                  and not set(f) - FORMAT_KEYS):
            return "only text, json_object or json_schema text formats are translated"
    rs = body.get("reasoning")
    if rs is not None and not isinstance(rs, dict):
        return "reasoning must be an object"
    return None


def _item_problem(it):
    if not isinstance(it, dict):
        return "an input item that isn't an object"
    typ = it.get("type", "message")
    if typ == "message":
        if it.get("role") not in MSG_ROLES:
            return "an input message with a role the door doesn't translate (%r)" % str(it.get("role"))[:20]
        c = it.get("content")
        if isinstance(c, list):
            for part in c:
                if not isinstance(part, dict) or part.get("type") not in TEXT_PARTS | {"refusal"}:
                    return "only text input parts are forwarded (got %r)" % str((part or {}).get("type") if isinstance(part, dict) else part)[:30]
        elif not isinstance(c, str):
            return "a message whose content isn't text"
        return None
    if typ == "function_call":
        if not all(isinstance(it.get(k), str) for k in ("call_id", "name", "arguments")):
            return "a function_call item without call_id, name and arguments"
        return None
    if typ == "function_call_output":
        if not isinstance(it.get("call_id"), str):
            return "a function_call_output item without call_id"
        o = it.get("output")
        if isinstance(o, list):
            if any(not isinstance(p, dict) or p.get("type") not in TEXT_PARTS for p in o):
                return "only text function output parts are forwarded"
        elif not isinstance(o, str):
            return "a function_call_output whose output isn't text"
        return None
    if typ == "reasoning":
        return None                                   # the upstream's own state: dropped, never forwarded
    return "an input item the door doesn't translate (%r): it points at server state or a server tool" % str(typ)[:40]


def echo(body):
    """What the reply echoes of the request: small and fixed (SP12 note 2). tools are never echoed."""
    ins = body.get("instructions")
    m = body.get("model")
    return {"model": m if isinstance(m, str) and len(m) <= 200 else None, "tool_choice": body.get("tool_choice"),
            "parallel_tool_calls": body.get("parallel_tool_calls") is not False,
            "instructions": ins if isinstance(ins, str) and len(ins) <= ECHO_INSTRUCTIONS else None,
            "metadata": body.get("metadata"),
            "temperature": body.get("temperature") if _num(body.get("temperature")) else None,
            "top_p": body.get("top_p") if _num(body.get("top_p")) else None,
            "stream": body.get("stream") is True}                     # not echoed: the shape the agent is answered in


def _text(c):
    if isinstance(c, str):
        return c
    return "".join(p.get("text", "") for p in c if isinstance(p, dict) and isinstance(p.get("text"), str))


def to_chat(body):
    """The Chat Completions request for a Responses request that passed problem()."""
    msgs = []
    if isinstance(body.get("instructions"), str) and body["instructions"]:
        msgs.append({"role": "system", "content": body["instructions"]})
    inp = body["input"]
    if isinstance(inp, str):
        msgs.append({"role": "user", "content": inp})
    else:
        for it in inp:
            typ = it.get("type", "message")
            if typ == "message":
                role = it["role"]
                if role == "assistant" and msgs and msgs[-1].get("role") == "assistant" and msgs[-1].get("tool_calls") \
                        and msgs[-1].get("content") is None:
                    msgs[-1]["content"] = _text(it["content"])
                else:
                    msgs.append({"role": role, "content": _text(it["content"])})
            elif typ == "function_call":
                tc = {"id": it["call_id"], "type": "function", "function": {"name": it["name"], "arguments": it["arguments"]}}
                if msgs and msgs[-1].get("role") == "assistant" and isinstance(msgs[-1].get("tool_calls"), list):
                    msgs[-1]["tool_calls"].append(tc)       # parallel calls of one turn: one assistant message
                else:
                    msgs.append({"role": "assistant", "content": None, "tool_calls": [tc]})
            elif typ == "function_call_output":
                o = it["output"]
                msgs.append({"role": "tool", "tool_call_id": it["call_id"], "content": o if isinstance(o, str) else _text(o)})
    out = {"model": body.get("model"), "messages": msgs}
    if body.get("tools"):
        out["tools"] = [{"type": "function", "function": {k: v for k, v in (("name", t["name"]), ("description", t.get("description")),
                                                                         ("parameters", t.get("parameters")),
                                                                         ("strict", t.get("strict"))) if v is not None}}
                        for t in body["tools"]]
    tc = body.get("tool_choice")
    if isinstance(tc, dict):
        out["tool_choice"] = {"type": "function", "function": {"name": tc["name"]}}
    elif tc is not None:
        out["tool_choice"] = tc
    for k in ("parallel_tool_calls", "temperature", "top_p", "user"):
        if body.get(k) is not None:
            out[k] = body[k]
    if body.get("max_output_tokens") is not None:
        out["max_tokens"] = body["max_output_tokens"]
    rs = body.get("reasoning")
    if isinstance(rs, dict) and rs.get("effort") is not None:
        out["reasoning_effort"] = rs["effort"]
    f = (body.get("text") or {}).get("format") if isinstance(body.get("text"), dict) else None
    if isinstance(f, dict) and f.get("type") == "json_object":
        out["response_format"] = {"type": "json_object"}
    elif isinstance(f, dict) and f.get("type") == "json_schema":
        out["response_format"] = {"type": "json_schema", "json_schema": {k: f[k] for k in ("name", "schema", "strict", "description") if k in f}}
    if body.get("stream") is True:
        out["stream"] = True
        out["stream_options"] = {"include_usage": True}
    elif body.get("stream") is not None:
        out["stream"] = body["stream"]               # anything but true/false is refused by the openai wire's own check
    return out


def _n(x):
    return x if isinstance(x, int) and not isinstance(x, bool) and x >= 0 else 0


def _usage(u):
    u = u if isinstance(u, dict) else {}
    pd = u.get("prompt_tokens_details") if isinstance(u.get("prompt_tokens_details"), dict) else {}
    cd = u.get("completion_tokens_details") if isinstance(u.get("completion_tokens_details"), dict) else {}
    pt, ct = _n(u.get("prompt_tokens")), _n(u.get("completion_tokens"))
    return {"input_tokens": pt, "input_tokens_details": {"cached_tokens": _n(pd.get("cached_tokens")),
                                                         "cache_write_tokens": _n(pd.get("cache_write_tokens"))},
            "output_tokens": ct, "output_tokens_details": {"reasoning_tokens": _n(cd.get("reasoning_tokens"))},
            "total_tokens": _n(u.get("total_tokens")) or pt + ct}


def _end(finish):
    """(status, incomplete_details) for a chat finish_reason."""
    if finish == "length":
        return "incomplete", {"reason": "max_output_tokens"}
    if finish == "content_filter":
        return "incomplete", {"reason": "content_filter"}
    if finish == "error":
        return "failed", None                         # the upstream says the generation failed (SP12 note 8)
    return "completed", None


def _model(m, fallback):
    return m if isinstance(m, str) and len(m) <= 200 else fallback


def _failed(rid, model, req, why, created=None):
    r = _response(rid, model, [], req, "failed", None, None, created)
    r["error"] = {"code": "server_error", "message": why}
    return r


def _response(rid, model, output, req, status="completed", usage=None, incomplete=None, created=None):
    return {"id": rid, "object": "response", "created_at": created or int(time.time()), "status": status,
            "model": model, "output": output, "parallel_tool_calls": req.get("parallel_tool_calls") is not False,
            "tool_choice": req.get("tool_choice") or "auto", "tools": [],
            "usage": usage, "incomplete_details": incomplete, "error": None,
            "instructions": req.get("instructions"), "metadata": req.get("metadata") or {},
            "temperature": req.get("temperature"), "top_p": req.get("top_p"), "store": False}


def _out_parts(text, refusal):
    parts = []
    if text:
        parts.append({"type": "output_text", "text": text, "annotations": []})
    if refusal:
        parts.append({"type": "refusal", "refusal": refusal})
    return parts


def reply_whole(payload, req, seen=None):
    """A whole chat.completion (bytes) as a Responses reply (bytes). Anything unreadable passes through; a reply that
    reads but can't be translated becomes a failed response. Never raises (SP12 note 2)."""
    try:
        c = json.loads(payload)
    except Exception:
        # not JSON (an SSE body to a whole request, say): the status line has gone out, so a failed response (note 4)
        return _dumps(_failed("resp_" + _pid(), req.get("model"), req, "the model's reply could not be read"))
    if seen is not None and not seen[0]:
        return _dumps(_failed("resp_" + _pid(), req.get("model"), req, "the door could not read the model's reply"))
    if isinstance(c, dict) and "choices" not in c and isinstance(c.get("error"), dict):
        # a 2xx with only an error: the status line has gone out, so a failed response (SP12 note 3)
        e = c["error"]
        r = _failed("resp_" + _pid(), req.get("model"), req, str(e.get("message", "the model returned an error"))[:500])
        return _dumps(r)
    try:
        ch = c["choices"][0]
        m = ch.get("message") or {}
        if not isinstance(m, dict):
            raise TypeError("message")
        out = []
        text = m.get("content")
        text = text if isinstance(text, str) else _text(text) if isinstance(text, list) else ""
        ref = m.get("refusal") if isinstance(m.get("refusal"), str) else ""
        if text or ref:
            out.append({"type": "message", "id": "msg_" + _pid(), "status": "completed", "role": "assistant",
                        "content": _out_parts(text, ref)})
        tcs = m.get("tool_calls") or []
        if len(tcs) > MAX_OUT_CALLS:
            raise ValueError("calls")
        for tc in tcs:
            fn = tc.get("function") or {}
            a = fn.get("arguments") or ""
            if not isinstance(a, str):
                raise TypeError("arguments")
            # the door's own reader's rule (wire_openai.read_reply), so the agent and the sensor hold the same id
            out.append({"type": "function_call", "id": "fc_" + _pid(), "call_id": str(tc.get("id", "")),
                        "name": str(fn.get("name", "")), "arguments": a, "status": "completed"})
        if seen is not None and (not seen[0] or sorted(seen[1]) != sorted(
                (o["call_id"], o["name"], o["arguments"]) for o in out if o["type"] == "function_call")):
            raise ValueError("the door's own reading differs")
        status, inc = _end(ch.get("finish_reason"))
        if isinstance(c.get("error"), dict):
            status, inc = "failed", None              # an error beside the choices: the generation failed
        created = c.get("created") if isinstance(c.get("created"), int) else None
        model = _model(c.get("model"), req.get("model"))
        r = _response("resp_" + str(c.get("id") or _pid())[-40:], model, out if status != "failed" else [], req, status,
                      _usage(c.get("usage")), inc, created)
        if status == "failed":
            r["error"] = {"code": "server_error", "message": "the model's generation failed"}
    except Exception:
        r = _failed("resp_" + _pid(), req.get("model"), req, "the door could not translate the model's reply")
    return _dumps(r)


class StreamXlate:
    """Chat Completions SSE (bytes, in pieces) to Responses SSE events (bytes), one complete event at a time.
    Never raises: an upstream shape it can't translate ends the agent's reply as response.failed, while the door
    keeps reading and counting the upstream as before (SP12 note 2)."""

    def __init__(self, req):
        self.req, self.buf, self.scan, self.seq = req, bytearray(), 0, 0
        self.rid, self.model, self.created = "resp_" + _pid(), req.get("model"), int(time.time())
        self.started, self.done = False, False
        self.msg = None                 # {"id","index","parts":[{"kind","text"}],"closed"}
        self.calls = {}                 # chat tool index -> {"id","index","call_id","name","args"}
        self.order = []                 # output items in order
        self.usage, self.finish = None, None
        self.failed, self.err = None, None
        self.model_seen = False
        self.quiet = False              # after the first call: items are sent whole at the end, with their final ids

    def _ev(self, typ, **kw):
        self.seq += 1
        return b"event: " + typ.encode() + b"\ndata: " + _dumps(dict(type=typ, sequence_number=self.seq, **kw)) + b"\n\n"

    def _start(self, out):
        if not self.started:
            self.started = True
            r = _response(self.rid, self.model, [], self.req, "in_progress", None, None, self.created)
            out.append(self._ev("response.created", response=r))
            out.append(self._ev("response.in_progress", response=r))

    @staticmethod
    def _pt(p):
        """A part's text so far (its pieces are kept in a list and joined when read: SP12 note 5)."""
        if len(p["chunks"]) > 1:
            p["chunks"] = ["".join(p["chunks"])]
        return p["chunks"][0] if p["chunks"] else ""

    @staticmethod
    def _cargs(c):
        if len(c["argl"]) > 1:
            c["argl"] = ["".join(c["argl"])]
        return c["argl"][0] if c["argl"] else ""

    @staticmethod
    def _cname(c):
        if len(c["namel"]) > 1:
            c["namel"] = ["".join(c["namel"])]
        return c["namel"][0] if c["namel"] else ""

    def _part(self, kind, text):
        return {"type": "output_text", "text": text, "annotations": []} if kind == "text" else {"type": "refusal", "refusal": text}

    def _close_msg(self, out):
        out.extend(self._close_msg_iter())

    def _close_msg_iter(self, m=None):
        m = m or self.msg
        if m is None or m.get("closed") or not m.get("announced"):
            return
        m["closed"] = True
        for ci, p in enumerate(m["parts"]):
            pt = self._pt(p)
            if p["kind"] == "text":
                yield self._ev("response.output_text.done", item_id=m["id"], output_index=m["index"], content_index=ci,
                               text=pt, logprobs=[])
            else:
                yield self._ev("response.refusal.done", item_id=m["id"], output_index=m["index"], content_index=ci,
                               refusal=pt)
            yield self._ev("response.content_part.done", item_id=m["id"], output_index=m["index"], content_index=ci,
                           part=self._part(p["kind"], pt))
        yield self._ev("response.output_item.done", output_index=m["index"], item=self._msg_item(m, "completed"))

    def _msg_item(self, m, status):
        return {"type": "message", "id": m["id"], "status": status, "role": "assistant",
                "content": [self._part(p["kind"], self._pt(p)) for p in m["parts"]] if status == "completed" else []}

    def _call_item(self, c, status):
        return {"type": "function_call", "id": c["id"], "call_id": c["call_id"], "name": self._cname(c),
                "arguments": self._cargs(c) if status == "completed" else "", "status": status}

    def _say(self, kind, txt, out):
        self._start(out)
        if self.msg is None or self.msg.get("closed") or self.msg.get("ended") or self.msg.get("announced") != (not self.quiet):
            if self.msg is not None and self.msg.get("announced") and not self.msg.get("closed"):
                self._close_msg(out)
            self.msg = {"id": "msg_" + _pid(), "index": len(self.order), "parts": [], "announced": not self.quiet}
            self.order.append(("msg", self.msg))
            if not self.quiet:
                out.append(self._ev("response.output_item.added", output_index=self.msg["index"],
                                    item=self._msg_item(self.msg, "in_progress")))
        ps = self.msg["parts"]
        if not ps or ps[-1]["kind"] != kind:
            if len(ps) >= MAX_OUT_PARTS:
                raise ValueError("parts")
            ps.append({"kind": kind, "chunks": []})
            if not self.quiet:
                out.append(self._ev("response.content_part.added", item_id=self.msg["id"], output_index=self.msg["index"],
                                    content_index=len(ps) - 1, part=self._part(kind, "")))
        ps[-1]["chunks"].append(txt)
        if self.quiet:
            return
        if kind == "text":
            out.append(self._ev("response.output_text.delta", item_id=self.msg["id"], output_index=self.msg["index"],
                                content_index=len(ps) - 1, delta=txt, logprobs=[]))
        else:
            out.append(self._ev("response.refusal.delta", item_id=self.msg["id"], output_index=self.msg["index"],
                                content_index=len(ps) - 1, delta=txt))

    def _chunk(self, d, out):
        if not self.model_seen and isinstance(d.get("model"), str) and 0 < len(d["model"]) <= 200:
            self.model, self.model_seen = d["model"], True       # the first named, as the door's checks read it
        if isinstance(d.get("usage"), dict):
            self.usage = d["usage"]
        chs = d.get("choices") or []
        if not isinstance(chs, list):
            raise TypeError("choices")
        for ch in chs:
            if not isinstance(ch, dict):
                continue
            delta = ch.get("delta") or {}
            if not isinstance(delta, dict):
                raise TypeError("delta")
            txt = delta.get("content")
            if isinstance(txt, list):
                txt = _text(txt)
            if isinstance(txt, str) and txt:
                self._say("text", txt, out)
            ref = delta.get("refusal")
            if isinstance(ref, str) and ref:
                self._say("refusal", ref, out)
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
                    self._close_msg(out)
                    if self.msg is not None:
                        self.msg["ended"] = True    # text after this call is a new message, in order
                    self.quiet = True           # from the first call on, items go out whole at the end (SP12 note 7)
                    c = {"id": "fc_" + _pid(), "index": len(self.order), "call_id": "", "namel": [], "argl": []}
                    self.calls[k] = c
                    self.order.append(("call", c))
                # the same rule as the door's own reader (wire_openai.read_reply): the last id given, names joined,
                # so the agent and the sensor always hold the same call id
                if tc.get("id"):
                    c["call_id"] = str(tc["id"])
                if fn.get("name"):
                    c["namel"].append(str(fn["name"]))
                a = fn.get("arguments")
                if a:
                    c["argl"].append(str(a))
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
                continue                              # after an upstream error nothing more is translated (note 8)
            if isinstance(d, dict):
                self._start(out)                      # the agent hears at once, before any text (note 8)
            if isinstance(d, dict) and isinstance(d.get("error"), dict):
                up_code = str(d["error"].get("code", "") or "")
                msg = str(d["error"].get("message", ""))[:500] + (" (upstream code %s)" % up_code[:40] if up_code else "")
                self.err = {"code": "server_error", "message": msg}          # the SDK's own code list (SP12 note 5)
                out.append(self._ev("error", message=msg, code="server_error", param=None))
                continue
            if isinstance(d, dict):
                self._chunk(d, out)

    def feed(self, piece):
        """Bytes in, translated bytes out (only for whole events). Never raises. Linear in the bytes fed. When the
        upstream is still sending but nothing translates (keep-alives, reasoning, a call being built), a comment goes
        to the agent at most every 10 s, so a client's idle timeout doesn't fire while the model works (note 8)."""
        if self.failed or self.done:
            return b""
        b = self._feed(piece)
        now = time.monotonic()
        if b:
            self.last_out = now
        elif now - getattr(self, "last_out", now) >= KEEPALIVE_S:
            self.last_out = now
            return b": keep-alive\n\n"
        elif not hasattr(self, "last_out"):
            self.last_out = now
        return b

    def _feed(self, piece):
        out = []
        try:
            buf = self.buf
            buf += piece
            pos, start = 0, max(0, self.scan - 3)     # only new bytes are searched (an end can straddle two pieces)
            i = j = -2                                 # the next end of each kind at or after start (-1: none left)
            while True:
                if i != -1 and i < start:
                    i = buf.find(b"\n\n", start)
                if j != -1 and j < start:
                    j = buf.find(b"\r\n\r\n", start)   # each kind is searched forward once: linear (SP12 note 3)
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
        return b"".join(out)

    def calls_seen(self):
        return sorted((x["call_id"], self._cname(x), self._cargs(x)) for k, x in self.order if k == "call")

    def finish_bytes(self, seen=None):
        return b"".join(self.finish_pieces(seen))

    def fail_pieces(self, why):
        """The agent's reply ends failed (a reply the door withholds): the opening events if none went, then
        response.failed."""
        if self.done:
            return []
        self.done = True
        out = []
        self._start(out)
        out.append(self._ev("response.failed", response=_failed(self.rid, self.model, self.req, why, self.created)))
        return out

    def finish_pieces(self, seen=None):
        """The closing events, yielded one at a time: every item done, then response.completed with usage (or
        response.failed). seen: (parse_ok, calls) as the door's own reader read the same reply: a reply it couldn't
        read, or whose calls differ from what the agent was handed, ends failed (SP12 notes 3, 4). Never raises."""
        if self.done:
            return
        try:
            pre = []
            if not self.failed and bytes(self.buf).strip():
                pre.append(self.feed(b"\n\n"))
            if not self.failed and (seen is None or not seen[0] or sorted(seen[1]) != self.calls_seen()):
                self.failed = ("the door could not read the model's stream" if seen is None or not seen[0] else
                               "the door's own reading of the model's stream differs from the translation")
            self.done = True
            yield from pre
            st = []
            self._start(st)
            yield from st
            if self.failed:
                yield self._ev("response.failed", response=_failed(self.rid, self.model, self.req, self.failed, self.created))
                return
            if self.err:                              # an upstream error: no items after it, and no output (note 8)
                r = _response(self.rid, self.model, [], self.req, "failed", _usage(self.usage), None, self.created)
                r["error"] = self.err
                yield self._ev("response.failed", response=r)
                return
            yield from self._close_msg_iter()
            items = []
            for kind, x in self.order:
                if kind == "call":
                    # a call goes out whole here, once its id, name and arguments are final: the SDK's stream helper
                    # holds an item to the id it was added with (SP12 note 7)
                    yield self._ev("response.output_item.added", output_index=x["index"], item=self._call_item(x, "in_progress"))
                    if self._cargs(x):
                        yield self._ev("response.function_call_arguments.delta", item_id=x["id"], output_index=x["index"],
                                       delta=self._cargs(x))
                    yield self._ev("response.function_call_arguments.done", item_id=x["id"], output_index=x["index"], arguments=self._cargs(x))
                    yield self._ev("response.output_item.done", output_index=x["index"], item=self._call_item(x, "completed"))
                    items.append(self._call_item(x, "completed"))
                else:
                    if not x.get("announced"):
                        x["announced"] = True
                        yield self._ev("response.output_item.added", output_index=x["index"], item=self._msg_item(x, "in_progress"))
                        for ci, p in enumerate(x["parts"]):
                            pt = self._pt(p)
                            yield self._ev("response.content_part.added", item_id=x["id"], output_index=x["index"],
                                           content_index=ci, part=self._part(p["kind"], ""))
                            if p["kind"] == "text":
                                yield self._ev("response.output_text.delta", item_id=x["id"], output_index=x["index"],
                                               content_index=ci, delta=pt, logprobs=[])
                            else:
                                yield self._ev("response.refusal.delta", item_id=x["id"], output_index=x["index"],
                                               content_index=ci, delta=pt)
                        yield from self._close_msg_iter(x)
                    items.append(self._msg_item(x, "completed"))
            status, inc = _end(self.finish)
            if status == "failed" or self.finish is None:
                why = ("the model's stream ended without finishing" if self.finish is None else "the model's generation failed")
                r = _response(self.rid, self.model, [], self.req, "failed", _usage(self.usage), None, self.created)
                r["error"] = {"code": "server_error", "message": why}
                yield self._ev("response.failed", response=r)
            else:
                r = _response(self.rid, self.model, items, self.req, status, _usage(self.usage), inc, self.created)
                yield self._ev("response.completed" if status == "completed" else "response.incomplete", response=r)
        except Exception as e:
            self.done = True
            yield self._ev("response.failed", response=_failed(
                self.rid, None, {}, "the door could not translate the model's stream (%s)" % type(e).__name__))


def stream_of_whole(payload, req, seen=None):
    """A whole upstream reply to a request that asked to stream: the translated response as created, then completed
    (or failed / incomplete), so a streaming client still gets events (SP12 note 4). Never raises."""
    x = StreamXlate(req)
    try:
        r = json.loads(reply_whole(payload, req, seen))
        x.model = r.get("model") or x.model
        x.rid = r.get("id") or x.rid                   # one id from created to completed (SP12 note 7)
        out = []
        x._start(out)
        st = r.get("status")
        out.append(x._ev({"completed": "response.completed", "incomplete": "response.incomplete"}.get(st, "response.failed"), response=r))
        x.done = True
        return out
    except Exception:
        return x.fail_pieces("the model's reply could not be read")


def refusal(body_facts, text, model="trigpoint-door"):
    """The door's own reply (a pause, a refusal) as a Responses reply, in the stream mode asked for."""
    req = body_facts.get("responses_req") or {}
    item = {"type": "message", "id": "msg_door", "status": "completed", "role": "assistant",
            "content": [{"type": "output_text", "text": text, "annotations": []}]}
    zero = _usage({})
    if not body_facts.get("stream"):
        r = _response("resp_door_paused", model, [item], req, "completed", zero)
        return 200, [("Content-Type", "application/json")], _dumps(r)
    x = StreamXlate(req)
    x.model = model
    chunk = {"id": "door", "object": "chat.completion.chunk", "model": model,
             "choices": [{"index": 0, "delta": {"role": "assistant", "content": text}, "finish_reason": "stop"}]}
    b = x.feed(b"data: " + _dumps(chunk) + b"\n\n") + x.finish_bytes(seen=(True, []))   # the door's own words
    return 200, [("Content-Type", "text/event-stream"), ("Cache-Control", "no-cache")], b
