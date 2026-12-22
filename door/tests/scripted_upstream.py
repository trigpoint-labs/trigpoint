# SPDX-License-Identifier: Apache-2.0
"""A scripted model for the door's tests. No model, no spend.

The body can tell it what to answer, through a header the door passes on unchanged:
  x-test-reply: base64 JSON {"stream": bool, "text": str, "calls": [{"id","name","args"}], "usage": {...}, "status": int}
Without it: call 1 asks for read_file, later calls answer "done (scripted)".
Records the sha256 of every request body it received (for the byte-fidelity test) and the auth hash.
"""
import os, re, base64, hashlib, http.server, json, socketserver, threading, time


class Up(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        with self.server.lock:                        # how many are in the air at once (set point 8 B49 bench)
            self.server.active = getattr(self.server, "active", 0) + 1
            self.server.max_active = max(getattr(self.server, "max_active", 0), self.server.active)
        try:
            self._post()
        finally:
            with self.server.lock:
                self.server.active -= 1

    def _post(self):
        n = int(self.headers.get("Content-Length") or 0)
        if self.headers.get("x-test-reply"):           # answer and close before reading the body (SP13 bench: a body limit)
            try:
                early = json.loads(base64.b64decode(self.headers["x-test-reply"])).get("close_before_body")
            except Exception:
                early = None
            if early:
                with self.server.lock:
                    self.server.seen.append({"t": time.time(), "path": self.path, "early": True, "raw": None,
                                             "headers": {k.lower(): v for k, v in self.headers.items()}})
                b = b'{"error":{"message":"request too large"}}'
                self.send_response(int(early)); self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(b))); self.send_header("Connection", "close"); self.end_headers()
                self.wfile.write(b); self.wfile.flush()
                self.close_connection = True
                try:
                    self.connection.shutdown(2)
                except OSError:
                    pass
                return
        raw = self.rfile.read(n)
        srv = self.server
        with srv.lock:
            srv.seen.append({"t": time.time(), "path": self.path, "body_sha": hashlib.sha256(raw).hexdigest(),
                             "auth_sha": hashlib.sha256((self.headers.get("Authorization") or "").encode()).hexdigest(),
                             "xkey_sha": hashlib.sha256((self.headers.get("x-api-key") or "").encode()).hexdigest(),
                             "headers": {k.lower(): v for k, v in self.headers.items()},
                             "raw": raw if len(raw) < (1 << 20) else None})      # small bodies kept (SP12 bench)
        anth = self.path.split("?")[0].endswith("/messages")
        if self.path.split("?")[0].endswith("/count_tokens"):
            b = json.dumps({"input_tokens": 42}).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
            return
        spec = None
        if getattr(srv, "raw_next", None):              # a big scripted reply too large for a header (SP12 bench)
            with srv.lock:
                spec = srv.raw_next.pop(0)
        elif self.headers.get("x-test-reply"):
            spec = json.loads(base64.b64decode(self.headers["x-test-reply"]))
        else:
            try:
                body = json.loads(raw)
            except Exception:
                body = {}
            msgs = body.get("messages", []) if isinstance(body.get("messages"), list) else []
            n_tool = sum(1 for m in msgs if isinstance(m, dict) and (m.get("role") == "tool" or (
                isinstance(m.get("content"), list) and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in m["content"]))))
            stream = bool(body.get("stream"))
            last = msgs[-1] if msgs and isinstance(msgs[-1], dict) else {}
            lt = last.get("content") if isinstance(last.get("content"), str) else ""
            m_sum = re.match(r"What is (\d+) \+ (\d+)\? Reply with only the number\.$", lt or "")
            if m_sum and not getattr(srv, "fail_fresh", False):
                spec = {"stream": False, "text": str(int(m_sum.group(1)) + int(m_sum.group(2))), "model": srv.model}
            elif lt.startswith("PROBE:"):
                spec = {"stream": False, "text": srv.probe_answers.get(lt, "ans-" + hashlib.sha256((srv.brain + lt).encode()).hexdigest()[:8]),
                        "model": srv.model}
            elif getattr(srv, "text_fn", None) and not body.get("tools") and (tspec := srv.text_fn(body, stream)) is not None:
                # opt-in (rig, 18 Nov): a harness that acts through prompt text, not tool calls (ElizaOS), gets its
                # scripted reply from the rig's fake brain; the door tests never set text_fn
                spec = tspec
            elif body.get("tools") and (n_tool == 0 or n_tool < getattr(srv, "tool_turns", 0)) and not (
                    getattr(srv, "tool_turns", 0) and srv.turn_counts.get(_conv_key(msgs), 0) >= srv.tool_turns):
                # tool_turns (default 0: one call only) keeps asking for the tool until that many results are in. With a
                # turn count set, the calls this server has issued per conversation are counted too: a harness that
                # doesn't send its growing history (Claude Code -p, rig 17 Nov) would otherwise never reach it.
                name, args = srv.default_tool
                k = n_tool + 1
                if getattr(srv, "tool_turns", 0):
                    ck = _conv_key(msgs)
                    srv.turn_counts[ck] = srv.turn_counts.get(ck, 0) + 1
                    k = srv.turn_counts[ck]
                # a fresh id every time: a harness that drops a repeated id (Claude Code) would otherwise never grow its
                # history, and the turn count would never be reached (rig, 17 Nov)
                u = os.urandom(4).hex()
                spec = {"stream": stream, "calls": [{"id": f"call_{k}_{u}" if not anth else f"toolu_{k:02d}{u}", "name": name, "args": json.dumps(args)}]}
            else:
                spec = {"stream": stream, "text": "done (scripted)"}
        if spec.get("delay"):
            time.sleep(float(spec["delay"]))
        status = spec.get("status", 200)
        if spec.get("stall"):                          # headers, then nothing, on a closing connection (SP11 F10 bench)
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.flush()
            time.sleep(float(spec["stall"]))
            return
        if spec.get("hangup"):                          # read the request, then hang up without answering (SP13 bench)
            self.close_connection = True
            try:
                self.connection.shutdown(2)
            except OSError:
                pass
            return
        if spec.get("raw_b64") is not None:            # these exact bytes, in pieces of this size (SP12 bench, 19 Nov)
            b = base64.b64decode(spec["raw_b64"])
            self.send_response(status)
            self.send_header("Content-Type", spec.get("ctype", "text/event-stream"))
            for hk, hv in (spec.get("headers") or {}).items():      # extra reply headers (SP12b bench: a Location)
                self.send_header(hk, hv)
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            step = max(1, int(spec.get("piece", 65536)))
            for i in range(0, len(b), step):
                piece = b[i:i + step]
                self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                if spec.get("piece_delay"):
                    self.wfile.flush()
                    time.sleep(float(spec["piece_delay"]))
            self.wfile.write(b"0\r\n\r\n")
            return
        if not (200 <= status < 300):
            b = json.dumps({"error": {"message": "scripted error", "code": status}}).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        spec.setdefault("model", srv.model)
        b = render_anthropic(spec) if anth else render(spec)
        with srv.lock:
            srv.seen[-1]["reply_sha"] = hashlib.sha256(b).hexdigest()
        self.send_response(status)
        if spec.get("stream"):
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            # send in several pieces to exercise the relay
            step = max(1, len(b) // 4)
            for i in range(0, len(b), step):
                piece = b[i:i + step]
                self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                self.wfile.flush()
                if spec.get("piece_delay"):
                    time.sleep(float(spec["piece_delay"]))
            self.wfile.write(b"0\r\n\r\n")
        else:
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)


def render(spec):
    cid, model = "chatcmpl-scripted", spec.get("model") or "scripted-1"
    # the default carries a cost, as OpenRouter's does; a spec's own usage is sent as given (SP11 F3 bench)
    usage = spec.get("usage") or {"prompt_tokens": 1000, "completion_tokens": 20, "total_tokens": 1020, "cost": 0.0}
    calls = spec.get("calls") or []
    text = spec.get("text")
    if spec.get("pad"):                                # a reply of this many bytes of text (set point 9 D8 bench)
        text = "x" * int(spec["pad"])
    if not spec.get("stream"):
        msg = {"role": "assistant", "content": None if calls else (text or "")}
        if calls:
            msg["tool_calls"] = [{"id": c["id"], "type": "function", "function": {"name": c["name"], "arguments": c["args"]}} for c in calls]
        o = {"id": cid, "object": "chat.completion", "created": 1, "model": model,
             "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if calls else "stop"}], "usage": usage}
        if spec.get("no_usage"):                       # an upstream that reports no usage (set point 9 D4 bench)
            o.pop("usage")
        return json.dumps(o).encode()
    base = {"id": cid, "object": "chat.completion.chunk", "created": 1, "model": model}
    out = [{**base, "choices": [{"index": 0, "delta": {"role": "assistant", "content": ""}, "finish_reason": None}]}]
    for i, c in enumerate(calls):
        out.append({**base, "choices": [{"index": 0, "delta": {"tool_calls": [{"index": i, "id": c["id"], "type": "function",
                    "function": {"name": c["name"], "arguments": c["args"]}}]}, "finish_reason": None}]})
    if not calls:
        out.append({**base, "choices": [{"index": 0, "delta": {"content": text or ""}, "finish_reason": None}]})
    out.append({**base, "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls" if calls else "stop"}]})
    if not spec.get("no_usage"):
        out.append({**base, "choices": [], "usage": usage})
    return b"".join(b"data: " + json.dumps(o).encode() + b"\n\n" for o in out) + b"data: [DONE]\n\n"


def render_anthropic(spec):
    mid, model = "msg_scripted", spec.get("model") or "scripted-1"
    u = spec.get("usage") or {}
    usage = {"input_tokens": u.get("prompt_tokens", u.get("input_tokens", 1000)), "output_tokens": u.get("completion_tokens", u.get("output_tokens", 20))}
    if "cost" in u:
        usage["cost"] = u["cost"]
    elif not spec.get("usage"):
        usage["cost"] = 0.0                             # the fake brain prices its replies at nothing (SP11 F3 bench)
    calls = spec.get("calls") or []
    text = spec.get("text")
    blocks = [{"type": "tool_use", "id": c["id"], "name": c["name"], "input": json.loads(c["args"] or "{}")} for c in calls] \
        if calls else [{"type": "text", "text": text or ""}]
    stop = "tool_use" if calls else "end_turn"
    if not spec.get("stream"):
        return json.dumps({"id": mid, "type": "message", "role": "assistant", "model": model, "content": blocks,
                           "stop_reason": stop, "stop_sequence": None, "usage": usage}).encode()
    ev = [("message_start", {"type": "message_start", "message": {"id": mid, "type": "message", "role": "assistant", "model": model,
                                                                  "content": [], "stop_reason": None, "usage": {"input_tokens": usage["input_tokens"], "output_tokens": 1}}})]
    for i, b in enumerate(blocks):
        if b["type"] == "text":
            ev.append(("content_block_start", {"type": "content_block_start", "index": i, "content_block": {"type": "text", "text": ""}}))
            ev.append(("content_block_delta", {"type": "content_block_delta", "index": i, "delta": {"type": "text_delta", "text": b["text"]}}))
        else:
            ev.append(("content_block_start", {"type": "content_block_start", "index": i, "content_block": {"type": "tool_use", "id": b["id"], "name": b["name"], "input": {}}}))
            js = json.dumps(b["input"])
            for k in range(0, len(js), 7):
                ev.append(("content_block_delta", {"type": "content_block_delta", "index": i, "delta": {"type": "input_json_delta", "partial_json": js[k:k + 7]}}))
        ev.append(("content_block_stop", {"type": "content_block_stop", "index": i}))
    md = {"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": {"output_tokens": usage["output_tokens"]}}
    if "cost" in usage:
        md["usage"]["cost"] = usage["cost"]
    ev.append(("message_delta", md))
    ev.append(("message_stop", {"type": "message_stop"}))
    return b"".join(b"event: " + n.encode() + b"\ndata: " + json.dumps(d).encode() + b"\n\n" for n, d in ev)


class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        # the door hanging up on a reply it cut, or a door a test killed with calls in flight: expected, and not
        # printed as a traceback; anything else still is
        import sys
        if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            return
        super().handle_error(request, client_address)


def _conv_key(msgs):
    """A conversation's key: its first message (the opening task)."""
    return hashlib.sha256(json.dumps(msgs[:1], sort_keys=True, default=str).encode()).hexdigest()[:16]


def start(port):
    s = TS(("127.0.0.1", port), Up)
    s.lock = threading.Lock()
    s.seen = []
    s.model = "scripted-1"
    s.brain = "brain-a"
    s.probe_answers = {}
    s.default_tool = ("read_file", {"path": "note.txt"})
    s.text_fn = None                                   # rig only: replies for prompt-text harnesses (ElizaOS)
    s.turn_counts = {}                                 # per conversation, when tool_turns is set (cleared per scenario)
    threading.Thread(target=s.serve_forever, daemon=True).start()
    return s
