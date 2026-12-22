# SPDX-License-Identifier: Apache-2.0
"""The door: an HTTP endpoint the harness calls as "the model". Standard library only.

  POST /a/<agent>/<lane>/v1/chat/completions   OpenAI shape: relayed byte for byte, or refused while paused
  POST /a/<agent>/<lane>/v1/messages           Anthropic shape (matched on the path; ?beta=true kept)
  POST /a/<agent>/<lane>/v1/messages/count_tokens  passed through; answered locally while paused
  GET  /a/<agent>/<lane>/v1/models             the agent's allowed models, answered by the door
  anything else                                404 and an endpoint_refused row
No translation between shapes: each goes to its own upstream.

The pass (bearer token) names the agent and works only here. The real upstream key lives in the door's
own folder and is swapped in on the way out. Admin is a unix socket only the door's user can open.
"""
import base64, hashlib, hmac, re, http.client, http.server, json, os, select, socket, socketserver, sys, threading, time, urllib.parse

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from trigpoint_door.core import Door, LANE_RE                      # noqa: E402
from trigpoint_door.store import sha256_hex                        # noqa: E402
from trigpoint_door import wire_openai, wire_anthropic, wire_responses, wire_bedrock   # noqa: E402

HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length", "authorization", "accept-encoding", "x-api-key"}
ROUTES = {"chat/completions": "openai", "messages": "anthropic", "messages/count_tokens": "anthropic",
          "responses": "openai",                # Responses in, translated to the openai wire (SP12)
          "bedrock/converse": "openai", "bedrock/converse-stream": "openai"}   # Bedrock Converse in (SP13)
MAX_BODY = 8 * 1024 * 1024                  # no body over this is read at all (SP9 D3)
BIG_BODY = 256 * 1024                       # a body over this is parsed only while no other such body is (SP9 D3)
MAX_CONNECTIONS = 16                        # connections served at once; the rest are closed at once (SP9 D3)
READ_TIMEOUT_S = 30                         # a client that stops sending is dropped (SP9 D3)
_BIG_PARSE = threading.Lock()
_BIG_READ = threading.BoundedSemaphore(2)   # at most two large bodies read and held at once (SP9 D6)
_BIG_READ_BEDROCK = threading.BoundedSemaphore(1)   # unchecked Bedrock bodies over BIG_BODY, one at a time (SP13)
BIG_READ_WAIT_S, BIG_READ_DEADLINE_S = 90.0, 60.0
UNCHECKED_READ_S = 30.0         # an unchecked Bedrock body of any size arrives whole within this (loop 2 round 1)
BIG_READ_WAIT_BEDROCK_S = 20.0   # well under boto3's 60 s read timeout: a queued call is refused, never abandoned (SP13 note 6)
REPLY_MAX = 8 * 1024 * 1024                 # reply bytes the door keeps; past this the call is cut and counted (SP9 D8)
REPLY_DEADLINE_S = 900.0                    # a reply must end within this, in all (SP9 D8)
HEADERS_MAX = 64 * 1024                     # the request line and headers together (SP9 D8)
MAX_CONTAINERS = 300000                     # `[` and `{` bytes in a large body: past this it isn't parsed (SP9 D6)


# Per-request limits (set point 9 D1, D2): above them a request is refused before any row is written for it.
LIMITS = {"bytes": MAX_BODY, "messages": 2000, "tool_results": 500, "system_blocks": 50}


def size_problem(body, wire, nbytes):
    if nbytes > LIMITS["bytes"]:
        return f"the request is over {LIMITS['bytes'] // (1024 * 1024)} MiB"
    msgs = body.get("messages")
    if msgs is None:
        msgs = []
    if not isinstance(msgs, list):
        return "messages must be a list"
    if len(msgs) > LIMITS["messages"]:
        return f"more than {LIMITS['messages']} messages in one request"
    tool_results = system_blocks = 0
    for m in msgs:
        if not isinstance(m, dict):
            return "every message must be an object"
        role = m.get("role")
        if role in ("tool", "function"):
            tool_results += 1
        elif role in ("system", "developer"):
            system_blocks += 1
        c = m.get("content")
        if isinstance(c, list):
            tool_results += sum(1 for b in c if isinstance(b, dict) and b.get("type") == "tool_result")
    sysv = body.get("system")
    if isinstance(sysv, list):
        system_blocks += len(sysv)
    elif sysv:
        system_blocks += 1
    if tool_results > LIMITS["tool_results"]:
        return f"more than {LIMITS['tool_results']} tool results in one request"
    if system_blocks > LIMITS["system_blocks"]:
        return f"more than {LIMITS['system_blocks']} system blocks in one request"
    return None


# Request keys that make the upstream reach the web, run tools of its own, or answer with another model: refused (B48).
UPSTREAM_REACH = {"plugins", "web_search_options", "models", "route", "transforms", "mcp_servers", "container"}


# In the conversation, a part that names something for the upstream to fetch (an image, file, document or audio by
# URL) is refused: the fetch would leave no line in the proxy log. data: URLs carry their content inline (B49).
FETCH_KEYS = {"url", "image_url", "file_data", "file_url", "document_url", "audio_url", "video_url"}


def fetching_part(body):
    stack = [body.get(k) for k in ("messages", "system", "input", "prompt") if k in body]
    seen = 0
    while stack:
        node = stack.pop()
        seen += 1
        if seen > 200000:
            return "the conversation is too deeply built to check"
        if isinstance(node, dict):
            if str(node.get("type", "")).lower() == "url":
                return "a part the upstream would fetch by URL isn't forwarded"
            for k, v in node.items():
                if isinstance(k, str) and k.lower() in FETCH_KEYS and isinstance(v, str) and not v.strip().lower().startswith("data:"):
                    return "a part the upstream would fetch by URL isn't forwarded (%s)" % k[:20]
                if isinstance(v, (dict, list)):
                    stack.append(v)
        elif isinstance(node, list):
            stack.extend(x for x in node if isinstance(x, (dict, list)))
    return None


class DuplicateKey(ValueError):
    pass


def _no_dupes(pairs):
    """object_pairs_hook: a JSON object with the same key twice is refused, since a gateway may read the other value
    (SP11 F5)."""
    d = dict(pairs)
    if len(d) != len(pairs):
        raise DuplicateKey()
    return d


def body_problem(body, wire, query):
    """Why the door won't forward this body, or None. Keys are compared case-insensitively."""
    if query not in ("", "beta=true"):
        return "a query string on a model call isn't forwarded"
    bad = sorted(k for k in body if isinstance(k, str) and k.lower() in UPSTREAM_REACH)
    if bad:
        return "request keys that reach past the door aren't forwarded: " + ", ".join(bad)
    fetch = fetching_part(body)
    if fetch:
        return fetch
    # top-level keys that differ only in case: a gateway that folds case would read one of them (SP11 F5, F7)
    lower = {}
    for k in body:
        if isinstance(k, str):
            if k.lower() in lower:
                return "two request keys differ only in case (%s, %s)" % (lower[k.lower()][:30], k[:30])
            lower[k.lower()] = k
    for k in body:
        if isinstance(k, str) and k != k.lower():
            return "request keys are read in lower case only (%s)" % k[:30]             # SP11 F7, L3
    mt, mct = body.get("max_tokens"), body.get("max_completion_tokens")
    if mt is not None and mct is not None and mt != mct:
        return "max_tokens and max_completion_tokens disagree"             # SP11 F6
    # a stream on the openai wire must ask for usage, so the door can count it (SP10 E2)
    st = body.get("stream")
    if st is not None and not isinstance(st, bool):
        return "stream must be true or false"
    if wire == "openai" and st is True:
        so = body.get("stream_options")
        if not (isinstance(so, dict) and so.get("include_usage") is True):
            return "a streamed call must ask for usage (stream_options.include_usage)"
    # settings that multiply the reply's size are not forwarded: one choice, no log-probabilities (SP9 D8)
    nn = body.get("n")
    if nn is not None and (isinstance(nn, bool) or nn != 1):
        return "only one reply per call is forwarded (n must be 1)"
    for k in ("logprobs", "top_logprobs"):
        if body.get(k) not in (None, False, 0):
            return "log-probabilities aren't forwarded (%s)" % k
    tools = body.get("tools")
    if tools is not None and not isinstance(tools, list):
        return "tools must be a list"
    for t in tools or []:
        if not isinstance(t, dict):
            return "a tool that isn't an object"
        typ = t.get("type")
        if wire == "openai" and typ != "function":
            return "only plain function tools are forwarded (got %r)" % str(typ)[:40]
        if wire == "anthropic" and typ not in (None, "custom"):
            return "only the caller's own tools are forwarded, not upstream server tools (got %r)" % str(typ)[:40]
    return None


class _HeadCapped:
    """The handler's rfile, with the request line and headers capped at HEADERS_MAX bytes in all (SP9 D8). Body reads
    pass straight through."""
    def __init__(self, f):
        self._f, self._n = f, 0

    def reset(self):
        self._n = 0

    def readline(self, limit=-1):
        line = self._f.readline(limit)
        self._n += len(line)
        if self._n > HEADERS_MAX:
            raise http.client.LineTooLong("request headers over %d bytes" % HEADERS_MAX)
        return line

    def __getattr__(self, k):
        return getattr(self._f, k)


class Handler(http.server.BaseHTTPRequestHandler):
    timeout = READ_TIMEOUT_S

    def setup(self):
        super().setup()
        self.rfile = _HeadCapped(self.rfile)

    def handle_one_request(self):
        self.rfile.reset()
        try:
            return super().handle_one_request()
        except http.client.LineTooLong:
            # the request line itself ran past the cap (headers past it are answered 431 by parse_request)
            try:
                self.door.refusal_row("-", "request_invalid", why="headers too long")
            except Exception:
                pass
            self.close_connection = True
    protocol_version = "HTTP/1.1"
    server_version = "trigpoint-door/0.5"
    sys_version = ""

    def log_message(self, *a):
        pass

    @property
    def door(self):
        return self.server.door

    def _send(self, code, body, ctype="application/json", extra=()):
        # a call refused after the daemon was asked: its hold is released before the answer goes, so the agent's
        # next call never meets it (reserve() takes the hold off this thread when a call is sent, so this finds none
        # for a forwarded call)
        try:
            self.server.door.release_pending_hold()
        except Exception:
            pass
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _err(self, code, msg):
        if getattr(self, "bedrock_model", None) is not None or getattr(self, "bedrock_shape", False):
            # the Bedrock route answers in Bedrock's shape (SP13 note 6), and says it closes (note 11)
            self.close_connection = True
            return self._send_bedrock(*wire_bedrock.auth_error(503 if code in (502, 503) else code, msg))
        self._send(code, json.dumps({"error": {"message": msg, "type": "trigpoint_door"}}).encode())

    def _route(self):
        """(agent, lane, rest) or None."""
        p = urllib.parse.urlsplit(self.path).path
        parts = p.split("/")
        self.bedrock_model = None
        # any /a/<agent>/<lane>/model/... path is an AWS SDK's: its refusals answer in Bedrock's shape (note 11)
        self.bedrock_shape = len(parts) >= 6 and parts[1] == "a" and parts[4] == "model"
        # ['', 'a', agent, lane, 'v1', ...rest]; or Bedrock's ['', 'a', agent, lane, 'model', modelId, 'converse'] (SP13)
        if len(parts) == 7 and parts[1] == "a" and parts[4] == "model" and parts[6] in ("converse", "converse-stream"):
            agent, lane = parts[2], parts[3]
            if not agent or len(agent) > 64 or not LANE_RE.match(lane):
                return None
            self.bedrock_model = urllib.parse.unquote(parts[5])
            return agent, lane, "bedrock/" + parts[6]
        if len(parts) < 6 or parts[1] != "a" or parts[4] != "v1" or parts[5] == "bedrock":
            return None                           # the Bedrock route is only its own 7-part path (SP13 note 3)
        agent, lane = parts[2], parts[3]
        if not agent or len(agent) > 64 or not LANE_RE.match(lane):
            return None
        return agent, lane, "/".join(parts[5:])

    def _client_gone(self):
        """True if the agent's side of the connection has closed (or reset). Never blocks."""
        # polled first: a socket with a timeout waits for data inside recv() whatever the flags (bench, note 6)
        try:
            p = select.poll()
            p.register(self.connection, select.POLLIN | select.POLLERR | select.POLLHUP)
            if not p.poll(0):
                return False
            return self.connection.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
        except (BlockingIOError, InterruptedError, TimeoutError):
            return False
        except OSError:
            return True

    def _sigv4_secret(self, agent):
        """This agent's door-issued Bedrock signing secret (a door-only file), or None (SP13)."""
        f = self.door.cfg.get("agents", {}).get(agent, {}).get("sigv4_secret_file")
        if not f:
            return None
        try:
            with open(f, encoding="ascii") as fh:
                v = fh.read().strip()
            return v if len(v) >= 32 else None
        except (OSError, ValueError):             # unreadable, or not ASCII (a byte-order mark): no key (note 11)
            return None

    def _send_bedrock(self, code, hdrs, body):
        try:
            self.server.door.release_pending_hold()
        except Exception:
            pass
        self.send_response(code)
        for k, v in hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")     # the SDK won't reuse a connection the door is closing
        self.end_headers()
        try:
            self.wfile.write(body)
        except OSError:
            pass

    def _auth(self, agent):
        a = self.headers.get("Authorization", "") or ""
        tok = a[7:] if a.lower().startswith("bearer ") else (self.headers.get("x-api-key") or "")
        want = self.door.cfg.get("agents", {}).get(agent, {}).get("pass_sha256")
        return bool(want) and hmac.compare_digest(hashlib.sha256(tok.encode()).hexdigest(), str(want))

    def do_GET(self):
        r = self._route()
        if not r or not self._auth(r[0]) or r[2].rstrip("/") != "models":
            self.door.refusal_row(r[0] if r else "-", "endpoint_refused", method="GET", path_hash=sha256_hex(self.path)[:16])
            return self._err(404, "not found")
        ac = self.door.cfg["agents"][r[0]]
        models = ac.get("models") or (ac.get("brain") or {}).get("allow") or []
        self._send(200, json.dumps({"object": "list", "data": [{"id": m, "object": "model", "owned_by": "door"} for m in models]}).encode())

    def do_HEAD(self):
        self.door.refusal_row("-", "endpoint_refused", method="HEAD", path_hash=sha256_hex(self.path)[:16])
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_PUT(self):
        self.do_HEAD()

    do_DELETE = do_PATCH = do_OPTIONS = do_PUT

    def do_POST(self):
        door = self.door
        r = self._route()
        try:
            n = int(self.headers.get("Content-Length") or "-1")
        except ValueError:
            n = -1
        if not r:
            door.refusal_row("-", "endpoint_refused", method="POST", path_hash=sha256_hex(self.path)[:16])
            self.close_connection = True          # a refused body is never read (SP9 D8)
            return self._err(404, "not found")
        agent, lane, rest = r
        bedrock = rest.startswith("bedrock/")
        if bedrock:
            # signed with the agent's door-issued key pair; checked in full once the body is read (SP13)
            why = wire_bedrock.precheck(self.headers, agent) or (None if self._sigv4_secret(agent) else
                                                                 "this agent has no Bedrock key pair at this door")
            if why:
                door.refusal_row(agent, "auth_refused", lane=lane, why=why[:120])
                self.close_connection = True
                return self._send_bedrock(*wire_bedrock.auth_error(403, why))
        elif not self._auth(agent):
            door.refusal_row(agent, "auth_refused", lane=lane)
            self.close_connection = True          # a refused body is never read (SP9 D8)
            return self._err(401, "this pass does not open this door")
        if rest not in ROUTES:
            door.refusal_row(agent, "endpoint_refused", method="POST", path_hash=sha256_hex(rest)[:16])
            self.close_connection = True          # a refused body is never read (SP9 D8)
            return self._err(404, "not found")
        wire = ROUTES[rest]
        W = wire_anthropic if wire == "anthropic" else wire_openai
        if n < 0 or n > MAX_BODY:
            door.refusal_row(agent, "request_invalid", why="length")
            self.close_connection = True
            return self._err(413 if n > MAX_BODY else 411, "bad length")
        # At most two large bodies are read and held at once, each within a deadline; one of them is held parsed at a
        # time, from its parse until it is dropped before forwarding (SP9 D3, D5, D6).
        held_big = []
        def drop_big():
            while held_big:
                held_big.pop()()
        if n > BIG_BODY:
            # a Bedrock body is read before its signature can be checked: it waits for its own slot, so a forged slow
            # upload can't hold the door-wide ones (SP13 round 1)
            slot = _BIG_READ_BEDROCK if bedrock else _BIG_READ
            if not slot.acquire(timeout=BIG_READ_WAIT_BEDROCK_S if bedrock else BIG_READ_WAIT_S):
                door.refusal_row(agent, "call_refused", lane=lane, why="too many large requests at once")
                self.close_connection = True
                return self._err(503, "the door is busy with large requests; try again")
            held_big.append(slot.release)
        try:
            raw = self._read_body(n, BIG_READ_DEADLINE_S if n > BIG_BODY else (UNCHECKED_READ_S if bedrock else None))
            if raw is None or len(raw) != n:
                door.refusal_row(agent, "request_invalid", why="short body")
                self.close_connection = True
                return
            if bedrock and not wire_bedrock.verify("POST", self.path, self.headers, raw, self._sigv4_secret(agent)):
                door.refusal_row(agent, "auth_refused", lane=lane, why="the signature doesn't match")
                self.close_connection = True
                return self._send_bedrock(*wire_bedrock.auth_error(403, "the request's signature doesn't match this agent's key pair"))
            if n > BIG_BODY:
                if raw.count(b"[") + raw.count(b"{") > MAX_CONTAINERS:
                    why = "the request is built of too many nested parts to check"
                    door.refusal_row(agent, "call_refused", lane=lane, why=why, body=sha256_hex(raw)[:16])
                    code, hdrs, b = door.call_refusal({"wire": "responses" if rest == "responses" else "bedrock" if bedrock else wire,
                                                       "stream": rest == "bedrock/converse-stream"}, why)
                    return self._send(code, b, hdrs[0][1], hdrs[1:])
                _BIG_PARSE.acquire()
                held_big.append(_BIG_PARSE.release)
            box = [raw]                           # handed over, not kept here: one copy of the body per call (SP12 note 2)
            raw = None
            return self._post_body(door, agent, lane, rest, wire, W, box, drop_big)
        finally:
            drop_big()

    def _read_body(self, n, deadline_s):
        """The body, or None if it didn't all arrive (within deadline_s seconds in all, when given)."""
        if deadline_s is None:
            return self.rfile.read(n)
        end = time.time() + deadline_s
        buf = bytearray(n)                        # one buffer of the declared size: no object per piece (SP9 D7)
        view = memoryview(buf)
        got = 0
        sock = self.connection
        try:
            while got < n:
                left = end - time.time()
                if left <= 0:
                    return None
                sock.settimeout(min(READ_TIMEOUT_S, left))
                k = self.rfile.readinto1(view[got:min(n, got + 65536)])
                if not k:
                    return None
                got += k
        except (OSError, ValueError):
            return None
        finally:
            view.release()
            try:
                sock.settimeout(READ_TIMEOUT_S)
            except OSError:
                pass
        return bytes(buf)

    def _post_body(self, door, agent, lane, rest, wire, W, box, drop_big):
        raw = box.pop()
        front = "responses" if rest == "responses" else "bedrock" if rest.startswith("bedrock/") else wire   # (SP12, SP13)
        try:
            body = json.loads(raw, object_pairs_hook=_no_dupes, parse_constant=_no_nonfinite, parse_float=_finite_float)
            if not isinstance(body, dict):
                raise ValueError
        except DuplicateKey:
            why = "the request has the same key twice in one object"
            door.refusal_row(agent, "call_refused", lane=lane, why=why, body=sha256_hex(raw)[:16])
            code, hdrs, b = door.call_refusal({"wire": front, "stream": rest == "bedrock/converse-stream"}, why)
            return self._send(code, b, hdrs[0][1], hdrs[1:])
        except Exception:
            door.refusal_row(agent, "request_invalid", why="not a json object", body=sha256_hex(raw)[:16])
            if front == "bedrock":
                return self._send_bedrock(*wire_bedrock.auth_error(400, "the request body is not a JSON object"))
            return self._err(400, "request body is not a JSON object")
        xreq = None
        if front == "bedrock":
            # Converse in: refused here if it needs anything past the door; otherwise translated to the openai wire, and
            # every check below runs on the translation (SP13)
            st = rest == "bedrock/converse-stream"
            bp = wire_bedrock.problem(body, self.bedrock_model)
            if bp:
                door.refusal_row(agent, "call_refused", lane=lane, why=bp[:160], body=sha256_hex(raw)[:16])
                code, hdrs, b = door.call_refusal({"wire": "bedrock", "stream": st, "bedrock_req": {"stream": st}}, bp)
                return self._send(code, b, hdrs[0][1], hdrs[1:])
            xreq = wire_bedrock.echo(self.bedrock_model, st, wire_bedrock.new_human(body))
            body = wire_bedrock.to_chat(body, self.bedrock_model, st)
            raw = wire_bedrock._dumps(body)
            rest = "chat/completions"
        elif front == "responses":
            # Responses in: refused here if it needs server state or a tool past the door; otherwise translated to the
            # openai wire, and every check below runs on the translation (SP12)
            st = body.get("stream") is True
            rp = wire_responses.problem(body)
            if rp:
                door.refusal_row(agent, "call_refused", lane=lane, why=rp[:160], body=sha256_hex(raw)[:16])
                code, hdrs, b = door.call_refusal({"wire": "responses", "stream": st, "responses_req": {}}, rp)
                return self._send(code, b, hdrs[0][1], hdrs[1:])
            xreq = wire_responses.echo(body)      # small and fixed: nothing large is held for the call (SP12 note 2)
            body = wire_responses.to_chat(body)
            raw = wire_responses._dumps(body)     # unescaped unless a lone surrogate needs it (SP12 notes 2, 3)
            rest = "chat/completions"
        sp = size_problem(body, wire, len(raw))
        if not sp:
            sp = fetching_part(body)              # the bounded walk, while the lock is still held
        if sp:                                    # refused before anything is hashed or written per message (SP9 D1, D2)
            door.refusal_row(agent, "call_refused", lane=lane, why=sp[:160], body=sha256_hex(raw)[:16])
            code, hdrs, b = door.call_refusal({"wire": front, "stream": bool(body.get("stream")), "responses_req": xreq or {}}, sp)
            return self._send(code, b, hdrs[0][1], hdrs[1:])
        try:
            facts = W.read_request(body)
        except Exception:
            door.refusal_row(agent, "request_invalid", why="not a json object", body=sha256_hex(raw)[:16])
            return self._err(400, "request body is not a JSON object" if front != "bedrock" else "the request could not be read")
        facts["body_hash"] = sha256_hex(raw)[:16]
        if xreq is not None and xreq.get("_bedrock"):
            facts["wire"], facts["bedrock_req"] = "bedrock", xreq
            facts["new_human"] = xreq["human"]          # the anthropic rule, from the Converse body (note 8)
        elif xreq is not None:
            facts["wire"], facts["responses_req"] = "responses", xreq
        query = urllib.parse.urlsplit(self.path).query
        bp = body_problem(body, wire, query)
        if bp:                                    # nothing that reaches the web or another model upstream (B48)
            door.refusal_row(agent, "call_refused", lane=lane, why=bp[:160], body=facts["body_hash"])
            code, hdrs, b = door.call_refusal(facts, bp)
            return self._send(code, b, hdrs[0][1], hdrs[1:])

        if rest == "messages/count_tokens":
            pid, p = door.paused_for(agent, lane)
            line = None
            if pid is None and door.link is not None:
                # the daemon is asked here too: paused or out of reach there, nothing goes upstream (round 3 L10)
                line = door.link.peek()          # a free request asks, and never pauses (round 6 L10)
            if pid is not None or line:
                door.refusal_row(agent, "refused", lane=lane, **({"pause_id": pid} if pid else {"line": line[:200]}),
                                 what="count_tokens")
                code, hdrs, b = wire_anthropic.count_tokens_local(raw)
                return self._send(code, b, hdrs[0][1])
            up = door.upstream(wire)              # resolved before any row; the rows are capped (SP9 D8)
            if up is None:
                door.refusal_row(agent, "upstream_missing", lane=lane, wire=wire)
                return self._err(502, "this door has no upstream for that wire shape")
            door.capped_row(agent, "count_tokens", bucket="count", lane=lane, body=facts["body_hash"])
            body = facts = None
            drop_big()
            return self._forward(agent, lane, None, None, raw, wire, rest, query, None, None, None, feed=False, up=up)

        t = time.time()
        test_events = None
        who_override = None
        if door.test_mode:
            if self.headers.get("x-stack-test-time"):
                t = float(self.headers["x-stack-test-time"])
            if self.headers.get("x-stack-test-agent"):
                who_override = self.headers["x-stack-test-agent"][:64]
            if self.headers.get("x-stack-test-events"):
                test_events = json.loads(base64.b64decode(self.headers["x-stack-test-events"]))
        # Which process is calling: asked of the root peer helper on every request, so a socket shared after the
        # first request on a kept-alive connection is still seen (SP11 F13).
        lport = self.client_address[1] if len(self.client_address) > 1 else None
        self._pinfo = door.peer_info(lport)
        if door.seat_by == "pid" and not self._pinfo:
            time.sleep(0.3)                          # one retry: a helper restart shouldn't cost a call
            self._pinfo = door.peer_info(lport)
        if door.seat_by == "pid" and not self._pinfo:
            # Fail closed: the old fingerprint can be forged by any program running as the agent, so it is never
            # used as a fallback here. The call is refused; nothing else is paused.
            why = "the door could not tell which process is calling (peer helper gave no answer)"
            door.note_peer_refusal(agent, lane, why)
            code, hdrs, b = door.call_refusal(facts, why)
            return self._send(code, b, hdrs[0][1], hdrs[1:])

        # The latch comes first: a paused agent's request is never forwarded. The cheap gates (model list, pins,
        # per-call cap, day) run before the request makes a conversation entry (SP9 D5).
        pid, p = door.paused_for(agent, lane)
        if pid is None:
            why = door.gate_cheap(agent, lane, facts, t)
            pid, p = door.paused_for(agent, lane)
            if pid is None and why:
                door.refusal_row(agent, "call_refused", lane=lane, why=why[:160])
                code, hdrs, b = door.call_refusal(facts, why)
                return self._send(code, b, hdrs[0][1], hdrs[1:])
        held, conn = False, None
        hd = self.headers
        if xreq is not None and xreq.get("_bedrock"):
            # boto3 writes a client's own settings into its User-Agent; every seat check on this route is decided
            # without them (notes 11, 12: the in-flight refusal's check used the raw header and paused honest agents)
            hd = http.client.HTTPMessage()
            for k, v in self.headers.items():
                hd[k] = wire_bedrock.seat_ua(v) if k.lower() == "user-agent" else v
        try:
            if pid is None:
                # Everything that can stop a call without a pause is checked before the request makes a conversation
                # or writes a row: the upstream, then a place among the calls in flight (SP9 D5, SP11 F1).
                up = door.upstream(wire)
                if up is None:
                    door.refusal_row(agent, "upstream_missing", lane=lane, wire=wire)
                    return self._err(502, "this door has no upstream for that wire shape")
                if not door.inflight_acquire(agent):  # cost is counted when a reply ends: cap what's in the air (B49)
                    # the seat is still checked: a second caller is caught even while four calls are in the air (L5)
                    door.identify(agent, lane, hd, facts, self.client_address[0], t, self._pinfo, seat_only=True)
                    why = "too many calls at once for this agent"
                    door.refusal_row(agent, "call_refused", lane=lane, why=why)
                    code, hdrs, b = door.call_refusal(facts, why)
                    return self._send(code, b, hdrs[0][1], hdrs[1:])
                held = True
            # a paused agent's request still has its seat checked (a second seat is recorded), but makes no conversation
            conv, tree, who = door.identify(agent, lane, hd, facts, self.client_address[0], t, self._pinfo,
                                            seat_only=pid is not None)
            who = who_override or who
            if pid is None:
                pid, p = door.paused_for(agent, lane)
            if pid is None:
                door.gate_run(agent, lane, conv, tree, t)    # the run envelope: it trips the latch, never refuses alone
                pid, p = door.paused_for(agent, lane)
            if pid is None:
                conn = self._open(up)                 # connected before any request row (SP11 F2)
                if conn is None:
                    door.capped_row(agent, "upstream_unreachable", bucket="upstream", wire=wire)
                    return self._err(502, "the door could not reach the model upstream")
                if xreq is not None and xreq.get("_bedrock") and self._client_gone():
                    # an SDK that gave up waiting (a queue, a slow parse) has hung up: its call is never fed to the sensor,
                    # sent or paid for; its retry is the one that goes (SP13 notes 6, 8)
                    door.capped_row(agent, "client_gone", bucket="upstream", lane=lane, wire=wire)
                    self.close_connection = True
                    return
                door.on_request(agent, lane, conv, tree, facts, t, who, test_events)
                pid, p = door.paused_for(agent, lane)
            if pid is not None:
                door.refusal_row(agent, "refused", lane=lane, conv=conv, pause_id=pid)
                code, hdrs, b = door.refusal_for(facts, pid, p)
                return self._send(code, b, hdrs[0][1], hdrs[1:])
            asked = facts["model"]
            # Only the raw bytes go on: the parsed body and the tool-result texts are dropped before forwarding, so a
            # call in flight holds its bytes and no more (SP9 D5).
            body = facts = test_events = None
            drop_big()
            fid = door.reserve(agent, lane, conv, tree, t)
            c, conn = conn, None
            self._forward(agent, lane, conv, tree, raw, wire, rest, query, t, who, asked, up=up, fid=fid, conn=c, xreq=xreq)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass
            if held:
                door.inflight_release(agent)
            door.release_pending_hold()

    def _open(self, up):
        """A connection to the upstream, connected; None if it can't be reached."""
        u = urllib.parse.urlsplit(up["base"])
        try:
            Conn = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
            conn = Conn(u.hostname, u.port, timeout=up.get("timeout", 600))
            conn.connect()
            return conn
        except Exception:
            return None

    def _forward(self, agent, lane, conv, tree, raw, wire, rest, query, t, who, asked, feed=True, up=None, fid=None,
                 conn=None, xreq=None):
        door = self.door
        cc0 = self.close_connection                   # as the request itself left it (keep-alive or not)
        up = up or door.upstream(wire)
        if up is None:
            door.refusal_row(agent, "upstream_missing", lane=lane, wire=wire)
            return self._err(502, "this door has no upstream for that wire shape")
        u = urllib.parse.urlsplit(up["base"])
        if conn is None:
            conn = self._open(up)                     # nothing sent yet: a failure here is not a call (SP9 D5)
            if conn is None:
                if fid:
                    door.release_unsent(agent, fid, "connect")
                door.capped_row(agent, "upstream_unreachable", bucket="upstream", wire=wire)
                return self._err(502, "the door could not reach the model upstream")
        sock = conn.sock                              # kept: with Connection: close, http.client drops conn.sock (SP11 F10)
        bs = _BedStream(self, agent, up.get("timeout", 600)) if (xreq is not None and xreq.get("_bedrock") and xreq.get("stream")) else None
        try:
            hdrs = {k: v for k, v in self.headers.items() if k.lower() not in HOP and not k.lower().startswith("x-stack-test")}
            if xreq is not None and xreq.get("_bedrock"):   # no client header goes upstream on this route (SP13 note 3)
                keep = {"x-test-reply"} if door.cfg.get("test_mode") else set()
                hdrs = {k: v for k, v in hdrs.items() if k.lower() in keep}
                hdrs["Content-Type"] = "application/json"
            if up.get("auth", "bearer" if wire == "openai" else "x-api-key") == "x-api-key":
                hdrs["x-api-key"] = up["key"]
            else:
                hdrs["Authorization"] = "Bearer " + up["key"]
            hdrs["Content-Length"] = str(len(raw))
            if bs is not None:
                bs.open()                             # the agent hears first, before the upload; the clock keeps it hearing
                if bs.gone or self._client_gone():    # the agent hung up at the last moment (a reset or a close):
                    if fid:                           # never sent, not counted (notes 9, 10)
                        door.release_unsent(agent, fid, "client_gone")
                    bs.finish([])
                    conn.close()
                    self.close_connection = True
                    return
            conn.request("POST", u.path.rstrip("/") + "/" + rest + ("?" + query if query else ""), body=raw, headers=hdrs)
            resp = conn.getresponse()
            if 300 <= resp.status < 400:
                # never passed on: an SDK follows Location with the agent's whole request, out of the door (SP12 note 7)
                st = resp.status
                try:
                    resp.close()
                except Exception:
                    pass
                conn.close()
                if fid:
                    door.keep_held(agent, fid, "redirect %d" % st)   # it reached the upstream: still counted
                door.capped_row(agent, "upstream_redirect", bucket="upstream", status=st, wire=wire)
                if bs is not None:
                    return bs.fail("the model upstream answered with a redirect")
                if xreq is not None and xreq.get("_bedrock"):     # it may have been paid for: an error boto3 won't retry (SP13)
                    return self._send_bedrock(*wire_bedrock.failed_whole("the model upstream answered with a redirect"))
                return self._err(502, "the model upstream answered with a redirect; the door doesn't follow or pass it on")
        except Exception as e:
            if fid:
                door.keep_held(agent, fid, type(e).__name__)   # it may have reached the upstream: still counted
            door.capped_row(agent, "upstream_unreachable", bucket="upstream", err=type(e).__name__, wire=wire)
            conn.close()
            if bs is not None:
                return bs.fail("the model upstream broke off before answering")
            if xreq is not None and xreq.get("_bedrock"):         # it may have reached the upstream: not retried (SP13)
                return self._send_bedrock(*wire_bedrock.failed_whole("the model upstream broke off before answering"))
            return self._err(502, "the door could not reach the model upstream")

        # relay as it arrives, copying to one side
        chunked = resp.getheader("Content-Length") is None
        is_sse = "text/event-stream" in (resp.getheader("Content-Type") or "").lower()   # media types ignore case
        ok2xx = 200 <= resp.status < 300
        # Responses in (SP12): the agent gets the translation, always chunked; the door reads and counts the upstream's
        # own bytes exactly as on the openai wire
        sx = xreq is not None and bool(xreq.get("stream"))     # the agent asked for a stream (SP12 note 4)
        bed = xreq is not None and bool(xreq.get("_bedrock"))   # Converse in (SP13)
        XM = wire_bedrock if bed else wire_responses
        xl = XM.StreamXlate(xreq) if (sx and is_sse and ok2xx) else None
        # a Bedrock reply that isn't a translated stream is answered whole at the end, status and all: a whole reply the
        # door won't deliver is an error the SDK raises, not a 200 (SP13)
        defer = bed and bs is None
        out_chunked = (chunked or xreq is not None) and not defer and bs is None
        def send_deferred(code, hdrs, body):
            if gone:
                return
            try:
                self._send_bedrock(code, hdrs, body)
            except Exception as e:
                gone.append(type(e).__name__)
                door.log.append(agent, "relay_broken", err=type(e).__name__, side="client")
        gone = []                                  # the client hung up: keep reading the upstream, stop writing (B49)
        cut = []                                   # the wrong brain named early: keep reading and accounting, write nothing more
        try:                                       # guarded like every other write: a reset here is still accounted (D6)
            if not defer and bs is None:
              # on the Responses route every 2xx is answered 200: the door always writes a body (a 204 with one would
              # desynchronise the agent's kept-alive connection, SP12 note 8)
              self.send_response(200 if (xreq is not None and ok2xx) else resp.status)
              for k, v in resp.getheaders():
                  if k.lower() not in HOP and not (xreq is not None and k.lower() in ("content-type", "content-length",
                                                                                      "content-encoding")):
                      self.send_header(k, v)
              if xreq is not None:                  # the shape the agent is sent: what it asked for on a 2xx, else the upstream's
                  self.send_header("Content-Type", (wire_bedrock.EVENTSTREAM if bed else "text/event-stream")
                                   if (sx if ok2xx else is_sse) else "application/json")
              if out_chunked:
                  self.send_header("Transfer-Encoding", "chunked")
              else:
                  self.send_header("Content-Length", resp.getheader("Content-Length"))
              self.end_headers()
        except Exception as e:
            gone.append(type(e).__name__)
            door.log.append(agent, "relay_broken", err=type(e).__name__, side="client")
        # The last piece is held back until the door has read the whole reply, so the body can't receive a complete
        # reply (and send its next call) before a pause that reply causes is in place. Everything else streams as it arrives.
        buf, held = [], None
        # On a stream the model is named in the first event: it is checked before anything is relayed, and a reply from
        # a brain that isn't sealed is not relayed at all (SP11 R1). (A whole reply's last piece is still held, B48.)
        # only on a 2xx: an error body isn't an answer from any brain (SP12b round 1)
        early = [] if (feed and asked is not None and is_sse and ok2xx and door.brain_checks(agent)) else None
        # The stream is held until a model is named (up to 64 KiB), and watched after that until one is: the first model
        # named is checked before anything past it is relayed (SP12 note 4). Searched over new bytes only.
        watch = _ModelWatch(wire) if early is not None else None
        early_n = 0
        def write(piece):
            if gone or cut:
                return
            if not piece:
                return
            if bs is not None:
                bs.send(piece)
                if bs.gone and not gone:
                    gone.append(bs.gone)
                    door.log.append(agent, "relay_broken", err=bs.gone, side="client")
                return
            try:
                if out_chunked:
                    self.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
                else:
                    self.wfile.write(piece)
                self.wfile.flush()
            except Exception as e:
                gone.append(type(e).__name__)
                door.log.append(agent, "relay_broken", err=type(e).__name__, side="client")
        broken = False
        over = None                                # why the reply was cut: too big or too slow (SP9 D8)
        kept, t_end = 0, time.time() + REPLY_DEADLINE_S
        try:
            while True:
                left = t_end - time.time()
                if left <= 0:
                    over = "reply took longer than %d s" % REPLY_DEADLINE_S
                    break
                try:
                    sock.settimeout(min(left, float(up.get("timeout", 600))))
                except Exception:
                    pass
                piece = resp.read1(65536) if chunked else resp.read(65536)
                if not piece:
                    break
                if kept + len(piece) > REPLY_MAX:
                    over = "reply over %d MiB" % (REPLY_MAX // (1024 * 1024))
                    break
                kept += len(piece)
                buf.append(piece)
                if watch is not None:
                    name = watch.feed(piece)
                    if early is not None:
                        early.append(piece)
                        early_n += len(piece)
                        if name is None and (early_n < 65536 or watch.pending()):
                            if bed and xl is not None:         # nothing of the model's, just bytes on the wire (SP13 note 3)
                                ka = xl.due_keepalive()
                                if ka:
                                    write(ka)
                            continue                  # no model named yet, or an event still open: nothing relayed
                        piece, early = b"".join(early), None   # the held-back start goes out as one piece
                    if name is _ModelWatch.UNREADABLE:
                        watch = None
                        cut.append("unreadable")      # a model the door can't read: withheld, recorded, not a mismatch
                        door.log.append(agent, "brain_unreadable", stage="early")
                        self.close_connection = True
                        if bs is not None:
                            bs.fail("the door withheld this reply")   # ends now; the rest is read for accounting
                    elif name is not None:
                        watch = None
                        if not door.brain_answer_ok(agent, asked, name):
                            cut.append("brain")       # stop relaying: the rest is read and accounted, never sent
                            door.brain_refused(agent, asked, name)     # recorded and tripped now, not only at the end
                            self.close_connection = True
                            if bs is not None:
                                bs.fail("the door withheld this reply")
                if cut:
                    continue
                if xreq is not None:
                    piece = xl.feed(piece) if xl is not None else b""   # a whole reply is translated when it ends
                    if bs is not None and xl is not None and xl.failed:
                        bs.finish(xl.fail_pieces(xl.failed))         # ends now; the rest is read for accounting
                    if not piece:
                        continue
                    if bed and getattr(xl, "only_keepalive", False):
                        write(piece)                  # a keep-alive goes at once, not behind the held piece (SP13 note 3)
                        continue
                if held is not None:
                    write(held)
                held = piece
        except Exception as e:
            if time.time() >= t_end - 0.5:            # the deadline's own timeout: a cut, not a break (SP11 F10)
                over = "reply took longer than %d s" % REPLY_DEADLINE_S
            else:
                broken = True
                self.close_connection = True          # the client's reply can't be finished: end it now
                door.log.append(agent, "relay_broken", err=type(e).__name__, side="upstream")
        finally:
            try:
                resp.close()                          # with Connection: close the reply owns the socket (SP11 L6)
            except Exception:
                pass
            conn.close()
        if early and over is None and not broken:
            # a short stream that never named a model: held whole until now, then relayed or withheld as any reply's last
            # piece is (SP12 note 3; before, nothing at all reached the agent)
            piece, early = b"".join(early), None
            if xreq is not None:
                piece = xl.feed(piece) if xl is not None else b""
            if piece:
                if held is not None:
                    write(held)
                held = piece
        if over is not None and feed:
            # Nothing past the cap is kept or delivered; the call stays counted and the agent's call envelope trips.
            buf = None
            self.close_connection = True
            if fid:
                door.keep_held(agent, fid, over, cut_usd=door.cut_usd(agent))
            door.reply_cut(agent, lane, conv, tree, over, t)
            if defer:
                send_deferred(*wire_bedrock.failed_whole("the door cut this reply: " + over))
            elif bs is not None:
                bs.fail("the door cut this reply: " + over)
            return
        withhold = False
        if gone:
            self.close_connection = True
        # Every reply is accounted, whole or not: a hang-up or a cut upstream still writes the response row and
        # counts whatever usage arrived (B49).
        if feed:
            payload = b"".join(buf)
            is_stream = is_sse
            flags = {}
            try:
                door.on_reply(agent, lane, conv, tree, payload, is_stream, t, who, resp.status, wire=wire, asked=asked,
                              flags=flags, fid=fid)
            except Exception as e:
                door.log.append(agent, "sensor_error", err=type(e).__name__)
                if fid:
                    door.keep_held(agent, fid, "sensor_error")      # no settling row was written: it stays counted
                flags["sensor_error"] = True
            # an answer from an unsealed brain is never delivered whole (B48); nor one the door couldn't finish checking
            # (SP12 note 4: the brain check, the response row and the sensor's feed may not have run)
            # nor one the door couldn't read (a 2xx its own reader failed on: what it can't read it can't check, SP12 note 5)
            unread = 200 <= resp.status < 300 and "seen" in flags and not flags["seen"][0]
            withhold = bool(flags.get("brain_mismatch") or flags.get("sensor_error") or unread or cut)
            if withhold:
                self.close_connection = True
        else:
            withhold = bool(cut)
        if gone or broken:
            if broken and defer:
                send_deferred(*wire_bedrock.failed_whole("the model upstream broke off its reply"))
            if bs is not None:
                bs.fail("the model upstream broke off its reply")     # an exception, not a dropped connection (L2)
            return
        if bs is not None:
            # a ConverseStream ends here (SP13 note 4): an exception for anything withheld or an upstream error, else the
            # translation's closing frames (or a whole reply as a stream)
            seen = flags.get("seen") if feed else None
            whole = payload if feed else (b"".join(buf) if buf is not None else b"")
            if withhold:
                bs.fail("the door withheld this reply")
            elif not ok2xx:
                bs.finish([wire_bedrock.stream_error(resp.status, whole)])
            elif xl is not None:
                if held is not None:
                    bs.send(held)
                bs.finish(list(xl.finish_pieces(seen)))
            else:
                bs.finish(wire_bedrock.stream_of_whole(whole, xreq, seen))
            return
        tail = []
        if defer:
            # Bedrock, answered whole (SP13): an error the SDK raises (424) for anything withheld; the upstream's own
            # error in Bedrock's shape; else the translation (a whole reply, or a whole reply as a stream)
            seen = flags.get("seen") if feed else None
            whole = payload if feed else (b"".join(buf) if buf is not None else b"")
            if withhold:
                send_deferred(*wire_bedrock.failed_whole("the door withheld this reply"))
            elif not ok2xx:
                send_deferred(*wire_bedrock.error_reply(resp.status, whole))
            elif sx:
                body = b"".join(wire_bedrock.stream_of_whole(whole, xreq, seen))
                send_deferred(200, [("Content-Type", wire_bedrock.EVENTSTREAM)], body)
            else:
                send_deferred(*wire_bedrock.reply_whole(whole, seen))
            return
        if withhold and not (xreq is not None and ok2xx):
            held = None                           # nothing more of the model's goes, and no clean end (SP12 note 5)
        elif xreq is not None and withhold and ok2xx:
            # the agent is told its reply failed, in the shape it asked for, rather than a stream that just stops
            why = "the door withheld this reply"
            cut.clear()                           # the door's own failure events go out even after an early catch
            tail = xl.fail_pieces(why) if xl is not None else (
                XM.StreamXlate(xreq).fail_pieces(why) if sx else
                [wire_responses._dumps(wire_responses._failed("resp_door", xreq.get("model"), xreq, why))])
            withhold = False                      # nothing of the model's goes: held is the translation's, emptied below
            held = None
            self.close_connection = cc0           # a complete (failed) reply: the connection is as the request left it
        elif xreq is not None:
            seen = flags.get("seen") if feed else None
            whole = payload if feed else (b"".join(buf) if buf is not None else b"")
            if not ok2xx:
                tail = [whole]                    # an upstream error passes through as it came
            elif xl is not None:
                tail = xl.finish_pieces(seen)     # one event per write: no one big tail (SP12 note 3)
            elif sx:
                tail = wire_responses.stream_of_whole(whole, xreq, seen)
            else:
                tail = [wire_responses.reply_whole(whole, xreq, seen)]
            whole = None
            buf = None
        try:
            if held is not None and not withhold:
                write(held)
            for piece in tail:
                write(piece)
            if out_chunked and not gone and not withhold:   # a withheld reply never ends cleanly: the client sees it cut
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
        except Exception as e:
            door.log.append(agent, "relay_broken", err=type(e).__name__, side="client")


def _finite_float(text):
    """1e999 reads as infinity without passing parse_constant: refused the same way (SP12 note 7)."""
    f = float(text)
    if f != f or f in (float("inf"), float("-inf")):
        raise ValueError("non-finite number")
    return f


def _no_nonfinite(name):
    """NaN, Infinity and -Infinity aren't JSON: a request carrying one is not a JSON object (SP12 note 6; NaN slipped
    past the per-call cap, as `NaN > cap` is false)."""
    raise ValueError("non-finite number " + name)


class _BedStream:
    """A ConverseStream to the agent (SP13 note 4): its headers go out as soon as the request is upstream, a clock sends a
    keep-alive frame whenever nothing has been written for KEEPALIVE_S (whatever the upstream does), and it ends exactly
    once, with the translation's closing frames or a stream exception, then the chunk terminator."""

    def __init__(self, handler, agent, up_timeout=600):
        self.h, self.agent = handler, agent
        self.up_timeout = float(up_timeout)
        self.lock = threading.Lock()
        self.last = time.monotonic()
        self.ended = False
        self.gone = None
        self.stop = threading.Event()
        self.ticker = None
        self.opened = False

    def open(self):
        try:
            with self.lock:
                self.h.send_response(200)
                self.h.send_header("Content-Type", wire_bedrock.EVENTSTREAM)
                self.h.send_header("Transfer-Encoding", "chunked")
                self.h.send_header("Connection", "close")   # a stream may end early while the door still reads (note 5)
                self.h.close_connection = True
                self.h.end_headers()
                self.h.wfile.flush()
                self.last = time.monotonic()
                self.opened = True
        except Exception as e:
            self.gone = type(e).__name__
            return
        self.ticker = threading.Thread(target=self._tick, daemon=True)
        self.ticker.start()

    def _tick(self):
        # a backstop only (finish stops the clock): the upload and the wait for headers, each up to the upstream's own
        # timeout, then the reply deadline (SP13 note 6)
        t_end = time.monotonic() + REPLY_DEADLINE_S + 2 * self.up_timeout + 120
        while not self.stop.wait(0.25):
            if self.ended or self.gone or time.monotonic() > t_end:
                return
            if time.monotonic() - self.last >= wire_bedrock.KEEPALIVE_S:
                self.send(wire_bedrock.keepalive())

    def _write(self, piece):
        if self.ended or self.gone or not piece or not self.opened:
            return
        try:
            self.h.wfile.write(b"%x\r\n" % len(piece) + piece + b"\r\n")
            self.h.wfile.flush()
            self.last = time.monotonic()
        except Exception as e:
            self.gone = type(e).__name__

    def send(self, piece):
        with self.lock:
            self._write(piece)

    def finish(self, pieces):
        """The last frames and the terminator, once. Later calls do nothing."""
        self.stop.set()
        with self.lock:
            if self.ended:
                return
            for p in pieces:
                self._write(p)
            if self.opened and not self.gone:
                try:
                    self.h.wfile.write(b"0\r\n\r\n")
                    self.h.wfile.flush()
                except Exception as e:
                    self.gone = type(e).__name__
            self.ended = True

    def fail(self, why):
        self.finish([wire_bedrock.exception("modelStreamErrorException", why)])


class _ModelWatch:
    """The first model a stream names, read as the door's own reader reads it: the top-level `model` of a data event
    (openai), or `message.model` of anthropic's message_start. Comment-only events and events naming no model are
    skipped. A model the door can't read (not text, over 200 characters, an event that isn't JSON, or no event end
    within 64 KiB) is returned as a name no brain allows: it fails closed (SP12 notes 5, 6). Linear in the bytes fed."""
    UNREADABLE = object()                 # not a name: the caller withholds, without calling it a mismatch (SP12 note 7)
    MAX_EVENT = 1024 * 1024               # one event up to 1 MiB (the translator's own bound): an honest first chunk can be
                                          # a whole large tool call (note 7)

    def __init__(self, wire="openai"):
        self.wire, self.buf, self.scan = wire, bytearray(), 0

    def _name(self, ev):
        """The model this event names, read line by line as the door's readers read a stream (each data line its own
        JSON), or None. A line that isn't an SSE field or a comment, or a bare CR, is unreadable (SP12b round 1)."""
        ev = bytes(ev)
        if wire_openai.BARE_CR.search(ev):
            return self.UNREADABLE
        for ln in ev.split(b"\n"):
            ln = ln.strip()
            if not ln or ln.startswith(b":"):
                continue
            field = ln.split(b":", 1)[0]
            if field not in wire_openai.SSE_FIELDS:
                return self.UNREADABLE
            if field != b"data":
                continue
            data = ln[5:].strip()
            if not data or data == b"[DONE]":
                continue                                   # skipped, as the readers skip them
            if b"odel" not in data and b"\\u" not in data:
                if not data.startswith(b"{"):
                    return self.UNREADABLE                 # not an object: the reader can't read it either
                continue                                   # can't name a model (no key spelled model, no escapes)
            try:
                d = json.loads(data, parse_constant=_no_nonfinite)
            except Exception:                              # not JSON, too deep, ...: fails closed
                return self.UNREADABLE
            if not isinstance(d, dict):
                return self.UNREADABLE
            if self.wire == "anthropic":
                if d.get("type") != "message_start":
                    continue
                d = d.get("message") if isinstance(d.get("message"), dict) else {}
            if "model" not in d or d["model"] in ("", None):
                continue
            m = d["model"]
            return m if isinstance(m, str) and len(m) <= 200 else self.UNREADABLE
        return None

    def feed(self, piece):
        buf = self.buf
        buf += piece
        pos, start = 0, max(0, self.scan - 3)
        i = j = -2
        try:
            while True:
                if i != -1 and i < start:
                    i = buf.find(b"\n\n", start)
                if j != -1 and j < start:
                    j = buf.find(b"\r\n\r\n", start)
                if i < 0 and j < 0:
                    break
                end, nxt = (j, j + 4) if j >= 0 and (i < 0 or j < i) else (i, i + 2)
                if end - pos > self.MAX_EVENT:
                    return self.UNREADABLE
                name = self._name(buf[pos:end])
                pos = start = nxt
                if name is not None:
                    return name
        finally:
            del buf[:pos]
            self.scan = len(buf)
        if len(buf) > self.MAX_EVENT:
            return self.UNREADABLE
        return None

    def pending(self):
        """Bytes of an event begun but not ended."""
        return len(self.buf)


class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    door = None

    def server_activate(self):
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().server_activate()

    def process_request(self, request, client_address):
        # at most MAX_CONNECTIONS served at once; past that a connection is closed at once and counted (SP9 D3)
        if not self._slots.acquire(blocking=False):
            try:
                if self.door is not None:
                    self.door.refusal_row("-", "connection_refused", why="too many connections at once")
            finally:
                self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        # a caller that hangs up mid-request is not the door's problem; record it quietly, never print a traceback
        try:
            self.door.refusal_row("-", "connection_error", err=sys.exc_info()[0].__name__)
        except Exception:
            pass


class Admin(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True


class AdminHandler(socketserver.StreamRequestHandler):
    def handle(self):
        door = self.server.door
        line = self.rfile.readline(65536)
        try:
            req = json.loads(line)
            cmd = req.get("cmd")
            if cmd == "status":
                out = door.status()
            elif cmd == "lift":
                ok, why = door.try_lift(req.get("token"))
                out = {"ok": ok, "why": why}
            elif cmd == "ack":
                out = {"ok": door.ack(str(req.get("pause_id")))}
            elif cmd == "pause":
                out = {"pause_id": door.pause(str(req["agent"]), "agent", "operator: " + str(req.get("reason", ""))[:200])}
            elif cmd == "seal_brain":
                ok, why = door.seal_brain(req.get("token"))
                out = {"ok": ok, "why": why}
            elif cmd == "body_seal":
                out = door.seal_body(str(req.get("agent")), req.get("seal"))
            elif cmd == "seat_reset":
                ok, why = door.reset_seat(req.get("token"))
                out = {"ok": ok, "why": why}
            elif cmd == "outcome":
                out = {"ok": door.post_outcome(str(req["agent"]), str(req.get("tree") or "cron_" + str(req.get("job"))), str(req.get("key", "")))}
            elif cmd in ("probe", "probe_baseline"):
                out = door.run_probes(str(req["agent"]), door.send_probe, baseline=cmd == "probe_baseline")
            elif cmd == "brain_hash":
                from trigpoint_door import brain as bm
                b = bm.brain_cfg(door.cfg, str(req["agent"]))
                out = {"brain": bm.brain_hash(b) if b else None}
            elif cmd == "verify":
                ok, why, n, _ = door.log.verify_stream()
                out = {"ok": ok, "problem": why, "rows": n}
            else:
                out = {"error": "unknown command"}
        except Exception as e:
            out = {"error": type(e).__name__}
        self.wfile.write((json.dumps(out) + "\n").encode())


class StartRefused(Exception):
    """The door won't start, for the one-line reason given."""


def read_key(wire, path):
    """A model key from its file: one that can't be read, or is empty, stops the door before it starts, with one line
    (inside L5), never a door that forwards with no key."""
    try:
        with open(path) as f:
            key = f.read().strip()
    except OSError as e:
        raise StartRefused("trigpoint-door: can't read the %s key file %s (%s): nothing started" % (
            wire, path, e.strerror or type(e).__name__)) from None
    if not key:
        raise StartRefused("trigpoint-door: the %s key file %s is empty: put the model's key in it (the README's key "
                           "step), then start the door again" % (wire, path))
    return key


def build(cfg):
    door = Door(cfg)
    ups = dict(cfg.get("upstreams") or {})
    if cfg.get("upstream") and "openai" not in ups:
        ups["openai"] = cfg["upstream"]
    for w, up in ups.items():
        kf = up.get("key_file")
        up["key"] = read_key(w, kf) if kf else ""
    door.upstreams = ups
    door.upstream = lambda wire: ups.get(wire)
    door.upstream_key = (ups.get("openai") or {}).get("key", "")

    def send_probe(wire, body):
        up = ups[wire]
        u = urllib.parse.urlsplit(up["base"])
        Conn = http.client.HTTPSConnection if u.scheme == "https" else http.client.HTTPConnection
        conn = Conn(u.hostname, u.port, timeout=up.get("timeout", 120))
        raw = json.dumps(body).encode()
        hdrs = {"Content-Type": "application/json", "Content-Length": str(len(raw))}
        if up.get("auth", "bearer" if wire == "openai" else "x-api-key") == "x-api-key":
            hdrs["x-api-key"] = up["key"]
            hdrs["anthropic-version"] = up.get("anthropic_version", "2023-06-01")
        else:
            hdrs["Authorization"] = "Bearer " + up["key"]
        rest = "messages" if wire == "anthropic" else "chat/completions"
        conn.request("POST", u.path.rstrip("/") + "/" + rest, body=raw, headers=hdrs)
        r = conn.getresponse()
        data = r.read()
        conn.close()
        return r.status, data
    door.send_probe = send_probe
    httpd = TS((cfg.get("host", "127.0.0.1"), int(cfg["port"])), Handler)
    httpd.door = door
    httpd.door = door
    sock = os.path.join(cfg["dir"], "admin.sock")
    try:
        os.unlink(sock)
    except FileNotFoundError:
        pass
    old = os.umask(0o177)
    admin = Admin(sock, AdminHandler)
    os.umask(old)
    os.chmod(sock, 0o600)
    admin.door = door

    def alerts():
        while True:
            try:
                door.send_due_alerts()
            except Exception:
                pass
            time.sleep(float(cfg.get("alert_tick_s", 30)))
    def probes():
        last = {}
        while True:
            now = time.time()
            for agent, ac in (cfg.get("agents") or {}).items():
                p = (ac.get("brain") or {}).get("probes") or {}
                every = float(p.get("every_s", 0) or 0)
                if every > 0 and now - last.get(agent, 0) >= every:
                    last[agent] = now
                    try:
                        door.run_probes(agent, send_probe)
                    except Exception as e:
                        door.log.append(agent, "probe_error", err=type(e).__name__)
            time.sleep(float(cfg.get("probe_tick_s", 60)))
    door.probe_loop = probes
    return door, httpd, admin, alerts


def fixed_malloc():
    """glibc raises its mmap threshold after a large block is freed, so later large blocks come from per-thread heaps
    that are never given back: four large calls on four threads kept ~110 MiB after they ended. A fixed threshold
    and two arenas keep a freed body freed (SP9 D5)."""
    try:
        import ctypes
        libc = ctypes.CDLL("libc.so.6")
        libc.mallopt(-3, 128 * 1024)              # M_MMAP_THRESHOLD: fixed, which also turns the dynamic one off
        libc.mallopt(-8, 2)                       # M_ARENA_MAX
        return True
    except Exception:
        return False


def main(cfg_path):
    fixed_malloc()
    try:
        with open(cfg_path) as f:
            cfg = json.load(f)
        door, httpd, admin, alerts = build(cfg)
    except StartRefused as e:
        print(str(e), file=sys.stderr, flush=True)
        sys.exit(2)
    except (OSError, ValueError) as e:
        print("trigpoint-door: can't start from %s (%s: %s)" % (cfg_path, type(e).__name__, str(e)[:200]),
              file=sys.stderr, flush=True)
        sys.exit(2)
    threading.Thread(target=admin.serve_forever, daemon=True).start()
    threading.Thread(target=alerts, daemon=True).start()
    threading.Thread(target=door.probe_loop, daemon=True).start()
    print(f"trigpoint-door listening on {cfg.get('host', '127.0.0.1')}:{cfg['port']} mode={door.mode}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main(sys.argv[1])
