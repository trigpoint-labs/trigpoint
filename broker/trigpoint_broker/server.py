# SPDX-License-Identifier: Apache-2.0
"""The broker's one MCP server for the agent: streamable HTTP on this machine's loopback, JSON-RPC 2.0 (initialize,
ping, tools/list, tools/call, notifications), each request with a pass (Authorization: Bearer).

POST /mcp takes one JSON-RPC message and answers it with one JSON object (application/json); a notification or a
response is taken with 202. A tools/call not answered within a second, from a client that takes a stream (its Accept
names text/event-stream, as MCP's streamable HTTP asks every client to), is answered as a stream instead: keep-alives
while it waits (an ask waits up to ten minutes for the owner), so the client's idle limit doesn't drop it, then the
answer. A keep-alive is a progress notification where the call carried a progress token, and an SSE comment where it
didn't. A client that hangs up (seen within half a second, on either path) or sends notifications/cancelled for the
call stops the wait: an ask closes as gone, and is never run after.

initialize answers with an Mcp-Session-Id, which the client sends back: it keeps one client's calls apart from
another's with the same pass (a cancel names its own session's call only; an ask is shared only by one session's
identical calls). It is kept nowhere: an id the broker didn't make is taken as just another session. GET and DELETE
/mcp answer 405: the broker opens no other stream and keeps no session state. A request whose Host isn't the broker's
own address, or whose Origin is a web page's, is refused, so a page in a browser can't reach it (DNS rebinding). Every
answer goes through the redactor, errors and keep-alives included.

Connections: a request's headers must arrive within header_timeout_s (10 s) of the connection's wait for them, all of
them, however slowly they come (a deadline, not a limit on each read: J5 item 14), and its body within that and a
second for each 64 KB; Connection: close is honoured. A
connection that hasn't shown a pass yet holds one of a few places (16): when they're all taken, the oldest such is
closed to make room, so connections that never send a pass can't keep the agent out. A connection that has shown one
holds one of 32 slots until it closes, and one pass holds 16 at most, so one agent's waiting asks and streams can't
take them all (J7 item 10)."""
import collections
import hashlib
import http.server
import json
import secrets
import select
import socket
import socketserver
import threading
import time

from . import __version__
from .broker import REQUEST_MAX_VALUES, RpcError, request_weight
from .bounds import READ_MAX_DEPTH, count_raw, utf8

PROTOCOLS = ("2025-06-18", "2025-03-26", "2024-11-05")
BODY_MAX = 4 << 20
HEADER_TIMEOUT_S = 10
SESSION_HEADER = "Mcp-Session-Id"
# what a connection pushed out of the places for those without a pass yet is told, before it is closed (J13 L5)
BUSY = (b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nRetry-After: 1\r\n"
        b"Connection: close\r\nContent-Length: 69\r\n\r\n"
        b'{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"busy"}}\n')


class Bounded(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, addr, handler, most=32, unproved=16, per_pass=None):
        self.slots = threading.BoundedSemaphore(most)    # connections that showed a pass
        # and of those, how many one pass may hold: half, so one agent's waiting asks and streams never lock the
        # others out (J7 item 10)
        self.per_pass = per_pass if per_pass is not None else max(1, most // 2)
        self._held_by = {}                               # connection -> the pass id holding its slot
        self._by_pass = collections.Counter()
        self.unproved_max = unproved
        self._unproved = collections.OrderedDict()       # connections that haven't yet, oldest first
        self._state = {}                                 # connection -> "unproved" | "proved"
        self._mu = threading.Lock()
        self._deadlines = {}                             # connection -> when its headers must have arrived (monotonic)
        self._closed = False
        http.server.ThreadingHTTPServer.__init__(self, addr, handler)
        threading.Thread(target=self._watch_deadlines, daemon=True, name="header-deadlines").start()

    def arm(self, request, seconds):
        """The connection's headers must all have arrived within this many seconds from now."""
        with self._mu:
            self._deadlines[request] = time.monotonic() + seconds

    def disarm(self, request):
        with self._mu:
            self._deadlines.pop(request, None)

    def _watch_deadlines(self):
        """A connection whose headers haven't all arrived by their deadline is closed (its thread then ends)."""
        while not self._closed:
            time.sleep(0.25)
            now = time.monotonic()
            with self._mu:
                late = [r for r, t in self._deadlines.items() if t <= now]
                for r in late:
                    self._deadlines.pop(r, None)
            for r in late:
                try:
                    r.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def server_close(self):
        self._closed = True
        http.server.ThreadingHTTPServer.server_close(self)

    def process_request(self, request, client_address):
        with self._mu:
            while len(self._unproved) >= self.unproved_max:
                old, _ = self._unproved.popitem(last=False)
                try:
                    # told why before it is closed (a 503, so a client tries again later), never only reset (J13
                    # generalist L5); never waited on: a peer that reads nothing gets only the close
                    old.send(BUSY, socket.MSG_DONTWAIT)
                except OSError:
                    pass
                try:
                    old.shutdown(socket.SHUT_RDWR)       # its thread then ends, and its place is free
                except OSError:
                    pass
            self._unproved[request] = True
            self._state[request] = "unproved"
        socketserver.ThreadingMixIn.process_request(self, request, client_address)

    def proved(self, request, pass_id=None):
        """The connection showed a good pass: it takes one of the slots (False when they're all taken, or when its
        pass holds its share of them already: per_pass)."""
        with self._mu:
            if self._state.get(request) == "proved":
                # a connection's slot is its first pass's: one that shows another pass later is refused, so the
                # slot is never counted to a pass that isn't the one in use (J8 low GEN-L7)
                return self._held_by.get(request) == pass_id
            if self._by_pass[pass_id] >= self.per_pass:
                return False
            if not self.slots.acquire(blocking=False):
                return False
            self._state[request] = "proved"
            self._unproved.pop(request, None)
            self._held_by[request] = pass_id
            self._by_pass[pass_id] += 1
        return True

    def handle_error(self, request, client_address):
        """A client that hangs up mid-request is nothing to report; nothing else is printed either (a traceback could
        carry what a request held)."""
        import sys
        e = sys.exc_info()[1]
        if not isinstance(e, (ConnectionError, TimeoutError)) and getattr(self, "broker", None) is not None:
            self.broker.event("connection-fault", kind=type(e).__name__)

    def process_request_thread(self, request, client_address):
        try:
            socketserver.ThreadingMixIn.process_request_thread(self, request, client_address)
        finally:
            self.release(request)

    def release(self, request):
        """The connection closed: its place, or its slot and its pass's share, free again."""
        with self._mu:
            st = self._state.pop(request, None)
            self._unproved.pop(request, None)
            self._deadlines.pop(request, None)
            if st == "proved":
                pid = self._held_by.pop(request, None)
                self._by_pass[pid] -= 1
                if self._by_pass[pid] <= 0:
                    del self._by_pass[pid]
                self.slots.release()


def _peer_gone(sock):
    """True if the client closed its side of the connection (or it broke): looked at without reading anything."""
    try:
        r, _, _ = select.select([sock], [], [], 0)
        if not r:
            return False
        return sock.recv(1, socket.MSG_PEEK | socket.MSG_DONTWAIT) == b""
    except (BlockingIOError, InterruptedError):
        return False
    except (OSError, ValueError):
        return True


def _progress_token(params):
    meta = params.get("_meta")
    tok = meta.get("progressToken") if isinstance(meta, dict) else None
    if isinstance(tok, bool) or not isinstance(tok, (str, int)) or (isinstance(tok, str) and len(tok) > 200):
        return None
    return tok


def make_handler(broker):
    host, _, port = broker.address.rpartition(":")
    # (pass id, session, request id) -> the cancel Events of the calls in flight under it: a client that reuses an id
    # for two calls at once has both stopped by one cancel naming it, and neither left uncancellable (J2 item 7)
    inflight = {}
    inflight_mu = threading.Lock()
    hosts = ("127.0.0.1:%s" % port, "localhost:%s" % port)
    origins = ("http://127.0.0.1:%s" % port, "http://localhost:%s" % port)

    def _malformed(msg):
        if _carries_call(msg):
            broker.malformed()

    class H(http.server.BaseHTTPRequestHandler):
        server_version = "trigpoint-broker"
        sys_version = ""
        protocol_version = "HTTP/1.1"
        timeout = getattr(broker, "header_timeout_s", HEADER_TIMEOUT_S)    # each read and write of the connection

        def handle_one_request(self):
            # the request line and every header within header_timeout_s, however slowly they come: a deadline, not a
            # limit on each read (J5 item 14). Disarmed once they are read (parse_request)
            self.server.arm(self.connection, self.timeout)
            try:
                return http.server.BaseHTTPRequestHandler.handle_one_request(self)
            finally:
                self.server.disarm(self.connection)

        def parse_request(self):
            try:
                return http.server.BaseHTTPRequestHandler.parse_request(self)
            finally:
                self.server.disarm(self.connection)     # the headers are in: the body and the call have their own

        def log_message(self, fmt, *a):
            pass                                         # no paths, headers or bodies in any log

        def reply(self, code, obj=None, headers=None):
            if obj is None:
                body, n = b"", 0
            else:
                body, n = broker.redactor.dumps(obj)
            if n:
                broker.event("redacted", count=n)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def rpc_error(self, code, rid, ecode, msg, headers=None):
            self.reply(code, {"jsonrpc": "2.0", "id": rid, "error": {"code": ecode, "message": msg}}, headers)

        def gate(self):
            """The pass, or None once a refusal is sent (and the connection closes: its body is never read). A
            request that said Connection: close still closes after its answer."""
            asked_close = self.close_connection
            self.close_connection = True
            entry = self._gate()
            if entry is not None:
                if not self.server.proved(self.connection, entry.get("id")):
                    if self.command == "POST":
                        broker.unreadable()              # it may be a tool call, never read: on the record (J4 item 5)
                    self.rpc_error(503, None, -32000, "The broker is busy: try again.")
                    return None
                self.close_connection = asked_close
            return entry

        def session(self):
            v = self.headers.get(SESSION_HEADER) or ""
            return v if len(v) <= 128 and all("!" <= c <= "~" for c in v) else None

        def who(self, entry):
            """The agent's pass and session, as a digest: an ask is shared by that agent's own identical calls only."""
            return hashlib.sha256(("%s\n%s" % (entry.get("id"), self.session() or "")).encode()).hexdigest()[:32]

        def alive(self):
            return not _peer_gone(self.connection)

        def _gate(self):
            if self.path.split("?", 1)[0] != "/mcp":
                self.rpc_error(404, None, -32600, "The broker answers at /mcp only.")
                return None
            if self.headers.get("Host") not in hosts:
                self.rpc_error(421, None, -32600, "Wrong host: the broker answers at %s only." % broker.address)
                return None
            origin = self.headers.get("Origin")
            if origin is not None and origin not in origins:
                self.rpc_error(403, None, -32600, "Requests from a web page are refused.")
                return None
            auth = self.headers.get("Authorization") or ""
            bearer = auth[7:].strip() if auth[:7].lower() == "bearer " else None
            entry, why = broker.passes.check(bearer, self.headers.get("Host"))
            if entry is None:
                self.rpc_error(401, None, -32001, "Refused: %s." % why, {"WWW-Authenticate": 'Bearer realm="trigpoint"'})
                return None
            return entry

        def do_GET(self):
            if self.gate() is not None:
                self.rpc_error(405, None, -32600, "The broker opens no stream: POST to /mcp.", {"Allow": "POST"})

        def do_DELETE(self):
            if self.gate() is not None:
                self.rpc_error(405, None, -32600, "The broker keeps no session to end.", {"Allow": "POST"})

        def do_POST(self):
            entry = self.gate()                          # before a byte of the body is read
            if entry is None:
                return
            try:
                n = int(self.headers.get("Content-Length") or "-1")
            except ValueError:
                n = -1
            if n < 0 or n > BODY_MAX:
                self.close_connection = True
                broker.unreadable()                      # on the record, never read (J3 items 3, 4; J4 item 5: no length)
                return self.rpc_error(413 if n > BODY_MAX else 411, None, -32600,
                                      "A request is one JSON-RPC message of at most %d bytes, with its length." %
                                      BODY_MAX)
            # the body has a deadline too: the header's time, and a second for each 64 KB, however slowly it comes, so a
            # pass holder can't hold a slot by sending it a byte at a time (J5 item 14: another route to its state)
            self.server.arm(self.connection, self.timeout + n // 65536)
            try:
                raw = self.rfile.read(n)
            finally:
                self.server.disarm(self.connection)
            if len(raw) < n:
                self.close_connection = True
                broker.unreadable()                      # cut short: it may have been a tool call, on the record
                return
            # weighed before it is read (J29 box BX-M1): a body of 4 MB of empty objects is 1.4 million values, 200 MB
            # once read. Past REQUEST_MAX_VALUES values or READ_MAX_DEPTH levels it is refused on the record (a refused
            # row, as one over its size is) and never read; under them it waits for room by its weight, as answers do
            text = utf8(raw)
            if text is None:
                # JSON-RPC and MCP are UTF-8: a body that isn't is refused before it is counted (J30 G-M1)
                broker.unreadable()
                return self.rpc_error(400, None, -32700, "Not JSON: a request is UTF-8.")
            raw = text
            values, depth = count_raw(raw, REQUEST_MAX_VALUES, READ_MAX_DEPTH)
            if depth is None:
                self.close_connection = True
                broker.unreadable()
                return self.rpc_error(413, None, -32600, "A request holds at most %d values (each string, number, "
                                      "key and container)." % REQUEST_MAX_VALUES)
            if depth > READ_MAX_DEPTH:
                broker.unreadable()                      # as before J29: nested past what is read is not JSON
                return self.rpc_error(400, None, -32700, "Not JSON: nested past %d levels." % READ_MAX_DEPTH)
            with broker.request_room.hold(request_weight(len(raw), values)):
                return self.post(entry, raw)

        def post(self, entry, raw):
            try:
                msg = json.loads(raw)
            except (ValueError, RecursionError):         # nested past what can be read is not JSON either
                broker.unreadable()
                return self.rpc_error(400, None, -32700, "Not JSON.")
            # a request the broker won't take that carries a tools/call is on the record too, as an unreadable one is
            # (J4 item 5): a batch, no id, an id that isn't a number or a short string, jsonrpc not 2.0, a session
            # header that isn't one
            if self.session() is None:
                _malformed(msg)
                return self.rpc_error(400, None, -32600, "%s is up to 128 visible characters." % SESSION_HEADER)
            if isinstance(msg, list):
                _malformed(msg)
                return self.rpc_error(400, None, -32600, "One message a request: the broker takes no batches.")
            if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
                _malformed(msg)
                return self.rpc_error(400, None, -32600, "Not a JSON-RPC 2.0 message.")
            if msg.get("method") == "tools/call" and "id" not in msg:
                _malformed(msg)                          # a tools/call sent as a notification: never run, recorded
                return self.reply(202)
            if "method" not in msg or "id" not in msg:
                if msg.get("method") == "notifications/cancelled" and isinstance(msg.get("params"), dict):
                    with inflight_mu:
                        evs = list(inflight.get((entry.get("id"), self.session(),
                                                 _key(msg["params"].get("requestId")))) or ())
                    for ev in evs:
                        ev.set()                         # that pass's and session's own calls only
                return self.reply(202)                   # a notification or a response: taken
            rid = msg["id"]
            if isinstance(rid, bool) or not isinstance(rid, (str, int)) or (isinstance(rid, str) and len(rid) > 200):
                _malformed(msg)
                return self.rpc_error(400, None, -32600, "A request's id is a number or a short string.")
            method = msg.get("method")
            params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
            if method == "tools/call":
                return self.call_tool(rid, params, entry, "text/event-stream" in (self.headers.get("Accept") or ""))
            try:
                result = self.dispatch(method, params, entry)
            except RpcError as e:
                return self.rpc_error(200, rid, e.code, e.message)
            except Exception as e:                       # a fault names its kind, never its details
                broker.event("fault", method=str(method)[:40], kind=type(e).__name__)
                return self.rpc_error(200, rid, -32603, "The broker hit a fault (%s)." % type(e).__name__)
            headers = None
            if method == "initialize" and not self.session():
                headers = {SESSION_HEADER: secrets.token_urlsafe(18)}
            self.reply(200, {"jsonrpc": "2.0", "id": rid, "result": result}, headers)

        def call_tool(self, rid, params, entry, streams):
            """A tools/call: answered as JSON when it is quick (or the client takes no stream), and as a stream with
            keep-alives when it waits. On either path the client's hang-up is looked for every half second, and a
            notifications/cancelled for it (from the same pass and session) stops it."""
            cancel, status, box, done = threading.Event(), {}, {}, threading.Event()
            key = (entry.get("id"), self.session(), _key(rid))
            with inflight_mu:
                inflight.setdefault(key, []).append(cancel)
            who = self.who(entry)

            def work():
                try:
                    # still: the pass looked at again while an ask waits and before a held call is sent (J6 10)
                    box["result"] = broker.call(params.get("name"), params.get("arguments"), cancel, status,
                                                alive=self.alive, who=who,
                                                still=lambda: broker.passes.still(entry.get("id")))
                except RpcError as e:
                    box["rpc"] = e
                except Exception as e:                   # a fault names its kind, never its details
                    broker.event("fault", method="tools/call", kind=type(e).__name__)
                    box["rpc"] = RpcError(-32603, "The broker hit a fault (%s)." % type(e).__name__)
                finally:
                    done.set()
            threading.Thread(target=work, daemon=True, name="call").start()
            try:
                if streams:
                    if not done.wait(broker.stream_after_s):
                        return self.stream(rid, params, cancel, status, box, done)
                else:
                    while not done.wait(0.5):
                        if not self.alive():
                            cancel.set()                 # it hung up: the call stops waiting, and nothing is sent
                            self.close_connection = True
                            done.wait()
                            return
                if "rpc" in box:
                    return self.rpc_error(200, rid, box["rpc"].code, box["rpc"].message)
                return self.reply(200, {"jsonrpc": "2.0", "id": rid, "result": box["result"]})
            finally:
                with inflight_mu:
                    evs = inflight.get(key) or []
                    if cancel in evs:
                        evs.remove(cancel)               # its own entry only: another call under the id stays
                    if not evs:
                        inflight.pop(key, None)

        def stream(self, rid, params, cancel, status, box, done):
            token = _progress_token(params)
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()

            def chunk(data):
                self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
                self.wfile.flush()

            def event(obj):
                body, n = broker.redactor.dumps(obj)
                if n:
                    broker.event("redacted", count=n)
                chunk(b"event: message\ndata: " + body + b"\n\n")
            n = 0
            try:
                while not self._wait_alive(done, broker.keepalive_s, cancel):
                    n += 1
                    what = status.get("waiting") or "the broker"
                    if token is not None:
                        event({"jsonrpc": "2.0", "method": "notifications/progress",
                               "params": {"progressToken": token, "progress": n,
                                          "message": "waiting for %s" % what}})
                    else:
                        chunk(b": waiting for %s\n\n" % what.encode("ascii", "replace"))
                if "rpc" in box:
                    event({"jsonrpc": "2.0", "id": rid, "error": {"code": box["rpc"].code,
                                                                   "message": box["rpc"].message}})
                else:
                    event({"jsonrpc": "2.0", "id": rid, "result": box["result"]})
                self.wfile.write(b"0\r\n\r\n")
                self.wfile.flush()
            except OSError:
                # the client hung up: the call stops waiting (an ask closes as gone), and nothing more is sent
                cancel.set()
                self.close_connection = True

        def _wait_alive(self, done, seconds, cancel):
            """done.wait(seconds), looking every half second for the client's hang-up (which raises, as a write to
            it would)."""
            import time as _t
            end = _t.monotonic() + seconds
            while True:
                left = end - _t.monotonic()
                if done.wait(max(0, min(0.5, left))):
                    return True
                if not self.alive():
                    raise ConnectionResetError("the client hung up")
                if left <= 0.5:
                    return False

        def dispatch(self, method, params, entry):
            if method == "initialize":
                want = params.get("protocolVersion")
                return {"protocolVersion": want if want in PROTOCOLS else PROTOCOLS[0],
                        "capabilities": {"tools": {"listChanged": False}},
                        "serverInfo": {"name": "trigpoint-broker", "version": __version__},
                        "instructions": "Tools of the services this agent may use, each as <service>__<tool>. Every "
                                        "call is judged against the owner's signed tool list before it runs."}
            if method == "ping":
                return {}
            if method == "tools/list":
                return {"tools": broker.tools_for_agent()}
            if method in ("resources/list", "prompts/list"):
                return {method.split("/")[0]: []}
            if method == "resources/read":
                # reading a resource is a call the agent makes (Claude Code's ReadMcpResourceTool): the broker serves
                # none, and the daemon records it, refused, like any name it doesn't serve (J2 item 6)
                broker.unknown_call("read_resource")
            raise RpcError(-32601, "Method not found: %s" % str(method)[:60])

    return H


def _carries_call(msg):
    """True if a message (or any message of a batch) is a tools/call."""
    items = msg if isinstance(msg, list) else [msg]
    return any(isinstance(m, dict) and m.get("method") == "tools/call" for m in items)


def _key(rid):
    return (type(rid).__name__, rid) if isinstance(rid, (str, int)) and not isinstance(rid, bool) else None


def serve(broker, ready=None):
    host, port = broker.address.rsplit(":", 1)
    srv = Bounded((host, int(port)), make_handler(broker))
    srv.broker = broker
    broker.http = srv
    broker.start_all()
    broker.resume_held()                     # what a broker that stopped hadn't told the daemon yet (J7 item 9)
    threading.Thread(target=broker.watch, daemon=True, name="watch").start()
    broker.event("started", address=broker.address)
    if ready:
        ready()
    try:
        srv.serve_forever(poll_interval=0.25)
    finally:
        srv.server_close()
        broker.stop()
