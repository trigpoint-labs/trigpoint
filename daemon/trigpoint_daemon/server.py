# SPDX-License-Identifier: Apache-2.0
"""The daemon's HTTP side. Python 3 standard library only (and the disc's library).

  trigpoint-daemon serve --place PLACE --log-key LOG.KEY --state DIR [--port 7781]

The local page (/, /api/*, /events) needs the per-boot link (exchanged for an HttpOnly, SameSite=Strict
cookie) and a CSRF token on every change. Requests whose Host isn't localhost:<port> or 127.0.0.1:<port>
are refused. The phone page (/phone/) and the relay (/relay/m/...) stand in for what will live on the
public domain; here they share the port so the whole flow runs on one computer.
"""
import argparse, hashlib, hmac, json, mimetypes, os, queue, secrets, sys, threading, time, urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from . import limits as L, tools as T
import re as _re
_STRINGS = _re.compile(rb'"(?:[^"\\]|\\.)*"', _re.S)   # a JSON string, escapes and all
from .core import Daemon, Refused
from .relay_local import Relay
_NOINPUT = object()

WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'web')
SECURITY_HEADERS = {
    'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
    'Cross-Origin-Opener-Policy': 'same-origin',
    'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                               "font-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"}


def _tools_problem(raw):
    """Why a signed tool list can't be read, or None when there's none or it can be (round 26 fix reviewer L5)."""
    return T.signed_problem(raw)

def _eq(a, b):
    """compare_digest on bytes: a header with characters outside ASCII is simply not equal (round 3 L9)."""
    return secrets.compare_digest(str(a or '').encode('utf-8', 'surrogatepass'), str(b or '').encode('utf-8', 'surrogatepass'))


RELAY_HEADERS = ('X-TP-Key', 'X-TP-Ts', 'X-TP-Sig')


def fresh_nonce():
    """32 characters: the time in whole seconds (10 digits), then 22 random hex digits."""
    return '%010d' % int(time.time()) + os.urandom(11).hex()



def _probe(D, kind):
    """A request the daemon turned away before any gate (an unknown path on the agent's port, a token that isn't the
    route's): counted onto the record (inside M1). Never in the way of the refusal itself."""
    try:
        D.gate.probe_refused(kind)
    except Exception:
        pass

def _fresh(app, nonce):
    """A nonce made in the last 5 minutes, and since this daemon started: one captured before a restart, which the
    daemon's memory of used nonces no longer holds, is refused by its time (round 6 L3)."""
    if len(nonce) != 32 or not nonce[:10].isdigit():
        return False
    t = int(nonce[:10])
    return abs(time.time() - t) <= 300 and t >= app.started - 1


def _remember(app, nonce):
    app.door_nonces[nonce] = None
    while len(app.door_nonces) > 20000: app.door_nonces.pop(next(iter(app.door_nonces)))


def port_guard(place_path, state, port):
    """Passkeys made on the local page belong to http://localhost:PORT: once one exists (an approver, or waiting for
    the owner key), the daemon starts on that port only. Checked before anything in the state is touched (ST-M3,
    round 3 stranger M1)."""
    p = os.path.join(state, 'state.json')
    if not os.path.exists(p):
        return
    with open(p) as f:
        was = json.load(f).get('port')
    if was is None or was == port:
        return
    old = f'http://localhost:{was}'
    from trigpoint_disc import place as _place
    roles = _place.Place(place_path).roles_in_force() or {}
    held = [k for k in (roles.get('approvers') or {}).values() if getattr(k, 'origin', None) == old]
    with open(p) as f:
        held += [x for x in json.load(f).get('pending', {}).values() if x.get('origin') == old]
    if held:
        raise Refused(400, f'This daemon was started on port {was}, and the passkeys made on its page work only there. '
                           f'Start it with --port {was}.', 'port-changed')


class App:
    def __init__(self, place, log_key, state, port, phone_origin=None, phone_rp_id=None, phone_base=None, relay=None):
        self.port = port
        port_guard(place, state, port)
        rel = None
        if relay:
            from .relay_http import HttpRelay
            rel = HttpRelay(relay)
        self.daemon = Daemon(place, log_key, state, origin=f'http://localhost:{port}', rp_id='localhost',
                             phone_origin=phone_origin, phone_rp_id=phone_rp_id, phone_base=phone_base, relay=rel)
        self.daemon.S['port'] = port; self.daemon.save()
        with open(os.path.join(state, 'port'), 'w') as f: f.write(str(port))
        self.boot_token = secrets.token_urlsafe(24)
        self.door_nonces = {}                    # nonces the door, the runner and the agent have used, oldest first
        self.started = time.time()
        self.sessions = {}                       # session id -> csrf
        self.cli_token = secrets.token_urlsafe(24)
        p = os.path.join(state, 'cli.token')
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f: f.write(self.cli_token)
        self.state = state
        self.rotate_link()
        p = os.path.join(state, 'door.token')            # the door reads it; deployment gives the door's user read
        if not os.path.exists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f: f.write(secrets.token_urlsafe(24))
        with open(p) as f: self.door_token = f.read().strip()
        p = os.path.join(state, 'runner.token')          # the job's runner (owner-side, never the agent) reads it
        if not os.path.exists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f: f.write(secrets.token_urlsafe(24))
        with open(p) as f: self.runner_token = f.read().strip()
        p = os.path.join(state, 'agent.token')           # the agent proposes with it, and does nothing else
        if not os.path.exists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f: f.write(secrets.token_urlsafe(24))
        with open(p) as f: self.agent_token = f.read().strip()
        # the agent's harness hook (or the broker) asks about each tool call with tools.token; a standby approver
        # reads the pause and gives its approval with standby.token. Each can do that and nothing else (D17, D22)
        self.tools_token = self._token(state, 'tools.token')
        self.big_bodies = threading.BoundedSemaphore(2)
        # the tool broker asks with a token of its own, on its own route: the agent's user holds a copy of
        # tools.token (for the hook), so with it alone it could share, use up or close an ask the broker is waiting
        # on. broker.token is read by the broker's user only (D17, the broker); its large bodies have their own two
        self.broker_token = self._token(state, 'broker.token')
        self.broker_big_bodies = threading.BoundedSemaphore(2)
        self.standby_token = self._token(state, 'standby.token')
        # the egress proxy (trigpoint-egress, its own user) asks about each connection the agent makes with a token
        # of its own, on its own route, and nothing else (D24)
        self.egress_token = self._token(state, 'egress.token')
        # the daemon signs its answers to the tool hook with a key only it reads: the hook checks them with the
        # public half, so the agent, which holds a copy of tools.token, can't stand in for a daemon that's down
        # (round 10 red team H2)
        p = os.path.join(state, 'answer.key')
        if not os.path.exists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f: f.write(secrets.token_hex(32))
        with open(p) as f: self.answer_seed = bytes.fromhex(f.read().strip())
        from . import tpcrypto as _C
        pub = _C.ed25519_public(self.answer_seed).hex()
        p = os.path.join(state, 'answer.pub')
        fd = os.open(p + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        with os.fdopen(fd, 'w') as f: f.write(pub + '\n')
        os.replace(p + '.tmp', p)
    @staticmethod
    def _token(state, name):
        p = os.path.join(state, name)
        if not os.path.exists(p):
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'w') as f: f.write(secrets.token_urlsafe(24))
        with open(p) as f: return f.read().strip()
    def open_link(self): return f'http://localhost:{self.port}/open?t={self.boot_token}'
    def rotate_link(self):
        self.boot_token = secrets.token_urlsafe(24)
        p = os.path.join(self.state, 'OPEN_LINK.txt')
        fd = os.open(p + '.tmp', os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, 'w') as f: f.write(self.open_link() + '\n')
        os.replace(p + '.tmp', p)

def _loopback6(port, handler, most):
    """The same port on ::1, held by the daemon too, so no one else can listen there: a browser that tries ::1 first
    for localhost never reaches another's server on the page's port (round 21 deploy H1). None where this machine has
    no IPv6 loopback."""
    import socket
    if not socket.has_ipv6:
        return None
    class S(Bounded):
        address_family = socket.AF_INET6
        def server_bind(self):
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            super().server_bind()
    try:
        s6 = S(('::1', port), handler, most=most)
    except OSError as e:
        import errno
        if e.errno in (errno.EADDRNOTAVAIL, errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
            return None
        raise
    s6.daemon_threads = True
    return s6


class Bounded(ThreadingHTTPServer):
    """A server that holds at most `most` connections at once: one past it is closed at once, so a flood of idle
    connections never takes every file handle the daemon has (round 15 red team M1)."""
    def __init__(self, addr, handler, most=128):
        super().__init__(addr, handler)
        self._slots = threading.BoundedSemaphore(most)
    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try: super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise
    def process_request_thread(self, request, client_address):
        try: super().process_request_thread(request, client_address)
        finally: self._slots.release()


def make_handler(app, agent=False):
    """agent: the handler of the agent's own port, which serves the agent's routes and nothing else (proposals and tool
    calls), so the agent's user can be walled from the local page's port (pass line 1) and still propose (round 6 red
    team L1)."""
    D = app.daemon
    class H(BaseHTTPRequestHandler):
        server_version = 'trigpoint-daemon'; sys_version = ''
        timeout = 60                                  # a request that stalls is dropped, its thread freed (round 5 L3)
        def log_message(self, fmt, *a): pass          # no request bodies or paths in logs

        # ----------------------------------------------------- plumbing
        def send(self, code, body=b'', ctype='application/json', headers=None):
            if isinstance(body, (dict, list)): body = json.dumps(body).encode()
            elif isinstance(body, str): body = body.encode()
            self.send_response(code)
            a = getattr(self, '_answer', None)
            if a:
                headers = dict(headers or {}, **{'X-TP-Answer-Mac': hmac.new(a[0].encode(), b'answer\n%s\n' % a[1].encode() + body, hashlib.sha256).hexdigest()})
                if a[0] in (app.tools_token, app.broker_token):   # signed, so a holder of the token can't forge it (H2)
                    from . import tpcrypto as _C
                    ctx = b'broker-answer' if a[0] == app.broker_token else b'tools-answer'
                    headers['X-TP-Answer-Sig'] = _C.ed25519_sign(app.answer_seed, ctx + b'\n%s\n%s\n' % (a[1].encode(), a[2].encode()) + body).hex()
            n = getattr(self, '_door_nonce', None)
            if n:                                        # the daemon proves itself to the door (round 4 M5)
                headers = dict(headers or {}, **{'X-TP-Daemon-Mac': hmac.new(app.door_token.encode(), b'daemon-answer\n%s\n' % n.encode() + body, hashlib.sha256).hexdigest()})
            self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(body)))
            self.send_header('Cache-Control', 'no-store')
            for k, v in {**SECURITY_HEADERS, **(headers or {})}.items(): self.send_header(k, v)
            self.end_headers(); self.wfile.write(body)
        def fail(self, code, msg): self.send(code, {'error': msg})
        def body(self, limit=70000):
            try: n = int(self.headers.get('Content-Length') or 0)
            except ValueError: raise Refused(400, 'Content-Length is a number.')
            if n < 0: raise Refused(400, 'Content-Length is a number from 0.')       # -1 would read to the end (RT-L3)
            if n > limit: raise Refused(413, 'Too large.')
            if hasattr(self, '_raw'):                    # read once already, to check the owner's proof covers it
                if len(self._raw) > limit: raise Refused(413, 'Too large.')
                return self._raw
            return self.rfile.read(n) if n else b''
        def jbody(self, limit=70000):
            raw = self.body(limit)
            try: return json.loads(raw) if raw else {}
            except ValueError: raise Refused(400, 'Not JSON.')
        def host_ok(self):
            port = app.agent_port if agent else app.port
            return self.headers.get('Host') in (f'localhost:{port}', f'127.0.0.1:{port}', f'[::1]:{port}')
        def session(self):
            for part in (self.headers.get('Cookie') or '').split(';'):
                k, _, v = part.strip().partition('=')
                if k == 'tp_s' and v in app.sessions: return v
            m, n = self.headers.get('X-TP-CLI-Mac', ''), self.headers.get('X-TP-CLI-Nonce', '')
            # a nonce made before this daemon started is never taken: what held the port before it can't replay a
            # command it caught; and the MAC covers the body's digest, so a caught one can't carry another body
            # (round 23 fix reviewer L1)
            if m and _re.fullmatch(r'[0-9]{10}[0-9a-f]{22}', n) and abs(int(n[:10]) - time.time()) < 120 \
                    and int(n[:10]) >= int(app.started) and n not in app.door_nonces:
                if not hasattr(self, '_raw'):
                    self._raw = self.body(300000)
                want = hmac.new(app.cli_token.encode(), b'cli\n%s\n%s\n%s\n%s' % (
                    n.encode(), self.command.encode(), self.path.encode('utf-8', 'surrogateescape'),
                    hashlib.sha256(self._raw).hexdigest().encode()), hashlib.sha256).hexdigest()
                if _eq(m, want):
                    # the owner's commands prove the token without sending it, and the daemon's answer is MACed with
                    # it: whatever else holds the port learns nothing and can't answer (round 22 fixes M1)
                    _remember(app, n)
                    if not getattr(self, '_answer', None):
                        self._answer = (app.cli_token, n, '')
                    return 'cli'
            if _eq(self.headers.get('X-TP-CLI', ''), app.cli_token): return 'cli'
            return None
        def need_session(self, write=False, header=True):
            s = self.session()
            if not s: raise Refused(401, 'Open this page with the link `trigpoint-daemon open --state STATE` prints.')
            # every API call carries the session's second secret, reads too: the cookie alone goes to any port of
            # localhost the browser visits, while this secret stays in the page's own origin (its storage), given
            # only in the open link's fragment, which no server receives (round 22 M2)
            if header and s != 'cli' and not _eq(self.headers.get('X-CSRF', ''), app.sessions[s]):
                raise Refused(403, 'Open this page with a fresh link: `trigpoint-daemon open --state STATE`.')
            return s
        def static(self, rel, base=WEB):
            path = os.path.normpath(os.path.join(base, rel))
            if not path.startswith(os.path.normpath(base)) or not os.path.isfile(path): return self.fail(404, 'Not here.')
            ctype = mimetypes.guess_type(path)[0] or 'application/octet-stream'
            if path.endswith('.js') or path.endswith('.mjs'): ctype = 'text/javascript'
            if path.endswith('.webmanifest'): ctype = 'application/manifest+json'
            extra = {'Service-Worker-Allowed': '/phone/'} if path.endswith('sw.js') else None
            self.send(200, open(path, 'rb').read(), ctype, extra)

        def route(self, method):
            if not self.host_ok(): return self.fail(421, 'Wrong host.')
            u = urllib.parse.urlsplit(self.path); p = u.path; q = dict(urllib.parse.parse_qsl(u.query)); parts = [urllib.parse.unquote(x) for x in p.split('/') if x]
            if agent:
                try:
                    if parts == ['api', 'propose'] or (parts[:2] == ['api', 'tools'] and self.headers.get('X-TP-Kind') == 'tools') or \
                            (parts[:2] == ['api', 'broker'] and self.headers.get('X-TP-Kind') == 'broker') or \
                            (parts[:2] == ['api', 'egress'] and self.headers.get('X-TP-Kind') == 'egress'):
                        return self.api(method, parts[1:], q)
                    _probe(D, 'agent-port-unknown')      # counted onto the record, never a row each (inside M1)
                    return self.fail(404, 'This port serves the agent\'s proposals and tool calls only.')
                except Refused as r:
                    if r.code != 401 and r.why != 'bad-call':
                        # any other refusal on the agent's port (a proposal the disc refused, a body that isn't JSON,
                        # too many proposals...): counted onto the record like the probes; a 401 is counted where it
                        # is made, and a bad call is a row already (inside M1)
                        _probe(D, 'agent-refused')
                    return self.fail(r.code, r.msg)
                except Exception as e:
                    try: return self.fail(500, 'The daemon hit a fault (%s). Nothing was recorded for this request.' % type(e).__name__)
                    except Exception: return
            try:
                # --- the per-boot link
                if p == '/open' and method == 'GET':
                    if not _eq(q.get('t', ''), app.boot_token):
                        if self.session():                # this browser is in already: the page, not an error (stranger L13)
                            self.send_response(303); self.send_header('Location', '/'); self.send_header('Content-Length', '0'); self.end_headers(); return
                        return self.fail(403, 'That link was used already, or is from another start. Run `trigpoint-daemon open --state STATE` for a new one.')
                    sid = secrets.token_urlsafe(24); app.sessions[sid] = secrets.token_urlsafe(24)
                    app.rotate_link()                    # the link opens one session; `trigpoint-daemon open` prints the next
                    # the session's second secret in the fragment: the browser never sends it to any server, and the
                    # page keeps it in its own origin's storage (round 22 M2)
                    self.send_response(303); self.send_header('Location', '/#k=' + app.sessions[sid])
                    self.send_header('Set-Cookie', f'tp_s={sid}; HttpOnly; SameSite=Strict; Path=/')
                    self.send_header('Content-Length', '0'); self.end_headers(); return
                # --- the phone page and the relay (public in the real thing)
                if parts[:1] == ['phone']:
                    rel = '/'.join(parts[1:]) or 'index.html'
                    if rel in ('pair', 'index.html'): rel = 'index.html'
                    return self.static(rel, os.path.join(WEB, 'phone'))
                if parts[:1] in (['vendor'], ['img'], ['shared'], ['fonts']):
                    return self.static('/'.join(parts))
                if parts[:2] == ['relay', 'm'] and len(parts) >= 3 and isinstance(D.relay, Relay):
                    # the stand-in relay only: with a deployed relay, phones reach it themselves, and this port never
                    # carries anything to it (round 6 red team M1)
                    mbox = parts[2]
                    try:
                        int(q.get('after', '0')); w = float(q.get('wait', '0'))
                        if len(parts) == 4: int(parts[3])
                        if not 0 <= w <= 25: raise ValueError
                    except ValueError:
                        return self.fail(400, 'after and seq are numbers; wait is 0 to 25.')
                    # only the owner's signature goes on to the relay: never the page's cookie or a token (round 3 L2)
                    rh = {k: self.headers.get(k) for k in RELAY_HEADERS if self.headers.get(k) is not None}
                    if method == 'PUT' and len(parts) == 3:
                        code, out = D.relay.drop(mbox, self.body(65 * 1024 + 1)); return self.send(code, out)
                    if method == 'GET' and len(parts) == 3:
                        code, out = D.relay.collect(mbox, int(q.get('after', '0')), rh, w); return self.send(code, out)
                    if method == 'DELETE' and len(parts) == 4:
                        code, out = D.relay.ack(mbox, int(parts[3]), rh); return self.send(code, out)
                    return self.fail(405, 'No.')
                # --- the local page
                if p == '/' and method == 'GET':
                    if not self.session():
                        return self.send(401, open(os.path.join(WEB, 'console', 'locked.html'), 'rb').read(), 'text/html; charset=utf-8')
                    return self.static('console/index.html')
                if parts[:1] == ['console'] and method == 'GET': return self.static('/'.join(parts))
                if p == '/events' and method == 'GET': self.need_session(header=False); return self.sse()   # pings only
                if parts[:1] == ['api']: return self.api(method, parts[1:], q)
                return self.fail(404, 'Not here.')
            except Refused as r:
                return self.fail(r.code, r.msg)
            except (BrokenPipeError, ConnectionResetError):
                return
            except Exception as e:
                # every request gets an answer: a fault is a 500 that names its kind, never a dropped connection
                try: return self.fail(500, 'The daemon hit a fault (%s). Nothing was recorded for this request.' % type(e).__name__)
                except Exception: return

        def api(self, method, parts, q):
            if parts[:1] == ['door']:
                return self.door(method, parts[1:])
            if parts[:1] == ['runs'] and self.headers.get('X-TP-Kind') == 'runner':
                return self.runner(method, parts[1:])
            if parts == ['propose']:
                return self.agent_propose(method)
            if parts[:1] == ['tools'] and self.headers.get('X-TP-Kind') == 'tools':
                if method != 'POST': raise Refused(405, 'POST only.')
                # a call's whole input, as the hook reads it (up to HOOK_MAX characters, each up to twelve bytes
                # escaped: an emoji is a surrogate pair, \ud83d\ude00), always fits: a call the daemon can't read
                # would be blocked with no row (round 9 L1, round 11 reader L5). Two at most at once (red 10 M2)
                j = self.proved('tools', app.tools_token, '/'.join(parts), limit=12 * (2 << 20) + 65536)
                if parts == ['tools', 'check']:
                    if 'refuse' in j:
                        # only the broker's route may say the broker stopped a call: the agent's user holds a copy of
                        # tools.token, so on this route it is a bad call, recorded as one (J1 item 5)
                        v = D.tool_call(j.get('server'), j.get('tool'), j.get('to'), None, None, None, _NOINPUT,
                                        bad="the hook's route can't say the tool broker stopped a call (refuse is the "
                                            "broker's alone, on its own route)")
                        raise Refused(400, v.get('line') or 'refused', 'bad-call')
                    return self.send(200, D.tool_call(j.get('server'), j.get('tool'), j.get('to'), j.get('class'), j.get('same'), j.get('preview'), j.get('input', _NOINPUT)))
                if parts == ['tools', 'ask']:
                    return self.send(200, D.ask_status(str(j.get('id', ''))[:32], gone=j.get('gone') is True))
                raise Refused(404, 'No such call.')
            if parts[:1] == ['broker'] and self.headers.get('X-TP-Kind') == 'broker':
                # the tool broker's own route, with broker.token: the same judgement as tools/check, and its asks are
                # its own, never shared with or looked at by a holder of tools.token (the agent's hook)
                if method != 'POST': raise Refused(405, 'POST only.')
                j = self.proved('broker', app.broker_token, '/'.join(parts), limit=12 * (2 << 20) + 65536,
                                sem=app.broker_big_bodies)
                if parts == ['broker', 'check']:
                    # refuse: the broker stopped the call itself (a pin that doesn't match, a mapped destination
                    # missing, a tool it doesn't serve): recorded as refused, never asked or proposed (BL2, BL3, BL6)
                    # who: a digest of the agent's pass and session at the broker: an ask is shared only by one
                    # agent's identical calls (J1 item 9)
                    # same: with refuse, a digest of the call's input, so another call refused for a reason that
                    # passes (busy) isn't this one again (J4 item 8)
                    # rid: the broker's request id, so a check asked again after a lost answer is judged once (J6 17)
                    # count: with refuse forwarder, how many refusals this one report stands for (a caller's minute
                    # of repeats at a forwarder: the broker's outside review M6), 1 to 1,000,000; anything else is a
                    # bad call
                    count = j.get('count', 1)
                    if 'count' in j and (j.get('refuse') != 'forwarder' or not isinstance(count, int) or
                                         isinstance(count, bool) or not 1 <= count <= 10 ** 6):
                        raise Refused(400, 'count is a whole number from 1 to 1,000,000, sent only with refuse '
                                      'forwarder.', 'bad-call')
                    return self.send(200, D.tool_call(j.get('server'), j.get('tool'), j.get('to'), j.get('class'), j.get('same') if j.get('refuse') else None, None, j.get('input', _NOINPUT), refuse=j.get('refuse'), caller='broker', who=j.get('who'), rid=j.get('rid'), map_sha256=j.get('map_sha256'), count=count))
                if parts == ['broker', 'ask']:
                    # refuse with gone: the broker closed its ask because the call's server moved (J2 item 3)
                    # rid: the broker's call's request id, so the poll that took an allow is answered again (J6 17)
                    return self.send(200, D.ask_status(str(j.get('id', ''))[:32], gone=j.get('gone') is True, caller='broker', refuse=j.get('refuse'), rid=j.get('rid'), mine=j.get('mine') is True))
                if parts == ['broker', 'stopped']:
                    # a call the daemon judged (ran, or an allowed ask) that the broker stopped before it was sent:
                    # that one call marked stopped, by the id the daemon gave it, never judged again (J2 item 3);
                    # an ask by the request id of the call that took its allow, never another's (J15 item 2)
                    return self.send(200, D.broker_stopped(call=j.get('call'), ask=j.get('ask'), refuse=j.get('refuse'), rid=j.get('rid')))
                if parts == ['broker', 'maps']:
                    # the broker's pinned maps' sha256 and whether each pin holds, when it starts and after each pin
                    # (J22 BX-M1): status and the page say what judge does with the map the broker pins now
                    return self.send(200, D.broker_maps(j.get('maps')))
                if parts == ['broker', 'confirm']:
                    # a call the broker held after its verdict or its allow past the ran path's short window, asked
                    # about again right before it is sent: still not paused, and the list still lets it run? If not,
                    # it is marked stopped, one row naming it, as on the stopped route (J4 item 2)
                    return self.send(200, D.broker_confirm(call=j.get('call'), ask=j.get('ask'), rid=j.get('rid')))
                raise Refused(404, 'No such call.')
            if parts[:1] == ['egress'] and self.headers.get('X-TP-Kind') == 'egress':
                # the egress proxy's own route (D24): before each connection goes out, while it runs, when it ends
                if method != 'POST': raise Refused(405, 'POST only.')
                j = self.proved('egress', app.egress_token, '/'.join(parts))
                N = D.net
                try:
                    if parts == ['egress', 'open']:
                        v = N.open(j.get('cid'), j.get('host'), j.get('port'), j.get('kind'), j.get('boot'),
                                   ask=j.get('ask'))
                        if j.get('ask') and v.get('verdict') == 'allowed':
                            D.save()                     # the ask is used: kept so, over a restart
                        return self.send(200, v)
                    if parts == ['egress', 'more']:
                        return self.send(200, N.more(j.get('cid'), j.get('up'), j.get('down')))
                    if parts == ['egress', 'ip']:
                        N.ip(j.get('cid'), j.get('ip'))
                        return self.send(200, {'ok': True})
                    if parts == ['egress', 'close']:
                        return self.send(200, N.close(j.get('cid'), j.get('up'), j.get('down'), j.get('why'),
                                                      j.get('ip'), measured=j.get('measured') is True,
                                                      host=j.get('host'), port=j.get('port')))
                    if parts == ['egress', 'refused']:
                        return self.send(200, N.refused_batch(j.get('items')))
                    if parts == ['egress', 'hello']:
                        b = j.get('boot')
                        # (not _re here: api() imports re as _re further down, which makes the name local to it)
                        if not (isinstance(b, str) and 8 <= len(b) <= 32 and all(c in '0123456789abcdef' for c in b)):
                            raise Refused(400, 'boot is 8 to 32 hex digits.', 'bad-call')
                        return self.send(200, N.hello(b))
                    if parts == ['egress', 'ask']:
                        return self.send(200, D.net_ask_status(j.get('ask')))
                except ValueError as e:
                    raise Refused(400, str(e), 'bad-call') from None
                raise Refused(404, 'No such call.')
            if parts[:1] == ['standby'] and self.headers.get('X-TP-Kind') == 'standby':
                if method != 'POST': raise Refused(405, 'POST only.')
                j = self.proved('standby', app.standby_token, '/'.join(parts))
                if parts == ['standby', 'view']: return self.send(200, D.standby_view())
                if parts == ['standby', 'approve']:
                    return self.send(200, D.standby_approve(str(j.get('hash', '')), j.get('approval') or {}))
                raise Refused(404, 'No such call.')
            write = method in ('POST', 'DELETE', 'PUT')
            s = self.need_session(write)
            j = self.jbody(300000) if write else {}          # a paper of 256 KB fits (round 4 L3)
            r = lambda x: self.send(200, x)
            surface = 'cli' if s == 'cli' else 'local page'
            if parts == ['session'] and method == 'GET':
                return r({'agent': D.agent_name(), 'disc': D.disc_id(),
                          'rp_id': D.rp_id, 'credentials': D.local_credentials()})
            if parts == ['today']: return r(D.today())
            if parts == ['proposals'] and method == 'GET': return r(D.proposals())
            if len(parts) == 2 and parts[0] == 'proposals' and method == 'GET':
                try: cl = json.loads(q['classes']) if q.get('classes') else None
                except ValueError: cl = None
                return r(D.proposal_view(parts[1], cl if isinstance(cl, dict) else None))
            if len(parts) == 3 and parts[0] == 'proposals' and parts[2] == 'decline' and method == 'POST':
                return r(D.decline_view(parts[1], j.get('reason'), j.get('line', '')))
            if len(parts) == 3 and parts[0] == 'proposals' and parts[2] == 'close' and method == 'POST':
                return r(D.close_unput(parts[1], surface))
            if len(parts) == 3 and parts[0] == 'proposals' and parts[2] == 'carry' and method == 'POST':
                return r(D.carry_paper(parts[1], j.get('content')))
            if len(parts) == 2 and parts[0] == 'decisions' and method == 'GET':
                import re as _re
                if not _re.fullmatch(r'[0-9a-f]{64}', parts[1]): raise Refused(400, "That isn't a decision hash.")
                return r(D.k.decision_file(parts[1]))
            if parts == ['approve'] and method == 'POST':
                return r(D.approve(str(j.get('hash', '')), j.get('approval') or {}, surface))
            if parts == ['record'] and method == 'GET': return r(D.record(q.get('kind') or None))
            if parts == ['record', 'check'] and method == 'POST': return r(D.check_record())
            if parts == ['disc', 'export'] and method == 'POST':
                return r(D.export_disc(os.path.join(D.state_dir, 'exports')))
            if parts == ['limits'] and method == 'GET':
                return r({'caps': D.gate.caps(), 'latch': D.k.latch(), 'unsigned': D.gate.unsigned(),
                          'jobs_seen': sorted({x['job'] for x in D.gate.s['runs'].values()}),
                          'owner_tz': D.digest_settings().get('tz'),
                          # what each unsigned default is, so the owner knows what they would sign (round 18 L6)
                          'standby_problem': __import__('trigpoint_daemon.standby', fromlist=['x']).standby_problem(
                              D.gate.caps()['standby']) if D.gate.caps().get('standby') is not None else None,
                          'suggest_ask': T.suggest_ask(D.gate.tools()),      # only a list it can read (r25 L2)
                          'tools_problem': _tools_problem(D.gate.caps().get('tools')),          # round 26 L5
                          # signed entries whose GitHub path is now compared in its letter case (J5 item 6)
                          'case_notes': T.case_notes(D.gate.tools()),
                          'canon_notes': T.canon_notes(D.gate.tools()),                       # J8 low FR-L3
                          # entries of GitHub's reads judged at the repo that name a path inside it (J6 item 1)
                          'repo_read_notes': T.repo_read_notes(D.gate.tools()),
                          # for each ask entry inside a repo, which of its tool's calls it catches (J19 item 1)
                          'ask_notes': T.ask_notes(D.gate.tools()),
                          # to/any entries inside a repo of tools whose shape isn't known yet (J20 item 1)
                          'shape_notes': T.shape_notes(D.gate.tools()),
                          'defaults': dict({k: v for k, v in L.DEFAULTS.items()},
                                           **{'tools.limits.' + k: v for k, v in T.LIMITS.items()}),
                          'standby_keys': sum(1 for k in D.k.approvers().values() if getattr(k, 'scope', None) is not None)})
            if parts == ['limits'] and method == 'POST': return r(D.caps_view(j.get('caps')))
            # the signed allowlist (D24): what is in force and tried, a change of lines to sign, the record's hosts
            if parts == ['net'] and method == 'GET': return r(D.net_view())
            if parts == ['net', 'change'] and method == 'POST':
                return r(D.net_change(j.get('add'), j.get('remove'), j.get('fields'), keep=j.get('keep') is True,
                                      sources=j.get('sources'), origins=j.get('origins'), typed=j.get('typed'),
                                      ticked=j.get('ticked'), origin_ids=j.get('origin_ids')))
            if parts == ['net', 'reset-state'] and method == 'POST': return r(D.net_reset_state())
            if parts == ['net', 'pending', 'clear'] and method == 'POST': return r(D.net_pending_clear())
            if parts == ['net', 'tried', 'clear'] and method == 'POST': D.net.tried_clear(); return r({'ok': True})
            if parts == ['net', 'tick'] and method == 'POST':
                return r(D.net_tick(j.get('key'), j.get('on'), j.get('what') or 'add'))
            if parts == ['net', 'record'] and method == 'GET': return r(D.net_record_hosts())
            if parts == ['digest'] and method == 'GET': return r(D.digest_view() | {'settings': D.digest_settings()})
            if parts == ['digest'] and method == 'POST': return r(D.set_digest(j.get('hour'), j.get('tz')))
            if len(parts) == 3 and parts[0] == 'asks' and parts[2] == 'decline' and method == 'POST':
                return r(D.ask_decline(parts[1]))
            if parts == ['latch', 'pause'] and method == 'POST':
                return r(D.pause(by='the owner' if s != 'cli' else 'the terminal', surface=surface,
                                 reason=str(j.get('reason') or 'no reason given')[:280]))
            if parts == ['latch', 'lift'] and method == 'GET': return r(D.lift_view())
            if parts == ['latch', 'keep'] and method == 'GET': return r(D.lift_view('keep'))
            if parts[:1] == ['runs'] and method == 'POST':
                return r(D.runs(parts[1:], j))
            if parts == ['approvers'] and method == 'GET': return r(D.approvers_view())
            if len(parts) == 3 and parts[0] == 'approvers' and parts[2] == 'decision' and method == 'GET':
                return r(D.pending_decision(parts[1]))
            if len(parts) == 3 and parts[0] == 'approvers' and parts[2] == 'remove' and method == 'POST':
                return r(D.remove_approver(parts[1]))
            if len(parts) == 3 and parts[0] == 'approvers' and parts[1] == 'removing' and method == 'POST':
                return r(D.removal_decision(parts[2]))
            if len(parts) == 4 and parts[0] == 'approvers' and parts[1] == 'removing' and parts[3] == 'withdraw' and method == 'POST':
                return r(D.withdraw_removal(parts[2]))
            if parts == ['approvers', 'standby'] and method == 'POST' and s == 'cli':
                return r(D.add_standby(j.get('entry')))
            if parts == ['approvers', 'owner-approval'] and method == 'POST':
                return r(D.record_owner_approval(j))
            if parts == ['mac', 'register', 'start'] and method == 'POST': return r(D.mac_register_start())
            if parts == ['mac', 'register', 'finish'] and method == 'POST':
                return r(D.mac_register_finish(j.get('ceremony'), j.get('attestationObject'), j.get('clientDataJSON'),
                                               j.get('label')))
            if parts == ['devices'] and method == 'GET':
                return r([{k: d[k] for k in ('id', 'name', 'paired', 'last_seen')} | {'approver': D._device_is_approver(d), 'state': D.device_state(d)}
                          for d in D.S['devices'] if d.get('active')])
            if len(parts) == 2 and parts[0] == 'devices' and method == 'DELETE': return r(D.unpair(parts[1]))
            if parts == ['pair', 'start'] and method == 'POST': return r(D.pair_start())
            if len(parts) == 2 and parts[0] == 'pair' and method == 'GET': return r(D.pair_status(parts[1]))
            if len(parts) == 3 and parts[0] == 'pair' and parts[2] == 'confirm' and method == 'POST':
                return r(D.pair_confirm(parts[1], bool(j.get('match'))))
            if app.dev and parts == ['dev', 'relay'] and method == 'POST':
                D.relay.down = bool(j.get('down')); D.notify('relay'); return r({'ok': True, 'down': D.relay.down})
            if app.dev and parts == ['dev', 'relay'] and method == 'GET': return r({'down': D.relay.down})
            if app.dev and parts == ['dev', 'tampered-sync'] and method == 'POST': return r(D.dev_tampered_sync(str(j.get('mode') or 'text')))
            raise Refused(404, 'No such call.')

        def door(self, method, parts):
            """The door's own route: before each call it forwards, and after each reply. Its own token, so the
            door can't use the owner's routes, nor the owner's session the door's."""
            # the door never sends its token: it proves it holds it, with an HMAC of a fresh nonce, the path and the
            # body; a nonce is taken once (round 4 M5)
            nonce = self.headers.get('X-TP-Door-Nonce', '')
            raw = self.body() if method == 'POST' else b''
            want = hmac.new(app.door_token.encode(), b'door-ask\n%s\n%s\n' % (nonce.encode('ascii', 'replace'), '/'.join(parts).encode()) + raw, hashlib.sha256).hexdigest()
            if not (_fresh(app, nonce) and _eq(self.headers.get('X-TP-Door-Mac', ''), want)) or nonce in app.door_nonces:
                _probe(D, 'not-the-door')
                raise Refused(401, 'Not the door.')
            _remember(app, nonce)
            self._door_nonce = nonce
            try: j = json.loads(raw) if raw else {}
            except ValueError: raise Refused(400, 'Not JSON.')
            if not isinstance(j, dict): raise Refused(400, 'Not a JSON object.')
            if parts == ['check'] and method == 'POST':
                mt = j.get('max_tokens')
                if isinstance(mt, bool) or not (mt is None or isinstance(mt, (int, float))):
                    mt = None
                elif isinstance(mt, float) and not (mt < 1e12):   # inf, nan, huge: over any reply limit (round 3 L9)
                    mt = 10 ** 12
                # the door says how long it waits (its own timeout), counted from when this request arrived; the
                # door of an older build sends nothing, and 2 s is its default (round 19 state M4)
                ws = j.get('wait_s')
                ws = float(ws) if isinstance(ws, (int, float)) and not isinstance(ws, bool) and 0 < ws < 600 else 2.0
                try:
                    hold = D.gate.check(str(j.get('model', ''))[:200], mt, deadline=self._arrived + ws - 0.1)
                    return self.send(200, {'ok': True, 'hold': hold})
                except Exception as e:
                    line = getattr(e, 'line', None) or 'refused: the limits could not be read (%s)' % type(e).__name__
                    D.notify('latch'); D.broadcast_state(only_if_paused_moved=True)   # never waits for the relay (M7)
                    return self.send(200, {'ok': False, 'line': line})
            if parts == ['peek'] and method == 'POST':
                # paused, or the place unsound? Nothing is held, counted or paused by asking (round 6 L10)
                try:
                    D.gate.sound()
                    D.gate._check_latch()
                    return self.send(200, {'ok': True})
                except Exception as e:
                    return self.send(200, {'ok': False, 'line': getattr(e, 'line', None) or 'refused: %s' % type(e).__name__})
            if parts == ['settle'] and method == 'POST':
                usd, out = j.get('usd'), j.get('out_tokens')
                if usd is not None and (isinstance(usd, bool) or not isinstance(usd, (int, float)) or usd != usd
                                        or usd < 0 or usd > 1000):
                    raise Refused(400, 'usd is a number from 0 to 1000, or null (no reply was read).')
                cut = j.get('cut') if isinstance(j.get('cut'), str) else None
                if isinstance(out, bool) or not (out is None or isinstance(out, int)):
                    out = None
                try:
                    D.gate.settle(str(j.get('hold', '')), None if usd is None else float(usd), out, cut=cut)
                except Exception as e:
                    if getattr(e, 'line', None):
                        D.notify('latch'); D.broadcast_state(only_if_paused_moved=True)
                        return self.send(200, {'ok': True, 'line': e.line})
                    raise
                return self.send(200, {'ok': True})
            if parts == ['release'] and method == 'POST':
                D.gate.release(str(j.get('hold', '')))
                return self.send(200, {'ok': True})
            if parts == ['refused'] and method == 'POST':
                # the door's own refusals, counted onto the record (inside H2)
                try:
                    return self.send(200, D.gate.door_refused(j.get('refusals'), j.get('lost') or 0))
                except ValueError as e:
                    raise Refused(400, str(e))
            raise Refused(404, 'No such call.')

        def agent_propose(self, method):
            """The agent's one route: a proposal, written into the place by the daemon (which holds its log key; the
            agent never writes the place, SPEC 16) (round 4 H1, H2, M3)."""
            if method != 'POST':
                raise Refused(405, 'POST only.')
            j = self.proved('agent', app.agent_token, 'propose')
            return self.send(200, D.agent_propose(j.get('id'), j.get('target'), j.get('text'), j.get('summary')))

        def proved(self, kind, token, path, limit=300000, sem=None):
            """The body of a request from a holder of a token that never travels: X-TP-Kind, a fresh X-TP-Nonce and
            X-TP-Mac, an HMAC under the token of the kind, the nonce, the path and the body. The answer carries
            X-TP-Answer-Mac, so a caller knows it was the daemon that answered (round 4 M5)."""
            nonce = self.headers.get('X-TP-Nonce', '')
            try: n = int(self.headers.get('Content-Length') or 0)
            except ValueError: n = -1
            if n > 300000:
                # a large body is read only from a holder of the token (an HMAC of its length, checked before a byte
                # of it is read), and only a few at once: nobody holds the daemon's memory open (round 10 red M2)
                lw = hmac.new(token.encode(), b'%s-len\n%s\n%s\n%d' % (kind.encode(), nonce.encode('ascii', 'replace'), path.encode(), n), hashlib.sha256).hexdigest()
                if self.headers.get('X-TP-Kind') != kind or not _fresh(app, nonce) or not _eq(self.headers.get('X-TP-Len-Mac', ''), lw):
                    _probe(D, 'not-the-' + kind)
                    raise Refused(401, 'Not the %s.' % kind)
                sem = sem or app.big_bodies
                if not sem.acquire(blocking=False):
                    raise Refused(503, 'Busy with other large calls: try again.')
                self._big_held = sem                     # held until the answer is sent, not just read (r11 M3)
                raw = self.body(limit)
            else:
                raw = self.body(limit)
            want = hmac.new(token.encode(), b'%s-ask\n%s\n%s\n' % (kind.encode(), nonce.encode('ascii', 'replace'), path.encode()) + raw, hashlib.sha256).hexdigest()
            if self.headers.get('X-TP-Kind') != kind or not _fresh(app, nonce) or not _eq(self.headers.get('X-TP-Mac', ''), want) \
                    or nonce in app.door_nonces:
                _probe(D, 'not-the-' + kind)
                raise Refused(401, 'Not the %s.' % kind)
            _remember(app, nonce)
            self._answer = (token, nonce, hashlib.sha256(raw).hexdigest())   # the answer binds the call (r11 M1)
            bare = _STRINGS.sub(b'""', raw) if raw.count(b'[') + raw.count(b'{') > 200000 else b''
            if bare.count(b'[') + bare.count(b'{') > 200000:      # brackets in text are text (round 21 L1)
                # more objects than any input the hook can judge (it stops at 5,000 values): refused before the
                # parse, which would hold hundreds of MB (round 19 state L5)
                raise Refused(413, 'Too many objects in one call to judge.')
            try: j = json.loads(raw) if raw else {}
            except ValueError: raise Refused(400, 'Not JSON.')
            if not isinstance(j, dict): raise Refused(400, 'Not a JSON object.')
            return j

        def runner(self, method, parts):
            """The job's runner marks runs with its own token: it can do that and nothing else (M5)."""
            if method != 'POST':
                raise Refused(405, 'POST only.')
            return self.send(200, D.runs(parts, self.proved('runner', app.runner_token, 'runs/' + '/'.join(parts))))

        def sse(self):
            qu = queue.Queue(maxsize=100); D.listeners.append(qu)
            self.send_response(200)
            for k, v in {'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', **SECURITY_HEADERS}.items(): self.send_header(k, v)
            self.end_headers()
            try:
                self.wfile.write(b'event: hello\ndata: {}\n\n'); self.wfile.flush()
                while True:
                    try: what = qu.get(timeout=15)
                    except queue.Empty: self.wfile.write(b': keep-alive\n\n'); self.wfile.flush(); continue
                    self.wfile.write(f'event: changed\ndata: {json.dumps({"what": what})}\n\n'.encode()); self.wfile.flush()
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            finally:
                if qu in D.listeners: D.listeners.remove(qu)

        def do_GET(self): self.route('GET')
        def do_POST(self):
            self._arrived = time.time()                  # the door's wait is counted from here (round 19 M4)
            try: self.route('POST')
            finally:
                held = getattr(self, '_big_held', None)
                if held:
                    self._big_held = None
                    held.release()
        def do_PUT(self): self.route('PUT')
        def do_DELETE(self): self.route('DELETE')
    return H

def serve(place, log_key, state, port=7781, dev=False, phone_origin=None, phone_rp_id=None, phone_base=None,
          relay=None, agent_port=None):
    os.umask(0o077)                                  # everything the daemon writes is its user's alone (H5)
    os.makedirs(state, mode=0o700, exist_ok=True)
    if os.stat(state).st_mode & 0o777 != 0o700:
        os.chmod(state, 0o700)
    # the place is the daemon's alone: only the holder of its log key writes it (the disc's SPEC 16); the agent
    # proposes through the daemon (round 4 H1)
    if os.stat(place).st_mode & 0o777 != 0o700:
        os.chmod(place, 0o700)                       # only when needed: a chmod moves the folder's change time, and
                                                     # the next start couldn't see a clean stop's note (round 20 L1)
    # one daemon to a state folder, and the port taken, before anything in the state is written (round 3 M2)
    import fcntl
    lockf = open(os.path.join(state, 'daemon.lock'), 'a')
    try: fcntl.flock(lockf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError: raise Refused(409, f'A daemon is already running on {state}. Stop it first; this one changed nothing in the place or the state it found.', 'running')
    placefd = os.open(place, os.O_RDONLY)            # and one daemon to a place, whatever its state folder (round 4 M3)
    try: fcntl.flock(placefd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError: raise Refused(409, f'A daemon is already keeping {place}. Stop it first; this one changed nothing in the place or the state it found.', 'running')
    try: srv = Bounded(('127.0.0.1', port), BaseHTTPRequestHandler, most=384)   # more room for the owner (r16 L3)
    except OSError as e: raise Refused(409, f'Port {port} is taken ({e.strerror}); nothing was changed.', 'port-taken')
    srv.daemon_threads = True
    agent_port = agent_port or port + 1
    try: asrv = Bounded(('127.0.0.1', agent_port), BaseHTTPRequestHandler, most=32)
    except OSError as e: raise Refused(409, f'The agent\'s port {agent_port} is taken ({e.strerror}); nothing was changed.', 'port-taken')
    asrv.daemon_threads = True
    try:
        srv6 = _loopback6(port, BaseHTTPRequestHandler, 384)
        asrv6 = _loopback6(agent_port, BaseHTTPRequestHandler, 32)
    except OSError as e:
        raise Refused(409, f'Port {port} or {agent_port} is taken on ::1 ({e.strerror}): something else listens on this '
                           f'computer\'s IPv6 loopback, where a browser may look first; nothing was changed.', 'port-taken')
    app = App(os.path.abspath(place), os.path.abspath(log_key), os.path.abspath(state), port, phone_origin,
              phone_rp_id, phone_base, relay)
    app.dev = dev
    app._lock_file = lockf
    srv.RequestHandlerClass = make_handler(app)
    if srv6:
        srv6.RequestHandlerClass = srv.RequestHandlerClass
        threading.Thread(target=srv6.serve_forever, daemon=True).start()
    app.agent_port = agent_port
    with open(os.path.join(app.state, 'agent_port'), 'w') as f: f.write(str(agent_port))
    asrv.RequestHandlerClass = make_handler(app, agent=True)
    threading.Thread(target=asrv.serve_forever, daemon=True).start()
    if asrv6:
        asrv6.RequestHandlerClass = asrv.RequestHandlerClass
        threading.Thread(target=asrv6.serve_forever, daemon=True).start()
    # the one-use link carries its token: printed only to a terminal, never into a service's journal (box test B1)
    try: tty = sys.stdout.isatty()
    except (AttributeError, ValueError): tty = False
    if tty:
        print(f"Trigpoint daemon for {app.daemon.agent_name()} on 127.0.0.1:{port} (the agent's port: {agent_port})\n\nOpen the local page:\n  {app.open_link()}\n",
              flush=True)
    else:
        print(f"Trigpoint daemon for {app.daemon.agent_name()} on 127.0.0.1:{port} (the agent's port: {agent_port}). "
              f"For a link that opens the local page once, run: trigpoint-daemon open --state {app.state}", flush=True)
    # a signed tool list the daemon can't read refuses every tool call (fail closed): said at start, so it is in the
    # journal, as well as on the page (box test B3)
    # without saying why: the reason can quote the signed destinations (people's addresses), which never go into the
    # journal; the Limits page says why (J8 item 10)
    if T.signed_problem(app.daemon.gate.caps().get('tools')):
        print("The signed tool list can't be read, so every tool call is refused, and nothing is proposed over it, "
              "until the owner signs one that can: the local page's Limits says why.", file=sys.stderr, flush=True)
    import signal
    def _term(signum, frame): raise KeyboardInterrupt
    try: signal.signal(signal.SIGTERM, _term)        # a service stop is a clean stop too (round 15 stranger M1)
    except ValueError: pass
    try: srv.serve_forever()
    except KeyboardInterrupt: pass
    finally:
        # a clean stop signs what it wrote, so the place passes its checker while the daemon is down (round 15 M1)
        try: app.daemon.net.stopping()                # an unreadable state's totals, one row (round 7 review, L2)
        except Exception: pass
        try: app.daemon.k.leave()                     # and notes how it left the place (round 19 state M3)
        except Exception: pass
