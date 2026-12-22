# SPDX-License-Identifier: Apache-2.0
"""The forwarder: where a service's login is added, outside the server that uses it (PREREG Amendment 6).

Each upstream server is given a stand-in of its login's shape and an API base on this machine's loopback
(GITHUB_HOST=http://127.0.0.1:PORT, SLACK_API_BASE=http://127.0.0.1:PORT/api). The broker listens there, one port a
service, as its own user. A request is served only when:

  - the connection comes from the server's own OS user (its uid, read from /proc/self/net/tcp before a byte is read);
    any other caller, the agent's user among them, is refused and reported (on_refused: a refused row on the record);
  - its path is one of the service's own (ROUTES): each maps to a fixed https host, never one the request names;
  - it carries the server's stand-in, and the server's pin matches (armed).

Then its Authorization header is replaced with the real login, read fresh for each request (login(): the sealed
store's, or a short-lived token's file), and it is sent over TLS (through the egress proxy when one is set). A
redirect to the same host is sent back by its loopback path; one to any other host is refused, never followed. The
listed forms of the login (backstop.forms) are masked, same length, in what comes back, so a service echoing it never
puts it in the server's memory. Errors and log lines are fixed words, a status and a path: never a header."""
import http.client
import http.server
import os
import socket
import ssl
import threading
import urllib.parse

from .backstop import forms

ROUTES = {
    "github": (("/api/v3/", "api.github.com", "/"), ("/api/graphql", "api.github.com", "/graphql"),
               ("/api/uploads/", "uploads.github.com", "/"), ("/raw/", "raw.githubusercontent.com", "/")),
    "slack": (("/api/", "slack.com", "/api/"),),
}
HOSTS = {s: frozenset(h for _, h, _ in r) for s, r in ROUTES.items()}
BODY_MAX = 32 << 20
TIMEOUT_S = 120
SLOTS = 32                      # connections a forwarder serves at once; past it, one more is answered 503 and closed
DROP = {"authorization", "host", "connection", "keep-alive", "proxy-authorization", "proxy-connection", "te",
        "trailer", "transfer-encoding", "upgrade", "accept-encoding", "content-length", "forwarded",
        "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "cookie"}


def peer_uid(sock):
    """The uid owning the other end of an accepted loopback TCP connection, or None (gone, or not found)."""
    lhost, lport = sock.getsockname()[:2]
    rhost, rport = sock.getpeername()[:2]
    if lhost != "127.0.0.1" or rhost != "127.0.0.1":
        return None
    want = ("0100007F:%04X" % rport, "0100007F:%04X" % lport)
    try:
        with open("/proc/self/net/tcp") as f:     # readable under the unit's ProcSubset=pid
            next(f)
            for line in f:
                p = line.split()
                if (p[1], p[2]) == want and p[3] == "01":       # the caller's own socket, established
                    return int(p[7])
    except (OSError, ValueError, IndexError, StopIteration):
        pass
    return None


def route(service, path):
    """(host, upstream path) for a loopback path of the service's, or None."""
    for pre, host, to in ROUTES[service]:
        if pre.endswith("/"):
            if path.startswith(pre):
                return host, to + path[len(pre):]
        elif path == pre or path.startswith(pre + "?"):
            return host, to + path[len(pre):]
    return None


def back(service, host, location):
    """The loopback path for a redirect's Location on the same host and one of the service's routes, or None."""
    u = urllib.parse.urlsplit(location)
    if u.netloc and (u.scheme != "https" or u.hostname != host or u.port not in (None, 443)):
        return None
    for pre, h, to in ROUTES[service]:
        if h == host and (u.path.startswith(to) if to.endswith("/") else u.path == to):
            return pre + u.path[len(to):] + ("?" + u.query if u.query else "")
    return None


class Masker:
    """Masks the listed forms of a login, same length, in a stream of bytes cut anywhere."""

    def __init__(self, login):
        self.pats = sorted({f.encode() for f in forms(login)}, key=len, reverse=True)
        self.keep = max(len(p) for p in self.pats) - 1
        self.pend = b""

    def text(self, s):
        """A header's value, masked the same way."""
        b = s.encode("latin-1", "replace")
        for p in self.pats:
            b = b.replace(p, b"x" * len(p))
        return b.decode("latin-1")

    def feed(self, data, last=False):
        buf = self.pend + data
        for p in self.pats:
            buf = buf.replace(p, b"x" * len(p))
        cut = len(buf) if last else max(0, len(buf) - self.keep)
        self.pend = buf[cut:]
        return buf[:cut]


def _close_with(sock, status):
    """A short answer and the connection closed, on the accepting thread: never a thread, never a wait."""
    try:
        sock.setblocking(False)
        sock.send(b"HTTP/1.0 " + status + b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class _Server(http.server.ThreadingHTTPServer):
    """Whose connection it is, known on the accepting thread before anything is read: anyone but the server's own
    user is answered 403 there and closed, with no thread of its own (a flood costs an accept and a close each); the
    server's own connections take one of SLOTS threads, and one past them is answered 503 and closed (review M3)."""

    def process_request(self, request, client_address):
        fw = self.fw
        try:
            ok, who = fw.who(request)
        except OSError:
            ok, who = False, "unknown"
        if not ok:
            fw.on_refused(fw.service, who)
            return _close_with(request, b"403 Forbidden")
        if not fw._slots.acquire(blocking=False):
            fw.on_refused(fw.service, who + ", past its %d connections at once" % SLOTS)
            return _close_with(request, b"503 Service Unavailable")
        try:
            super().process_request(request, client_address)
        except BaseException:
            fw._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.fw._slots.release()


class Forwarder:
    """One service's listener. arm(stand_in, login, uid) lets a server's requests through; disarm() refuses them."""

    def __init__(self, service, port, uid, log=None, on_refused=None, proxy=None, to=None, mark=None):
        if service not in ROUTES:
            raise ValueError("the forwarder serves %s only" % ", ".join(sorted(ROUTES)))
        self.service, self.port, self.log = service, int(port), log or (lambda line: None)
        self.on_refused = on_refused or (lambda service, uid: None)
        self.proxy = proxy                       # ("127.0.0.1", 785): the egress proxy, CONNECT only
        self.to = to                             # a bench's fake service ("127.0.0.1", port): plain HTTP, loopback only
        if to is not None and to[0] != "127.0.0.1":
            raise ValueError("a forwarder's test service is on the loopback")
        self.uid = uid                           # the server's own OS user: the one caller served
        self.mark = mark                         # on a box: the wall's mark on that user's connections (who())
        self._armed = None
        self._mu = threading.Lock()
        self._stop_mu = threading.Lock()
        self._slots = threading.BoundedSemaphore(SLOTS)
        fw = self

        class H(http.server.BaseHTTPRequestHandler):
            def setup(self):
                super().setup()
                self.connection.settimeout(TIMEOUT_S)

            def log_message(self, *a):
                pass

            def _do(self):
                fw.forward(self)
            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = do_HEAD = _do

            def send_error(self, code, message=None, explain=None):
                """http.server's own errors (a request line it can't read, one of HTTP/0.9's shape) in the
                forwarder's fixed words, never its HTML page: an HTTP/0.9 request gets no reply at all, closed."""
                self.close_connection = True
                if getattr(self, "request_version", "HTTP/0.9") == "HTTP/0.9" or not getattr(self, "command", None):
                    return
                body = b"forwarder: a request it can't read\n"
                try:
                    self.wfile.write(b"HTTP/1.0 %d Bad Request\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n"
                                     b"Connection: close\r\n\r\n" % (400 if code >= 500 else code, len(body)) + body)
                except OSError:
                    pass

            def fail(self, code, what):
                fw.log("forwarder %s: %d %s %s" % (fw.service, code, self.command, self.path.split("?")[0][:200]))
                body = ("forwarder: %s\n" % what).encode()
                self.send_response_only(code)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        self.server = _Server(("127.0.0.1", self.port), H, bind_and_activate=False)
        self.server.fw = self
        self.server.daemon_threads = True
        self.server.allow_reuse_address = True

    def start(self):
        self.server.server_bind()
        self.server.server_activate()
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True,
                                        name="fwd-" + self.service)
        self._thread.start()
        return self

    def stop(self):
        """Refuses from now on, ends the loop, closes the listening socket and joins the loop's thread: once any call
        returns, the port is free. Two callers at once (the broker's stop and serve's) each wait for that, never
        returning while the loop still polls the socket (a socket closed under a poll stays bound until it wakes).
        The listener is shut down before it is closed: a process forked at that moment by any thread (a server's start,
        between fork and exec) holds a copy of every descriptor, and a socket only closed would go on listening, its
        port taken, until that child closed its copies; shut down, it stops listening at once, every copy with it."""
        self.disarm()
        with self._stop_mu:
            t, self._thread = self.__dict__.get("_thread"), None
            if t is not None:
                self.server.shutdown()
                t.join(10)
            try:
                self.server.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass                                     # never listened, or already closed
            self.server.server_close()

    def who(self, conn):
        """(served, who it is), before a byte is read. With a mark (a box): the wall marks the server's user's
        connections to this port (nft: meta skuid ... meta mark set), and the kernel gives an accepted connection its
        SYN's mark (net.ipv4.tcp_fwmark_accept=1); only the root of the box sets either, and the unit's AppArmor
        profile keeps the socket tables out of reach. Without (the bench): the caller's uid in /proc/self/net/tcp."""
        if self.mark is not None:
            m = conn.getsockopt(socket.SOL_SOCKET, socket.SO_MARK)
            return m == self.mark, "mark %#x" % m
        uid = peer_uid(conn)
        return uid is not None and uid == self.uid, "uid %s" % uid

    def arm(self, stand_in, login):
        """login: a callable giving the real login now (read for each request)."""
        with self._mu:
            self._armed = {"stand_in": stand_in, "login": login}

    def disarm(self, stand_in=None):
        """Refuse from now on; with stand_in, only if that is what it is armed for (a server's own release never
        disarms the server started after it: review L2)."""
        with self._mu:
            if stand_in is None or (self._armed or {}).get("stand_in") == stand_in:
                self._armed = None

    def connect(self, host):
        """A connection to one of the service's own hosts: TLS, through the egress proxy when one is set."""
        if host not in HOSTS[self.service]:
            raise OSError("not one of the service's hosts")
        if self.to:
            return http.client.HTTPConnection(*self.to, timeout=TIMEOUT_S)
        ctx = ssl.create_default_context()
        if self.proxy:
            c = http.client.HTTPSConnection(*self.proxy, timeout=TIMEOUT_S, context=ctx)
            c.set_tunnel(host, 443)
            return c
        return http.client.HTTPSConnection(host, 443, timeout=TIMEOUT_S, context=ctx)

    def fetch(self, method, path, headers, body=None, host="api.github.com"):
        """(status, body) of the broker's own request to the service (a GitHub App token's minting); no redirect."""
        c = self.connect(host)
        try:
            c.request(method, path, body=body, headers=dict(headers, Host=host))
            r = c.getresponse()
            return r.status, r.read(1 << 20)
        finally:
            c.close()

    def base(self):
        return "http://127.0.0.1:%d" % self.port + ("/api" if self.service == "slack" else "")

    def forward(self, h):
        a = self._armed
        r = route(self.service, h.path)
        if r is None:
            return h.fail(404, "not a path this forwarder serves")
        if a is None or a["stand_in"] not in (h.headers.get("Authorization") or ""):
            return h.fail(401, "not armed for this caller")
        if h.headers.get("Transfer-Encoding"):
            return h.fail(411, "a body needs a Content-Length")
        try:
            n = int(h.headers.get("Content-Length") or 0)
        except ValueError:
            return h.fail(400, "bad Content-Length")
        if n < 0 or n > BODY_MAX:
            return h.fail(413, "the body is larger than the forwarder takes")
        body = h.rfile.read(n) if n else None
        try:
            login = a["login"]()
        except Exception:
            return h.fail(503, "the login can't be read now")
        host, path = r
        m = Masker(login)
        hdrs = {k: v for k, v in h.headers.items() if k.lower() not in DROP}
        hdrs.update({"Host": host, "Authorization": "Bearer " + login, "Accept-Encoding": "identity"})
        del login
        try:
            c = self.connect(host)
        except (OSError, http.client.HTTPException):
            return h.fail(502, "the service can't be reached")
        try:
            try:
                c.request(h.command, path, body=body, headers=hdrs)
                res = c.getresponse()
            except socket.timeout:
                return h.fail(504, "the service didn't answer in time")
            except (OSError, http.client.HTTPException):
                return h.fail(502, "the service can't be reached")
            finally:
                hdrs.clear()
            if 300 <= res.status < 400 and res.getheader("Location"):
                to = back(self.service, host, res.getheader("Location"))
                if to is None:
                    return h.fail(502, "the service redirected to another host, which the forwarder doesn't follow")
                res.msg.replace_header("Location", to)
            h.send_response_only(res.status, res.reason)
            for k, v in res.getheaders():
                if k.lower() not in DROP or k.lower() == "content-length":
                    h.send_header(k, m.text(v))
            h.send_header("Connection", "close")
            h.end_headers()
            while True:
                chunk = res.read(1 << 16)
                h.wfile.write(m.feed(chunk, last=not chunk))
                if not chunk:
                    break
            self.log("forwarder %s: %d %s %s" % (self.service, res.status, h.command, h.path.split("?")[0][:200]))
        except (OSError, http.client.HTTPException):
            pass
        finally:
            c.close()
