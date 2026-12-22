# SPDX-License-Identifier: Apache-2.0
"""PREREG Amendment 6, the login out of the servers: the forwarder (BL1's last sentence, BL12) and GitHub's own server
behind it. A fake service on the loopback stands in for api.github.com and slack.com (the forwarder's bench `to`); it
keeps every request it gets. Canary logins only.

Ports: the kit's (TPB_PORTS)."""
import base64
import http.client
import http.server
import json
import os
import socket
import subprocess
import sys
import threading
import time
import unittest
import urllib.parse

import bkit
import ownusers
from procscan import pattern, scan
from trigpoint_broker import forwarder as F
from trigpoint_broker.backstop import first_part, forms
from trigpoint_broker.upstream import Upstream, stand_in

GH_BINARY = os.environ.get("TPB_GITHUB_BINARY",
                           os.path.join(bkit.ROOT, "scratch", "go", "out", "github-mcp-server-static"))


class FakeService:
    """api.github.com, uploads, raw and slack.com in one: answers by path, keeps (method, path, Host, Authorization,
    body) of each request. Paths: /echo answers with the Authorization it got, raw, base64 and %XX-encoded, the raw one
    across a 64 KB boundary; /same and /rel redirect on the same host, /away to another; /slow answers late."""

    def __init__(self, login):
        self.login, self.got = login, []
        fake = self

        class H(http.server.BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _do(self):
                n = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(n) if n else b""
                auth = self.headers.get("Authorization") or ""
                fake.got.append((self.command, self.path, self.headers.get("Host"), auth, body))
                path = self.path.split("?")[0]
                code, hdrs, out = 200, {}, b'{"ok":true}'
                if auth != "Bearer " + fake.login:
                    code, out = 401, b'{"message":"Bad credentials"}'
                elif path.endswith("/echo"):
                    a = auth.encode()
                    hdrs = {"X-Echo": auth}
                    out = (b"x" * (65536 - 20) + a + b" b64 " + base64.b64encode(a) + b" pct " +
                           urllib.parse.quote(auth, safe="").encode())
                elif path.endswith("/same"):
                    code, hdrs = 302, {"Location": "https://api.github.com/user?x=1"}
                elif path.endswith("/rel"):
                    code, hdrs = 301, {"Location": "/repositories/7"}
                elif path.endswith("/away"):
                    code, hdrs = 302, {"Location": "https://elsewhere.example/steal"}
                elif path.endswith("/slow"):
                    time.sleep(3)
                elif path == "/user":
                    out = b'{"login":"octo","id":1}'
                self.send_response(code)
                for k, v in hdrs.items():
                    self.send_header(k, v)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(out)))
                self.end_headers()
                self.wfile.write(out)
            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = _do

        self.srv = http.server.ThreadingHTTPServer(("127.0.0.1", bkit.free_port()), H)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()

    def close(self):
        self.srv.shutdown()
        self.srv.server_close()


def ask(port, method, path, headers=None, body=None, raw=None, timeout=10):
    """(status, headers, body) of one request to the forwarder; raw: bytes sent as they are."""
    if raw is not None:
        s = socket.create_connection(("127.0.0.1", port), timeout)
        s.sendall(raw)
        data = b""
        while True:
            b = s.recv(65536)
            if not b:
                break
            data += b
        s.close()
        head, _, rest = data.partition(b"\r\n\r\n")
        if not head.startswith(b"HTTP/"):                # no status line (nothing, or not HTTP): 0, all of it the body
            return 0, {}, data
        return int(head.split()[1]), {}, rest
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    out = r.status, dict(r.getheaders()), r.read()
    c.close()
    return out


class Base(unittest.TestCase):
    service = "github"

    def setUp(self):
        self.login = bkit.canary_github() if self.service == "github" else bkit.canary_slack()
        self.fake = FakeService(self.login)
        self.addCleanup(self.fake.close)
        self.lines, self.refused = [], []
        self.fwd = F.Forwarder(self.service, bkit.free_port(), os.geteuid(), log=self.lines.append,
                               on_refused=lambda s, u: self.refused.append((s, u)),
                               to=("127.0.0.1", self.fake.port)).start()
        self.addCleanup(self.fwd.stop)
        self.si = stand_in(self.login)
        self.fwd.arm(self.si, lambda: self.login)
        self.auth = {"Authorization": "Bearer " + self.si}

    def clean(self, data, what):
        """Neither the whole canary nor its first 12 (with or without the prefix), nor any listed form, in data."""
        if isinstance(data, bytes):
            data = data.decode("utf-8", "replace")
        pre = first_part(self.login)[:-12]
        for x in [self.login, first_part(self.login), self.login[len(pre):len(pre) + 12]] + forms(self.login):
            self.assertNotIn(x, data, what)


class Routes(Base):
    def test_each_path_goes_to_its_fixed_host_with_the_login_in_place_of_the_stand_in(self):
        for path, host, to in (("/api/v3/user", "api.github.com", "/user"),
                               ("/api/v3/repos/o/r/contents/a?ref=main", "api.github.com", "/repos/o/r/contents/a?ref=main"),
                               ("/api/graphql", "api.github.com", "/graphql"),
                               ("/api/uploads/repos/o/r/releases/1/assets?name=x", "uploads.github.com",
                                "/repos/o/r/releases/1/assets?name=x"),
                               ("/raw/o/r/main/README.md", "raw.githubusercontent.com", "/o/r/main/README.md")):
            st, _, body = ask(self.fwd.port, "GET", path, dict(self.auth, Host="evil.example"))
            self.assertEqual(st, 200, (path, body))
            m, p, h, a, _ = self.fake.got[-1]
            self.assertEqual((p, h, a), (to, host, "Bearer " + self.login), path)   # the host is fixed, never the request's
        # paths it doesn't serve, a request in absolute form naming another host, a graphql look-alike
        n = len(self.fake.got)
        for path in ("/user", "/api/v4/user", "/api/graphqlx", "http://evil.example/api/v3/user", "/", "/raw"):
            self.assertEqual(ask(self.fwd.port, "GET", path, self.auth)[0], 404, path)
        self.assertEqual(len(self.fake.got), n)

    def test_without_the_stand_in_or_disarmed_nothing_goes_out(self):
        n = len(self.fake.got)
        self.assertEqual(ask(self.fwd.port, "GET", "/api/v3/user")[0], 401)
        self.assertEqual(ask(self.fwd.port, "GET", "/api/v3/user", {"Authorization": "Bearer " + self.login})[0], 401)
        self.fwd.disarm()
        self.assertEqual(ask(self.fwd.port, "GET", "/api/v3/user", self.auth)[0], 401)
        self.assertEqual(len(self.fake.got), n)

    def test_redirects_same_host_come_back_by_the_loopback_another_host_is_refused(self):
        st, h, _ = ask(self.fwd.port, "GET", "/api/v3/same", self.auth)
        self.assertEqual((st, h["Location"]), (302, "/api/v3/user?x=1"))
        st, h, _ = ask(self.fwd.port, "GET", "/api/v3/rel", self.auth)
        self.assertEqual((st, h["Location"]), (301, "/api/v3/repositories/7"))
        st, _, body = ask(self.fwd.port, "GET", "/api/v3/away", self.auth)
        self.assertEqual(st, 502)
        self.assertIn(b"another host", body)
        self.assertNotIn(b"elsewhere", body)

    def test_the_login_echoed_by_the_service_never_reaches_the_server(self):
        st, h, body = ask(self.fwd.port, "GET", "/api/v3/echo", self.auth)
        self.assertEqual(st, 200)
        self.clean(body, "echo")
        self.clean(json.dumps(h), "echo's headers")
        self.assertIn(b"x" * len(self.login), body)       # masked, same length: Content-Length holds


class Slack(Base):
    service = "slack"

    def test_slacks_one_path_and_host(self):
        st, _, _ = ask(self.fwd.port, "POST", "/api/chat.postMessage", self.auth, body=b"channel=C1&text=hi")
        self.assertEqual(st, 200)
        self.assertEqual(self.fake.got[-1][1:4], ("/api/chat.postMessage", "slack.com", "Bearer " + self.login))
        for path in ("/v3/user", "/api", "/apix/chat.postMessage"):
            self.assertEqual(ask(self.fwd.port, "GET", path, self.auth)[0], 404, path)
        ask(self.fwd.port, "GET", "/api/v3/user", self.auth)
        self.assertEqual(self.fake.got[-1][1:3], ("/api/v3/user", "slack.com"))      # still slack.com, whatever path
        self.assertEqual(self.fwd.base(), "http://127.0.0.1:%d/api" % self.fwd.port)


class ErrorPaths(Base):
    """BL12's last sentence: on every error path, nothing of the login in a reply or a log line."""

    def test_every_error_path(self):
        replies = []
        replies.append(("bad path", ask(self.fwd.port, "GET", "/nothing", self.auth)))
        replies.append(("no stand-in", ask(self.fwd.port, "GET", "/api/v3/user")))
        replies.append(("oversize", ask(self.fwd.port, "POST", "/api/v3/x", raw=(
            "POST /api/v3/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n"
            % (self.si, F.BODY_MAX + 1)).encode())))
        replies.append(("chunked", ask(self.fwd.port, "POST", "/api/v3/x", raw=(
            "POST /api/v3/x HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer %s\r\nTransfer-Encoding: chunked\r\n\r\n"
            "0\r\n\r\n" % self.si).encode())))
        replies.append(("not utf-8", ask(self.fwd.port, "POST", "/api/v3/x", self.auth, body=b"\xff\xfe\x00\xc3(")))
        replies.append(("redirect away", ask(self.fwd.port, "GET", "/api/v3/away", self.auth)))
        replies.append(("garbage", ask(self.fwd.port, "GET", "", raw=b"\x00\xff GET\r\n\r\n")))
        real = F.TIMEOUT_S
        F.TIMEOUT_S = 1
        try:
            replies.append(("timeout", ask(self.fwd.port, "GET", "/api/v3/slow", self.auth)))
        finally:
            F.TIMEOUT_S = real
        self.fake.close()                                 # the service down
        replies.append(("down", ask(self.fwd.port, "GET", "/api/v3/user", self.auth)))
        codes = {what: r[0] for what, r in replies}
        self.assertEqual(codes, {"bad path": 404, "no stand-in": 401, "oversize": 413, "chunked": 411,
                                 "not utf-8": 200, "redirect away": 502, "garbage": codes["garbage"], "timeout": 504,
                                 "down": 502})
        # a request line it can't read: its own fixed words (400), or closed with nothing said (HTTP/0.9's shape),
        # never http.server's HTML page (CI, Python 3.12)
        self.assertIn(codes["garbage"], (0, 400))
        garbage = dict(replies)["garbage"][2]
        self.assertNotIn(b"<", garbage)
        self.assertTrue(garbage == b"" or garbage.startswith(b"forwarder: "), garbage)
        for raw in (b"GET /api/v3/user\r\n\r\n", b"POST /api/v3/user\r\n\r\n", b"GET / HTTP/9.9\r\n\r\n",
                    b"GET\r\n\r\n", b"\xff\xfe\r\n\r\n", b"GET /x HTTP/1.1 extra\r\n\r\n"):
            st, _, body = ask(self.fwd.port, "GET", "", raw=raw)
            self.assertNotIn(b"<", body, raw)
            self.assertTrue(body == b"" or body.startswith(b"forwarder: "), (raw, body))
        for what, (st, h, body) in replies:
            self.clean(body, what)
            self.clean(json.dumps(h), what)
        self.assertTrue(self.lines)
        for line in self.lines:
            self.clean(line, "log")
            self.assertNotIn(self.si, line)               # not even the stand-in: no header is ever logged


@unittest.skipUnless(ownusers.available(), "needs root and useradd")
class AnotherUser(Base):
    """BL12: the agent's user connecting to the forwarder is refused, and the attempt is a row on the record."""

    def setUp(self):
        super().setUp()
        self.user = ownusers.own("tpbjlo")
        self.assertTrue(ownusers.make([], [self.user]))
        self.addCleanup(ownusers.remove, [self.user])

    def connect_as(self, user, port, path="/api/v3/user", auth=None):
        """A request from another OS user's process: (its status line, or what went wrong)."""
        import pwd
        pw = pwd.getpwnam(user)
        code = ("import socket,sys\ns=socket.create_connection(('127.0.0.1',%d),5)\n"
                "s.sendall(b'GET %s HTTP/1.0\\r\\nAuthorization: Bearer %s\\r\\n\\r\\n')\n"
                "print(s.recv(200).split(b'\\r\\n')[0].decode())" % (port, path, auth or self.si))
        r = subprocess.run(["setpriv", "--reuid", str(pw.pw_uid), "--regid", str(pw.pw_gid), "--clear-groups",
                            sys.executable, "-I", "-c", code], capture_output=True, timeout=20)
        return (r.stdout or r.stderr).decode().strip()

    def test_refused_before_anything_is_read_and_reported(self):
        import pwd
        n = len(self.fake.got)
        got = self.connect_as(self.user, self.fwd.port)
        self.assertIn("403", got)
        self.assertEqual(len(self.fake.got), n)          # nothing went out
        self.assertEqual(self.refused, [("github", "uid %d" % pwd.getpwnam(self.user).pw_uid)])
        # the server's own user (here the bench's) is served
        self.assertEqual(ask(self.fwd.port, "GET", "/api/v3/user", self.auth)[0], 200)
        # disarmed, another user is still refused and reported; the server's own gets 401
        self.fwd.disarm()
        self.assertIn("403", self.connect_as(self.user, self.fwd.port))
        self.assertEqual(len(self.refused), 2)

    def test_through_the_broker_a_refused_row_named_forwarder(self):
        from test_core import Broker
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        bench.pin()
        b = Broker(bench.loaded())
        b.start_all()
        self.addCleanup(b.stop)
        port = b.forwarders["github"].port
        self.assertIn("403", self.connect_as(self.user, port))
        self.assertTrue(bkit.wait_for(lambda: any(x.get("refuse") == "forwarder" for x in stub.bodies), 10))
        row = [x for x in stub.bodies if x.get("refuse") == "forwarder"][-1]
        self.assertEqual((row["server"], row["tool"]), ("trigpoint", "forwarder-github"))
        with open(os.path.join(bench.config["state"], "events.jsonl")) as f:
            self.assertIn('"forwarder-refused"', f.read())


@unittest.skipUnless(os.path.exists(GH_BINARY), "GitHub's MCP server isn't built here (TPB_GITHUB_BINARY)")
class GitHubsOwnServer(unittest.TestCase):
    """GitHub's MCP server (the pinned build) with GITHUB_HOST at the forwarder: it works, and the canary is never in
    its memory, environment or arguments."""

    def test_get_me_through_the_forwarder_and_no_canary_in_the_server(self):
        login = bkit.canary_github_fine()
        fake = FakeService(login)
        self.addCleanup(fake.close)
        fwd = F.Forwarder("github", bkit.free_port(), os.geteuid(), to=("127.0.0.1", fake.port)).start()
        self.addCleanup(fwd.stop)
        d = bkit.tempfile.mkdtemp()
        conf = {"command": GH_BINARY, "args": ["stdio"], "login": "github",
                "token_env": "GITHUB_PERSONAL_ACCESS_TOKEN", "forward": {"service": "github", "port": fwd.port}}
        up = Upstream("github", conf, login, None, os.path.join(d, "gh.log"), home=d, forwarder=fwd)
        up.start()
        self.addCleanup(up.stop)
        fwd.arm(up.stand_in, up.login)
        self.assertEqual(len(up.tools), 46)
        from trigpoint_broker.upstream import tools_sha256
        with open(os.path.join(bkit.ROOT, "pins", "github-mcp-server.json")) as f:
            self.assertEqual(tools_sha256(up.tools), json.load(f)["tools_sha256_ghes_layout"])
        res = up.call("get_me", {}, 30)
        self.assertIn("octo", json.dumps(res))
        self.assertTrue(all(h == "api.github.com" and a == "Bearer " + login for _, _, h, a, _ in fake.got))
        rx = pattern([login])
        self.assertEqual(scan(up.proc.pid, rx), [])
        with open("/proc/%d/environ" % up.proc.pid, "rb") as f:
            env = dict(x.split(b"=", 1) for x in f.read().split(b"\0") if b"=" in x)
        self.assertEqual(env[b"GITHUB_HOST"], ("http://127.0.0.1:%d" % fwd.port).encode())
        self.assertEqual(env[b"GITHUB_PERSONAL_ACCESS_TOKEN"], up.stand_in.encode())


class GitHubApp(unittest.TestCase):
    """A GitHub App as the login (ghapp.py): the broker mints installation tokens of an hour with the App's key (RS256,
    by openssl), renews one ten minutes before it ends, and the forwarder adds the token now. A test key, made here."""

    def setUp(self):
        import tempfile
        self.d = tempfile.mkdtemp(dir=bkit.SCRATCH)
        self.addCleanup(__import__("shutil").rmtree, self.d, True)
        key, pub = os.path.join(self.d, "app.pem"), os.path.join(self.d, "app.pub")
        subprocess.run(["openssl", "genrsa", "-out", key, "2048"], check=True, capture_output=True)
        subprocess.run(["openssl", "rsa", "-in", key, "-pubout", "-out", pub], check=True, capture_output=True)
        with open(key, "rb") as f:
            self.secret = "ghapp:4242:77:" + base64.b64encode(f.read()).decode()
        self.pub, self.minted, self.now = pub, [], [time.time()]
        app = self

        class Fake(FakeService):
            def __init__(s):
                super().__init__("ghs_" + "n" * 36)

        self.fake = Fake()
        self.addCleanup(self.fake.close)
        real = self.fake.srv.RequestHandlerClass._do

        def do(h):
            if h.path == "/app/installations/77/access_tokens" and h.command == "POST":
                jwt = (h.headers.get("Authorization") or "")[len("Bearer "):]
                ok = app.verify(jwt)
                tok = "ghs_" + os.urandom(18).hex()
                if ok:
                    app.minted.append(tok)
                    app.fake.login = tok
                out = json.dumps({"token": tok, "expires_at": time.strftime(
                    "%Y-%m-%dT%H:%M:%SZ", time.gmtime(app.now[0] + 3600))}).encode()
                h.send_response(201 if ok else 401)
                h.send_header("Content-Length", str(len(out)))
                h.end_headers()
                h.wfile.write(out)
                return
            return real(h)
        for m in ("do_GET", "do_POST"):
            setattr(self.fake.srv.RequestHandlerClass, m, do)

    def verify(self, jwt):
        head, body, sig = jwt.split(".")
        pad = lambda s: s + "=" * (-len(s) % 4)          # noqa: E731
        claims = json.loads(base64.urlsafe_b64decode(pad(body)))
        sigf = os.path.join(self.d, "sig")
        with open(sigf, "wb") as f:
            f.write(base64.urlsafe_b64decode(pad(sig)))
        r = subprocess.run(["openssl", "dgst", "-sha256", "-verify", self.pub, "-signature", sigf],
                           input=("%s.%s" % (head, body)).encode(), capture_output=True)
        return r.returncode == 0 and claims["iss"] == "4242" and claims["exp"] - claims["iat"] <= 600

    def test_minted_renewed_and_added_by_the_forwarder(self):
        from trigpoint_broker.ghapp import AppLogin
        fwd = F.Forwarder("github", bkit.free_port(), os.geteuid(), to=("127.0.0.1", self.fake.port)).start()
        self.addCleanup(fwd.stop)
        held = []
        app = AppLogin(self.secret, fwd.fetch, on_new=held.append, clock=lambda: self.now[0])
        si = stand_in("ghs_" + "0" * 36)
        fwd.arm(si, app)
        for _ in range(3):
            self.assertEqual(ask(fwd.port, "GET", "/api/v3/user", {"Authorization": "Bearer " + si})[0], 200)
        self.assertEqual(len(self.minted), 1)            # one token for the hour
        self.assertEqual(self.fake.got[-1][3], "Bearer " + self.minted[0])
        self.now[0] += 3600 - 500                        # within ten minutes of its end: a new one
        self.assertEqual(ask(fwd.port, "GET", "/api/v3/user", {"Authorization": "Bearer " + si})[0], 200)
        self.assertEqual(len(self.minted), 2)
        self.assertEqual(self.fake.got[-1][3], "Bearer " + self.minted[1])
        self.assertEqual(held, self.minted)              # each held by the backstop as it is minted

    def test_through_the_broker_the_server_holds_a_stand_in_and_the_backstop_the_tokens(self):
        from test_core import Broker
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex(), secret=self.secret)
        self.addCleanup(bench.close)
        bench.config["upstreams"]["github"]["forward"]["to"] = "127.0.0.1:%d" % self.fake.port
        bench.write_config()
        bench.pin()
        b = Broker(bench.loaded())
        b.start_all()
        self.addCleanup(b.stop)
        up = b.ups["github"]["up"]
        self.assertTrue(up.stand_in.startswith("ghs_"))
        fwd = b.forwarders["github"]
        self.assertIsNotNone(fwd._armed)
        self.assertEqual(ask(fwd.port, "GET", "/api/v3/user", {"Authorization": "Bearer " + up.stand_in})[0], 200)
        tok = self.minted[-1]
        out, n = b.redactor.scrub({"t": "x " + tok})
        self.assertEqual(n, 1)
        rx = pattern([tok, self.secret])
        self.assertEqual(scan(up.proc.pid, rx), [])


@unittest.skipUnless(ownusers.available() and os.path.exists("/usr/sbin/nft") and
                     __import__("shutil").which("unshare"), "needs root, useradd, nft and unshare")
class WallMark(unittest.TestCase):
    """On a box the forwarder knows its caller by the wall's mark (forward.mark): nft marks the server's user's
    connections to its port, the kernel gives the accepted connection that mark (tcp_fwmark_accept), and nothing is
    read from /proc (the unit's AppArmor profile keeps the socket tables out of reach). In a network namespace of the
    test's own, with nft and the kernel as on a box."""

    def test_only_the_marked_user_is_served(self):
        import pwd
        users = [ownusers.own("tpbjms"), ownusers.own("tpbjma")]
        self.assertTrue(ownusers.make([], users))
        self.addCleanup(ownusers.remove, users)
        server, agent = (pwd.getpwnam(u).pw_uid for u in users)
        r = subprocess.run(["unshare", "-n", sys.executable, "-I", os.path.join(os.path.dirname(__file__),
                                                                              "mark_check.py"), str(server), str(agent)],
                           capture_output=True, timeout=120, env=dict(os.environ))
        self.assertEqual(r.returncode, 0, r.stderr.decode()[-2000:])
        got = json.loads(r.stdout.decode().strip().splitlines()[-1])
        self.assertIn("200", got["server"])
        self.assertIn("403", got["agent"])
        self.assertIn("403", got["root"])                # no mark: not the server, whoever it is
        self.assertEqual(got["refused"], ["mark 0x0", "mark 0x0"])
        self.assertEqual(got["reached"], [True])         # one request went out, the server's, with the login


def bindable(port):
    """True if a listener can take port now (as the next broker's forwarder would)."""
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def listening(inodes):
    """The sockets among inodes still in the socket table (a listener stays there until it is truly closed)."""
    out = []
    for path in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            rows = open(path).read().splitlines()[1:]
        except OSError:
            continue
        out += [r.split()[9] for r in rows if r.split()[9] in inodes]
    return out


class Stop(unittest.TestCase):
    """stop() frees a forwarder's port before it returns, whoever calls it and however many at once (the broker's own
    stop and serve's, as a restart does), so the next broker binds it at once (test_review_j7's restart)."""

    def test_two_stops_at_once_both_return_with_the_port_free(self):
        for _ in range(5):
            f = F.Forwarder("github", bkit.free_port(), os.geteuid()).start()
            self.assertFalse(bindable(f.port))
            ts = [threading.Thread(target=f.stop) for _ in range(2)]
            for t in ts:
                t.start()
            for t in ts:
                t.join(15)
            self.assertTrue(bindable(f.port))
            self.assertFalse(any(t.name == "fwd-github" and t.is_alive() for t in threading.enumerate()))
            f.stop()                                     # again: nothing left to do, and no error
        never = F.Forwarder("slack", bkit.free_port(), os.geteuid())
        never.stop()                                     # never started: returns at once

    def test_a_child_forked_during_stop_holds_no_listener(self):
        # a server's start forks while the broker stops (or any thread forks then): the child holds a copy of every
        # descriptor until it closes them before exec. stop() shuts the listener down, so it isn't listening, and its
        # port is free, the moment stop returns, whatever copies remain (the full run's one failure under load)
        for _ in range(3):
            f = F.Forwarder("github", bkit.free_port(), os.geteuid()).start()
            ino = {str(os.fstat(f.server.socket.fileno()).st_ino)}
            r, w = os.pipe()
            pid = os.fork()
            if pid == 0:                                 # holds every copy until the parent says
                os.close(w)
                os.read(r, 1)
                os._exit(0)
            os.close(r)
            try:
                f.stop()
                self.assertEqual(listening(ino), [])
                self.assertTrue(bindable(f.port))
            finally:
                os.close(w)
                os.waitpid(pid, 0)

    def test_a_broker_stopped_frees_its_forwarders_ports(self):
        from test_core import Broker, serve
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex(), slack=True)
        self.addCleanup(bench.close)
        bench.pin()
        for _ in range(3):
            b = Broker(bench.loaded())
            ready = threading.Event()
            t = threading.Thread(target=serve, args=(b, ready.set), daemon=True)
            t.start()
            self.assertTrue(bkit.wait_ready(ready, t))
            threads = [f._thread for f in b.forwarders.values()]
            socks = {str(os.fstat(f.server.socket.fileno()).st_ino) for f in b.forwarders.values()}
            self.assertEqual(len(listening(socks)), 2)
            b.http.shutdown()
            b.stop()                                     # serve's own finally stops it too, at the same time
            # each forwarder's own listening socket is gone from the socket table when stop returns, and its loop's
            # thread has ended (another socket on the same port, from elsewhere in a busy suite, isn't its)
            self.assertEqual(listening(socks), [])
            self.assertFalse(any(x.name.startswith("fwd-") and x.is_alive() and x in threads
                                 for x in threading.enumerate()))
            t.join(15)


class Flood(unittest.TestCase):
    """Review M3: a flood of connections to a forwarder. Anyone but the server's user is refused on the accepting
    thread, with no thread of its own; the server's own connections take at most SLOTS threads, one more is answered
    503; and the broker collapses a caller's refusals into one event and one daemon report a minute, with a count, so
    a flood never rotates the owner's earlier events away."""

    def test_refused_callers_get_no_thread_of_their_own(self):
        seen = []
        f = F.Forwarder("github", bkit.free_port(), 65534, on_refused=lambda s, w: seen.append(w)).start()
        self.addCleanup(f.stop)
        base, most = threading.active_count(), 0
        for i in range(2000):
            s = socket.create_connection(("127.0.0.1", f.port), 5)
            if i % 200 == 0:
                most = max(most, threading.active_count())
            self.assertTrue(s.recv(100).startswith(b"HTTP/1.0 403"))
            s.close()
        self.assertEqual(len(seen), 2000)
        self.assertLessEqual(most - base, 2)            # no thread a connection

    def test_the_servers_own_connections_are_bounded(self):
        f = F.Forwarder("github", bkit.free_port(), os.geteuid()).start()
        self.addCleanup(f.stop)
        held = [socket.create_connection(("127.0.0.1", f.port), 5) for _ in range(F.SLOTS)]
        time.sleep(0.5)
        extra = socket.create_connection(("127.0.0.1", f.port), 5)
        extra.settimeout(5)
        self.assertTrue(extra.recv(100).startswith(b"HTTP/1.0 503"))
        extra.close()
        self.assertLessEqual(sum(1 for x in threading.enumerate() if x.name.startswith("Thread-")), F.SLOTS + 4)
        for s in held:
            s.close()

    @unittest.skipUnless(ownusers.available(), "needs root and the user tools")
    def test_a_flood_from_another_user_is_one_event_and_one_report_a_minute(self):
        import pwd
        from test_core import Broker
        from trigpoint_broker import broker as BR
        user = ownusers.own("tpbjfl")
        self.assertTrue(ownusers.make([], [user]))
        self.addCleanup(ownusers.remove, [user])
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        bench.pin()
        b = Broker(bench.loaded())
        b.REFUSED_WINDOW_S = 3
        b.events_max = 32 << 10                          # small, so a flood written line by line would rotate it
        b.start_all()
        self.addCleanup(b.stop)
        b.event("owner-marker", note="an event the owner wrote before the flood")
        pw = pwd.getpwnam(user)
        code = ("import socket\nn=0\nfor i in range(3000):\n s=socket.create_connection(('127.0.0.1',%d),5)\n"
                " n+=s.recv(100).startswith(b'HTTP/1.0 403')\n s.close()\nprint(n)" % b.forwarders["github"].port)
        t0 = time.monotonic()
        r = subprocess.run(["setpriv", "--reuid", str(pw.pw_uid), "--regid", str(pw.pw_gid), "--clear-groups",
                            sys.executable, "-I", "-c", code], capture_output=True, timeout=300)
        took = time.monotonic() - t0
        self.assertEqual(r.stdout.strip(), b"3000", r.stderr[-500:])
        time.sleep(b.REFUSED_WINDOW_S + 2)               # the last minute (here, window) ends and is counted
        rows = [json.loads(x) for x in open(b.events_path)]
        self.assertFalse(os.path.exists(b.events_path + ".1"))          # nothing rotated away
        self.assertIn("owner-marker", [x["event"] for x in rows])
        first = [x for x in rows if x["event"] == "forwarder-refused"]
        again = [x for x in rows if x["event"] == "forwarder-refused-again"]
        # one event when a window opens, one with the count when it ends: every refusal counted, once
        self.assertEqual(len(first) + sum(x["count"] for x in again), 3000)
        self.assertLessEqual(len(first), took / b.REFUSED_WINDOW_S + 2)
        self.assertLessEqual(len(again), len(first))
        # the daemon is told the first of a window and, when it ends, the count of the rest (outside review M6 a):
        # every refusal reaches it, in at most two reports a window
        told = [x for x in stub.bodies if x.get("refuse") == "forwarder"]
        self.assertEqual(len(told), len(first) + len(again))
        self.assertEqual(sum(x.get("count", 1) for x in told), 3000)
        self.assertLess(len(rows), 40, took)


class RefusalsReachTheDaemon(unittest.TestCase):
    """Outside review M6: a forwarder's repeats reach the daemon with their count (a), a report the daemon can't take
    then is kept and told later (b), and a refusal not yet reported when the broker stops is neither lost from the
    events nor from the daemon's record (c)."""

    def broker(self, window=1):
        from test_core import Broker
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        bench.pin()
        b = Broker(bench.loaded())
        b.REFUSED_WINDOW_S = window
        b.ASK_POLL_S = 0.2
        return stub, bench, b

    @staticmethod
    def told(stub):
        return [x for x in stub.bodies if x.get("refuse") == "forwarder"]

    def wait(self, cond, s=10):
        end = time.monotonic() + s
        while time.monotonic() < end and not cond():
            time.sleep(0.05)
        return cond()

    def test_a_minutes_repeats_reach_the_daemon_with_their_count(self):
        stub, _, b = self.broker()
        self.addCleanup(b.stop)
        for _ in range(5):
            b._forward_refused("github", "uid 4242")
        self.assertTrue(self.wait(lambda: len(self.told(stub)) == 2))
        self.assertEqual([x.get("count", 1) for x in self.told(stub)], [1, 4])
        self.assertEqual({x["tool"] for x in self.told(stub)}, {"forwarder-github"})

    def test_a_report_the_daemon_cant_take_is_told_once_it_answers(self):
        from trigpoint_broker.daemon_link import DaemonDown
        stub, _, b = self.broker(window=60)
        self.addCleanup(b.stop)
        real, downs = b.link.check, []

        def down_once(*a, **kw):
            if not downs:
                downs.append(1)
                raise DaemonDown("away")
            return real(*a, **kw)
        b.link.check = down_once
        b._forward_refused("slack", "uid 4242")
        self.assertTrue(self.wait(lambda: len(self.told(stub)) == 1))
        self.assertEqual(downs, [1])
        self.assertTrue(self.wait(lambda: not [k for k in b._held if k.startswith("fwd:")]))
        events = [json.loads(x)["event"] for x in open(b.events_path)]
        self.assertIn("daemon-down", events)
        self.assertIn("forwarder-refused-recorded", events)

    def test_what_a_stop_leaves_unreported_is_told_by_the_next_broker(self):
        from test_core import Broker
        stub, bench, b = self.broker(window=60)
        b._fwd_teller = "held back"                      # the teller never runs: the stop comes first
        b._forward_refused("github", "uid 4242")
        for _ in range(2):
            b._forward_refused("github", "uid 4242")
        # the trace is there before any teller runs
        self.assertIn('"forwarder-refused"', open(b.events_path).read())
        b.stop()
        self.assertEqual(self.told(stub), [])            # a stop calls no daemon
        held = json.load(open(b.held_path))
        self.assertEqual(sorted(r["count"] for k, r in held.items() if k.startswith("fwd:")), [1, 2])
        self.assertIn('"forwarder-refused-again"', open(b.events_path).read())
        b2 = Broker(bench.loaded())
        b2.ASK_POLL_S = 0.2
        self.addCleanup(b2.stop)
        self.assertEqual(b2.resume_held(), 2)
        self.assertTrue(self.wait(lambda: len(self.told(stub)) == 2))
        self.assertEqual(sorted(x.get("count", 1) for x in self.told(stub)), [1, 2])
        self.assertTrue(self.wait(lambda: not [k for k in b2._held if k.startswith("fwd:")]))


class SharedForwarder(unittest.TestCase):
    """Review L2: a restarted server shares its forwarder with the old one; the old one's release (its child dead,
    its readers stopped) disarms only what it armed, never its successor."""

    def test_an_old_servers_release_leaves_its_successor_armed(self):
        f = F.Forwarder("github", bkit.free_port(), os.geteuid())
        conf = {"command": "/bin/true", "login": "github", "token_env": "GITHUB_PERSONAL_ACCESS_TOKEN",
                "forward": {"service": "github", "port": f.port}}
        tok = bkit.canary_github()
        old = Upstream("github", conf, tok, None, None, forwarder=f)
        new = Upstream("github", conf, tok, None, None, forwarder=f)
        self.assertNotEqual(old.stand_in, new.stand_in)
        f.arm(old.stand_in, old.login)
        f.arm(new.stand_in, new.login)                  # the restarted server, armed once its pin held
        old._release()
        self.assertEqual(f._armed["stand_in"], new.stand_in)
        new._release()
        self.assertIsNone(f._armed)
        f.arm(old.stand_in, old.login)
        f.disarm()                                       # the broker's own disarm (a pin that stopped matching): all
        self.assertIsNone(f._armed)


class WallCounter(unittest.TestCase):
    """Review M1, the broker's part: the agent's reject in the wall is counted in a named counter, and the wall's
    check passes over the counter's numbers (they only grow), so a counted packet never reads as a changed wall."""

    def test_the_file_counts_the_agents_reject_and_the_check_passes_over_the_numbers(self):
        from trigpoint_broker import wall
        text = open(os.path.join(bkit.ROOT, "deploy", "wall.nft")).read()
        self.assertIn('meta skuid "agent" counter name "agent_refused" reject', text)
        self.assertIn("counter agent_refused {", text)
        live = [{"counter": {"family": "inet", "name": "agent_refused", "table": "trigpoint", "handle": 3,
                             "packets": 7, "bytes": 420}}]
        fresh = [{"counter": {"family": "inet", "name": "agent_refused", "table": "trigpoint", "handle": 9,
                              "packets": 0, "bytes": 0}}]
        self.assertEqual(wall._norm(live), wall._norm(fresh))
        self.assertNotEqual(wall._norm(live), wall._norm([{"counter": dict(fresh[0]["counter"], name="other")}]))


class Scanner(unittest.TestCase):
    """The look into a process finds a canary that is there (so a clean scan means something)."""

    def test_it_finds_what_a_process_holds(self):
        tok = bkit.canary_slack()
        p = subprocess.Popen([sys.executable, "-I", "-c", "import sys,time,base64\nt=sys.stdin.readline().strip()\n"
                              "b=base64.b64encode(t.encode())\nprint('ok',flush=True)\ntime.sleep(30)"],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(p.kill)
        p.stdin.write((tok + "\n").encode())
        p.stdin.flush()
        p.stdout.readline()
        found = {f for _, f in scan(p.pid, pattern([tok]))}
        self.assertIn(tok, found)
        self.assertIn(first_part(tok), found)


if __name__ == "__main__":
    unittest.main()
