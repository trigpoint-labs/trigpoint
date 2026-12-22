# SPDX-License-Identifier: Apache-2.0
"""The allowlist's egress proxy with the daemon (PREREG_ALLOWLIST_V1.md): AL1 to AL8, AL10, AL14, AL15, AL20 to AL22,
AL24 to AL27, and the proxy's halves of AL11, AL12 and AL16. The daemon runs as its own process with a signed `net`
cap; the proxy runs here, as the agent's uid on the bench, with a test resolver and a test address policy (only these
tests pass them: never a command-line option or a config key). Fake hosts on 127.0.0.1, on allowlist_fakes.P's ports
(moved by TPD_TEST_PORT_BASE, as every test port); a TLS test certificate made by openssl at test time, in the scratch
folder."""
import json
import os
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request

import allowlist_fakes as F
from allowlist_fakes import P
from kit import ROOT, Rig, free_port

from trigpoint_daemon import egress as E, keeper as K, net as N
from trigpoint_disc import jcs, place

PT, PC, PH = P(21680), P(21681), P(21682)  # TLS host, a second TLS host (never reached), a plain HTTP host (never
                                           # reached: plain HTTP isn't carried, PREREG Amendment 1)
TEST_POLICY = (lambda ip: None if ip == "127.0.0.1" else N.addr_refused(ip))
HOSTS = {"a.example:%d" % PT: {}, "b.example:%d" % PT: {}, "ok.example:%d" % PT: {}, "ws.example:%d" % PT: {},
         "red-a.example:%d" % PT: {}, "red-b.example:%d" % PT: {}, "up.example:%d" % PT: {"up_bytes_day": 10000},
         "ask.example:%d" % PT: {"ask": 1}, "rebind.example:%d" % PT: {}, "dns.example:%d" % PT: {},
         "a.example:%d" % PH: {}, "ws.example:%d" % PH: {}, "door.example:784": {},
         "pause.example:%d" % PT: {}, "slow.example:%d" % PT: {}}
FAKES = {}


def setUpModule():
    FAKES["dir"] = F.scratch()
    FAKES["ca"], crt, key = F.make_cert(FAKES["dir"])
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    FAKES["t"] = F.Host(PT, ctx)
    FAKES["c"] = F.Host(PC, ctx)
    FAKES["h"] = F.Host(PH)


def tearDownModule():
    for k in ("t", "c", "h"):
        FAKES[k].close()
    shutil.rmtree(FAKES["dir"], True)


class Bench:
    """A rig, its signed caps with the `net` cap, and the daemon serving it."""

    def __init__(self, hosts, port, limits=None):
        self.rig = Rig()
        k = K.Keeper(self.rig.place, self.rig.log_key)
        caps = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")))
        caps["net"] = {"hosts": hosts}
        if limits:
            caps["net"]["limits"] = limits
        d, h, _ = k.propose("caps", {"caps": caps})
        k.record(h, K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(h)), "local page")
        self.state = os.path.join(self.rig.dir, "state")
        self.port = port                          # and port + 1, the agent's: this file's own, P(21684) to P(21689)
        self.start()

    def start(self):
        env = dict(os.environ, PYTHONPATH=ROOT, TRIGPOINT_FLUSH_S="0")
        self.proc = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "serve",
                                      "--place", self.rig.place, "--log-key", self.rig.log_key, "--state",
                                      self.state, "--port", str(self.port), "--agent-port", str(self.port + 1)],
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env)
        for _ in range(300):
            try:
                with open(os.path.join(self.state, "agent_port")) as f:
                    ok = f.read().strip() == str(self.port + 1)
                if ok and os.path.exists(os.path.join(self.state, "egress.token")):
                    socket.create_connection(("127.0.0.1", self.port + 1), timeout=1).close()
                    break
            except OSError:
                pass
            time.sleep(0.1)
        # the files above may be the last start's (a restart finds them there) and the ports take connections before
        # the daemon is ready: a CLI call then reads the last start's cli.token and is refused as "isn't the daemon".
        # So wait for the daemon's proof: an owner's call it answers with its MAC over the token it wrote this start
        import contextlib
        import io
        from trigpoint_daemon import cli as _cli
        for _ in range(300):
            try:
                with contextlib.redirect_stderr(io.StringIO()):
                    _cli._call(self.state, "GET", "session")
                break
            except SystemExit:
                if self.proc.poll() is not None:
                    raise AssertionError("the bench daemon stopped while starting (exit %s)" % self.proc.returncode)
                time.sleep(0.1)
        else:
            raise AssertionError("the bench daemon gave no proof within 30 seconds")
        self.token = E.read_token(os.path.join(self.state, "egress.token"))

    def stop(self):
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(20)
            except subprocess.TimeoutExpired:
                self.proc.kill()

    def link(self):
        return E.Link(self.port + 1, self.token)

    def cli(self, method, path, body=None):
        from trigpoint_daemon import cli
        return cli._call(self.state, method, path, body)

    def rows(self, *types):
        out = []
        try:
            for r in place.Place(self.rig.place).rows("calls", strict=False):
                if not types or r["type"] in types:
                    out.append(r)
        except Exception:
            pass
        return out

    def wait_row(self, pred, types=("net", "net-refused"), timeout=10):
        end = time.time() + timeout
        while time.time() < end:
            for r in self.rows(*types):
                if pred(r["data"]):
                    return r
            time.sleep(0.1)
        raise AssertionError("no such row: %s" % [r["data"] for r in self.rows(*types)][-12:])


class Proxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.b = Bench(HOSTS, P(21684))
        cls.asked = []
        cls.rebind = [0]
        cls.proxy = E.Egress(P(21690), cls.b.link(), who="uid", agent_uid=os.getuid(), resolver=cls.resolve,
                             policy=TEST_POLICY, ask_wait_s=30).start()
        cls.real = {"a.example": ["127.0.0.1"]}
        cls.proxy_real = E.Egress(P(21691), cls.b.link(), who="uid", agent_uid=os.getuid(),
                                  resolver=lambda h: list(cls.real.get(h, [])), own={"8.8.4.4"}).start()
        cls.proxy_short = E.Egress(P(21692), cls.b.link(), who="uid", agent_uid=os.getuid(), resolver=cls.resolve,
                                   policy=TEST_POLICY, ask_wait_s=2, head_s=1).start()
        time.sleep(1.5)                           # each has said hello

    @classmethod
    def tearDownClass(cls):
        for p in (cls.proxy, cls.proxy_real, cls.proxy_short):
            p.stop()
        cls.b.stop()
        Proxy.b_kept = cls.b                     # for AL25, which checks the record they all wrote

    @classmethod
    def resolve(cls, host):
        cls.asked.append(host)
        if host == "dns.example":
            raise OSError("no such name")
        if host == "rebind.example":
            cls.rebind[0] += 1
            return ["127.0.0.1"] if cls.rebind[0] == 1 else ["10.9.9.9"]
        return ["127.0.0.1"]

    def get(self, host, port=PT, **kw):
        return F.tls_get(P(21690), FAKES["ca"], host, port, **kw)

    def flush(self):
        for p in (self.proxy, self.proxy_real, self.proxy_short):
            p.flush_refusals()

    # ---------------------------------------------------------------- AL1, AL2
    def test_al01_allowed(self):
        status, body = self.get("a.example")
        self.assertIn(" 200 ", status)
        self.assertIn(b"hello from a.example:%d" % PT, body)
        r = self.b.wait_row(lambda d: d.get("host") == "a.example" and d.get("port") == PT and "ended" in d)
        d = r["data"]
        self.assertEqual((d["ip"], d["ended"], d["kind"]), ("127.0.0.1", "closed", "tls"))
        self.assertGreater(d["up"], 0)
        self.assertGreater(d["down"], 0)
        for k in ("start", "end", "cid"):
            self.assertIn(k, d)

    def test_al02_unlisted(self):
        before, conns = len(self.asked), FAKES["c"].conns
        s, first, head = F.connect(P(21690), "c.example", PC)
        s.close()
        self.assertIn(" 403 ", first)
        self.assertIn(b"isn't on the agent's allowlist", head)
        self.assertNotIn("c.example", self.asked[before:])
        self.assertEqual(FAKES["c"].conns, conns)
        self.b.wait_row(lambda d: d.get("host") == "c.example" and d.get("why") == "not-listed")
        tried = self.b.cli("GET", "net")["tried"]["hosts"]
        self.assertIn("c.example:%d" % PC, [t["host"] for t in tried])

    # ---------------------------------------------------------------- AL3, AL4
    def test_al03_sni(self):
        conns = FAKES["t"].conns
        with self.assertRaises((ssl.SSLError, OSError)):
            self.get("a.example", sni="other.example")
        with self.assertRaises((ssl.SSLError, OSError)):
            self.get("b.example", sni=False)
        s, first, _ = F.connect(P(21690), "ok.example", PT)
        self.assertIn(" 200 ", first)
        s.sendall(b"GET / HTTP/1.1\r\nHost: ok.example\r\n\r\n")
        self.assertEqual(s.recv(100), b"")
        s.close()
        self.assertEqual(FAKES["t"].conns, conns)
        self.b.wait_row(lambda d: d.get("host") == "a.example" and d.get("why") == "sni-mismatch")
        self.b.wait_row(lambda d: d.get("host") == "b.example" and d.get("why") == "no-sni")
        self.b.wait_row(lambda d: d.get("host") == "ok.example" and d.get("why") == "not-tls")

    def test_al04_ports(self):
        s, first, _ = F.connect(P(21690), "a.example", PT + 5)
        s.close()
        self.assertIn(" 403 ", first)
        self.b.wait_row(lambda d: d.get("host") == "a.example" and d.get("port") == PT + 5 and d.get("why") == "port")
        status, _ = self.get("a.example", PT)
        self.assertIn(" 200 ", status)

    # ---------------------------------------------------------------- AL5, AL6, AL14
    def test_al05_addresses(self):
        p = self.proxy_real
        for ip in ("127.0.0.1", "10.0.0.1", "169.254.169.254", ".".join(("100", "64", "0", "1")), "0.0.0.0", "::1",
                   "fe80::1",
                   "::ffff:127.0.0.1", "64:ff9b::7f00:1", "2002:7f00:1::", "::7f00:1", "::ffff:0:7f00:1",
                   "168.63.129.16", "8.8.4.4"):     # the last, a public address the proxy is told is its own
            self.real["a.example"] = [ip]
            with self.assertRaises(E.Refuse, msg=ip) as cm:
                p._addresses("name", "a.example")
            self.assertEqual(cm.exception.why, "private-address", ip)
        self.real["a.example"] = ["8.8.8.8", "10.0.0.1"]
        with self.assertRaises(E.Refuse):
            p._addresses("name", "a.example")
        self.real["a.example"] = ["8.8.8.8"]
        self.assertEqual(p._addresses("name", "a.example"), ["8.8.8.8"])
        # end to end: a signed name resolving to the loopback is refused before any connection
        self.real["a.example"] = ["127.0.0.1"]
        conns = FAKES["t"].conns
        with self.assertRaises((ssl.SSLError, OSError)):
            F.tls_get(P(21691), FAKES["ca"], "a.example", PT)
        self.assertEqual(FAKES["t"].conns, conns)
        self.b.wait_row(lambda d: d.get("host") == "a.example" and d.get("why") == "private-address"
                        and d.get("ip") == "127.0.0.1")
        for spelling in ("127.1", "2130706433", "0x7f.1"):
            s, first, _ = F.connect(P(21691), spelling, PT)
            s.close()
            self.assertIn(" 403 ", first, spelling)
        self.b.wait_row(lambda d: d.get("host") == "127.0.0.1" and d.get("port") == PT and d.get("why") == "not-listed")

    def test_al06_rebinding(self):
        self.rebind[0] = 0
        before = len(self.asked)
        status, _ = self.get("rebind.example")
        self.assertIn(" 200 ", status)
        self.assertEqual(self.asked[before:].count("rebind.example"), 1)
        with self.assertRaises((ssl.SSLError, OSError)):
            self.get("rebind.example")                   # resolved again for this connection: now private
        self.b.wait_row(lambda d: d.get("host") == "rebind.example" and d.get("why") == "private-address")

    def test_al14_door(self):
        s, first, _ = F.connect(P(21690), "127.0.0.1", 784)
        s.close()
        self.assertIn(" 403 ", first)
        self.real["door.example"] = ["127.0.0.1"]
        with self.assertRaises((ssl.SSLError, OSError)):
            F.tls_get(P(21691), FAKES["ca"], "door.example", 784)
        self.b.wait_row(lambda d: d.get("host") == "door.example" and d.get("why") == "private-address")

    # ---------------------------------------------------------------- AL7, AL8
    def plain(self, raw, port=P(21690)):
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
        s.sendall(raw)
        out = b""
        while True:
            b = s.recv(65536)
            if not b:
                break
            out += b
        s.close()
        return out

    def test_al07_plain(self):
        """AL7 as amended: any request that isn't CONNECT is refused, with a row, even to a host and port on the list,
        and the fake host gets nothing (the review's H1 and M1 requests among them)."""
        n, conns = len(FAKES["h"].requests), FAKES["t"].conns
        for req in (b"GET http://a.example:%d/hello?x=1 HTTP/1.1\r\nHost: a.example:%d\r\n\r\n"
                    b"GET http://b.example:%d/second HTTP/1.1\r\nHost: b.example:%d\r\n\r\n" % (PH, PH, PH, PH),
                    b"GET http://a.example:%d/ HTTP/1.1\r\nHost: b.example:%d\r\n\r\n" % (PH, PH),
                    b"POST http://a.example:%d/ HTTP/1.1\r\nHost: a.example:%d\r\nContent-Length: 3\r\n\r\n"
                    b"abc" % (PH, PH),
                    b"POST http://a.example:%d/ HTTP/1.1\r\nHost: a.example:%d\r\nContent-Length: 3\r\n"
                    b"Transfer-Encoding: chunked\r\n\r\nabc" % (PH, PH),
                    b"GET http://ok.example:%d/ HTTP/1.1\r\nHost: ok.example:%d\r\n\r\n" % (PT, PT),
                    b"GET /relative HTTP/1.1\r\nHost: a.example:%d\r\n\r\n" % PH):
            out = self.plain(req)
            self.assertIn(b"403", out)
            self.assertIn(b"plain HTTP isn't carried", out)
        self.assertEqual(len(FAKES["h"].requests), n)
        self.assertEqual(FAKES["t"].conns, conns)
        self.b.wait_row(lambda d: d.get("why") == "plain-http" and d.get("host") == "a.example"
                        and d.get("port") == PH)
        self.b.wait_row(lambda d: d.get("why") == "plain-http" and d.get("host") == "ok.example")
        self.assertFalse([r for r in self.b.rows("net") if r["data"].get("port") == PH])

    def test_al08_websocket(self):
        # wss through CONNECT
        s, first, _ = F.connect(P(21690), "ws.example", PT)
        self.assertIn(" 200 ", first)
        t = ssl.create_default_context(cafile=FAKES["ca"]).wrap_socket(s, server_hostname="ws.example")
        self._ws(t, "ws.example:%d" % PT)
        r = self.b.wait_row(lambda d: d.get("host") == "ws.example" and d.get("port") == PT and "ended" in d)
        self.assertGreater(r["data"]["up"], 100)
        self.assertGreater(r["data"]["down"], 100)
        # ws (plain, with Upgrade) is refused as AL7 says, and the fake host gets nothing
        n = len(FAKES["h"].requests)
        out = self.plain(b"GET http://ws.example:%d/ws HTTP/1.1\r\nHost: ws.example:%d\r\nUpgrade: websocket\r\n"
                         b"Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                         b"Sec-WebSocket-Version: 13\r\n\r\n" % (PH, PH))
        self.assertIn(b"403", out)
        self.assertEqual(len(FAKES["h"].requests), n)
        self.b.wait_row(lambda d: d.get("why") == "plain-http" and d.get("host") == "ws.example")

    def _ws(self, s, host):
        s.sendall(b"GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" % host.encode())
        f = s.makefile("rb")
        line = f.readline()
        self.assertIn(b"101", line)
        while f.readline() not in (b"\r\n", b""):
            pass
        for msg in (b"ping", b"x" * 3000):
            s.sendall(F.ws_frame(msg))
            op, data = F.ws_read(f)
            self.assertEqual(data, msg)
        s.close()

    # ---------------------------------------------------------------- AL9
    def test_al09_bytes(self):
        before = FAKES["t"].received
        try:
            self.get("up.example", path="/sink", body=b"z" * 20000, method="POST")
        except (ssl.SSLError, OSError):
            pass
        self.assertLessEqual(FAKES["t"].received - before, 10000)
        r = self.b.wait_row(lambda d: d.get("host") == "up.example" and "ended" in d)
        self.assertTrue(r["data"]["ended"].startswith("cut: up_bytes_day of up.example"), r["data"])
        self.assertLessEqual(r["data"]["up"], 10000)
        s, first, head = F.connect(P(21690), "up.example", PT)
        s.close()
        self.assertIn(" 403 ", first)
        self.assertIn(b"used up for today", head)

    # ---------------------------------------------------------------- AL10
    def _ask_id(self):
        for _ in range(100):
            for a in self.b.cli("GET", "today")["asks_waiting"]:
                if a["target"] == "net/connect to ask.example:%d" % PT:
                    return a
            time.sleep(0.1)
        raise AssertionError("no ask")

    def test_al10_ask(self):
        out = {}
        th = threading.Thread(target=lambda: out.setdefault("r", self.get("ask.example")))
        th.start()
        a = self._ask_id()
        h = a["decision_hash"]
        self.b.cli("POST", "approve", {"hash": h, "approval": self.b.rig.assert_on(h)})
        th.join(30)
        self.assertIn(" 200 ", out["r"][0])
        self.b.wait_row(lambda d: d.get("host") == "ask.example" and "ended" in d and d.get("asked") == a["id"])
        # declined
        out = {}
        th = threading.Thread(target=lambda: out.setdefault("r", self.get("ask.example")))
        th.start()
        a = self._ask_id()
        self.b.cli("POST", "asks/%s/decline" % a["id"])
        th.join(30)
        self.assertIn(" 403 ", out["r"][0])
        # no answer in the short proxy's wait
        s, first, _ = F.connect(P(21692), "ask.example", PT)
        s.close()
        self.assertIn(" 403 ", first)
        self.flush()
        self.b.wait_row(lambda d: d.get("host") == "ask.example" and d.get("why") == "ask-no")
        self.b.wait_row(lambda d: d.get("host") == "ask.example" and d.get("why") == "ask-unanswered")

    # ---------------------------------------------------------------- AL15, AL26
    @unittest.skipUnless(os.getuid() == 0, "needs root, to connect as another user")
    def test_al15_not_the_agent(self):
        p = subprocess.run(["runuser", "-u", "nobody", "--", sys.executable, "-I", "-c",
                            "import socket; s = socket.create_connection(('127.0.0.1', %d), 5); "
                            "s.sendall(b'CONNECT a.example:%d HTTP/1.1\\r\\n\\r\\n')\n"
                            "try:\n print(repr(s.recv(100)))\nexcept OSError:\n print(repr(b''))" % (P(21690), PT)],
                           capture_output=True, text=True, timeout=30)
        self.assertEqual(p.stdout.strip(), "b''")
        self.flush()
        self.b.wait_row(lambda d: d.get("why") == "not-the-agent")

    @unittest.skipUnless(os.getuid() == 0 and shutil.which("nft") and shutil.which("curl"),
                         "needs root, nft and curl: a test user walled as the agent is")
    def test_al26_client_ignoring_the_proxy(self):
        """AL26 as amended (PREREG Amendment 2; round 2 review, L5): the wall's part in a network namespace of its own,
        never this machine's: there, a fake host listens and a table walls the test user (nobody) as the agent is;
        nobody's direct connection to it fails, the host sees none, and the drop counter grows. The proxy's part needs
        no wall: the same user through the proxy is refused as unlisted, a row."""
        import pwd
        uid = pwd.getpwnam("nobody").pw_uid
        wall = r'''
import fcntl, json, os, re, socket, struct, subprocess, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ifr = struct.pack("16sH", b"lo", 0)
flags = struct.unpack("16sH", fcntl.ioctl(s, 0x8913, ifr))[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sH", b"lo", flags | 1))
host = socket.socket()
host.bind(("127.0.0.1", PORT))
host.listen(8)
host.setblocking(False)
rules = ("table inet tpal26 {\n chain out {\n  type filter hook output priority 0; policy accept;\n"
         "  meta skuid UID ip daddr 127.0.0.1 tcp dport PROXY accept\n  meta skuid UID counter drop\n }\n}\n")
subprocess.run(["nft", "-f", "-"], input=rules, text=True, check=True)
r, w = os.pipe()
pid = os.fork()
if pid == 0:
    os.setgroups([]); os.setgid(UID); os.setuid(UID)
    try:
        socket.create_connection(("127.0.0.1", PORT), 3)
        out = b"in"
    except OSError:
        out = b"failed"
    os.write(w, out)
    os._exit(0)
os.close(w)
client = os.read(r, 16).decode()
os.waitpid(pid, 0)
try:
    host.accept()
    seen = 1
except BlockingIOError:
    seen = 0
listed = subprocess.run(["nft", "list", "table", "inet", "tpal26"], capture_output=True, text=True).stdout
print(json.dumps({"client": client, "host_saw": seen,
                  "counter": int(re.search(r"counter packets (\d+)", listed).group(1))}))
'''.replace("PROXY", str(P(21693))).replace("PORT", str(PT)).replace("UID", str(uid))
        r = subprocess.run(["unshare", "-n", sys.executable, "-I", "-c", wall], capture_output=True, text=True,
                           timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        got = json.loads(r.stdout)
        self.assertEqual((got["client"], got["host_saw"]), ("failed", 0))
        self.assertGreater(got["counter"], 0)
        # this machine's tables are untouched
        self.assertNotIn("tpal26", subprocess.run(["nft", "list", "tables"], capture_output=True, text=True).stdout)
        p = E.Egress(P(21693), self.b.link(), who="uid", agent_uid=uid, resolver=self.resolve,
                     policy=TEST_POLICY).start()
        try:
            conns = FAKES["t"].conns
            subprocess.run(["runuser", "-u", "nobody", "--", "curl", "-s", "--noproxy", "", "-x",
                            "http://127.0.0.1:%d" % P(21693), "https://other.example:%d/" % PT], capture_output=True,
                           text=True, timeout=30)
            self.assertEqual(FAKES["t"].conns, conns)
            self.b.wait_row(lambda d: d.get("host") == "other.example" and d.get("why") == "not-listed")
        finally:
            p.stop()

    # ---------------------------------------------------------------- AL20, AL27
    def _redirect_url(self):
        c = "https://red-c.example:%d/hello" % PC
        b = "https://red-b.example:%d/r?%s" % (PT, urllib.parse.urlencode({"to": c}))
        return "https://red-a.example:%d/r?%s" % (PT, urllib.parse.urlencode({"to": b}))

    def test_al20_al27_redirects(self):
        before, conns = len(self.asked), FAKES["c"].conns
        ctx = ssl.create_default_context(cafile=FAKES["ca"])
        op = urllib.request.build_opener(urllib.request.ProxyHandler({"https": "http://127.0.0.1:%d" % P(21690)}),
                                         urllib.request.HTTPSHandler(context=ctx))
        with self.assertRaises((urllib.error.URLError, OSError)) as cm:
            op.open(self._redirect_url(), timeout=20)
        self.assertIn("403", str(cm.exception))
        self.assertNotIn("red-c.example", self.asked[before:])
        self.assertEqual(FAKES["c"].conns, conns)
        for h in ("red-a.example", "red-b.example"):
            self.b.wait_row(lambda d: d.get("host") == h and "ended" in d)
        self.b.wait_row(lambda d: d.get("host") == "red-c.example" and d.get("why") == "not-listed")
        if shutil.which("curl"):
            r = subprocess.run(["curl", "-s", "-L", "-x", "http://127.0.0.1:%d" % P(21690), "--cacert", FAKES["ca"],
                                self._redirect_url()], capture_output=True, text=True, timeout=30)
            self.assertNotEqual(r.returncode, 0)
            self.assertEqual(FAKES["c"].conns, conns)

    # ---------------------------------------------------------------- AL21, AL22
    @unittest.skipUnless(shutil.which("curl"), "needs curl, as the README's check does")
    def test_l3_the_readmes_check(self):
        """Round 2 review, L3: the door README's check (Check it's working), run against the bench: through CONNECT,
        the daemon refuses an unsigned host and the door's own address (not-listed, twice); a signed fake host is let
        through; and with the daemon unreachable the same check says daemon, never not-listed."""
        with open(os.path.join(ROOT, "..", "door", "README.md")) as f:
            text = f.read()
        i = text.index("A host that isn't on the allowlist, and the door's own port and address")
        block = re.search(r"```sh\n(.*?)```", text[i:], re.S).group(1)
        self.assertIn("runuser -u agent -- curl -sv -m 10 --noproxy '' -x http://127.0.0.1:788", block)

        def check(port):
            cmd = block.replace("runuser -u agent -- ", "").replace("127.0.0.1:788", "127.0.0.1:%d" % port)
            r = subprocess.run(["sh", "-c", cmd], capture_output=True, text=True, timeout=120)
            return [ln.strip().lower() for ln in r.stdout.splitlines() if ln.strip()]
        self.assertEqual(check(P(21690)), ["< x-trigpoint-why: not-listed"] * 2)
        r = subprocess.run(["curl", "-sv", "-m", "10", "--noproxy", "", "-x", "http://127.0.0.1:%d" % P(21690),
                            "--cacert", FAKES["ca"],
                            "https://a.example:%d/hello" % PT], capture_output=True, text=True, timeout=60)
        self.assertIn("< HTTP/1.1 200 Connection established", r.stderr)
        self.assertNotIn("x-trigpoint-why", r.stderr.lower())
        self.assertIn("hello from a.example", r.stdout)
        down = E.Egress(P(21699), E.Link(P(21688), "a" * 32), who="uid", agent_uid=os.getuid()).start()
        try:
            got = check(P(21699))
        finally:
            down.stop()
        self.assertEqual(got, ["< x-trigpoint-why: daemon"] * 2)

    def test_al21_malformed(self):
        conns = FAKES["t"].conns
        out = self.plain(b"GET http://a.example/" + b"x" * 17000 + b" HTTP/1.1\r\n\r\n")
        self.assertIn(b"403", out)
        s = socket.create_connection(("127.0.0.1", P(21692)), timeout=10)
        s.sendall(b"CONNECT a.example:%d HTTP/1.1\r\n" % PT)
        time.sleep(1.6)
        self.assertIn(b"403", s.recv(4096))
        s.close()
        s, first, _ = F.connect(P(21690), "slow.example", PT)
        self.assertIn(" 200 ", first)
        s.sendall(b"\x16\x03\x01\x40\x00" + b"\x01\x00\x50\x00" + b"\x00" * 100)
        self.assertEqual(s.recv(100), b"")
        s.close()
        self.assertIn(b"403", self.plain(b"CONNECT user@a.example:%d HTTP/1.1\r\n\r\n" % PT))
        self.assertIn(b"403", self.plain(b"CONNECT a.example:%d HTTP/1.1\r\nHost: a.example:%d\r\nHost: b.example:%d"
                                         b"\r\n\r\n" % (PT, PT, PT)))
        self.assertEqual(FAKES["t"].conns, conns)
        self.flush()
        for why in ("too-long", "slow", "bad-host", "bad-request"):
            self.b.wait_row(lambda d: d.get("why") == why)
        self.b.wait_row(lambda d: d.get("host") == "slow.example" and d.get("why") == "too-long")

    def test_al22_dns(self):
        with self.assertRaises((ssl.SSLError, OSError)):
            self.get("dns.example")
        self.b.wait_row(lambda d: d.get("host") == "dns.example" and d.get("why") == "dns")

    # ---------------------------------------------------------------- AL24
    def test_al24_clients(self):
        url = "https://a.example:%d/hello" % PT
        env = dict(os.environ, HTTPS_PROXY="http://127.0.0.1:%d" % P(21690),
                   https_proxy="http://127.0.0.1:%d" % P(21690),
                   NO_PROXY="127.0.0.1,localhost,::1", no_proxy="127.0.0.1,localhost,::1")
        env.pop("HTTP_PROXY", None)
        env.pop("http_proxy", None)
        ran = []
        if shutil.which("curl"):
            r = subprocess.run(["curl", "-s", "--cacert", FAKES["ca"], url], capture_output=True, text=True,
                               env=env, timeout=30)
            self.assertIn("hello from a.example", r.stdout)
            ran.append("curl")
        r = subprocess.run([sys.executable, "-c", "import ssl, urllib.request as u; c = ssl.create_default_context("
                            "cafile=%r); print(u.urlopen(%r, context=c, timeout=20).read().decode())" % (
                                FAKES["ca"], url)], capture_output=True, text=True, env=env, timeout=30)
        self.assertIn("hello from a.example", r.stdout, r.stderr)
        ran.append("urllib")
        for mod, code in (("requests", "import requests; print(requests.get(%r, verify=%r, timeout=20).text)"),
                          ("httpx", "import httpx; print(httpx.get(%r, verify=%r, timeout=20).text)")):
            if subprocess.run([sys.executable, "-c", "import " + mod], capture_output=True).returncode == 0:
                r = subprocess.run([sys.executable, "-c", code % (url, FAKES["ca"])], capture_output=True, text=True,
                                   env=env, timeout=30)
                self.assertIn("hello from a.example", r.stdout, r.stderr)
                ran.append(mod)
        if shutil.which("node"):
            # Node's own fetch ignores the proxy variables unless NODE_USE_ENV_PROXY=1 (Node 22.21.0 and 24.0.0 on);
            # one that ignores them goes direct, and where no wall is (as here, or on a CI runner with no DNS) it must
            # fail closed: refused, no such name, a lookup that failed or a timeout, and the stand-in host never
            # reached (on a box the wall drops it)
            js = ("fetch(%s, {signal: AbortSignal.timeout(15000)}).then(r => r.text()).then(t => console.log(t))"
                  ".catch(e => { console.log('FAILED', e.cause ? e.cause.code || e.cause.name : e.name); "
                  "process.exit(1); })" % json.dumps(url))
            ver = tuple(int(x) for x in subprocess.run(["node", "-p", "process.versions.node"], capture_output=True,
                                                       text=True).stdout.strip().split(".")[:2])
            conns = FAKES["t"].conns
            plain = dict(env, NODE_EXTRA_CA_CERTS=FAKES["ca"])
            plain.pop("NODE_USE_ENV_PROXY", None)
            r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=60, env=plain)
            if "hello from a.example" not in r.stdout:
                self.assertTrue(any(c in r.stdout + r.stderr for c in ("ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN",
                                                                       "TimeoutError", "ETIMEDOUT")),
                                "node went direct and didn't fail closed: %s" % (r.stdout + r.stderr)[-300:])
                self.assertEqual(FAKES["t"].conns, conns, "node went direct and reached the stand-in host")
            if ver >= (24, 0) or (22, 21) <= ver < (23, 0):
                r = subprocess.run(["node", "-e", js], capture_output=True, text=True, timeout=60,
                                   env=dict(plain, NODE_USE_ENV_PROXY="1"))
                self.assertIn("hello from a.example", r.stdout, "node %s with NODE_USE_ENV_PROXY=1: %s" % (
                    ".".join(map(str, ver)), (r.stdout + r.stderr)[-300:]))
                ran.append("node (NODE_USE_ENV_PROXY=1)")
        print("\nAL24 ran: %s" % ", ".join(ran), file=sys.stderr)

    @unittest.skipUnless(shutil.which("claude"), "Claude Code isn't installed")
    def test_al24_claude_code(self):
        """Claude Code with egress.env's variables: its model calls go straight to a scripted model (NO_PROXY, as
        the door is), and its WebFetch of a signed host goes through the proxy."""
        port = free_port()
        log = os.path.join(FAKES["dir"], "model.log")
        broker_tests = os.path.join(os.path.dirname(ROOT), "broker", "tests")
        url = "https://a.example:%d/hello" % PT
        fake = subprocess.Popen([sys.executable, "-I", os.path.join(broker_tests, "fake_model_api.py"), str(port)],
                                env=dict(os.environ, FAKE_MODEL_LOG=log,
                                         FAKE_TOOL_CALLS=json.dumps([["WebFetch", {"url": url,
                                                                                   "prompt": "What does it say?"}]])))
        try:
            time.sleep(1)
            home = os.path.join(FAKES["dir"], "cchome")
            os.makedirs(os.path.join(home, ".claude"), exist_ok=True)
            with open(os.path.join(home, ".claude", "settings.json"), "w") as f:
                json.dump({"skipWebFetchPreflight": True,
                           "permissions": {"allow": ["WebFetch(domain:a.example)"]}}, f)
            before = len(self.b.rows("net"))
            env = dict(os.environ, HOME=home, ANTHROPIC_BASE_URL="http://127.0.0.1:%d" % port,
                       ANTHROPIC_API_KEY="pass-" + "q" * 24, HTTPS_PROXY="http://127.0.0.1:%d" % P(21690),
                       https_proxy="http://127.0.0.1:%d" % P(21690), NO_PROXY="127.0.0.1,localhost,::1",
                       no_proxy="127.0.0.1,localhost,::1", NODE_USE_ENV_PROXY="1",
                       NODE_EXTRA_CA_CERTS=FAKES["ca"], CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1",
                       ANTHROPIC_MODEL="claude-sonnet-5-5", ANTHROPIC_SMALL_FAST_MODEL="claude-sonnet-5-5")
            # WebFetch is a deferred tool (loaded through ToolSearch); --tools offers it to the model at once
            r = subprocess.run(["claude", "-p", "Fetch %s and say what it says." % url, "--tools", "WebFetch"],
                               capture_output=True, text=True, env=dict(env, ENABLE_TOOL_SEARCH="false"),
                               timeout=240, cwd=home, stdin=subprocess.DEVNULL)
            with open(log) as f:
                calls = [json.loads(x) for x in f]
            self.assertTrue(calls, "no model call reached the scripted model straight: %s" % r.stderr[-500:])
            got = [x["data"] for x in self.b.rows("net")[before:] if x["data"].get("host") == "a.example"]
            self.assertTrue(got, "Claude Code's WebFetch didn't go through the proxy: %s %s" % (r.stdout[-300:],
                                                                                              r.stderr[-300:]))
        finally:
            fake.terminate()


class Record(unittest.TestCase):
    """AL25: after the other lines, the place checks out with trigpoint-verify against the owner key, and every net,
    net-refused and net-count row is in the calls log. Runs after Proxy (its class name sorts after it), on Proxy's
    bench, kept for it."""

    def test_al25_the_record_checks_out(self):
        b = Proxy.__dict__.get("b_kept")
        if b is None:
            self.skipTest("Proxy's bench didn't run")
        b.stop()
        rows = [r for r in place.Place(b.rig.place).rows("calls", strict=False)]
        kinds = {r["type"] for r in rows}
        self.assertTrue({"net", "net-refused"} <= kinds, kinds)
        for log in ("record", "daemon", "lock", "growth"):
            for r in place.Place(b.rig.place).rows(log, strict=False):
                self.assertNotIn(r["type"], ("net", "net-refused", "net-count"), log)
        r = subprocess.run([sys.executable, os.path.join(os.environ["TRIGPOINT_DISC"], "bin", "trigpoint-verify"),
                            "--quiet", b.rig.place, "--owner", os.path.join(b.rig.keys, "owner.vkey")],
                           capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("result: consistent-unwitnessed", r.stdout)
        shutil.rmtree(b.rig.dir, True)


class Hello(unittest.TestCase):
    """AL34 as amended (PREREG Amendment 6; round 6 review, L4): the ClientHello is read once, however its records
    and reads are cut, and a hello over more than 64 records is refused too-long."""

    def test_the_reviewers_hello_costs_little(self):
        hs = b"\x01" + struct.pack(">I", 16000)[1:] + b"\x03\x03" + b"\0" * 15998
        wire = b"".join(b"\x16\x03\x01\x00\x01" + hs[i:i + 1] for i in range(len(hs)))
        for chunk in (4096, 512, 60):
            r = E.HelloReader()
            t = time.process_time()
            for i in range(0, len(wire), chunk):
                done, names = r.feed(wire[i:i + chunk])
                if done:
                    break
            self.assertEqual((done, names), (True, False))          # past 64 records: too-long
            self.assertLess(time.process_time() - t, 0.1, chunk)

    def test_records_capped_and_a_split_hello_read_whole(self):
        hello = F.client_hello("ok.example")
        self.assertEqual(E.client_hello_sni(F.split_records(hello, [1] * 63)), (True, ["ok.example"]))
        self.assertEqual(E.client_hello_sni(F.split_records(hello, [1] * 64)), (True, False))
        r = E.HelloReader()
        wire = F.split_records(hello, [1, 1, 50])
        for i in range(len(wire)):                                 # one byte a read
            done, names = r.feed(wire[i:i + 1])
            if done:
                break
        self.assertEqual((done, names, i), (True, ["ok.example"], len(wire) - 1))


class Unbound(unittest.TestCase):
    """The proxy's parts that need no daemon and no port (round 7 review): a close the daemon answers "retry later"
    is kept, and a signed name is looked up as an absolute name."""

    def test_a_close_answered_retry_is_kept(self):
        """L2: with the daemon's state unreadable, its answer to a close (and to hello) is "retry later": the close
        is kept, as when the daemon is down, and told once the state is back."""
        class Link:
            def __init__(self):
                self.calls, self.broken = [], True

            def post(self, path, body, timeout=None):
                self.calls.append(path)
                if self.broken and path in ("egress/close", "egress/hello"):
                    return {"ok": False, "retry": True, "why": "state-unreadable"}
                return {"ok": True}

        link = Link()
        p = E.Egress(P(21698), link, who="uid", agent_uid=os.getuid(), own=set())   # never started: no port taken
        self.assertFalse(p.say_hello())
        p.told_hello = True                     # as if hello was taken before the state went bad
        p._close("c0ffee00c0ffee00", 10, 20, "closed", None)
        self.assertIn("c0ffee00c0ffee00", p.closes)
        self.assertFalse(p.told_hello)          # said again before any kept close is told
        self.assertFalse(p.say_hello())
        self.assertFalse(p.flush_closes())
        self.assertIn("c0ffee00c0ffee00", p.closes)
        link.broken = False                     # the state is back
        self.assertTrue(p.say_hello())
        self.assertTrue(p.flush_closes())
        self.assertEqual(p.closes, {})
        self.assertEqual(link.calls.count("egress/close"), 3)

    def test_a_name_never_takes_a_search_domain(self):
        """N3: the proxy looks a signed name up with a trailing dot, so a resolver with a search domain (here a fake
        one, as glibc's: a name that fails is tried again with the domain added, unless it ends in a dot) never
        answers for name.<search domain>."""
        zone = {"lapsed.example.corp.example.": "203.0.113.9", "live.example.": "198.51.100.7"}
        asked = []

        def getaddrinfo(name, port, type=0):
            asked.append(name)
            for n in ([name] if name.endswith(".") else [name + ".", name + ".corp.example."]):
                if n in zone:
                    return [(socket.AF_INET, type, 6, "", (zone[n], 0))]
            raise socket.gaierror(socket.EAI_NONAME, "Name or service not known")

        self.assertEqual(E.Egress._resolve("live.example", getaddrinfo), ["198.51.100.7"])
        with self.assertRaises(socket.gaierror):
            E.Egress._resolve("lapsed.example", getaddrinfo)
        self.assertEqual(asked, ["live.example.", "lapsed.example."])
        # without the dot, the same resolver would have answered for the search domain's name
        self.assertEqual(getaddrinfo("lapsed.example", None)[0][4][0], "203.0.113.9")


class Unreadable(unittest.TestCase):
    """Round 8 review, L1, its probe's part B: with the daemon's state unreadable, the proxy's own refusals are told
    (hello answered "retry later" lets them through, not the closes) and counted with the daemon's: 3 plain HTTP
    requests and 1 CONNECT are 4, on the page and in the spell's net-unreadable row."""

    def test_the_proxys_refusals_count(self):
        b = Bench({"ok.example:443": {}}, P(21688))
        p = None
        try:
            b.stop()
            with open(os.path.join(b.state, "net.json"), "w") as f:
                f.write("{not json")
            b.start()
            p = E.Egress(P(21695), b.link(), who="uid", agent_uid=os.getuid(), own=set()).start()
            for i in range(3):
                s = socket.create_connection(("127.0.0.1", P(21695)), timeout=5)
                s.sendall(b"GET http://plain%d.example/ HTTP/1.1\r\nHost: plain%d.example\r\n\r\n" % (i, i))
                self.assertIn(b" 403 ", s.recv(200))
                s.close()
            s = socket.create_connection(("127.0.0.1", P(21695)), timeout=5)
            s.sendall(b"CONNECT ok.example:443 HTTP/1.1\r\nHost: ok.example:443\r\n\r\n")
            self.assertIn(b" 403 ", s.recv(200))
            s.close()
            u = None
            for _ in range(100):
                u = b.cli("GET", "net").get("unreadable")
                if u and u["refusals"] == 4:
                    break
                time.sleep(0.2)
            self.assertEqual((u["refusals"], u["by_why"]), (4, {"plain-http": 3, "state-unreadable": 1}))
            self.assertFalse(p.told_hello)
            self.assertEqual(p.refusals, {})                   # told, none held
            os.replace(os.path.join(b.state, "net.json"), os.path.join(b.state, "net.json.aside"))
            r = b.wait_row(lambda d: True, types=("net-unreadable",), timeout=20)
            self.assertEqual(r["data"]["refusals"], 4)
            for _ in range(50):
                if p.told_hello:
                    break
                time.sleep(0.2)
            self.assertTrue(p.told_hello)
        finally:
            if p:
                p.stop()
            b.stop()
            shutil.rmtree(b.rig.dir, True)


class Stops(unittest.TestCase):
    """AL11, AL12 and AL16 at the proxy: the daemon stopped, the proxy restarted, the agent paused."""

    @classmethod
    def setUpClass(cls):
        # b.example and slow.example: a host each for two tests whose refusal row is checked (the daemon writes a
        # net-refused row once for a host, port and reason, then counts the rest)
        cls.b = Bench({"a.example:%d" % PT: {}, "ws.example:%d" % PT: {}, "ok.example:%d" % PT: {},
                       "b.example:%d" % PT: {}, "slow.example:%d" % PT: {}}, P(21686))

    @classmethod
    def tearDownClass(cls):
        cls.b.stop()
        shutil.rmtree(cls.b.rig.dir, True)

    def proxy(self, port):
        p = E.Egress(port, self.b.link(), who="uid", agent_uid=os.getuid(), resolver=lambda h: ["127.0.0.1"],
                     policy=TEST_POLICY).start()
        time.sleep(1.2)
        return p

    def open_ws(self, port, host):
        s, first, _ = F.connect(port, host, PT)
        self.assertIn(" 200 ", first)
        t = ssl.create_default_context(cafile=FAKES["ca"]).wrap_socket(s, server_hostname=host)
        t.sendall(b"GET /ws HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                  b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n" % host.encode())
        f = t.makefile("rb")
        self.assertIn(b"101", f.readline())
        while f.readline() not in (b"\r\n", b""):
            pass
        return t, f

    def open_now(self):
        return self.b.cli("GET", "net")["today"]["open"]

    def stopped_row(self, seen, least=0):
        """The new "cut: egress stopped" row (one whose connection isn't in seen, the cids on the record before)."""
        return self.b.wait_row(lambda d: d.get("ended") == "cut: egress stopped" and d.get("cid") not in seen and
                               d.get("up", 0) >= least)["data"]

    def cids(self):
        return {r["data"].get("cid") for r in self.b.rows("net")}

    def test_a_stopped_proxy_tells_what_moved(self):
        """The live test of 21 Dec: a restart of the proxy (SIGTERM) with a connection open charged it its whole lease
        (1 MB up, 16 MB down) for the few KB that moved. Now stopping cuts each open connection and tells the daemon its
        close with what the meter measured, within DRAIN_S: the row says what moved, and "cut: egress stopped"."""
        p = self.proxy(P(21697))
        try:
            n0, seen = self.open_now(), self.cids()
            t, f = self.open_ws(P(21697), "ws.example")
            for _ in range(3):
                t.sendall(F.ws_frame(b"x" * 100))
                op, data = F.ws_read(f)
                self.assertEqual(data, b"x" * 100)
            self.assertEqual(self.open_now(), n0 + 1)
            start = time.monotonic()
            self.assertEqual(p.drain(), 1)
            self.assertLess(time.monotonic() - start, E.DRAIN_S + 0.5)
            d = self.stopped_row(seen)
            self.assertTrue(0 < d["up"] < 20000 and 0 < d["down"] < 20000, d)      # what moved, never the lease's
            self.assertNotIn("expired", d)
            self.assertEqual(self.open_now(), n0)                                 # nothing left open
        finally:
            p.stop()

    def test_a_drained_close_is_never_short(self):
        """Round 15 review, L1, its widened window: the outside socket's send returns a second after its bytes went
        out; a drain in that second still tells at least what went up (bytes are counted before they are sent)."""
        class Slow:
            def __init__(self, s_):
                self._s, self.armed, self.sent, self.ev = s_, False, 0, threading.Event()

            def send(self, data):
                n = self._s.send(data)
                self.sent += n
                if self.armed:
                    self.armed = False
                    self.ev.set()
                    time.sleep(1.0)
                return n

            def __getattr__(self, k):
                return getattr(self._s, k)
        held = {}

        class SlowEgress(E.Egress):
            def _connect(self, addrs, port):
                u, ip = super()._connect(addrs, port)
                if u is not None:
                    u = held["u"] = Slow(u)
                return u, ip
        p = SlowEgress(P(21696), self.b.link(), who="uid", agent_uid=os.getuid(), resolver=lambda h: ["127.0.0.1"],
                       policy=TEST_POLICY).start()
        time.sleep(1.2)
        try:
            seen = self.cids()
            t, f = self.open_ws(P(21696), "ws.example")
            for _ in range(2):
                t.sendall(F.ws_frame(b"x" * 100))
                F.ws_read(f)
            held["u"].armed = True
            t.sendall(F.ws_frame(b"y" * 30000))
            self.assertTrue(held["u"].ev.wait(10))
            p.drain()
            d = self.stopped_row(seen)
            self.assertGreaterEqual(d["up"], held["u"].sent, d)
        finally:
            p.stop()

    def test_a_connection_being_set_up_is_refused(self):
        """Round 15 review, L2, its probe: a connection between the daemon's yes and its relay when the proxy stops
        never goes upstream: it is refused ("refused: egress-stopping"), and nothing is left open."""
        entered, go = threading.Event(), threading.Event()

        def resolver(h):
            entered.set()
            go.wait(10)
            return ["127.0.0.1"]
        p = E.Egress(P(21693), self.b.link(), who="uid", agent_uid=os.getuid(), resolver=resolver,
                     policy=TEST_POLICY).start()
        time.sleep(1.2)
        out = {}

        def client():
            try:
                t, f = self.open_ws(P(21693), "a.example")
                t.sendall(F.ws_frame(b"z" * 100))
                out["echo"] = F.ws_read(f)[1]
            except Exception as x:
                out["err"] = repr(x)
        try:
            n0 = self.open_now()
            th = threading.Thread(target=client)
            th.start()
            self.assertTrue(entered.wait(10))
            self.assertEqual(p.drain(), 0)
            go.set()
            th.join(15)
            self.assertNotIn("echo", out)                                       # nothing relayed
            self.b.wait_row(lambda d: d.get("host") == "a.example" and d.get("why") == "egress-stopping")
            for _ in range(50):
                if self.open_now() <= n0:
                    break
                time.sleep(0.1)
            self.assertLessEqual(self.open_now(), n0)
        finally:
            go.set()
            p.stop()

    def test_sigterm_with_a_connection_in_setup(self):
        """Round 16 review, M1, its probe P1: the command stopped while a connection sits in a slow resolver (the
        daemon has said yes, nothing has gone upstream): the drain tells its refusal before the process exits, so the
        record has "refused: egress-stopping" and nothing is left open for the next start to charge a whole lease."""
        import pwd
        user = pwd.getpwuid(os.getuid()).pw_name
        boot = ("import sys, time; import trigpoint_daemon.egress as E\n"
                "init = E.Egress.__init__\n"
                "def slow(h):\n"
                "    time.sleep(4)\n"
                "    return ['127.0.0.1']\n"
                "def test_init(self, *a, **k):\n"
                "    k.setdefault('resolver', slow)\n"
                "    k.setdefault('policy', lambda ip: None if ip == '127.0.0.1' else 'refused')\n"
                "    init(self, *a, **k)\n"
                "E.Egress.__init__ = test_init\n"
                "sys.exit(E.main(sys.argv[1:]))\n")
        port = P(21695)
        args = ["serve", "--port", str(port), "--daemon-port", str(self.b.port + 1),
                "--token-file", os.path.join(self.b.state, "egress.token"), "--who", "uid", "--agent-user", user]
        e = subprocess.Popen([sys.executable, "-c", boot] + args, stderr=subprocess.PIPE, text=True,
                             env=dict(os.environ, PYTHONPATH=ROOT))
        try:
            self.assertIn("listening", e.stderr.readline())
            time.sleep(1.2)
            n0 = self.open_now()
            row = lambda d: d.get("host") == "slow.example" and d.get("why") == "egress-stopping"
            self.assertFalse([r for r in self.b.rows("net-refused") if row(r["data"])])

            def client():
                try:
                    self.open_ws(port, "slow.example")
                except Exception:
                    pass
            threading.Thread(target=client, daemon=True).start()
            for _ in range(50):                              # the daemon said yes: the proxy is in its resolver
                if self.open_now() == n0 + 1:
                    break
                time.sleep(0.05)
            self.assertEqual(self.open_now(), n0 + 1)
            e.send_signal(15)
            self.assertEqual(e.wait(timeout=10), 0)
            self.assertEqual(self.open_now(), n0)                                 # told before the exit
            self.b.wait_row(row, ("net-refused",))
        finally:
            if e.poll() is None:
                e.kill()
                e.wait()

    def test_a_connection_between_connect_and_relay_is_refused(self):
        """Round 16 review, L1, its probe P3: a stop that lands after the outside connect and before the connection
        relays: it never relays, and its refusal is on the record."""
        entered, go = threading.Event(), threading.Event()

        class Late(E.Egress):
            def _connect(self, addrs, port):
                r = super()._connect(addrs, port)
                entered.set()
                go.wait(10)
                return r
        p = Late(P(21692), self.b.link(), who="uid", agent_uid=os.getuid(), resolver=lambda h: ["127.0.0.1"],
                 policy=TEST_POLICY).start()
        time.sleep(1.2)
        out = {}

        def client():
            try:
                t, f = self.open_ws(P(21692), "b.example")
                t.sendall(F.ws_frame(b"z" * 100))
                out["echo"] = F.ws_read(f)[1]
            except Exception as x:
                out["err"] = repr(x)
        row = lambda d: d.get("host") == "b.example" and d.get("why") == "egress-stopping"
        self.assertFalse([r for r in self.b.rows("net-refused") if row(r["data"])])
        try:
            n0 = self.open_now()
            th = threading.Thread(target=client, daemon=True)
            th.start()
            self.assertTrue(entered.wait(10))
            p.drain()
            go.set()
            th.join(15)
            self.assertNotIn("echo", out)
            self.b.wait_row(row, ("net-refused",))
            self.assertEqual(self.open_now(), n0)
        finally:
            go.set()
            p.stop()

    def test_the_drain_tells_what_was_kept(self):
        """Round 16 review, L1 and L2, its probe P4: closes kept from earlier (the daemon away then) and the proxy's own
        refusals waiting are told in the drain when the daemon answers."""
        p = self.proxy(P(21691))
        try:
            with p.lock:
                for i in range(3):
                    cid = "%016x" % (0xabc0 + i)
                    p.closes[cid] = {"cid": cid, "up": 5, "down": 7, "why": "closed", "ip": None, "measured": True,
                                     "host": "a.example", "port": PT}
                p.refusals[("kept-refusal.example", 443, "plain-http", None)] = 2
            p.drain()
            self.assertEqual(len(p.closes), 0)
            self.assertEqual(p.refusals, {})
            self.b.wait_row(lambda d: d.get("host") == "kept-refusal.example" and d.get("why") == "plain-http")
        finally:
            p.stop()

    def test_sigterm_drains_then_exits(self):
        """systemctl stop or restart sends SIGTERM: the command drains (tells what is open) and exits 0, saying so;
        first with nothing open, then with a WebSocket open through it (the command's own main and signal handler,
        with the tests' resolver and address policy put in by the test, as the real command refuses the loopback)."""
        import pwd
        user = pwd.getpwuid(os.getuid()).pw_name
        boot = ("import sys; import trigpoint_daemon.egress as E\n"
                "init = E.Egress.__init__\n"
                "def test_init(self, *a, **k):\n"
                "    k.setdefault('resolver', lambda h: ['127.0.0.1'])\n"
                "    k.setdefault('policy', lambda ip: None if ip == '127.0.0.1' else 'refused')\n"
                "    init(self, *a, **k)\n"
                "E.Egress.__init__ = test_init\n"
                "sys.exit(E.main(sys.argv[1:]))\n")
        for port, with_conn in ((P(21699), False), (P(21698), True)):
            args = ["serve", "--port", str(port), "--daemon-port", str(self.b.port + 1),
                    "--token-file", os.path.join(self.b.state, "egress.token"), "--who", "uid", "--agent-user", user]
            if with_conn:
                cmd = [sys.executable, "-c", boot] + args
            else:
                cmd = [sys.executable, os.path.join(ROOT, "bin", "trigpoint-egress")] + args
            e = subprocess.Popen(cmd, stderr=subprocess.PIPE, text=True, env=dict(os.environ, PYTHONPATH=ROOT))
            try:
                line = e.stderr.readline()
                self.assertIn("listening on 127.0.0.1:%d" % port, line)
                if with_conn:
                    time.sleep(1.2)
                    n0, seen = self.open_now(), self.cids()
                    t, f = self.open_ws(port, "ws.example")
                    t.sendall(F.ws_frame(b"w" * 200))
                    self.assertEqual(F.ws_read(f)[1], b"w" * 200)
                e.send_signal(15)
                self.assertEqual(e.wait(timeout=10), 0)
                err = e.stderr.read()
                if with_conn:
                    self.assertIn("stopping: 1 open connection told closed", err)
                    d = self.stopped_row(seen, least=200)
                    self.assertTrue(d["up"] < 20000 and 0 < d["down"] < 20000, d)
                    self.assertEqual(self.open_now(), n0)
                else:
                    self.assertIn("stopping: 0 open connections told closed", err)
            finally:
                if e.poll() is None:
                    e.kill()
                    e.wait()

    def test_al11_al16_stops(self):
        p = self.proxy(P(21694))
        try:
            # AL16: paused, a new connection is refused and an open one is cut within its lease
            t, f = self.open_ws(P(21694), "ws.example")
            self.b.cli("POST", "latch/pause", {"reason": "a test pause"})
            s, first, head = F.connect(P(21694), "a.example", PT)
            s.close()
            self.assertIn(" 403 ", first)
            self.assertIn(b"paused", head)
            t.settimeout(40)
            start = time.time()
            ended = False
            while time.time() - start < 40:
                try:
                    t.sendall(F.ws_frame(b"tick"))
                    op, data = F.ws_read(f)
                    if op is None:
                        ended = True
                        break
                except (OSError, ssl.SSLError):
                    ended = True
                    break
                time.sleep(1)
            self.assertTrue(ended)
            self.assertLess(time.time() - start, 35)
            self.b.wait_row(lambda d: d.get("host") == "ws.example" and d.get("ended") == "cut: paused")
            lv = self.b.cli("GET", "latch/lift")
            self.b.cli("POST", "approve", {"hash": lv["decision_hash"],
                                           "approval": self.b.rig.assert_on(lv["decision_hash"])})
            self.assertIn(" 200 ", F.tls_get(P(21694), FAKES["ca"], "a.example", PT)[0])
            # AL11: the daemon stopped: nothing new goes out, and an open connection is cut at its lease
            t, f = self.open_ws(P(21694), "ws.example")
            self.b.stop()
            s, first, _ = F.connect(P(21694), "a.example", PT)
            s.close()
            self.assertIn(" 503 ", first)
            start = time.time()
            ended = False
            t.settimeout(40)
            while time.time() - start < 40:
                try:
                    t.sendall(F.ws_frame(b"tick"))
                    op, data = F.ws_read(f)
                    if op is None:
                        ended = True
                        break
                except (OSError, ssl.SSLError):
                    ended = True
                    break
                time.sleep(1)
            self.assertTrue(ended)
            self.assertLess(time.time() - start, 35)
            # the daemon back: the refusal made while it was away reaches the record
            self.b.start()
            p.link = self.b.link()
            time.sleep(2.5)
            p.flush_refusals()
            self.b.wait_row(lambda d: d.get("host") == "a.example" and d.get("why") == "daemon")
            # and the connection it cut while the daemon was away is closed on the record, with why (round 4, M1):
            # the proxy kept the close and sent it after its hello
            self.b.wait_row(lambda d: d.get("host") == "ws.example" and d.get("ended") == "cut: daemon",
                            types=("net",), timeout=30)
        finally:
            p.stop()
        # the proxy stopped: the agent's connection to its port is refused by the kernel
        with self.assertRaises(ConnectionRefusedError):
            socket.create_connection(("127.0.0.1", P(21694)), timeout=5)

    def test_al12_restart(self):
        p = self.proxy(P(21695))
        t, f = self.open_ws(P(21695), "ws.example")
        time.sleep(0.5)
        # the proxy dies with the connection open: it can't tell the daemon anything after
        p.link = E.Link(1, "x" * 24)
        p.stop()
        t.close()
        time.sleep(2)
        p2 = self.proxy(P(21696))
        try:
            self.b.wait_row(lambda d: d.get("host") == "ws.example" and d.get("ended") == "cut: egress restarted")
        finally:
            p2.stop()

    def test_l6_lost_and_fault(self):
        """AL30 (PREREG Amendment 1), round 1 review, L6: refusals past the ones kept while the daemon was away reach
        the record as one count once it answers; a fault in a connection is an error row at once, with what the proxy's
        meter measured moving (round 6 review, L1: here the fault comes before the outside connection, so nothing)."""
        p = self.proxy(P(21698))
        try:
            with p.lock:
                p.lost = 7
            p.flush_refusals()
            r = self.b.wait_row(lambda d: d.get("why") == "lost")
            self.assertEqual(r["data"].get("count"), 7)
            self.assertEqual(p.lost, 0)

            def boom(addrs, port):
                raise RuntimeError("a fault")
            p._connect = boom
            start = time.time()
            with self.assertRaises((ssl.SSLError, OSError)):
                F.tls_get(P(21698), FAKES["ca"], "ok.example", PT)
            r = self.b.wait_row(lambda d: d.get("host") == "ok.example" and d.get("ended") == "error: runtimeerror",
                                types=("net",))
            self.assertLess(time.time() - start, 15)
            self.assertEqual((r["data"]["up"], r["data"]["down"]), (0, 0))
        finally:
            p.stop()

    def test_m1_restart_case(self):
        """AL11 as amended (PREREG Amendment 4; round 4 review, M1, the reviewer's case): open_max 2; A opens; the
        daemon stops; the agent closes A; the daemon starts again; the proxy says hello and sends A's close, so A has
        its ending row, B opens, and C is let through too (A's slot is free), with only B and C open."""
        b = Bench({"ws.example:%d" % PT: {}, "ok.example:%d" % PT: {}}, P(21684), limits={"open_max": 2})
        p = E.Egress(P(21697), b.link(), who="uid", agent_uid=os.getuid(), resolver=lambda h: ["127.0.0.1"],
                     policy=TEST_POLICY).start()
        try:
            time.sleep(1.2)

            def opened():
                s, first, _ = F.connect(P(21697), "ok.example", PT)
                self.assertIn(" 200 ", first)
                s.sendall(F.client_hello("ok.example"))
                return s
            a = opened()
            time.sleep(1.5)
            self.assertEqual(b.cli("GET", "net")["today"]["open"], 1)
            b.stop()
            a.close()                        # A ends while the daemon is away: its close can't be told now
            time.sleep(3)
            b.start()
            p.link = b.link()
            b.wait_row(lambda d: d.get("host") == "ok.example" and "ended" in d, types=("net",), timeout=30)
            self.assertEqual(b.cli("GET", "net")["today"]["open"], 0)
            bb, c = opened(), opened()       # B, and C: A's slot is free
            time.sleep(1)
            self.assertEqual(b.cli("GET", "net")["today"]["open"], 2)
            bb.close()
            c.close()
        finally:
            p.stop()
            b.stop()
            shutil.rmtree(b.rig.dir, True)

    def test_m2_hidden_names_are_refused(self):
        """AL32b (PREREG Amendment 4; round 4 review, M2): a ClientHello carrying encrypted_client_hello (0xfe0d) or
        the older ESNI (0xffce), its outer SNI the signed host, is refused before anything goes upstream (the host
        sees no connection), and the refusal is a row (ech)."""
        p = self.proxy(P(21697))
        try:
            for ext in (0xfe0d, 0xffce):
                conns = FAKES["t"].conns
                s, first, _ = F.connect(P(21697), "ok.example", PT)
                self.assertIn(" 200 ", first)
                s.sendall(F.with_extension(F.client_hello("ok.example"), ext, b"hidden-inner-hello"))
                s.settimeout(10)
                try:
                    got = s.recv(100)
                except OSError:
                    got = b""
                s.close()
                self.assertEqual(got, b"")
                self.assertEqual(FAKES["t"].conns, conns, hex(ext))
            self.b.wait_row(lambda d: d.get("host") == "ok.example" and d.get("why") == "ech",
                            types=("net-refused",))
            # an ordinary hello still goes through
            self.assertIn(" 200 ", F.tls_get(P(21697), FAKES["ca"], "ok.example", PT)[0])
        finally:
            p.stop()

    def test_a_fault_mid_relay_reports_what_moved(self):
        """AL16 (PREREG Amendment 6; round 6 review, L1): a fault in the relay (here a renewal that raises) after bytes
        moved: the close says error and reports, measured, what the proxy's meter saw move, not zero."""
        class FaultyLink:
            def __init__(self):
                self.calls = []

            def post(self, path, body, timeout=None):
                self.calls.append((path, dict(body)))
                if path == "egress/open":
                    return {"verdict": "allowed", "lease_up": 1 << 20, "lease_down": 64 << 20, "lease_s": 6}
                if path == "egress/more":
                    if body["up"] or body["down"]:
                        raise KeyError("a fault")
                    return {"verdict": "allowed", "lease_up": 1 << 20, "lease_down": 64 << 20, "lease_s": 6}
                return {"ok": True}

        link = FaultyLink()
        p = E.Egress(P(21699), link, who="uid", agent_uid=os.getuid(), resolver=lambda h: ["127.0.0.1"],
                     policy=lambda ip: None).start()
        try:
            t = ssl.create_default_context(cafile=FAKES["ca"]).wrap_socket(
                F.connect(P(21699), "ok.example", PT)[0], server_hostname="ok.example")
            t.settimeout(3)
            start = time.time()
            while time.time() - start < 15 and not any(c[0] == "egress/close" for c in link.calls):
                try:
                    t.sendall(b"GET /hello HTTP/1.1\r\nHost: ok.example\r\n\r\n")
                    t.recv(4096)
                except (OSError, ssl.SSLError):
                    break
                time.sleep(0.5)
            for _ in range(30):
                if any(c[0] == "egress/close" for c in link.calls):
                    break
                time.sleep(0.2)
            close = [c[1] for c in link.calls if c[0] == "egress/close"]
            self.assertEqual(len(close), 1)
            self.assertEqual(close[0]["why"], "error: keyerror")
            self.assertTrue(close[0]["measured"])
            self.assertGreater(close[0]["up"], 0)
            self.assertGreater(close[0]["down"], 0)
        finally:
            p.stop()

    def test_a_hello_over_several_records(self):
        """AL34 (PREREG Amendment 5; round 5 review, L3): a ClientHello whose first record carries one byte, and one
        spread over three records, are put together and judged whole: each reaches the signed host; one carrying ECH
        in its last record is refused as ech; one whose handshake says more than 16 KB is refused too-long."""
        p = self.proxy(P(21697))
        try:
            hello = F.client_hello("ok.example")
            for sizes in ([1], [40, 60]):
                conns = FAKES["t"].conns
                s, first, _ = F.connect(P(21697), "ok.example", PT)
                self.assertIn(" 200 ", first)
                s.sendall(F.split_records(hello, sizes))
                deadline = time.time() + 10
                while FAKES["t"].conns == conns and time.time() < deadline:
                    time.sleep(0.1)
                self.assertEqual(FAKES["t"].conns, conns + 1, sizes)
                s.close()
            conns = FAKES["t"].conns
            s, first, _ = F.connect(P(21697), "ok.example", PT)
            s.sendall(F.split_records(F.with_extension(hello, 0xfe0d, b"x" * 40), [1, 100]))
            s.settimeout(10)
            try:
                self.assertEqual(s.recv(100), b"")
            except OSError:
                pass
            s.close()
            self.assertEqual(FAKES["t"].conns, conns)
            self.b.wait_row(lambda d: d.get("host") == "ok.example" and d.get("why") == "ech",
                            types=("net-refused",))
            self.assertEqual(E.client_hello_sni(b"\x16\x03\x01\x00\x01\x01\x16\x03\x01\x00\x03\xff\xff\xff"),
                             (True, False))
        finally:
            p.stop()

    def test_l2_paused_before_the_hello(self):
        """AL16 as amended (PREREG Amendment 3; round 3 review, L2, the reviewer's case): CONNECT, 200, the owner
        pauses, and the agent sends its ClientHello 9 s later: the daemon is asked again before the outside connection
        opens, so it doesn't open (the host sees no connection), and the refusal is a row (paused)."""
        p = self.proxy(P(21697))
        try:
            conns = FAKES["t"].conns
            s, first, _ = F.connect(P(21697), "ok.example", PT)
            self.assertIn(" 200 ", first)
            self.b.cli("POST", "latch/pause", {"reason": "a test pause"})
            time.sleep(9)
            cx = ssl.create_default_context(cafile=FAKES["ca"])
            with self.assertRaises((ssl.SSLError, OSError)):
                t = cx.wrap_socket(s, server_hostname="ok.example")
                t.sendall(b"GET /hello HTTP/1.1\r\nHost: ok.example\r\n\r\n")
                if not t.recv(100):
                    raise OSError("closed")
            self.assertEqual(FAKES["t"].conns, conns)
            self.b.wait_row(lambda d: d.get("host") == "ok.example" and d.get("why") == "paused",
                            types=("net-refused",))
        finally:
            lv = self.b.cli("GET", "latch/lift")
            self.b.cli("POST", "approve", {"hash": lv["decision_hash"],
                                           "approval": self.b.rig.assert_on(lv["decision_hash"])})
            p.stop()

    def test_l4_stalled_reader_is_cut_within_its_lease(self):
        """AL16 as amended (PREREG Amendment 2; round 2 review, L4, the reviewer's case): the agent stops reading
        while the host keeps sending; the proxy still renews by the lease's clock, so a pause cuts the connection
        within the lease, and what the kernel still held for the agent is dropped (the agent gets a reset)."""
        class StubLink:
            def __init__(self):
                self.calls, self.paused = [], False

            def post(self, path, body, timeout=None):
                self.calls.append((time.monotonic(), path, dict(body)))
                if path == "egress/open":
                    return {"verdict": "allowed", "lease_up": 1 << 20, "lease_down": 64 << 20, "lease_s": 6}
                if path == "egress/more":
                    if self.paused:
                        return {"verdict": "refused", "why": "paused"}
                    return {"verdict": "allowed", "lease_up": body["up"] + (1 << 20),
                            "lease_down": body["down"] + (64 << 20), "lease_s": 6}
                return {"ok": True}

        stop = threading.Event()
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", P(21689)))
        srv.listen(4)
        srv.settimeout(1)

        def flood():
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                c.recv(65536)
                c.settimeout(1)
                while not stop.is_set():
                    try:
                        c.sendall(b"x" * 65536)
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                c.close()
        threading.Thread(target=flood, daemon=True).start()
        link = StubLink()
        p = E.Egress(P(21699), link, who="uid", agent_uid=os.getuid(), resolver=lambda h: ["127.0.0.1"],
                     policy=lambda ip: None).start()
        try:
            s = socket.create_connection(("127.0.0.1", P(21699)), timeout=10)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.sendall(b"CONNECT flood.example:%d HTTP/1.1\r\nHost: flood.example:%d\r\n\r\n" % ((P(21689),) * 2) +
                      F.client_hello("flood.example"))
            self.assertIn(b" 200 ", s.recv(64))
            time.sleep(3)                                  # the agent reads nothing from here on
            self.assertGreater(sum(1 for c in link.calls if c[1] == "egress/more"), 0)
            link.paused = True
            t0 = time.monotonic()
            while time.monotonic() - t0 < 15 and not any(c[1] == "egress/close" for c in link.calls):
                time.sleep(0.2)
            closes = [c for c in link.calls if c[1] == "egress/close"]
            self.assertEqual([c[2]["why"] for c in closes], ["cut: paused"])
            self.assertLess(closes[0][0] - t0, 7)          # within the lease (6 s)
            s.settimeout(5)
            got = 0
            with self.assertRaises((ConnectionResetError, socket.timeout)):
                while True:
                    b = s.recv(65536)
                    if not b:
                        raise socket.timeout
                    got += len(b)
            self.assertLess(got, 1 << 20)
            s.close()
        finally:
            p.stop()
            stop.set()
            srv.close()


if __name__ == "__main__":
    unittest.main()
