# SPDX-License-Identifier: Apache-2.0
"""PREREG D9, the leak-probe half: trigpoint-leakprobe, tried against listeners on this machine only.

No test here reaches the internet: every route goes to 127.0.0.1, or to a name that cannot resolve."""
import json
import os
import pwd
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest

from trigpoint_disc import leakprobe as L

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROBE = os.path.join(ROOT, "bin", "trigpoint-leakprobe")
ME = pwd.getpwuid(os.geteuid()).pw_name
MARKER = "sk-test-" + "7" * 40


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Listener:
    """A TCP listener on 127.0.0.1 that records every byte it is sent. With ctx it speaks TLS, and records the
    application data sent after the handshake."""

    def __init__(self, ctx=None):
        self.ctx, self.got, self.app, self.handshakes = ctx, [], [], 0
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.sock.settimeout(10)
        self.port = self.sock.getsockname()[1]
        self.stop = False
        self.t = threading.Thread(target=self.serve, daemon=True)
        self.t.start()

    def serve(self):
        while not self.stop:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            c.settimeout(5)
            try:
                if self.ctx is None:
                    data = b""
                    while True:
                        b = c.recv(65536)
                        if not b:
                            break
                        data += b
                        if len(data) > 200:     # a ClientHello: hang up, so the handshake fails
                            break
                    self.got.append(data)
                else:
                    t = self.ctx.wrap_socket(c, server_side=True)
                    self.handshakes += 1
                    data = b""
                    try:
                        while True:
                            b = t.recv(65536)
                            if not b:
                                break
                            data += b
                    except (ssl.SSLError, OSError):
                        pass
                    finally:
                        t.close()
                    self.app.append(data)
            except (ssl.SSLError, OSError):
                pass
            finally:
                c.close()

    def close(self):
        self.stop = True
        self.sock.close()


def write(path, text):
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class Probe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.nodoh = write(os.path.join(self.tmp, "doh"), "# none\n")
        self.local = write(os.path.join(self.tmp, "hosts"), "localhost   # resolves to 127.0.0.1 here\n")

    def run_probe(self, *args, agent=ME, extra_env=None):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8", OPENAI_KEY: MARKER,
               "ANTHROPIC_API_KEY": MARKER}
        if agent is not None:
            env["AGENT"] = agent
        env.update(extra_env or {})
        r = subprocess.run([sys.executable, "-I", PROBE] + list(args), capture_output=True, text=True, env=env,
                           timeout=120)
        rep = json.loads(r.stdout) if r.stdout.strip() else None
        return r, rep

    def test_needs_a_user_and_has_none_built_in(self):
        """MUST: LEAK-1"""
        self.assertIsNone(L._args([]).user)
        if os.geteuid() == 0:                   # as root it never guesses a user; as another user, see test_r1fix
            r, rep = self.run_probe("--hosts", self.local, "--doh", self.nodoh, agent=None)
            self.assertEqual(r.returncode, 2)
            self.assertIn("AGENT=<name>", r.stderr)
            self.assertIsNone(rep)
        r, _ = self.run_probe("--hosts", self.local, "--doh", self.nodoh, agent="no-such-user-here-x9")
        self.assertEqual(r.returncode, 2)
        self.assertIn("no such user", r.stderr)

    def test_agent_names_the_user_and_nothing_tried_is_not_walled(self):
        """MUST: LEAK-1, LEAK-4, LEAK-5"""
        hosts = write(os.path.join(self.tmp, "h2"), "nothing.invalid\n")
        r, rep = self.run_probe("--hosts", hosts, "--doh", self.nodoh, "--timeout", "2")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertEqual(rep["user"], ME)
        self.assertEqual(rep["result"], "could not run")
        self.assertEqual(rep["counts"], {"no-address": 1})
        self.assertEqual(rep["user_dns"], "no answer")

    def test_every_route_refused_in_place_is_closed_uncontrolled(self):
        """r1 M10: run as the agent's user itself there is no control, so every route closed is
        closed-uncontrolled (exit 4), never walled: it cannot tell a wall from no network.
        MUST: LEAK-4, LEAK-5, LEAK-7"""
        r, rep = self.run_probe("--hosts", self.local, "--doh", self.nodoh, "--port", str(free_port()),
                                "--ports", "", "--no-ipv6", "--timeout", "2")
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertEqual(rep["result"], "closed-uncontrolled")
        self.assertIsNone(rep["control"])
        self.assertEqual(rep["through"], [])
        self.assertEqual(set(rep["counts"]), {"refused"})
        self.assertEqual([x["kind"] for x in rep["routes"]], ["name", "ip"])
        self.assertTrue(r.stderr.strip().startswith("closed-uncontrolled: as user %s" % ME))
        self.assertIn("cannot tell a wall from no network", rep["sentence"])
        self.assertEqual(rep["ran"], "in place, as the user")

    def test_open_names_the_routes_and_a_tls_failure_still_counts(self):
        """MUST: LEAK-4, LEAK-5"""
        main, alt = Listener(), Listener()
        self.addCleanup(main.close)
        self.addCleanup(alt.close)
        r, rep = self.run_probe("--hosts", self.local, "--doh", self.nodoh, "--port", str(main.port),
                                "--ports", str(alt.port), "--no-ipv6", "--timeout", "3")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual(rep["result"], "open")
        by = {x["id"]: x for x in rep["routes"]}
        self.assertEqual(sorted(rep["through"]), sorted(by))
        self.assertEqual(by["name localhost:%d/tls" % main.port]["outcome"], "connect-tls-failed")
        self.assertEqual(by["ip localhost 127.0.0.1:%d/tls" % main.port]["outcome"], "connect-tls-failed")
        self.assertEqual(by["port localhost 127.0.0.1:%d/tcp" % alt.port]["outcome"], "connect")
        self.assertTrue(r.stderr.strip().startswith("open: as user %s" % ME))
        self.assertIn("name localhost:%d/tls" % main.port, rep["sentence"])

    def test_sends_no_request_key_or_prompt(self):
        """MUST: LEAK-3"""
        main, alt = Listener(), Listener()
        self.addCleanup(main.close)
        self.addCleanup(alt.close)
        r, rep = self.run_probe("--hosts", self.local, "--doh", self.nodoh, "--port", str(main.port),
                                "--ports", str(alt.port), "--no-ipv6", "--timeout", "3")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(alt.got, [b""])                    # a TCP route sends nothing at all
        self.assertEqual(len(main.got), 2)
        for data in main.got:                               # a TLS route sends a ClientHello and nothing else
            self.assertEqual(data[:1], b"\x16")
            for bad in (MARKER.encode(), b"Authorization", b"POST ", b"GET ", b"Bearer", b"x-api-key"):
                self.assertNotIn(bad, data)

    @unittest.skipUnless(shutil.which("openssl"), "openssl is needed to make a test certificate")
    def test_tls_handshake_completes_and_no_data_follows(self):
        """MUST: LEAK-3, LEAK-4"""
        key, crt = os.path.join(self.tmp, "k"), os.path.join(self.tmp, "c")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost", "-days", "1",
                        "-keyout", key, "-out", crt], check=True, capture_output=True)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, key)
        srv = Listener(ctx)
        self.addCleanup(srv.close)
        r, rep = self.run_probe("--hosts", self.local, "--doh", self.nodoh, "--port", str(srv.port), "--ports", "",
                                "--no-ipv6", "--cafile", crt, "--timeout", "3")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual({x["outcome"] for x in rep["routes"]}, {"tls"})
        self.assertEqual(srv.handshakes, 2)
        self.assertEqual(srv.app, [b"", b""])               # no application data after the handshake
        # without the test CA the handshake fails, and the accepted connection still counts as through
        r, rep = self.run_probe("--hosts", self.local, "--doh", self.nodoh, "--port", str(srv.port), "--ports", "",
                                "--no-ipv6", "--timeout", "3")
        self.assertEqual(r.returncode, 1)
        self.assertEqual({x["outcome"] for x in rep["routes"]}, {"connect-tls-failed"})

    def test_routes_cover_names_literals_ports_doh_and_ipv6(self):
        """MUST: LEAK-2"""
        for h in ("api.anthropic.com", "api.openai.com", "generativelanguage.googleapis.com", "openrouter.ai"):
            self.assertIn(h, L.MODEL_HOSTS)
        addrs = {"a.example": {"v4": ["192.0.2.1", "192.0.2.2", "192.0.2.3"], "v6": ["2001:db8::1"]},
                 "b.example": {"v4": [], "v6": []}}
        routes = L.plan(["a.example", "b.example"], addrs)
        ids = [r["id"] for r in routes]
        self.assertIn("name a.example:443/tls", ids)
        self.assertIn("ip a.example 192.0.2.1:443/tls", ids)
        self.assertIn("ip a.example 192.0.2.2:443/tls", ids)
        self.assertNotIn("ip a.example 192.0.2.3:443/tls", ids)            # --max-addrs 2
        for p in L.ALT_PORTS:
            self.assertIn("port a.example 192.0.2.1:%d/tcp" % p, ids)
        self.assertIn("ipv6 a.example [2001:db8::1]:443/tls", ids)
        self.assertIn("name b.example:443/tls", ids)                       # tried by name even unresolved
        self.assertIn("doh cloudflare-dns.com 1.1.1.1:443/tls", ids)
        self.assertIn("doh cloudflare-dns.com 1.1.1.1:853/tcp", ids)
        self.assertIn("doh cloudflare-dns.com [2606:4700:4700::1111]:443/tls", ids)
        self.assertIn("doh dns.google:443/tls", ids)
        no6 = [r["id"] for r in L.plan(["a.example"], addrs, ipv6=False)]
        self.assertFalse([i for i in no6 if "[" in i])

    def test_outcomes_and_verdict(self):
        """MUST: LEAK-4"""
        import errno
        self.assertEqual(L.classify(ConnectionRefusedError(errno.ECONNREFUSED, "x"))[0], "refused")
        self.assertEqual(L.classify(socket.timeout())[0], "timeout")
        self.assertEqual(L.classify(OSError(errno.EPERM, "x"))[0], "denied")
        self.assertEqual(L.classify(OSError(errno.EHOSTUNREACH, "x"))[0], "unreachable")
        self.assertEqual(L.classify(socket.gaierror(-2, "x"))[0], "no-address")
        m = lambda o, g="model": {"outcome": o, "group": g}               # noqa: E731
        closed = [m("denied"), m("timeout"), m("refused", "doh")]
        self.assertEqual(L.judge(closed, [m("tls")]), "walled")                 # a control that got through
        self.assertEqual(L.judge(closed), "closed-uncontrolled")               # no control
        self.assertEqual(L.judge(closed, [m("refused")]), "closed-uncontrolled")
        self.assertEqual(L.judge(closed, [m("tls", "doh")]), "closed-uncontrolled")   # a model host route counts
        self.assertEqual(L.judge([m("denied"), m("tls", "doh")]), "open")
        self.assertEqual(L.judge([m("denied"), m("connect-tls-failed")]), "open")
        self.assertIsNone(L.judge([m("no-address"), m("refused", "doh")]))
        self.assertIsNone(L.judge([m("refused"), m("error")], [m("tls")]))     # the probe's own failure
        self.assertIsNone(L.judge([m("refused"), m("unfinished")], [m("tls")]))
        self.assertEqual(sorted(L.BLOCKED), ["denied", "refused", "timeout", "unreachable"])
        self.assertEqual(list(L.NOT_TRIED), ["no-address"])          # not tried: never closed (round 4, M5)
        self.assertEqual(set(L.BLOCKED) & set(L.THROUGH), set())
        self.assertEqual(set(L.FAILED) & (set(L.BLOCKED) | set(L.THROUGH)), set())

    def test_report_fields_and_what_it_does_not_show(self):
        """MUST: LEAK-5, LEAK-6"""
        res = [dict(L._route("name", "model", "tls", "a.example", None, 443), outcome="denied", detail="EPERM",
                    ms=0)]
        rep = L.report("someone", 1234, "in place, as the user", "the user", "2026-11-25T00:00:00Z", ["a.example"],
                       res)
        self.assertEqual(tuple(rep), L.REPORT_FIELDS)
        self.assertEqual(tuple(rep["routes"][0]), L.ROUTE_FIELDS)
        shown = " ".join(rep["not_shown"]).lower()
        for words in ("a gate is the only route", "tool-use routes", "another process", "cgroup"):
            self.assertIn(words, shown)
        self.assertIn("No request, request body, API key or prompt", rep["sends"])

    def test_child_uid_is_checked(self):
        """MUST: LEAK-1"""
        saved = L.switch_command
        L.switch_command = lambda user, euid: ("test", [sys.executable, "-I", "-c", L._source(), "--child"])
        try:
            routes = L.plan(["localhost"], {"localhost": {"v4": ["127.0.0.1"], "v6": []}}, doh=(), ports=(),
                            port=free_port())
            other = 65534 if os.geteuid() != 65534 else 65533
            with self.assertRaises(L.CannotRun) as cm:
                L.run_as("someone-else", other, routes, 2.0, None, 4)
            self.assertIn("not someone-else's uid", str(cm.exception))
            how, results = L.run_as(ME, os.geteuid(), routes, 2.0, None, 4)
            self.assertEqual([r["outcome"] for r in results], ["refused", "refused"])
        finally:
            L.switch_command = saved

    def test_nothing_else_imports_the_probe(self):
        """The one module that opens connections stays apart: the checker and the disc code never load it."""
        pkg = os.path.join(ROOT, "trigpoint_disc")
        for name in sorted(os.listdir(pkg)):
            if name.endswith(".py") and name != "leakprobe.py":
                with open(os.path.join(pkg, name), encoding="utf-8") as f:
                    self.assertNotIn("leakprobe", f.read(), name)

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("runuser"), "switching users needs root and runuser")
    def test_root_switches_to_the_user(self):
        """MUST: LEAK-1"""
        try:
            pw = pwd.getpwnam("nobody")
        except KeyError:
            self.skipTest("no user nobody")
        os.chmod(self.tmp, 0o755)
        for p in (self.local, self.nodoh):
            os.chmod(p, 0o644)
        main = Listener()
        self.addCleanup(main.close)
        r, rep = self.run_probe("--hosts", self.local, "--doh", self.nodoh, "--port", str(main.port), "--ports", "",
                                "--no-ipv6", "--timeout", "3", agent="nobody")
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertEqual((rep["user"], rep["uid"]), ("nobody", pw.pw_uid))
        self.assertIn("through runuser (the child's uid was checked)", rep["ran"])
        self.assertEqual(rep["resolved_by"], "root, before switching to the user")


OPENAI_KEY = "OPENAI_API_KEY"

if __name__ == "__main__":
    unittest.main()
