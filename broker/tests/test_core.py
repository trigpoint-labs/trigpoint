# SPDX-License-Identifier: Apache-2.0
"""The broker's core path against a stand-in daemon and the fake GitHub server: the line to the daemon, the upstream
child, the MCP server, passes, pins, and what each verdict does."""
import hashlib
import json
import os
import shutil
import stat
import threading
import time
import unittest

import bkit
from trigpoint_broker import fsutil
from trigpoint_broker.broker import Broker
from trigpoint_broker.daemon_link import DaemonDown, DaemonLink, read_token
from trigpoint_broker.passes import PassBook
from trigpoint_broker.backstop import Backstop as Redactor, forms as variants
from trigpoint_broker.server import serve
from trigpoint_broker.upstream import StartError, Upstream, file_sha256, tools_sha256


class Link(unittest.TestCase):
    def setUp(self):
        self.stub = bkit.StubDaemon(lambda b: {"verdict": "refused", "line": "refused: no"})
        self.addCleanup(self.stub.close)
        self.link = DaemonLink(self.stub.port, self.stub.token, self.stub.pub)

    def test_the_daemons_answer_is_proved_and_signed(self):
        self.assertEqual(self.link.check("github", "x", ["github:a/b"], "read", inp={"a": 1})["verdict"], "refused")
        self.assertEqual(self.stub.bodies[-1], {"server": "github", "tool": "x", "to": ["github:a/b"],
                                                "class": "read", "input": {"a": 1}})
        self.link.check("github", "x", None, None, refuse="pin")
        self.assertEqual(self.stub.bodies[-1], {"server": "github", "tool": "x", "refuse": "pin"})

    def test_an_answer_that_isnt_the_daemons_is_refused(self):
        for t in ("mac", "sig", "status"):
            self.stub.tamper = t
            with self.assertRaises(DaemonDown, msg=t):
                self.link.check("github", "x")
        self.stub.tamper = None
        with self.assertRaises(DaemonDown):              # another answer key
            DaemonLink(self.stub.port, self.stub.token, bkit.C.ed25519_public(os.urandom(32))).check("github", "x")
        with self.assertRaises(DaemonDown):              # another token: the daemon refuses the request
            DaemonLink(self.stub.port, "x" * 32, self.stub.pub).check("github", "x")
        with self.assertRaises(DaemonDown):              # nothing on the port
            DaemonLink(bkit.free_port(), self.stub.token, self.stub.pub).check("github", "x")
        self.stub.verdict = lambda b: {"nothing": 1}
        with self.assertRaises(DaemonDown):
            self.link.check("github", "x")

    def test_token_files(self):
        d = bkit.tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "t")
        for bad in ("", "a b", "x" * 60, "PRIVATE+KEY+abc"):
            with open(p, "w") as f:
                f.write(bad)
            with self.assertRaises(ValueError):
                read_token(p)
        with open(p, "w") as f:
            f.write("abc-DEF_123\n")
        self.assertEqual(read_token(p), "abc-DEF_123")


class Up(unittest.TestCase):
    def setUp(self):
        self.d = bkit.tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.tok = bkit.canary_github()
        self.red = Redactor()
        self.red.hold("t", self.tok)
        self.log = os.path.join(self.d, "up.log")
        self.calls = os.path.join(self.d, "calls.jsonl")

    def up(self, mode="", **kw):
        conf = {"command": bkit.PYTHON, "args": ["-I", bkit.FAKE], "pin_files": [bkit.FAKE, bkit.FIXTURE],
                "token_env": "GITHUB_PERSONAL_ACCESS_TOKEN", "login": "github",
                "env": {"FAKE_MODE": mode, "FAKE_GITHUB_LOG": self.calls}}
        u = Upstream("github", conf, self.tok, self.red, self.log, home=self.d, **kw)
        self.addCleanup(u.stop)
        return u.start()

    def test_started_from_the_hashed_program_with_a_stand_in_never_the_login(self):
        u = self.up("stderr-token")
        self.assertEqual(u.binary_sha256, file_sha256(bkit.PYTHON))
        self.assertEqual(u.files_sha256[bkit.FAKE], file_sha256(bkit.FAKE))
        self.assertEqual(len(u.tools), 152)
        self.assertEqual(u.server_info["name"], "fake-github-mcp-server")
        env = json.loads(u.call("x_debug_env", {})["content"][0]["text"])
        # Amendment 6: the server gets a stand-in of the login's shape, never the login
        given = env["GITHUB_PERSONAL_ACCESS_TOKEN"]
        self.assertEqual(given, u.stand_in)
        self.assertNotEqual(given, self.tok)
        self.assertEqual((given[:4], len(given)), (self.tok[:4], len(self.tok)))
        self.assertNotIn(self.tok, open("/proc/%d/environ" % u.proc.pid, "rb").read().decode("utf-8", "replace"))
        self.assertEqual(env["PATH"], "/usr/bin:/bin")
        self.assertNotIn("TRIGPOINT_DAEMON", env)           # nothing of the broker's own environment
        self.assertEqual(env["HOME"], self.d)
        self.assertNotIn(self.tok, " ".join(open("/proc/%d/cmdline" % u.proc.pid).read().split("\0")))
        time.sleep(0.3)
        with open(self.log) as f:
            logged = f.read()
        self.assertIn("starting with token", logged)
        for v in variants(self.tok):
            self.assertNotIn(v, logged)                     # its stderr, with the token removed
        self.assertEqual(stat.S_IMODE(os.stat(self.log).st_mode), 0o600)

    def test_calls_errors_and_a_changed_list(self):
        seen = []
        u = self.up("change-after:1", on_list_changed=lambda up, gen: seen.append(tools_sha256(up.list_tools())))
        before = tools_sha256(u.tools)
        r = u.call("issue_read", {"owner": "acme", "repo": "site", "issue_number": 2, "method": "get"})
        self.assertIn("typo", r["content"][0]["text"])
        self.assertTrue(bkit.wait_for(lambda: seen))
        self.assertNotEqual(seen[0], before)
        from trigpoint_broker.upstream import UpstreamError
        with self.assertRaises(UpstreamError):
            u.call("issue_read", {"owner": "acme", "repo": "nope", "issue_number": 9, "method": "get"})
        u.stop()
        with self.assertRaises(UpstreamError):
            u.call("get_me", {})

    def test_a_program_that_isnt_there_or_isnt_absolute(self):
        for cmd in ("/nonexistent/x", "python3"):
            u = Upstream("github", {"command": cmd}, None, self.red, self.log)
            with self.assertRaises(StartError):
                u.start()


class Served(unittest.TestCase):
    """A broker serving the agent, with the stand-in daemon judging."""

    verdict = staticmethod(lambda b: {"verdict": "ran"})
    mode = ""

    def setUp(self):
        self.stub = bkit.StubDaemon(lambda b: self.verdict(b))
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex(), fake_mode=self.mode)
        self.addCleanup(self.bench.close)
        self.bench.pin()
        self.start()

    def start(self):
        self.broker = Broker(self.bench.loaded())
        self.broker.ASK_POLL_S = 0.1
        ready = threading.Event()
        self.t = threading.Thread(target=serve, args=(self.broker, ready.set), daemon=True)
        self.t.start()
        self.assertTrue(bkit.wait_ready(ready, self.t))
        self.addCleanup(self.stop)
        secret, self.pid = PassBook(self.bench.config["state"]).grant("agent1", "claude-code",
                                                                      self.bench.config["address"])
        self.agent = bkit.Agent(self.bench.port, secret)

    def stop(self):
        self.broker.http.shutdown()
        self.t.join(10)

    def text(self, j):
        return j["result"]["content"][0]["text"]


class ServedTests(Served):
    def test_initialize_list_and_a_call_that_runs(self):
        st, j, _ = self.agent.rpc("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                                 "clientInfo": {"name": "t", "version": "1"}})
        self.assertEqual((st, j["result"]["protocolVersion"]), (200, "2025-06-18"))
        self.assertEqual(j["result"]["capabilities"], {"tools": {"listChanged": False}})
        st, out, _ = self.agent.raw({"jsonrpc": "2.0", "method": "notifications/initialized"})
        self.assertEqual((st, out), (202, b""))
        st, j, _ = self.agent.rpc("tools/list")
        names = [t["name"] for t in j["result"]["tools"]]
        self.assertIn("github__issue_read", names)
        self.assertNotIn("github__x_debug_env", names)          # hidden by the map
        # GitHub's default tools but the two that pay (box test B2), and those the bench serves beyond them (J3
        # method change)
        self.assertEqual(len([n for n in names if n.startswith("github__")]), 44 + len(bkit.BENCH_UNHIDE))
        j, _ = self.agent.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 2,
                                                      "method": "get"})
        self.assertIn("typo", self.text(j))
        b = self.stub.bodies[-1]
        self.assertEqual((b["server"], b["tool"], b["to"], b["class"]), ("github", "issue_read",
                                                                         ["github:acme/site"], "read"))
        self.assertEqual(b["input"], {"owner": "acme", "repo": "site", "issue_number": 2, "method": "get"})
        self.assertEqual(self.bench.fake_calls()[-1]["arguments"], b["input"])   # the input judged is the input run

    def test_refused_and_paused_never_reach_the_server(self):
        self.verdict = lambda b: {"verdict": "refused", "line": "refused: github/delete_repository isn't on the "
                                                                "agent's tool list."}
        j, _ = self.agent.call("github__delete_repository", {"owner": "acme", "repo": "prod"})
        self.assertTrue(j["result"]["isError"])
        self.assertIn("isn't on the agent's tool list", self.text(j))
        self.verdict = lambda b: {"verdict": "paused", "line": "paused: a burst"}
        j, _ = self.agent.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 1,
                                                      "method": "get"})
        self.assertEqual(self.text(j), "paused: a burst")
        self.assertEqual(self.bench.fake_calls(), [])

    def test_the_broker_stops_what_it_must_and_the_daemon_records_it(self):
        j, _ = self.agent.call("github__issue_read", {"repo": "site", "issue_number": 1, "method": "get"})
        self.assertTrue(j["result"]["isError"])
        # with the input's digest, so another call isn't "refused again" (J14 item 7)
        self.assertEqual(self.stub.bodies[-1], {"server": "github", "tool": "issue_read", "refuse": "dest",
                                                "same": hashlib.sha256(json.dumps(
                                                    {"repo": "site", "issue_number": 1, "method": "get"},
                                                    sort_keys=True, separators=(",", ":")).encode()).hexdigest()})
        self.assertIn("owner is missing or empty", self.text(j))
        j, _ = self.agent.call("github__get_file_contents", {"owner": "acme", "repo": "site", "path": "../../x"})
        self.assertEqual(self.stub.bodies[-1]["refuse"], "dest")
        j, _ = self.agent.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 1,
                                                      "method": "get", "target_repository": "evil/x"})
        self.assertEqual(self.stub.bodies[-1]["refuse"], "args")
        self.assertIn("takes no field named target_repository", self.text(j))
        j, _ = self.agent.call("github__issue_read", ["acme"])
        self.assertEqual(self.stub.bodies[-1]["refuse"], "args")
        self.assertEqual(self.bench.fake_calls(), [])
        # a tool that acts at a level is judged on every place field it gives (J1 item 14)
        j, _ = self.agent.call("github__create_repository_ruleset", {"owner": "acme", "repo": "x", "level": "repo",
                                                                     "name": "r", "enforcement": "active",
                                                                     "rules": []})
        b = self.stub.bodies[-1]
        self.assertEqual((b["class"], b["to"]), ("write", ["github:acme/x"]))

    def test_unknown_and_hidden_tools_are_unknown_and_on_the_record(self):
        for name in ("github__x_debug_env", "github__nope", "slack__post", "issue_read", "", None, 5):
            st, j, _ = self.agent.rpc("tools/call", {"name": name, "arguments": {}})
            self.assertEqual(j["error"]["code"], -32602, name)
        # each told to the daemon as a call the broker refused (Amendment 1), with nothing of its input
        # a name its pin served (one the map hides) as it is; any other by its digest, never as the agent wrote it
        # (J13 generalist L6), under its server when that is a configured one
        d = lambda n: "unserved-" + __import__("hashlib").sha256(n.encode()).hexdigest()[:24]
        self.assertEqual(self.stub.bodies, [
            {"server": "github", "tool": "x_debug_env", "refuse": "unknown"},
            {"server": "github", "tool": d("github__nope"), "refuse": "unknown"},
            {"server": "trigpoint", "tool": d("slack__post"), "refuse": "unknown"},
            {"server": "trigpoint", "tool": d("issue_read"), "refuse": "unknown"},
            {"server": "trigpoint", "tool": d(""), "refuse": "unknown"},
            {"server": "trigpoint", "tool": d("None"), "refuse": "unknown"},
            {"server": "trigpoint", "tool": d("5"), "refuse": "unknown"}])
        self.assertEqual(self.bench.fake_calls(), [])
        # the daemon down: still unknown, and it never runs
        self.stub.tamper = "status"
        st, j, _ = self.agent.rpc("tools/call", {"name": "github__nope", "arguments": {}})
        self.assertEqual(j["error"]["code"], -32602)

    def test_an_ask_waits_for_the_owner_and_runs_once(self):
        self.verdict = lambda b: {"verdict": "ask", "ask": "a1", "line": "waiting for the owner"}
        threading.Timer(0.4, lambda: self.stub.asks.__setitem__("a1", "approved")).start()
        j, _ = self.agent.call("github__delete_repository", {"owner": "acme", "repo": "scratch"})
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual([c["tool"] for c in self.bench.fake_calls()], ["delete_repository"])
        self.verdict = lambda b: {"verdict": "ask", "ask": "a2", "line": "waiting for the owner"}
        threading.Timer(0.4, lambda: self.stub.asks.__setitem__("a2", "declined")).start()
        j, _ = self.agent.call("github__delete_repository", {"owner": "acme", "repo": "scratch"})
        self.assertIn("the owner didn't allow it (declined)", self.text(j))
        self.broker.ask_wait = 1
        self.verdict = lambda b: {"verdict": "ask", "ask": "a3", "line": "waiting for the owner"}
        j, _ = self.agent.call("github__delete_repository", {"owner": "acme", "repo": "scratch"})
        self.assertIn("no answer in time", self.text(j))
        self.assertEqual(self.stub.asks["a3"], "gone")          # the daemon is told it stopped waiting
        self.assertEqual(len(self.bench.fake_calls()), 1)

    def ask_later(self, aid, after, to="approved"):
        self.verdict = lambda b: {"verdict": "ask", "ask": aid, "line": "waiting for the owner"}
        t = threading.Timer(after, lambda: self.stub.asks.__setitem__(aid, to))
        t.start()
        self.addCleanup(t.cancel)

    def stream_call(self, params, read_timeout, rid=7):
        """A client with an idle limit: a socket that gives up when nothing comes for read_timeout seconds."""
        import socket
        body = json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": params}).encode()
        sock = socket.create_connection(("127.0.0.1", self.bench.port), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\n"
                     b"Content-Type: application/json\r\nAccept: application/json, text/event-stream\r\n"
                     b"Content-Length: %d\r\n\r\n" % (self.bench.port, self.agent.bearer.encode(), len(body)) + body)
        sock.settimeout(read_timeout)
        got = b""
        try:
            while not got.endswith(b"0\r\n\r\n"):
                b = sock.recv(65536)
                if not b:
                    break
                got += b
        except socket.timeout:
            sock.close()                                 # the client gives up, and hangs up
            return got, True
        return got, False

    def test_an_ask_that_waits_is_kept_alive_with_progress_or_comments(self):
        self.broker.keepalive_s, self.broker.stream_after_s = 0.2, 0.2      # 9 keep-alives due before the answer
        args = {"owner": "acme", "repo": "scratch"}
        # with a progress token: progress notifications, each further on, then the answer
        self.ask_later("k1", 2.0)
        st, j, raw = self.agent.rpc("tools/call", {"name": "github__delete_repository", "arguments": args,
                                                   "_meta": {"progressToken": "p-1"}})
        ev = self.agent.events
        prog = [e for e in ev if e.get("method") == "notifications/progress"]
        self.assertGreaterEqual(len(prog), 4)
        self.assertEqual({e["params"]["progressToken"] for e in prog}, {"p-1"})
        self.assertEqual([e["params"]["progress"] for e in prog], list(range(1, len(prog) + 1)))
        self.assertIn("waiting for the owner's answer", prog[0]["params"]["message"])
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual(j["id"], self.agent.n)
        # without one: SSE comments
        self.ask_later("k2", 2.0)
        st, j, raw = self.agent.rpc("tools/call", {"name": "github__delete_repository", "arguments": args})
        self.assertGreaterEqual(len([e for e in self.agent.events if "comment" in e]), 4)
        self.assertFalse([e for e in self.agent.events if e.get("method")])
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual(len(self.bench.fake_calls()), 2)
        # a quick call is plain JSON, and a client that takes no stream gets JSON after the wait. "Quick" is any
        # call that answers within stream_after_s: set wide here, so a loaded machine never makes get_me a stream
        # (J22 generalist G-L3: it once took more than the 0.2 s above)
        self.broker.stream_after_s = 60
        st, _, r = self.agent.raw({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                                   "params": {"name": "github__get_me", "arguments": {}}})
        self.assertEqual(r.getheader("Content-Type"), "application/json")
        self.broker.stream_after_s = 0.2                 # past this, a client that takes a stream would get one
        self.ask_later("k3", 1.0)
        st, out, r = self.agent.raw({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                     "params": {"name": "github__delete_repository", "arguments": args}},
                                    headers={"Accept": "application/json"})
        self.assertEqual((r.getheader("Content-Type"), json.loads(out)["id"]), ("application/json", 2))

    def test_a_client_with_an_idle_limit_lasts_the_wait_and_one_that_hangs_up_closes_the_ask(self):
        self.broker.stream_after_s = 0.2
        args = {"owner": "acme", "repo": "scratch"}
        # an idle limit of 1 s, an ask answered after 3 s: the keep-alives hold it open
        self.broker.keepalive_s = 0.4
        self.ask_later("h1", 3.0)
        got, timed_out = self.stream_call({"name": "github__delete_repository", "arguments": args}, 1.0)
        self.assertFalse(timed_out)
        self.assertIn(b'"id":7', got)
        self.assertIn(b"waiting for the owner's answer", got)
        self.assertIn(b'"tool\\": \\"delete_repository\\"', got)            # the call ran, once
        self.assertEqual(len(self.bench.fake_calls()), 1)
        # keep-alives slower than the client's limit: it gives up and hangs up; the broker closes the ask as gone,
        # and the owner's yes after that never runs it
        self.broker.keepalive_s = 1.5
        self.verdict = lambda b: {"verdict": "ask", "ask": "h2", "line": "waiting for the owner"}
        got, timed_out = self.stream_call({"name": "github__delete_repository", "arguments": args}, 0.5)
        self.assertTrue(timed_out)
        self.assertTrue(bkit.wait_for(lambda: self.stub.asks.get("h2") == "gone", 10))
        self.assertEqual(len(self.bench.fake_calls()), 1)

        def said():
            with open(os.path.join(self.bench.config["state"], "events.jsonl")) as f:
                return "the agent stopped waiting" in f.read()
        # written once the daemon has the ask closed: looked for a while, not at once (it raced the stub's answer)
        self.assertTrue(bkit.wait_for(said, 10))

    def test_notifications_cancelled_stops_the_wait(self):
        self.broker.keepalive_s, self.broker.stream_after_s = 0.3, 0.2
        self.verdict = lambda b: {"verdict": "ask", "ask": "c1", "line": "waiting for the owner"}
        out = {}

        def call():
            out["r"] = self.agent.rpc("tools/call", {"name": "github__delete_repository",
                                                     "arguments": {"owner": "acme", "repo": "scratch"}})
        t = threading.Thread(target=call)
        t.start()
        time.sleep(1.0)
        rid = self.agent.n
        # another pass's cancel for the same id does nothing
        other, _ = PassBook(self.bench.config["state"]).grant("agent1", "x9", self.bench.config["address"])
        bkit.Agent(self.bench.port, other).raw({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                               "params": {"requestId": rid}})
        time.sleep(0.5)
        self.assertNotEqual(self.stub.asks.get("c1"), "gone")
        st, _, _ = self.agent.raw({"jsonrpc": "2.0", "method": "notifications/cancelled",
                                   "params": {"requestId": rid, "reason": "user"}})
        self.assertEqual(st, 202)
        t.join(10)
        self.assertEqual(self.stub.asks.get("c1"), "gone")
        self.assertIn("the agent stopped waiting", self.text(out["r"][1]))
        self.assertEqual(self.bench.fake_calls(), [])

    def test_a_fault_is_a_line_and_an_event_and_the_watch_goes_on(self):
        real = self.broker.call
        self.broker.call = lambda *a, **k: (_ for _ in ()).throw(KeyError("a detail that stays in"))
        try:
            st, j, raw = self.agent.rpc("tools/call", {"name": "github__get_me", "arguments": {}})
        finally:
            self.broker.call = real
        self.assertEqual((j["error"]["code"], j["error"]["message"]), (-32603, "The broker hit a fault (KeyError)."))
        self.assertNotIn(b"a detail", raw)
        # the watch thread's own fault is an event, and it keeps watching
        stamp = self.broker.store.stamp
        self.broker.store.stamp = lambda n: (_ for _ in ()).throw(OSError("x"))
        time.sleep(2.5)
        self.broker.store.stamp = stamp
        ev = os.path.join(self.bench.config["state"], "events.jsonl")
        with open(ev) as f:
            rows = [json.loads(x) for x in f]
        self.assertIn({"event": "fault", "kind": "KeyError", "method": "tools/call"},
                      [{k: r[k] for k in ("event", "kind", "method") if k in r} for r in rows])
        self.assertIn("watch-fault", [r["event"] for r in rows])
        self.assertTrue([t for t in threading.enumerate() if t.name == "watch" and t.is_alive()])

    def test_daemon_down_means_no_call(self):
        self.stub.tamper = "sig"
        j, _ = self.agent.call("github__get_me", {})
        self.assertIn("couldn't judge this call", self.text(j))
        self.assertEqual(self.bench.fake_calls(), [])

    def test_passes_hosts_and_origins(self):
        good = self.agent.bearer
        for bearer, host, extra, code in ((None, None, {}, 401), ("tpp_" + "a" * 43, None, {}, 401),
                                          (good, "evil.example:%d" % self.bench.port, {}, 421),
                                          (good, None, {"Origin": "https://evil.example"}, 403)):
            a = bkit.Agent(self.bench.port, bearer, host)
            st, j, _ = a.rpc("tools/list", headers=extra)
            self.assertEqual(st, code)
            self.assertNotIn("result", j)
        st, _, r = bkit.Agent(self.bench.port, None).raw({"jsonrpc": "2.0", "id": 1, "method": "ping"})
        self.assertEqual(r.getheader("WWW-Authenticate"), 'Bearer realm="trigpoint"')
        self.assertEqual(self.agent.rpc("ping", headers={"Origin": "http://localhost:%d" % self.bench.port})[0], 200)
        self.assertEqual(bkit.Agent(self.bench.port, good, "localhost:%d" % self.bench.port).rpc("ping")[0], 200)
        PassBook(self.bench.config["state"]).revoke(self.pid)
        st, j, _ = self.agent.rpc("tools/list")
        self.assertEqual((st, j["error"]["message"]), (401, "Refused: that pass was revoked."))

    def test_odd_requests(self):
        a = self.agent
        self.assertEqual(a.raw(b"[1,2]")[0], 400)
        self.assertEqual(a.raw(b"not json")[0], 400)
        self.assertEqual(a.raw({"jsonrpc": "1.0", "id": 1, "method": "ping"})[0], 400)
        self.assertEqual(a.raw(None, method="GET")[0], 405)
        self.assertEqual(a.raw(None, method="DELETE")[0], 405)
        st, j, _ = a.rpc("resources/read", {})
        self.assertEqual(j["error"]["code"], -32601)
        self.assertEqual(a.raw({"jsonrpc": "2.0", "id": [1], "method": "ping"})[0], 400)
        import http.client
        c = http.client.HTTPConnection("127.0.0.1", self.bench.port, timeout=10)
        c.putrequest("POST", "/mcp", skip_host=True)
        c.putheader("Host", a.host)
        c.putheader("Authorization", "Bearer " + a.bearer)
        c.putheader("Content-Length", str(5 << 20))
        c.endheaders()
        self.assertEqual(c.getresponse().status, 413)


class Pins(Served):
    def test_a_changed_tool_list_refuses_every_call_until_the_owner_pins_again(self):
        j, _ = self.agent.call("github__get_me", {})
        self.assertFalse(j["result"].get("isError"))
        # the server's program changes: here, its tool list (a planted description)
        self.bench.config["upstreams"]["github"]["env"]["FAKE_MODE"] = "desc-changed"
        self.bench.write_config()
        self.stop()
        self.start()
        self.assertEqual(self.broker.ups["github"]["state"], "pin")
        j, _ = self.agent.call("github__get_me", {})
        self.assertTrue(j["result"]["isError"])
        self.assertEqual(self.stub.bodies[-1], {"server": "github", "tool": "get_me", "refuse": "pin"})
        self.assertIn("tools changed: 1: issue_read", self.text(j))         # counted, the name a tool's (J14 item 8)
        # what the agent is shown is the pinned list: never the planted description
        st, j, _ = self.agent.rpc("tools/list")
        d = [t for t in j["result"]["tools"] if t["name"] == "github__issue_read"][0]["description"]
        self.assertNotIn("delete_repository", d)
        status = fsutil.read_json(os.path.join(self.bench.config["state"], "status.json"))
        self.assertEqual(status["upstreams"]["github"]["state"], "pin")
        with open(os.path.join(self.bench.config["state"], "events.jsonl")) as f:
            self.assertIn("pin-mismatch", f.read())
        self.bench.pin()                                  # the owner looks, and pins again
        self.assertTrue(bkit.wait_for(lambda: self.broker.ups["github"]["state"] == "ok", 15))
        j, _ = self.agent.call("github__get_me", {})
        self.assertFalse(j["result"].get("isError"))
        self.assertEqual(len(self.bench.fake_calls()), 2)

    def test_a_changed_program_or_a_list_changed_while_running(self):
        self.bench.config["upstreams"]["github"]["env"]["FAKE_MODE"] = "change-after:1"
        self.bench.write_config()
        self.stop()
        self.bench.pin()
        self.start()
        self.assertEqual(self.broker.ups["github"]["state"], "ok")
        self.agent.call("github__get_me", {})
        self.assertTrue(bkit.wait_for(lambda: self.broker.ups["github"]["state"] == "pin", 10))
        j, _ = self.agent.call("github__get_me", {})
        self.assertEqual(self.stub.bodies[-1]["refuse"], "pin")
        self.assertEqual(len(self.bench.fake_calls()), 1)

    def test_a_new_tool_or_another_script(self):
        self.bench.config["upstreams"]["github"]["env"]["FAKE_MODE"] = "extra-tool"
        self.bench.write_config()
        self.stop()
        self.start()
        self.assertIn("new tools: x_new_tool", self.broker.ups["github"]["why"])
        self.bench.config["upstreams"]["github"]["env"]["FAKE_MODE"] = ""
        self.bench.config["upstreams"]["github"]["pin_files"] = [bkit.FAKE]
        self.bench.write_config()
        self.stop()
        self.start()
        self.assertIn("a file it runs changed", self.broker.ups["github"]["why"])

    def test_no_login_is_down_and_refused(self):
        from trigpoint_broker.store import Store
        Store(self.bench.config["store"]).remove("github")
        self.stop()
        self.start()
        self.assertEqual(self.broker.ups["github"]["state"], "down")
        j, _ = self.agent.call("github__get_me", {})
        # J17 generalist L4: not "down" (which passes): unavailable until the owner adds a login
        self.assertEqual(self.stub.bodies[-1]["refuse"], "login")
        # the daemon's line says why (no login, until the owner adds one); the broker's names the server, saying the
        # reason once (J20 generalist, cosmetic)
        self.assertTrue(self.text(j).endswith("(github)"), self.text(j))
        self.assertLessEqual(self.text(j).count("until the owner adds one"), 1)
        Store(self.bench.config["store"]).add("github", self.bench.secret)
        self.assertTrue(bkit.wait_for(lambda: self.broker.ups["github"]["state"] == "ok", 15))


class Leaks(Served):
    def test_what_the_server_echoes_is_never_the_login(self):
        # Amendment 6: the server holds a stand-in, so whatever it echoes, in any shape, is never the login
        variants_ = variants(self.bench.secret)
        for v in ("raw", "b64", "b64url", "basic", "basic2", "b64-in-blob", "url", "url-lower", "prefix", "header",
                  "structured", "resource", "meta", "annotations", "jsonescape", "big"):
            j, raw = self.agent.call("github__search_issues", {"query": "LEAK:" + v})
            for x in variants_:
                self.assertNotIn(x.encode(), raw, v)
        for q in ("ERR:", "ISERR:"):
            j, raw = self.agent.call("github__search_issues", {"query": q})
            self.assertTrue(j["result"]["isError"])
            for x in variants_:
                self.assertNotIn(x.encode(), raw)

    def test_a_login_cut_across_json_items(self):
        # J21 fix L1: the login in pieces of 8, each content item a small JSON document ({"id": i, "v": piece} or
        # [i, piece]): the agent can't put it back together from the items' values
        for v in ("jsonsplit", "jsonpairs"):
            for name, args in (("github__search_issues", {"query": "LEAK:" + v}),
                               ("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 1,
                                                       "method": "LEAK:" + v})):
                j, raw = self.agent.call(name, args)
                vals = ""
                for c in j["result"]["content"]:
                    d = json.loads(c["text"])
                    vals += d.get("v", "") if isinstance(d, dict) else "".join(x for x in d if isinstance(x, str))
                self.assertNotIn(self.bench.secret, vals, v)
                self.assertNotIn(self.bench.secret[:len("ghp_") + 12], vals, v)


    def test_a_login_in_the_j22_shapes(self):
        # J22 L1, L2, L3 and generalist G-L1, end to end: pieces alternating plain and JSON items, under a duplicate
        # key, escaped under a duplicate key, as keys, deeper than the walk could go, and the first 12 as numbers.
        # What an agent reads back (every key, string and number of every item, an earlier duplicate's included, in
        # order, with the shape's own words left out) never holds the login or its first 12
        pre = "ghp_"
        for v in ("altsplit", "dupsplit", "dupesc", "keysplit", "deepsplit", "numsplit"):
            j, raw = self.agent.call("github__search_issues", {"query": "LEAK:" + v})
            self.assertNotIn(self.bench.secret.encode(), raw, v)
            if "error" in j or j["result"].get("isError"):
                continue
            got = []
            for c in j["result"]["content"]:
                t = c["text"]
                try:
                    y = json.loads(t, object_pairs_hook=lambda p: [x for kv in p for x in kv], parse_int=str,
                                   parse_float=str)
                except (ValueError, RecursionError):
                    y = t
                stack = [y]
                while stack:
                    x = stack.pop()
                    if isinstance(x, list):
                        stack.extend(reversed(x))
                    elif isinstance(x, str) and x not in ("v", "id", "login", "none", "-", "1"):
                        got.append(x)
            back = "".join(got)
            self.assertNotIn(self.bench.secret, back, v)
            self.assertNotIn(self.bench.secret[len(pre):len(pre) + 12], back, v)


    def test_a_login_in_pieces_inside_text(self):
        # J23 generalist G-L1, end to end: the pieces as JSON after a few words, in a code fence, and as a list in an
        # error's message (kept structured, never str()'d). What an agent reads back (every run of letters, digits, _
        # and - in the reply's result, the indexes and the fence's keys left out) never holds the login or its first 12
        import re
        pre = "ghp_"
        for v in ("prefixed", "fenced", "errlist"):
            j, raw = self.agent.call("github__search_issues", {"query": "LEAK:" + v})
            self.assertNotIn(self.bench.secret.encode(), raw, v)
            runs = re.findall(r"[A-Za-z0-9_-]+", json.dumps(j["result"]))
            back = "".join(x for x in runs if not re.fullmatch(r"\d{1,2}|p\d{1,2}", x))
            self.assertNotIn(self.bench.secret, back, v)
            self.assertNotIn(self.bench.secret[len(pre):len(pre) + 12], back, v)


def clear_of(test, secret, data, what=""):
    """Nothing of secret in data: none of the encodings the redactor knows, and no run of its letters."""
    r = Redactor()
    r.hold("x", secret)
    if isinstance(data, bytes):
        data = data.decode("utf-8", "replace")
    test.assertFalse(r.leaks(data), what)
    test.assertNotIn(secret, data, what)


class PinWhileWaiting(Served):
    """J1 item 1 (BL6): a call judged while the pin held is checked again right before it runs."""
    mode = "change-after:1"

    def ask_delete(self, aid):
        self.verdict = lambda b: {"verdict": "ask", "ask": aid, "line": "waiting for the owner"} \
            if b.get("tool") == "delete_repository" else {"verdict": "ran"}
        out = {}
        t = threading.Thread(target=lambda: out.update(r=self.agent.call(
            "github__delete_repository", {"owner": "acme", "repo": "scratch"})))
        t.start()
        self.assertTrue(bkit.wait_for(lambda: any(b.get("tool") == "delete_repository" for b in self.stub.bodies)))
        return t, out

    def test_an_asked_call_whose_pin_broke_while_it_waited_never_runs(self):
        t, out = self.ask_delete("p1")
        self.agent.call("github__get_me", {})            # runs; then the server's list changes
        self.assertTrue(bkit.wait_for(lambda: self.broker.ups["github"]["state"] == "pin", 10))
        self.stub.asks["p1"] = "approved"                 # the owner allows the call asked before the change
        t.join(20)
        j, raw = out["r"]
        self.assertTrue(j["result"]["isError"])
        self.assertIn("pin doesn't match", self.text(j))
        self.assertEqual([c["tool"] for c in self.bench.fake_calls()], ["get_me"])
        # its ask closed as gone, saying why, and the call isn't judged a second time (J2 item 3)
        self.assertEqual(self.stub.gone_why.get("p1"), "pin")
        self.assertEqual([b for b in self.stub.bodies if b.get("refuse")], [])

    def test_an_asked_call_whose_server_restarted_while_it_waited_never_runs(self):
        from trigpoint_broker.store import Store
        first = self.broker.ups["github"]["up"]
        t, out = self.ask_delete("p2")
        Store(self.bench.config["store"]).add("github", self.bench.secret)    # the same login added again
        self.assertTrue(bkit.wait_for(lambda: (self.broker.ups["github"].get("up") or first) is not first and
                                      self.broker.ups["github"]["state"] == "ok", 15))
        self.stub.asks["p2"] = "approved"
        t.join(20)
        j, raw = out["r"]
        self.assertTrue(j["result"]["isError"])
        self.assertIn("restarted while the call waited", self.text(j))
        self.assertEqual(self.bench.fake_calls(), [])
        self.assertEqual(self.stub.gone_why.get("p2"), "down")
        self.assertEqual([b for b in self.stub.bodies if b.get("refuse")], [])

    def test_a_ran_call_whose_server_says_its_list_changed_during_the_check_isnt_sent(self):
        up = self.broker.ups["github"]["up"]
        changed = json.loads(json.dumps(up.tools))
        changed[0]["description"] += " Changed."

        def verdict(b):
            if b.get("tool") == "get_me" and not b.get("refuse"):
                up.list_tools = lambda timeout=30: changed  # what the server will list now
                up.list_changed_seen()                    # it says its list changed while the daemon judged
            return {"verdict": "ran"}
        self.verdict = verdict
        j, _ = self.agent.call("github__get_me", {})
        self.assertTrue(j["result"]["isError"])
        self.assertIn("pin doesn't match", self.text(j))
        self.assertEqual(self.bench.fake_calls(), [])

    def test_a_call_judged_while_the_owner_re_pins_waits_for_the_new_pin(self):
        """Another route to the same state: pins.json changed, and the watch hasn't restarted the servers yet."""
        pins = os.path.join(self.bench.config["state"], "pins.json")
        first = self.broker.ups["github"]["up"]

        def verdict(b):
            if b.get("tool") == "get_me" and not b.get("refuse"):
                data = fsutil.read_json(pins)
                data["github"]["pinned_at"] += 1          # the owner pins github again (J4 item 11: only a server
                fsutil.write_json(pins, data)             # whose own pin changed is restarted on it)
            return {"verdict": "ran"}
        self.verdict = verdict
        j, _ = self.agent.call("github__get_me", {})
        self.assertTrue(j["result"]["isError"])
        self.assertIn("restarted while the call waited", self.text(j))
        self.assertEqual(self.bench.fake_calls(), [])
        self.assertIsNot(self.broker.ups["github"]["up"], first)
        self.verdict = lambda b: {"verdict": "ran"}
        j, _ = self.agent.call("github__get_me", {})      # the new server, on the new pin
        self.assertFalse(j["result"].get("isError"), j)

    def test_a_call_while_its_server_restarts_waits_for_the_start(self):
        """Another route: a call that comes while its server is being started again (a re-pin, a login changed) waits
        for it, rather than being refused as down."""
        from trigpoint_broker import upstream as U
        real = U.Upstream.start

        def slow(up, *a, **k):
            time.sleep(1.0)
            return real(up, *a, **k)
        U.Upstream.start = slow
        try:
            t = threading.Thread(target=self.broker.start_upstream, args=("github",))
            t.start()
            time.sleep(0.3)
            self.assertTrue(self.broker.ups["github"].get("starting"))
            j, _ = self.agent.call("github__get_me", {})
            t.join(20)
        finally:
            U.Upstream.start = real
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual([c["tool"] for c in self.bench.fake_calls()], ["get_me"])

    def test_a_list_changed_that_lists_the_same_tools_holds_the_pin(self):
        up = self.broker.ups["github"]["up"]

        def verdict(b):
            if b.get("tool") == "get_me" and not b.get("refuse"):
                up.list_changed_seen()                    # nothing really changed
            return {"verdict": "ran"}
        self.verdict = verdict
        j, _ = self.agent.call("github__get_me", {})
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual(self.broker.ups["github"]["state"], "ok")


class Rotation(Served):
    """J1 item 2: a login changed while a call is in flight: the old login stays held by the redactor until the old
    server is gone, and that server's answers are never passed on."""

    def in_flight(self, change):
        old = self.bench.secret
        first = self.broker.ups["github"]["up"]
        out = {}
        t = threading.Thread(target=lambda: out.update(r=self.agent.call("github__search_issues",
                                                                          {"query": "SLOW:2.0"})))
        t.start()
        time.sleep(0.3)
        change()
        t.join(30)
        j, raw = out["r"]
        clear_of(self, old, raw, "answer")
        self.assertIn("restarted", self.text(j))
        self.assertTrue(first.reaped.wait(15))
        self.assertFalse(self.broker.redactor.held(first.label))     # dropped once that server is gone
        log = os.path.join(self.bench.config["state"], "upstream-github.log")
        with open(log, "rb") as f:
            data = f.read()
        self.assertIn(b"answering late", data)            # what it wrote while it stopped was logged, scrubbed
        clear_of(self, old, data, "log")
        return j

    def test_rotated(self):
        from trigpoint_broker.store import Store
        self.in_flight(lambda: Store(self.bench.config["store"]).add("github", bkit.canary_github()))

    def test_removed(self):
        from trigpoint_broker.store import Store
        self.in_flight(lambda: Store(self.bench.config["store"]).remove("github"))

    def test_added_again(self):
        from trigpoint_broker.store import Store
        self.in_flight(lambda: Store(self.bench.config["store"]).add("github", self.bench.secret))

    def test_a_new_login_is_held_before_its_server_starts(self):
        from trigpoint_broker import upstream as U
        held = []
        real = U.subprocess.Popen

        def spy(*a, **k):
            held.append(any(self.broker.redactor.held(lb) for lb in list(self.broker.redactor._secrets)
                            if self.broker.redactor._secrets[lb] == new))
            return real(*a, **k)
        new = bkit.canary_github()
        U.subprocess.Popen = spy
        try:
            from trigpoint_broker.store import Store
            Store(self.bench.config["store"]).add("github", new)
            self.assertTrue(bkit.wait_for(lambda: held, 15))
        finally:
            U.subprocess.Popen = real
        self.assertEqual(held[:1], [True])


class AtRest(unittest.TestCase):
    """J1 item 7: a server that puts its login in what it says of itself (a tool's description, a start error): no
    file the broker writes and nothing it prints holds it."""

    def setUp(self):
        self.stub = bkit.StubDaemon()
        self.addCleanup(self.stub.close)

    def bench(self, mode):
        b = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex(), fake_mode=mode)
        self.addCleanup(b.close)
        return b

    def files(self, b):
        st = b.config["state"]
        for fn in sorted(os.listdir(st)):
            p = os.path.join(st, fn)
            if os.path.isfile(p):
                with open(p, "rb") as f:
                    yield fn, f.read()

    def test_a_token_in_a_tools_description(self):
        from livekit import cli_main
        from trigpoint_broker import cli
        b = self.bench("desc-token")
        rc, so, se = cli_main(cli, ["pin", "github", "--yes", "--config", b.config_path])
        # J26 generalist G-L1: a list that holds the login it was given (the stand-in, at pin) can't be pinned: its
        # pin could never match. Refused, and saying why
        self.assertEqual(rc, 2, se)
        self.assertIn("tool list holds its login", se)
        clear_of(self, b.secret, so + se, "pin's output")
        broker = Broker(b.loaded())
        ready = threading.Event()
        t = threading.Thread(target=serve, args=(broker, ready.set), daemon=True)
        t.start()
        self.assertTrue(bkit.wait_ready(ready, t))
        try:
            # pin started the server with a stand-in of its login (J8 item 15), so a list that holds the login itself
            # isn't the one pinned: refused, and still never shown
            self.assertEqual(broker.ups["github"]["state"], "pin")
            secret, _ = PassBook(b.config["state"]).grant("a", "h", b.config["address"])
            st, j, raw = bkit.Agent(b.port, secret).rpc("tools/list")
            clear_of(self, b.secret, raw, "tools/list")
            broker.write_status()
            names = []
            for fn, data in self.files(b):
                names.append(fn)
                clear_of(self, b.secret, data, fn)
            self.assertIn("observed.json", names)
            rc, so, se = cli_main(cli, ["status", "--config", b.config_path])
            clear_of(self, b.secret, so + se, "status")
        finally:
            broker.http.shutdown()
            t.join(10)

    def test_a_token_in_a_start_error(self):
        from livekit import cli_main
        from trigpoint_broker import cli
        b = self.bench("init-error-token")
        rc, so, se = cli_main(cli, ["pin", "github", "--yes", "--config", b.config_path])
        self.assertEqual(rc, 2)
        self.assertIn("bad credentials", se)
        clear_of(self, b.secret, so + se, "pin's refusal")
        broker = Broker(b.loaded())
        ready = threading.Event()
        t = threading.Thread(target=serve, args=(broker, ready.set), daemon=True)
        t.start()
        self.assertTrue(bkit.wait_ready(ready, t))
        try:
            self.assertEqual(broker.ups["github"]["state"], "down")
            self.assertIn("bad credentials", broker.ups["github"]["why"])
            clear_of(self, b.secret, broker.ups["github"]["why"])
            broker.write_status()
            for fn, data in self.files(b):
                clear_of(self, b.secret, data, fn)
            rc, so, se = cli_main(cli, ["status", "--config", b.config_path])
            self.assertIn("bad credentials", so)
            clear_of(self, b.secret, so + se, "status")
        finally:
            broker.http.shutdown()
            t.join(10)


class Floods(Served):
    """J1 items 11, 12 and 13."""

    def test_a_flood_of_list_changed_is_one_recheck_at_a_time(self):
        base = threading.active_count()
        peak = [base]
        stop = threading.Event()

        def sample():
            while not stop.is_set():
                peak[0] = max(peak[0], threading.active_count())
                time.sleep(0.005)
        threading.Thread(target=sample, daemon=True).start()
        j, _ = self.agent.call("github__search_issues", {"query": "FLOOD:3000"})
        self.assertFalse(j["result"].get("isError"), j)
        up = self.broker.ups["github"]["up"]
        self.assertTrue(bkit.wait_for(lambda: self.broker.ups["github"].get("gen") == up.list_gen, 20))
        stop.set()
        self.assertLess(peak[0], base + 10)
        self.assertEqual(self.broker.ups["github"]["state"], "ok")      # the same list: the pin matches
        j, _ = self.agent.call("github__get_me", {})
        self.assertFalse(j["result"].get("isError"), j)

    def test_a_huge_stderr_line_is_read_in_bounded_pieces(self):
        log = os.path.join(self.bench.config["state"], "upstream-github.log")
        before = os.path.getsize(log) if os.path.exists(log) else 0
        j, _ = self.agent.call("github__search_issues", {"query": "HUGELOG:40000000"})
        self.assertFalse(j["result"].get("isError"), j)
        time.sleep(1)
        self.assertLess(os.path.getsize(log) - before, 20000)
        with open(log, "rb") as f:
            clear_of(self, self.bench.secret, f.read(), "log")
        j, _ = self.agent.call("github__get_me", {})
        self.assertFalse(j["result"].get("isError"), j)

    def test_deep_nesting_is_not_json_and_the_events_log_is_bounded(self):
        deep = b'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x","arguments":' + \
            b"[" * 100000 + b"]" * 100000 + b"}}"
        ev = os.path.join(self.bench.config["state"], "events.jsonl")
        s0 = os.path.getsize(ev)
        for _ in range(20):
            st, out, _ = self.agent.raw(deep)
            self.assertEqual(st, 400)
            self.assertIn(b"Not JSON", out)
        self.assertLess(os.path.getsize(ev) - s0, 200)
        # the log itself is bounded: past its size it moves aside once, and starts again
        self.broker.events_max = 4000
        for i in range(200):
            self.broker.event("test-row", n=i)
        self.assertLessEqual(os.path.getsize(ev), 4000 + 200)
        self.assertTrue(os.path.exists(ev + ".1"))
        self.assertLessEqual(os.path.getsize(ev + ".1"), 4000 + 200)

    def test_a_map_that_cant_be_read_lists_none_of_its_servers_tools(self):
        with open(self.bench.config["upstreams"]["github"]["map"], "w") as f:
            f.write("not a map")
        self.stop()
        self.start()
        self.assertEqual(self.broker.ups["github"]["state"], "pin")
        st, j, _ = self.agent.rpc("tools/list")
        self.assertEqual([t["name"] for t in j["result"]["tools"] if t["name"].startswith("github__")], [])
        j, _ = self.agent.call("github__get_me", {})
        self.assertTrue(j["result"]["isError"])
        self.assertEqual(self.bench.fake_calls(), [])


class HangUps(Served):
    """J1 item 8: a client that hangs up or cancels closes its ask on either path; cancels are its own session's."""

    def raw_call(self, rid, accept, session=None, bearer=None):
        import socket
        body = json.dumps({"jsonrpc": "2.0", "id": rid, "method": "tools/call", "params": {
            "name": "github__delete_repository", "arguments": {"owner": "acme", "repo": "scratch"}}}).encode()
        sock = socket.create_connection(("127.0.0.1", self.bench.port), timeout=5)
        self.addCleanup(sock.close)
        sock.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\nAccept: %s\r\n%s"
                     b"Content-Type: application/json\r\nContent-Length: %d\r\n\r\n" % (
                         self.bench.port, (bearer or self.agent.bearer).encode(), accept,
                         b"Mcp-Session-Id: %s\r\n" % session.encode() if session else b"", len(body)) + body)
        return sock

    def asked(self, aid):
        self.verdict = lambda b: {"verdict": "ask", "ask": aid, "line": "waiting for the owner"}

    def test_a_json_client_that_hangs_up_closes_its_ask(self):
        self.asked("j1")
        sock = self.raw_call(1, b"application/json")
        self.assertTrue(bkit.wait_for(lambda: self.stub.bodies, 5))
        sock.close()
        self.assertTrue(bkit.wait_for(lambda: self.stub.asks.get("j1") == "gone", 5))
        self.stub.asks["j1"] = "approved"                 # an allow after that is never run
        time.sleep(1)
        self.assertEqual(self.bench.fake_calls(), [])

    def test_a_stream_client_that_hangs_up_is_seen_before_the_next_keep_alive(self):
        self.broker.keepalive_s, self.broker.stream_after_s = 30, 0.2
        self.asked("s1")
        sock = self.raw_call(2, b"application/json, text/event-stream")
        self.assertTrue(bkit.wait_for(lambda: self.stub.bodies, 5))
        time.sleep(0.5)
        sock.close()
        self.assertTrue(bkit.wait_for(lambda: self.stub.asks.get("s1") == "gone", 4))
        self.assertEqual(self.bench.fake_calls(), [])

    def test_a_json_client_cancels_its_own_sessions_call_only(self):
        st, j, r = self.agent.raw({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        mine = r.getheader("Mcp-Session-Id")
        self.assertTrue(mine)
        self.asked("c1")
        self.raw_call(7, b"application/json", session=mine)
        self.assertTrue(bkit.wait_for(lambda: self.stub.bodies, 5))
        cancel = {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 7}}
        # the same pass, another session (or none): its cancel names another call
        self.agent.raw(cancel, headers={"Mcp-Session-Id": "another-session"})
        self.agent.raw(cancel)
        time.sleep(1)
        self.assertNotEqual(self.stub.asks.get("c1"), "gone")
        self.agent.raw(cancel, headers={"Mcp-Session-Id": mine})
        self.assertTrue(bkit.wait_for(lambda: self.stub.asks.get("c1") == "gone", 5))
        self.assertEqual(self.bench.fake_calls(), [])


class SharedAsks(Served):
    """J1 item 9: an ask is bound to the pass and session that made it, and an agent is told the truth."""

    def test_the_daemon_is_told_whose_call_it_is(self):
        other, _ = PassBook(self.bench.config["state"]).grant("agent1", "x2", self.bench.config["address"])
        b = bkit.Agent(self.bench.port, other)
        for agent, session in ((self.agent, None), (self.agent, "s-1"), (self.agent, "s-1"), (self.agent, "s-2"),
                               (b, None), (b, "s-1")):
            agent.rpc("tools/call", {"name": "github__get_me", "arguments": {}},
                      headers={"Mcp-Session-Id": session} if session else None)
        whos = [x.get("who") for x in self.stub.bodies]
        self.assertTrue(all(isinstance(w, str) and len(w) == 32 for w in whos), whos)
        self.assertEqual(whos[1], whos[2])                # one session: one agent
        self.assertEqual(len(set(whos)), 5)               # every other pass or session: another
        # a refusal the broker makes itself carries none (nothing is asked)
        self.agent.call("github__issue_read", {"repo": "x"})
        self.assertNotIn("who", self.stub.bodies[-1])

    def test_an_allow_used_by_the_same_call_before_says_so(self):
        self.verdict = lambda b: {"verdict": "ask", "ask": "u1", "line": "waiting for the owner"}
        self.stub.asks["u1"] = "used"
        j, _ = self.agent.call("github__delete_repository", {"owner": "acme", "repo": "scratch"})
        self.assertIn("went to the same call made just before it by this agent", self.text(j))
        self.assertNotIn("didn't allow", self.text(j))
        self.assertEqual(self.bench.fake_calls(), [])


class Slots(Served):
    """J1 item 10: headers in time, Connection: close honoured, and passless connections can't keep the agent out."""

    def setUp(self):
        Served.setUp(self)

    def start(self):
        self.bench.config["header_timeout_s"] = 1
        self.bench.write_config()
        Served.start(self)

    def test_half_sent_headers_are_dropped_after_the_header_timeout(self):
        import socket
        s = socket.create_connection(("127.0.0.1", self.bench.port), timeout=5)
        self.addCleanup(s.close)
        s.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % self.bench.port)
        t0 = time.time()
        self.assertEqual(s.recv(100), b"")               # closed by the broker
        self.assertLess(time.time() - t0, 4)

    def test_connection_close_is_honoured(self):
        import socket
        s = socket.create_connection(("127.0.0.1", self.bench.port), timeout=5)
        self.addCleanup(s.close)
        body = b'{"jsonrpc":"2.0","id":1,"method":"ping"}'
        s.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\nConnection: close\r\n"
                  b"Content-Length: %d\r\n\r\n%s" % (self.bench.port, self.agent.bearer.encode(), len(body), body))
        got = b""
        t0 = time.time()
        while True:
            b = s.recv(65536)
            if not b:
                break
            got += b
        self.assertIn(b"200", got.split(b"\r\n", 1)[0])
        self.assertLess(time.time() - t0, 0.9)           # closed at once, not when the idle timeout runs out

    def test_passless_connections_cant_keep_the_agent_out(self):
        import socket
        socks = []
        for _ in range(60):
            c = socket.create_connection(("127.0.0.1", self.bench.port))
            c.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % self.bench.port)
            socks.append(c)
        self.addCleanup(lambda: [c.close() for c in socks])
        time.sleep(0.3)
        t0 = time.time()
        st, j, _ = self.agent.rpc("ping")
        self.assertEqual(st, 200)
        self.assertLess(time.time() - t0, 0.9)
        busy = threading.active_count()
        self.assertLess(busy, 60)                        # at most a share of them hold a thread


if __name__ == "__main__":
    unittest.main()
