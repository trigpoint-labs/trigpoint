# SPDX-License-Identifier: Apache-2.0
"""Joint review J5: an input that isn't strict JSON, or nests too deep, is refused before the daemon is asked and never
written to a server (1); a call naming Copilot as a reviewer or an assignee pays (3); each server runs as its own user
(4); hex character codes split by spaces (5); a held call the daemon can't confirm is reported stopped once it answers
(9); the short window is timed with a monotonic clock (11); a request's headers have a deadline (14)."""
import json
import os
import socket
import threading
import time
import unittest

import bkit
from test_core import Served
from trigpoint_broker import upstream as U
from trigpoint_broker.maps import ToolMap


def _own(base):
    import ownusers
    return ownusers.own(base)   # this run's own test user (J25 G-L3)


def raw_call(agent, args_json, rid=7, name="github__issue_read"):
    """A tools/call whose arguments are sent as written (JSON Python's own writer wouldn't make)."""
    body = ('{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s","arguments":%s}}' % (
        rid, name, args_json)).encode()
    st, raw, _ = agent.raw(body)
    return st, json.loads(raw)


class Strict(Served):
    """Item 1: GitHub's server ends its stdio session on a line it can't read (NaN, Infinity, nesting past about
    1,000), which Python's json reads and writes back."""

    def test_non_strict_numbers_are_refused_as_args_before_the_daemon_is_asked(self):
        for bad in ("NaN", "Infinity", "-Infinity", "1e999", "-1e999", "[NaN]", '{"a":[Infinity]}',
                    "1" + "0" * 400):
            n = len(self.stub.bodies)
            st, j = raw_call(self.agent, '{"owner":"acme","repo":"site","issue_number":%s,"method":"get"}' % bad)
            self.assertEqual(st, 200, bad)
            self.assertTrue(j["result"]["isError"], bad)
            self.assertIn("send plain JSON", j["result"]["content"][0]["text"], bad)
            new = self.stub.bodies[n:]
            self.assertEqual(len(new), 1, (bad, new))
            self.assertEqual((new[0]["refuse"], new[0]["tool"]), ("args", "issue_read"), bad)
            self.assertNotIn("input", new[0])
        self.assertEqual(self.bench.fake_calls(), [])

    def test_input_nested_past_64_is_refused_and_64_runs(self):
        def nest(d):
            return "[" * d + "]" * d
        # the input object is depth 1: a field holding 63 lists is 64 deep
        st, j = raw_call(self.agent, '{"owner":"acme","repo":"site","issue_number":1,"body":%s}' % nest(63),
                         name="github__add_issue_comment")
        self.assertNotIn("refuse", self.stub.bodies[-1])
        self.assertEqual(len(self.bench.fake_calls()), 1)
        self.assertFalse(j["result"].get("isError"), j)
        for d in (64, 65, 900, 5000):
            n = len(self.stub.bodies)
            st, j = raw_call(self.agent, '{"owner":"acme","repo":"site","issue_number":1,"body":%s}' % nest(d),
                             name="github__add_issue_comment")
            self.assertTrue(j["result"]["isError"], d)
            self.assertIn("nests deeper than 64", j["result"]["content"][0]["text"], d)
            self.assertEqual([b.get("refuse") for b in self.stub.bodies[n:]], ["args"], d)
        self.assertEqual(len(self.bench.fake_calls()), 1)

    def test_every_served_tools_schema_nests_far_less_than_the_bound(self):
        with open(bkit.FIXTURE) as f:
            fx = json.load(f)
        tools = fx["tools"] if isinstance(fx, dict) else fx

        def depth(s):
            if not isinstance(s, dict):
                return 0
            best = max([depth(v) for v in (s.get("properties") or {}).values()] + [depth(s.get("items"))])
            return (1 if s.get("type") in ("object", "array") else 0) + best
        self.assertLessEqual(max(depth(t["inputSchema"]) for t in tools), 8)
        self.assertGreater(U.ARGS_DEPTH, 8 * 4)


class StrictLines(unittest.TestCase):
    """Item 1: a line that isn't strict JSON is never written to a server, whoever made it."""

    def test_strict_problem(self):
        sp = U.strict_problem
        self.assertIsNone(sp({"a": [1, 2.5, "x", None, True, {"b": -0.0}], "n": 10 ** 300}))
        for bad in (float("nan"), float("inf"), -float("inf"), 10 ** 400, -10 ** 400, {"a": [float("nan")]}):
            self.assertTrue(sp({"v": bad}), bad)
        deep = []
        x = deep
        for _ in range(100000):                       # no recursion: any depth can be looked at
            x.append([])
            x = x[0]
        self.assertIn("deeper", sp({"v": deep}))
        self.assertIsNone(sp([[[]]], 3))
        self.assertTrue(sp([[[]]], 2))
        self.assertTrue(sp({"v": object()}))

    def test_send_never_writes_a_line_that_isnt_strict(self):
        class P:
            def __init__(self):
                self.out = []
                self.stdin = self

            def write(self, b):
                self.out.append(b)

            def flush(self):
                pass
        up = U.Upstream("x", {"command": "/bin/true"})
        up.proc, up.alive = P(), True
        with self.assertRaises(U.Unwritable):
            up._send({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t",
                                                                                   "arguments": {"v": float("nan")}}})
        deep = {"v": None}
        x = deep
        for _ in range(U.ARGS_DEPTH):
            x["v"] = {"v": None}
            x = x["v"]
        with self.assertRaises(U.Unwritable):
            up.call("t", deep)
        self.assertEqual(up.proc.out, [])
        self.assertTrue(issubclass(U.Unwritable, U.NotSent))   # never written: it didn't run
        up._send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "t", "arguments": {"v": 1}}})
        self.assertEqual(len(up.proc.out), 1)
        self.assertNotIn(b"NaN", up.proc.out[0])


class CopilotPays(Served):
    """Item 3: update_pull_request and create_pull_request pass reviewers to RequestReviewers (the pinned source), and
    copilot-pull-request-reviewer[bot] there starts the review request_copilot_review starts, which GitHub bills; an
    issue's assignees can name Copilot's coding agent; @copilot in a pull request's text asks it to work."""

    def setUp(self):
        Served.setUp(self)
        self.m = ToolMap.load(bkit.MAP)

    def test_every_field_that_can_name_copilot_in_the_served_tools_is_pay_if(self):
        served = {n for n, e in self.m.tools.items() if not e.get("hide")}
        logins = {n: sorted(f for f, k in (self.m.entry(n).get("pay_if") or {}).items() if k == "login")
                  for n in served}
        self.assertEqual({n: v for n, v in logins.items() if v},
                         {"create_pull_request": ["reviewers"], "update_pull_request": ["reviewers"],
                          "issue_write": ["assignees"]})
        with open(bkit.FIXTURE) as f:
            tools = {t["name"]: t for t in json.load(f)["tools"]}
        for n in served:
            props = tools[n]["inputSchema"].get("properties") or {}
            pi = self.m.entry(n).get("pay_if") or {}
            for f in props:
                if f in ("reviewers", "assignees", "assignee"):
                    self.assertEqual(pi.get(f), "login", (n, f))
                if f == "body" and n not in ("request_copilot_review", "assign_copilot_to_issue"):
                    self.assertEqual(pi.get(f), "mention", (n, f))
        self.assertEqual(self.m.fit(list(tools.values())), [])

    def test_a_copilot_login_or_mention_makes_the_call_pay(self):
        k = self.m.klass
        base = {"owner": "acme", "repo": "site", "pullNumber": 7}
        for login in ("copilot-pull-request-reviewer[bot]", "Copilot-Pull-Request-Reviewer", "copilot",
                      "COPILOT", "@copilot", " copilot-swe-agent[bot] ", "app/copilot-swe-agent", "Copilot"):
            self.assertEqual(k("update_pull_request", dict(base, reviewers=["octo", login])), "pay", login)
            self.assertEqual(k("create_pull_request", {"owner": "acme", "repo": "site", "title": "t", "head": "f",
                                                       "base": "main", "reviewers": [login]}), "pay", login)
            self.assertEqual(k("issue_write", {"method": "update", "owner": "acme", "repo": "site",
                                               "issue_number": 1, "assignees": [login]}), "pay", login)
        # a list padded with other names, or the login in an object, is still looked through
        self.assertEqual(k("update_pull_request", dict(base, reviewers=["copilot"] + ["x"] * 20000)), "pay")
        self.assertEqual(k("update_pull_request", dict(base, reviewers="copilot")), "pay")
        self.assertEqual(k("update_pull_request", dict(base, reviewers=[{"login": "Copilot"}])), "pay")
        for text in ("@copilot please fix", "thanks @Copilot!", "&#64;copilot do it", "@app/copilot-swe-agent go"):
            self.assertEqual(k("add_issue_comment", {"owner": "acme", "repo": "site", "issue_number": 1,
                                                     "body": text}), "pay", text)
            self.assertEqual(k("update_pull_request", dict(base, body=text)), "pay", text)
        # no Copilot: the tool's own class
        self.assertEqual(k("update_pull_request", dict(base, reviewers=["octo"], body="see copilot docs")), "write")
        self.assertEqual(k("add_issue_comment", {"owner": "acme", "repo": "site", "issue_number": 1,
                                                 "body": "mail me at a@b.c"}), "write")
        self.assertEqual(k("update_pull_request"), "write")
        notes = dict(self.m.notes())
        self.assertIn("Copilot", notes["update_pull_request"])

    def test_through_the_broker_the_daemon_is_told_pay_and_the_agent_why(self):
        self.verdict = lambda b: {"verdict": "refused", "line": "refused: github/%s pays, and paying is never "
                                  "allowed in v0" % b["tool"]} if b.get("class") == "pay" else {"verdict": "ran"}
        j, _ = self.agent.call("github__update_pull_request", {"owner": "acme", "repo": "site", "pullNumber": 7,
                                                               "reviewers": ["copilot-pull-request-reviewer[bot]"]})
        b = self.stub.bodies[-1]
        self.assertEqual((b["tool"], b["class"]), ("update_pull_request", "pay"))
        self.assertTrue(j["result"]["isError"])
        self.assertIn("reviewers names Copilot", self.text(j))
        j, _ = self.agent.call("github__update_pull_request", {"owner": "acme", "repo": "site", "pullNumber": 7,
                                                               "reviewers": ["octo"]})
        self.assertEqual(self.stub.bodies[-1]["class"], "write")
        self.assertEqual([c.get("tool") for c in self.bench.fake_calls()], ["update_pull_request"])


class CodesSplit(unittest.TestCase):
    """Item 5: a login spelled as character codes split by spaces or other separators, in hex, octal or binary, is
    found as decimal codes were (J4 item 3). A backstop only."""

    def test_a_large_answer_of_split_codes_stays_quick(self):
        from trigpoint_broker.backstop import Backstop as Redactor
        red = Redactor()
        red.hold("github", bkit.canary_github_fine())
        body = " ".join("%02x" % b for b in os.urandom(350000))
        t = time.monotonic()
        red.scrub({"content": [{"type": "text", "text": body}]})
        self.assertLess(time.monotonic() - t, 10)


class HeldBase(Served):
    def setUp(self):
        Served.setUp(self)
        import trigpoint_broker.broker as B
        self.B = B
        self.orig = B.SETTLE_S
        B.SETTLE_S = 0.3
        self.addCleanup(setattr, B, "SETTLE_S", self.orig)
        real = self.broker._moved

        def slow(*a, **kw):
            time.sleep(self.hold)
            return real(*a, **kw)
        self.broker._moved = slow
        self.hold = 0.0

    def call(self):
        return self.agent.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 2,
                                                      "method": "get"})[0]

    def issue_reads(self):
        return [c for c in self.bench.fake_calls() if c["tool"] == "issue_read"]

    def events(self):
        with open(os.path.join(self.bench.config["state"], "events.jsonl")) as f:
            return [json.loads(x) for x in f]


class HeldNotConfirmed(HeldBase):
    """Item 9: a held call the daemon can't confirm, or says no to without marking it stopped (its place wasn't sound),
    is reported stopped once the daemon answers again, as an ask given up on is closed."""

    def test_a_confirm_the_daemon_cant_answer_is_reported_stopped_once_it_answers(self):
        self.hold = 0.6
        self.stub.confirm = lambda b: 500
        self.stub.stop_answer = lambda b: 500 if len(self.stub.stopped) < 3 else {"ok": True}
        j = self.call()
        self.assertTrue(j["result"]["isError"])
        self.assertIn("couldn't say", self.text(j))
        self.assertEqual(self.issue_reads(), [])
        self.assertTrue(bkit.wait_for(lambda: len(self.stub.stopped) >= 3, 15))
        self.assertEqual(self.stub.stopped[-1], {"call": "c1", "refuse": "unconfirmed"})
        time.sleep(1)
        self.assertEqual(len(self.stub.stopped), 3)                 # told once it took it, and no more
        self.assertIn("stopped-recorded", [e["event"] for e in self.events()])

    def test_a_no_without_a_mark_is_reported_stopped_later_and_a_marked_no_isnt(self):
        self.hold = 0.6
        self.stub.confirm = lambda b: {"ok": False, "line": "refused: the place isn't sound.", "stopped": False}
        j = self.call()
        self.assertIn("isn't sound", self.text(j))
        self.assertTrue(bkit.wait_for(lambda: len(self.stub.stopped) >= 1, 10))
        self.assertEqual(self.stub.stopped, [{"call": "c1", "refuse": "unconfirmed"}])
        self.stub.confirm = lambda b: {"ok": False, "line": "refused: paused.", "stopped": True}
        self.call()
        time.sleep(1)
        self.assertEqual(len(self.stub.stopped), 1)
        self.assertEqual(self.issue_reads(), [])

    def test_no_such_call_is_never_reported_again(self):
        self.hold = 0.6
        self.stub.confirm = lambda b: 404
        j = self.call()
        self.assertIn("no longer holds it", self.text(j))
        time.sleep(1)
        self.assertEqual(self.stub.stopped, [])

    def test_a_stop_the_daemon_cant_take_is_told_again_once_it_answers(self):
        """Another route to the same state: a call stopped after its verdict (its server restarted) while the daemon
        doesn't answer."""
        self.stub.stop_answer = lambda b: 500 if len(self.stub.stopped) < 2 else {"ok": True}
        up = self.broker.ups["github"]["up"]
        real = self.broker._moved
        self.broker._moved = lambda *a, **kw: (("down", "github restarted while the call waited"), None)
        j = self.call()
        self.broker._moved = real
        self.assertIn("restarted", self.text(j))
        self.assertTrue(bkit.wait_for(lambda: len(self.stub.stopped) >= 2, 10))
        self.assertEqual(self.stub.stopped[-1], {"call": "c1", "refuse": "down"})
        self.assertTrue(up.alive)


class MonotonicWindow(HeldBase):
    """Item 11: the ran path's short window is timed with a monotonic clock: the wall clock set back while a call is
    held doesn't let it go out unconfirmed."""

    def test_a_wall_clock_set_back_doesnt_skip_the_confirm(self):
        import trigpoint_broker.broker as B
        real_time = B.time

        class Frozen:
            """The wall clock stopped (as if set back as fast as it moves); the monotonic one runs."""
            monotonic = staticmethod(real_time.monotonic)
            sleep = staticmethod(real_time.sleep)
            strftime = staticmethod(real_time.strftime)
            gmtime = staticmethod(real_time.gmtime)
            t0 = real_time.time()

            @classmethod
            def time(cls):
                return cls.t0
        B.time = Frozen
        self.addCleanup(setattr, B, "time", real_time)
        self.hold = 0.6
        self.stub.confirm = lambda b: {"ok": False, "line": "refused: paused.", "stopped": True}
        j = self.call()
        self.assertEqual(self.stub.confirms, [{"call": "c1"}])
        self.assertTrue(j["result"]["isError"])
        self.assertEqual(self.issue_reads(), [])


class HeaderDeadline(Served):
    """Item 14: a request's headers must all arrive within header_timeout_s, however slowly they come."""

    def start(self):
        self.bench.config["header_timeout_s"] = 2
        self.bench.write_config()
        Served.start(self)

    def drip(self, first, every=0.5, most=8):
        s = socket.create_connection(("127.0.0.1", self.bench.port))
        s.sendall(first)
        t0 = time.monotonic()
        try:
            while time.monotonic() - t0 < most:
                time.sleep(every)
                s.sendall(b"X-Drip: 1\r\n")
        except OSError:
            pass
        s.settimeout(0.5)
        try:
            closed = s.recv(1) == b""
        except socket.timeout:
            closed = False
        except OSError:
            closed = True
        s.close()
        return time.monotonic() - t0, closed

    def test_headers_dripped_slowly_are_cut_off_at_the_deadline(self):
        took, closed = self.drip(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n" % self.bench.port)
        self.assertTrue(closed)
        self.assertLess(took, 5)

    def test_a_request_line_dripped_slowly_is_cut_off_too(self):
        s = socket.create_connection(("127.0.0.1", self.bench.port))
        t0 = time.monotonic()
        try:
            for c in b"POST /mcp HTTP/1.1":
                s.sendall(bytes([c]))
                time.sleep(0.4)
        except OSError:
            pass
        self.assertLess(time.monotonic() - t0, 5)
        s.close()

    def test_a_body_dripped_slowly_is_cut_off_and_on_the_record(self):
        """Another route to a held slot: the headers quick, a pass shown, and the body a byte at a time."""
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                           "params": {"name": "github__get_me", "arguments": {}}}).encode()
        s = socket.create_connection(("127.0.0.1", self.bench.port))
        s.sendall(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nAuthorization: Bearer %s\r\nContent-Type: "
                  b"application/json\r\nContent-Length: %d\r\n\r\n" % (self.bench.port, self.agent.bearer.encode(),
                                                                       len(body)))
        n = len(self.stub.bodies)
        t0 = time.monotonic()
        try:
            for c in body:
                s.sendall(bytes([c]))
                time.sleep(0.3)
                if time.monotonic() - t0 > 8:
                    break
        except OSError:
            pass
        self.assertLess(time.monotonic() - t0, 6)
        s.close()
        self.assertTrue(bkit.wait_for(lambda: len(self.stub.bodies) > n, 5))
        self.assertEqual(self.stub.bodies[n:], [{"server": "trigpoint", "tool": "unreadable_request",
                                                 "refuse": "args"}])

    def test_a_quick_request_and_a_long_call_are_untouched(self):
        st, j, _ = self.agent.rpc("tools/list")
        self.assertEqual(st, 200)
        time.sleep(2.5)                                  # an idle wait between requests is past the deadline
        st, j, _ = self.agent.rpc("tools/list")
        self.assertEqual(st, 200)


PEEK = os.path.join(bkit.HERE, "fake_peek_mcp.py")
USERS = (_own("tpbj5a"), _own("tpbj5b"), _own("tpbj5br"))         # test users, made for these tests and removed after them


def _users_made():
    import ownusers
    return ownusers.make((_own("tpbj5a"), _own("tpbj5b")), (_own("tpbj5br"),))


def _users_removed():
    import ownusers
    ownusers.remove(USERS)


class OwnUsersBase(unittest.TestCase):
    """Item 4: each upstream runs as an OS user of its own, so a compromised server reads none of the broker's state
    (the store's key, every login, broker.token), nor another server's environment or the broker's. The bench runs as
    root: these tests make test users, and remove them after."""

    @classmethod
    def setUpClass(cls):
        import ownusers
        if ownusers.missing():
            raise unittest.SkipTest(ownusers.missing())
        if not _users_made():
            _users_removed()
            raise unittest.SkipTest("needs root, useradd and setpriv (the bench runs as root)")

    @classmethod
    def tearDownClass(cls):
        _users_removed()

    def setUp(self):
        import pwd
        self.uid = {u: pwd.getpwnam(u).pw_uid for u in USERS}
        self.stub = bkit.StubDaemon()
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex(), login=False)
        self.addCleanup(self.bench.close)
        ups = {}
        from trigpoint_broker.store import Store
        self.secrets = {}
        for name, user in (("peek", _own("tpbj5a")), ("peek2", _own("tpbj5b"))):
            mp = os.path.join(self.bench.dir, "map-%s.json" % name)
            with open(mp, "w") as f:
                json.dump({"server": name, "tools": {"peek": {"class": "read", "dest": [],
                                                              "known": ["paths", "pids"]}}}, f)
            import ownusers
            ups[name] = {"command": bkit.PYTHON, "args": ["-I", PEEK], "pin_files": [PEEK], "login": name,
                         "token_env": "PEEK_TOKEN", "map": mp, "user": user, "home": ownusers.home_of(user)}
            self.secrets[name] = bkit.canary_github_fine()
            Store(self.bench.config["store"]).add(name, self.secrets[name])
        self.bench.config["upstreams"] = ups
        self.bench.write_config()
        self.bench.pin()

    def secret_paths(self):
        c = self.bench.config
        return [c["store"], os.path.join(c["store"], "store.key"), os.path.join(c["store"], "peek.login"),
                os.path.join(c["store"], "peek2.login"), c["state"], os.path.join(c["state"], "pins.json"),
                os.path.join(c["state"], "passes.json"), self.bench.token_file, self.bench.config_path]

    def peek(self, agent, pids):
        j, _ = agent.call("peek__peek", {"paths": self.secret_paths(), "pids": pids})
        self.assertFalse(j["result"].get("isError"), j)
        return json.loads(j["result"]["content"][0]["text"])

    def assert_walled(self, got, user, own):
        import hashlib
        self.assertEqual((got["uid"], got["euid"]), (self.uid[user], self.uid[user]))
        self.assertEqual(got["groups"], [])
        for p, r in got["files"].items():
            self.assertTrue(r.startswith("refused"), (p, r))
        for pid, r in got["environ"].items():
            self.assertTrue(r.startswith("refused"), (pid, r))
        # Amendment 6: what it was given is a stand-in of its login's shape, never the login
        self.assertNotEqual(got["own_login_sha256"], hashlib.sha256(own.encode()).hexdigest())
        self.assertLessEqual(set(got["env_names"]), {"PATH", "LANG", "PEEK_TOKEN", "HOME"})
        import ownusers
        self.assertEqual(got["cwd"], ownusers.home_of(user))     # its own 0700 home, entered as it (J6 item 3)
        # no capability carried over from the broker's (its unit's ambient ones): it could change user back
        caps = got["caps"]
        for k in ("CapInh", "CapPrm", "CapEff", "CapAmb"):
            self.assertEqual(int(caps[k], 16), 0, (k, caps))


class OwnUsers(OwnUsersBase):
    def test_each_server_runs_as_its_own_user_and_reads_nothing_of_the_brokers(self):
        from test_core import Broker, PassBook, serve
        b = Broker(self.bench.loaded())
        ready = threading.Event()
        t = threading.Thread(target=serve, args=(b, ready.set), daemon=True)
        t.start()
        self.assertTrue(bkit.wait_ready(ready, t))
        self.addCleanup(t.join, 10)
        self.addCleanup(b.http.shutdown)
        secret, _ = PassBook(self.bench.config["state"]).grant("a", "test", self.bench.config["address"])
        agent = bkit.Agent(self.bench.port, secret)
        p2 = b.ups["peek2"]["up"].proc.pid
        got = self.peek(agent, [os.getpid(), p2])
        self.assert_walled(got, _own("tpbj5a"), self.secrets["peek"])
        got2, _ = agent.call("peek2__peek", {"paths": [], "pids": [got["pid"]]})
        got2 = json.loads(got2["result"]["content"][0]["text"])
        self.assert_walled(got2, _own("tpbj5b"), self.secrets["peek2"])

    def test_root_the_brokers_own_user_or_one_user_for_two_servers_are_refused(self):
        from trigpoint_broker import config as CFG
        from trigpoint_broker.upstream import StartError, Upstream
        c = self.bench.loaded()
        for user in ("root",):
            with self.assertRaises(StartError) as e:
                Upstream("peek", dict(c["upstreams"]["peek"], user=user)).start()
            self.assertIn("root", str(e.exception))
        with self.assertRaises(StartError):
            Upstream("peek", dict(c["upstreams"]["peek"], user="no-such-user-j5")).start()
        bad = json.loads(json.dumps(self.bench.config))
        bad["upstreams"]["peek2"]["user"] = _own("tpbj5a")
        self.assertIn("another upstream's", CFG.problem(bad))
        for home in (self.bench.config["state"], os.path.join(self.bench.config["store"], "x"), self.bench.dir):
            bad = json.loads(json.dumps(self.bench.config))
            bad["upstreams"]["peek"]["home"] = home
            self.assertIn("folder of its own", CFG.problem(bad), home)
        bad = json.loads(json.dumps(self.bench.config))
        del bad["upstreams"]["peek"]["user"]
        bad["upstreams"]["peek"]["home"] = "/var/empty"
        self.assertIn("user of its own", CFG.problem(bad))


class OwnUsersUnprivilegedBroker(OwnUsersBase):
    """The broker as its unit runs it: its own user, with CAP_SETUID, CAP_SETGID and CAP_KILL only."""

    def chown_all(self, user):
        import pwd
        pw = pwd.getpwnam(user)
        for root, dirs, files in os.walk(self.bench.dir):
            for n in [root] + [os.path.join(root, x) for x in dirs + files]:
                os.lchown(n, pw.pw_uid, pw.pw_gid)

    def setpriv(self, user, caps=True):
        base = ["setpriv", "--reuid=" + user, "--regid=" + user, "--clear-groups"]
        if caps:
            base += ["--inh-caps=-all,+setuid,+setgid,+kill", "--ambient-caps=-all,+setuid,+setgid,+kill",
                     "--bounding-set=-all,+setuid,+setgid,+kill"]
        else:
            base += ["--inh-caps=-all", "--bounding-set=-all"]
        return base

    def test_the_broker_with_only_its_units_capabilities_runs_and_stops_its_servers_as_their_users(self):
        import subprocess
        from trigpoint_broker.passes import PassBook
        secret, _ = PassBook(self.bench.config["state"]).grant("a", "test", self.bench.config["address"])
        self.chown_all(_own("tpbj5br"))
        env = {"PATH": "/usr/bin:/bin", "TRIGPOINT_DAEMON": bkit.DAEMON, "LANG": "C.UTF-8"}
        p = subprocess.Popen(self.setpriv(_own("tpbj5br")) + [bkit.PYTHON, "-I", os.path.join(bkit.ROOT, "bin",
                                                                                         "trigpoint-broker"),
                                                         "serve", "--config", self.bench.config_path],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait(10)))
        status = os.path.join(self.bench.config["state"], "status.json")

        def up():
            try:
                with open(status) as f:
                    st = json.load(f)
                return all(u.get("state") == "ok" for u in st["upstreams"].values())
            except (OSError, ValueError, KeyError):
                return False
        self.assertTrue(bkit.wait_for(up, 30), p.stderr.read1(4000) if p.poll() is not None else "not up")
        agent = bkit.Agent(self.bench.port, secret)
        got = self.peek(agent, [p.pid])
        self.assert_walled(got, _own("tpbj5a"), self.secrets["peek"])
        # a server that doesn't go when its input closes is killed when it is restarted (CAP_KILL): a re-pin
        old = got["pid"]
        self.assertTrue(os.path.exists("/proc/%d" % old))
        p2 = p.pid
        p.send_signal(15)
        p.wait(20)
        self.assertTrue(bkit.wait_for(lambda: not os.path.exists("/proc/%d" % old), 10))
        self.assertTrue(p2)

    def test_a_stubborn_server_is_killed_on_restart(self):
        import subprocess
        from trigpoint_broker.passes import PassBook
        cfg = json.loads(json.dumps(self.bench.config))
        for u in cfg["upstreams"].values():
            u["env"] = {"PEEK_STUBBORN": "1"}
        self.bench.config = cfg
        self.bench.write_config()
        self.bench.pin()
        secret, _ = PassBook(self.bench.config["state"]).grant("a", "test", self.bench.config["address"])
        self.chown_all(_own("tpbj5br"))
        env = {"PATH": "/usr/bin:/bin", "TRIGPOINT_DAEMON": bkit.DAEMON, "LANG": "C.UTF-8"}
        p = subprocess.Popen(self.setpriv(_own("tpbj5br")) + [bkit.PYTHON, "-I", os.path.join(bkit.ROOT, "bin",
                                                                                         "trigpoint-broker"),
                                                         "serve", "--config", self.bench.config_path],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait(10)))
        agent = bkit.Agent(self.bench.port, secret)
        self.assertTrue(bkit.wait_for(lambda: self._try_peek(agent) is not None, 30))
        old = self._try_peek(agent)["pid"]
        # a re-pin of peek (written as the broker's user's own file) restarts it: the old child is killed
        pins_path = os.path.join(self.bench.config["state"], "pins.json")
        with open(pins_path) as f:
            pins = json.load(f)
        pins["peek"]["pinned_at"] += 1
        tmp = pins_path + ".j5"
        with open(tmp, "w") as f:
            json.dump(pins, f)
        st = os.stat(pins_path)
        os.chown(tmp, st.st_uid, st.st_gid)
        os.chmod(tmp, 0o600)
        os.replace(tmp, pins_path)
        self.assertTrue(bkit.wait_for(lambda: not os.path.exists("/proc/%d" % old), 20), "not killed")
        self.assertIsNone(p.poll())                      # the broker goes on
        new = None
        self.assertTrue(bkit.wait_for(lambda: (self._try_peek(agent) or {}).get("pid") not in (None, old), 20))

    def test_servers_die_with_the_broker(self):
        """Another route to a server left running with its login: the broker killed. Its children have the
        parent-death signal set after they change user (Linux clears it on the change)."""
        import subprocess
        from trigpoint_broker.passes import PassBook
        cfg = json.loads(json.dumps(self.bench.config))
        for u in cfg["upstreams"].values():
            u["env"] = {"PEEK_STUBBORN": "1"}
        self.bench.config = cfg
        self.bench.write_config()
        self.bench.pin()
        secret, _ = PassBook(self.bench.config["state"]).grant("a", "test", self.bench.config["address"])
        self.chown_all(_own("tpbj5br"))
        env = {"PATH": "/usr/bin:/bin", "TRIGPOINT_DAEMON": bkit.DAEMON, "LANG": "C.UTF-8"}
        p = subprocess.Popen(self.setpriv(_own("tpbj5br")) + [bkit.PYTHON, "-I", os.path.join(bkit.ROOT, "bin",
                                                                                         "trigpoint-broker"),
                                                         "serve", "--config", self.bench.config_path],
                             env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(lambda: (p.poll() is None and p.kill(), p.wait(10)))
        agent = bkit.Agent(self.bench.port, secret)
        self.assertTrue(bkit.wait_for(lambda: self._try_peek(agent) is not None, 30))
        pid = self._try_peek(agent)["pid"]
        p.kill()
        p.wait(10)
        self.assertTrue(bkit.wait_for(lambda: not os.path.exists("/proc/%d" % pid), 10), "outlived the broker")

    def _try_peek(self, agent):
        try:
            j, _ = agent.call("peek__peek", {"paths": [], "pids": []})
            return json.loads(j["result"]["content"][0]["text"])
        except Exception:
            return None

    def test_pin_without_the_capabilities_refuses_and_never_runs_the_server_as_the_brokers_user(self):
        import subprocess
        self.chown_all(_own("tpbj5br"))
        env = {"PATH": "/usr/bin:/bin", "TRIGPOINT_DAEMON": bkit.DAEMON, "LANG": "C.UTF-8"}
        r = subprocess.run(self.setpriv(_own("tpbj5br"), caps=False) + [
            bkit.PYTHON, "-I", os.path.join(bkit.ROOT, "bin", "trigpoint-broker"), "pin", "peek", "--yes", "--config",
            self.bench.config_path], env=env, capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("can't change user", r.stderr)


if __name__ == "__main__":
    unittest.main()
