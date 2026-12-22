# SPDX-License-Identifier: Apache-2.0
"""Joint review J7, the broker's side: a GitHub repo named as GitHub reads it (.git and a trailing / dropped, item 1);
a held call timed from its first send and confirmed after any lost answer, and a replay the daemon stops (item 2);
the seccomp filter built only from users a server runs as (item 4); a lost answer then no daemon stopped later (item
5); only place fields judged, and open shapes flagged at pin (item 8); what is still to be told kept in the broker's
state and told after a restart (item 9); one pass holds half the slots at most (item 10). And the box test's B2: a pay
tool isn't listed."""
import json
import os
import threading
import time
import unittest

import bkit

from trigpoint_broker import maps as M
from trigpoint_broker.maps import DestRefused, ToolMap


def _own(base):
    import ownusers
    return ownusers.own(base)   # this run's own test user (J25 G-L3)


GH = ToolMap.load(bkit.MAP)


class Spellings(unittest.TestCase):
    # item 1
    def test_a_repo_is_named_as_github_reads_it(self):
        for repo in ("prod", "prod.git", "PROD.GIT", "Prod.Git", "prod/", "prod.git/", "prod.git.git"):
            self.assertEqual(GH.dests("issue_write", {"method": "create", "title": "x", "owner": "acme", "repo": repo}),
                             ["github:acme/prod"], repo)
            self.assertEqual(GH.dests("get_file_contents", {"path": "secret/k", "owner": "acme", "repo": repo}),
                             ["github:acme/prod"], repo)
            self.assertEqual(GH.dests("delete_file", {"path": "x.txt", "owner": "acme", "repo": repo}),
                             ["github:acme/prod/x.txt"], repo)
        self.assertEqual(GH.dests("delete_file", {"owner": "Acme/", "repo": "Prod.git", "path": "Docs/x"}),
                         ["github:acme/prod/Docs/x"])
        # what GitHub might read otherwise is never plain: refused before the daemon is asked
        for repo in ("prod%2Egit", "prod .git", " prod", "prod\t", "a/b", "prod//", "/", "prod/.git", ".", ".."):
            with self.assertRaises(DestRefused, msg=repo):
                GH.dests("issue_write", {"method": "create", "owner": "acme", "repo": repo, "title": "x"})
        for raw, want in (("github:acme/prod.git", "github:acme/prod"), ("github:Acme/Prod.GIT/Docs", "github:acme/prod/Docs"),
                          ("github:acme/site/", "github:acme/site"), ("github:acme/.git", "github:acme/.git"),
                          ("github:enterprise:e", "github:enterprise:e"), ("slack:C1.git", "slack:c1.git")):
            self.assertEqual(M.canon(raw), want)
        # the daemon's names agree
        import sys
        sys.path.insert(0, bkit.DAEMON)
        from trigpoint_daemon import tools as T
        for raw in ("github:acme/prod.git", "github:Acme/Prod.GIT/Docs/x", "github:acme/site/", "github:acme"):
            self.assertEqual(M.canon(raw), T.canon(raw))


class Held(unittest.TestCase):
    """Items 2, 5, 9 on a broker in front of the stub daemon."""

    def setUp(self):
        from test_core import Broker, PassBook, serve
        import trigpoint_broker.broker as B
        self.B = B
        orig = B.SETTLE_S
        B.SETTLE_S = 0.3
        self.addCleanup(setattr, B, "SETTLE_S", orig)
        self.verdict = lambda b: {"verdict": "ran"}
        self.stub = bkit.StubDaemon(lambda b: self.verdict(b))
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex())
        self.addCleanup(self.bench.close)
        self.bench.pin()
        self.Broker, self.serve_fn = Broker, serve
        self.broker = self.start()
        secret, _ = PassBook(self.bench.config["state"]).grant("agent1", "claude-code", self.bench.config["address"])
        self.agent = bkit.Agent(self.bench.port, secret)

    def start(self):
        b = self.Broker(self.bench.loaded())
        b.ASK_POLL_S = 0.1
        ready = threading.Event()
        t = threading.Thread(target=self.serve_fn, args=(b, ready.set), daemon=True)
        t.start()
        self.assertTrue(bkit.wait_ready(ready, t))
        self.addCleanup(t.join, 10)
        self.addCleanup(b.http.shutdown)
        return b

    ARGS = {"owner": "acme", "repo": "site", "issue_number": 2, "method": "get"}

    def reads(self):
        return [c for c in self.bench.fake_calls() if c["tool"] == "issue_read"]

    def held(self):
        with open(os.path.join(self.bench.config["state"], "held.json")) as f:
            return json.load(f)

    # item 2
    def test_a_slow_answer_is_timed_from_the_first_send_and_confirmed(self):
        def slow(b):
            time.sleep(0.6)                               # past the 0.3 s window by the time it is back
            return {"verdict": "ran"}
        self.verdict = slow
        j, _ = self.agent.call("github__issue_read", self.ARGS)
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual(len(self.stub.confirms), 1)
        self.assertEqual(len(self.reads()), 1)

    def test_after_a_lost_answer_the_call_is_confirmed_before_it_is_sent(self):
        self.stub.lose = 1
        self.stub.confirm = lambda body: {"ok": False, "line": "refused: the agent was paused.", "stopped": True}
        j, _ = self.agent.call("github__issue_read", self.ARGS)
        self.assertIn("the agent was paused", j["result"]["content"][0]["text"])
        self.assertEqual(len(self.stub.confirms), 1)
        self.assertEqual(self.reads(), [])
        # an ask whose allow-taking poll lost its answer is confirmed too
        self.stub.confirm = lambda body: {"ok": True}
        self.verdict = lambda b: {"verdict": "ask", "ask": "a7", "line": "w"}
        self.stub.asks["a7"] = "approved"
        self.stub.lose_asks = 1
        j, _ = self.agent.call("github__issue_read", self.ARGS)
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual([{k: v for k, v in x.items() if k != "rid"} for x in self.stub.confirms[-1:]][0], {"ask": "a7"})        # J15 item 2: + rid
        self.assertEqual(len(self.reads()), 1)

    def test_a_replay_the_daemon_stopped_isnt_sent(self):
        for marked in (True, False):
            self.verdict = lambda b, m=marked: {"verdict": "stopped", "call": b.get("rid"), "marked": m,
                                                "line": "refused: the agent was paused after the call was let run."}
            j, _ = self.agent.call("github__issue_read", self.ARGS)
            self.assertIn("paused after the call was let run", j["result"]["content"][0]["text"])
            rid = self.stub.bodies[-1]["rid"]
            if not marked:
                self.assertTrue(bkit.wait_for(lambda: {"call": rid, "refuse": "unconfirmed"} in self.stub.stopped, 10))
        self.assertEqual(self.reads(), [])
        for st in ("stopped", "unconfirmed"):
            self.verdict = lambda b: {"verdict": "ask", "ask": "s-" + st, "line": "w"}
            self.stub.asks["s-" + st] = st
            j, _ = self.agent.call("github__issue_read", self.ARGS)
            self.assertIn("refused:", j["result"]["content"][0]["text"])
        self.assertTrue(bkit.wait_for(lambda: {"ask": "s-unconfirmed", "refuse": "unconfirmed"} in
                                      [{k: v for k, v in x.items() if k != "rid"} for x in self.stub.stopped], 10))    # J15 item 2: + rid
        self.assertEqual(self.reads(), [])

    # item 5
    def test_a_lost_answer_then_no_daemon_is_stopped_later(self):
        self.stub.lose = 1

        def then_down(b):
            self.stub.tamper = "status"                   # the replay finds no daemon that answers
            return {"verdict": "ran"}
        self.verdict = then_down
        j, _ = self.agent.call("github__issue_read", self.ARGS)
        self.assertIn("couldn't judge this call", j["result"]["content"][0]["text"])
        rid = [x for x in self.stub.bodies if x.get("input")][-1]["rid"]
        self.stub.tamper = None
        self.assertTrue(bkit.wait_for(lambda: {"call": rid, "refuse": "unconfirmed"} in self.stub.stopped, 15),
                        self.stub.stopped)
        self.assertEqual(self.reads(), [])

    # item 9
    def test_what_is_still_to_be_told_is_kept_and_told_after_a_restart(self):
        import trigpoint_broker.broker as B
        real = self.broker._moved
        seen = {}

        def slow(server, u, up, settle=B.SETTLE_S, stop_if=None):
            seen["held"] = self.held()                    # while it waits after its verdict
            return real(server, u, up, settle, stop_if)
        self.broker._moved = slow
        j, _ = self.agent.call("github__issue_read", self.ARGS)
        self.assertFalse(j["result"].get("isError"), j)
        self.assertEqual([r["ref"] for r in seen["held"].values()], [{"call": "c1"}])
        self.assertEqual(self.held(), {})                 # written to its server: nothing to tell
        # a broker that stopped with these left: a call let run and not sent, an ask it waited on, a stop and a close
        # it was still trying, and one past the fifteen minutes
        self.broker.http.shutdown()
        self.broker.stop()
        now = int(time.time())
        from trigpoint_broker import fsutil
        fsutil.write_json(os.path.join(self.bench.config["state"], "held.json"), {
            "call:aa": {"ref": {"call": "c-ran"}, "code": "unconfirmed", "server": "github", "tool": "issue_read",
                        "at": now - 5},
            "call:bb": {"close": "a-wait", "server": "github", "tool": "issue_read", "at": now - 5},
            "stop:x": {"ref": {"call": "c-stop"}, "code": "pass", "server": "github", "tool": "issue_read",
                       "at": now - 60},
            "close:a-gone": {"close": "a-gone", "refuse": "down", "at": now - 60},
            "call:old": {"ref": {"call": "c-old"}, "code": "unconfirmed", "at": now - 1000}})
        self.stub.asks["a-wait"] = "waiting"
        self.stub.asks["a-gone"] = "waiting"
        b2 = self.start()
        self.assertTrue(bkit.wait_for(lambda: len(self.stub.stopped) >= 3 and "a-gone" in self.stub.gone_why, 15),
                        self.stub.stopped)
        self.assertIn({"call": "c-ran", "refuse": "restart"}, self.stub.stopped)
        self.assertIn({"ask": "a-wait", "refuse": "restart"}, self.stub.stopped)
        self.assertIn({"call": "c-stop", "refuse": "pass"}, self.stub.stopped)
        self.assertNotIn("c-old", json.dumps(self.stub.stopped))
        self.assertEqual(self.stub.asks["a-wait"], "gone")
        self.assertEqual(self.stub.gone_why["a-gone"], "down")
        self.assertTrue(bkit.wait_for(lambda: self.held() == {}, 10), self.held())
        self.assertEqual(os.stat(os.path.join(self.bench.config["state"], "held.json")).st_mode & 0o777, 0o600)
        b2.http.shutdown()


class Slots(unittest.TestCase):
    # item 10
    def test_one_pass_holds_half_the_slots_at_most(self):
        from trigpoint_broker.server import Bounded
        import http.server
        srv = Bounded(("127.0.0.1", bkit.free_port()), http.server.BaseHTTPRequestHandler, most=6)
        self.addCleanup(srv.server_close)
        conns = [object() for _ in range(8)]
        got = [srv.proved(c, "a") for c in conns[:4]]
        self.assertEqual(got, [True, True, True, False])
        self.assertEqual([srv.proved(c, "b") for c in conns[4:8]], [True, True, True, False])
        self.assertFalse(srv.proved(object(), "c"))       # all six taken
        srv.release(conns[0])
        self.assertTrue(srv.proved(object(), "c"))
        self.assertFalse(srv.proved(object(), "a"))       # a still holds two of its three
        srv.release(conns[1])
        self.assertTrue(srv.proved(object(), "a"))
        self.assertEqual(Bounded.__init__.__defaults__[:3], (32, 16, None))


class Judged(unittest.TestCase):
    # item 8
    def test_only_place_fields_judge_what_is_under_them_and_open_shapes_are_flagged(self):
        m = ToolMap({"server": "github", "tools": {"t": {
            "class": "write", "dest": ["github:{owner}/{repo}"], "pay_if": {"reviewers": "login"},
            "plain": ["path"], "unnamed": {"unless": {"method": ["create"]}, "why": "w"}}}})
        def schema(**props):
            return [{"name": "t", "inputSchema": {"type": "object", "properties": dict(
                {"owner": {"type": "string"}, "repo": {"type": "string"}}, **props)}}]
        self.assertEqual(m.unjudged(schema(reviewers={"type": "array", "items": {"type": "string"}},
                                           path={"type": "string"}, method={"type": "string"})), [])
        got = m.unjudged(schema(reviewers={"type": "array", "items": {"type": "object", "properties": {
            "login": {"type": "string"}, "repo": {"type": "string"}}}},
            method={"type": "object", "properties": {"kind": {"type": "string"}, "target": {"type": "string"}}}))
        self.assertEqual(got, ["t.method.kind", "t.method.target", "t.reviewers[].login", "t.reviewers[].repo"])
        got = m.unjudged(schema(a={"type": "object", "additionalProperties": True, "properties": {}},
                                b={"$ref": "#/defs/x"}, c={"type": "array", "items": [{"type": "string"}]},
                                d={"type": "array", "prefixItems": [{"type": "string"}]},
                                e={"type": "array", "items": {"type": "object", "additionalProperties": {"type": "string"}}}))
        self.assertEqual(got, ["t.a", "t.a.* (its schema is open: additionalProperties)",
                               "t.a.* (its schema is open: an object that names no fields)", "t.b",
                               "t.b.* (its schema is open: $ref)", "t.c", "t.c.* (its schema is open: items given as a "
                               "list)", "t.d", "t.d.* (its schema is open: items given as a list)", "t.e",
                               "t.e[].* (its schema is open: additionalProperties)",
                               "t.e[].* (its schema is open: an object that names no fields)"])     # J8 low FR-L4
        # the shipped maps still judge every field of their served tools
        from trigpoint_broker.connectors import slack_mcp
        with open(bkit.FIXTURE) as f:
            self.assertEqual(GH.unjudged(json.load(f)["tools"]), [])
        self.assertEqual(ToolMap.load(bkit.SLACK_MAP).unjudged(slack_mcp.TOOLS), [])


class Confine(unittest.TestCase):
    # item 4 (the OS-user cases are in UsersJ7, as root)
    def test_a_configured_user_a_server_wouldnt_run_as_stops_the_filter(self):
        from trigpoint_broker import confine
        with self.assertRaises(confine.ConfineError) as e:
            confine.server_ids({"upstreams": {"g": {"user": "tpbj7-no-such-user", "home": "/nonexistent",
                                                    "command": "/bin/true"}}})
        self.assertIn("isn't a user on this machine", str(e.exception))
        self.assertEqual(confine.server_ids({"upstreams": {"g": {"command": "/bin/true"}}}),
                         (sorted(set(os.getresuid())), sorted(set(os.getresgid()))))


class UsersJ7(unittest.TestCase):
    SERVERS, OTHERS = (_own("tpbj7a"), _own("tpbj7sh")), (_own("tpbj7br"),)

    @classmethod
    def setUpClass(cls):
        import ownusers
        import subprocess
        cls.ownusers = ownusers
        if ownusers.missing():
            raise unittest.SkipTest(ownusers.missing())
        if not ownusers.make(cls.SERVERS, cls.OTHERS):
            ownusers.remove(cls.SERVERS + cls.OTHERS)
            raise unittest.SkipTest("needs root, useradd and setpriv (the bench runs as root)")
        subprocess.run(["usermod", "-s", "/bin/sh", _own("tpbj7sh")], check=True, capture_output=True)

    @classmethod
    def tearDownClass(cls):
        cls.ownusers.remove(cls.SERVERS + cls.OTHERS)

    # item 4
    def test_the_filter_takes_only_users_servers_run_as_and_refuses_to_start_otherwise(self):
        import pwd
        import subprocess
        from trigpoint_broker import confine
        good = {"command": "/bin/true", "user": _own("tpbj7a"), "home": self.ownusers.home_of(_own("tpbj7a"))}
        bad = {"command": "/bin/true", "user": _own("tpbj7sh"), "home": self.ownusers.home_of(_own("tpbj7sh"))}
        uids, gids = confine.server_ids({"upstreams": {"g": good}})
        self.assertIn(pwd.getpwnam(_own("tpbj7a")).pw_uid, uids)
        with self.assertRaises(confine.ConfineError) as e:
            confine.server_ids({"upstreams": {"g": good, "s": bad}})
        self.assertIn("has a login shell", str(e.exception))
        # serve, as the broker's user with its unit's capabilities, doesn't start
        b = bkit.Bench(1, "t" * 32, "0" * 64, login=False)
        self.addCleanup(b.close)
        b.config["upstreams"] = {"g": dict(good, map=bkit.MAP), "s": dict(bad, map=bkit.MAP)}
        b.write_config()
        os.chmod(b.dir, 0o755)
        os.chmod(b.config_path, 0o644)
        caps = "-all,+setuid,+setgid,+kill,+net_bind_service"
        r = subprocess.run(["setpriv", "--reuid=" + _own("tpbj7br"), "--regid=" + _own("tpbj7br"), "--clear-groups", "--no-new-privs",
                            "--inh-caps=" + caps, "--ambient-caps=" + caps, "--bounding-set=" + caps, bkit.PYTHON,
                            "-I", os.path.join(bkit.ROOT, "bin", "trigpoint-broker"), "serve", "--config",
                            b.config_path], capture_output=True, text=True, timeout=60,
                           env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "TRIGPOINT_DAEMON": bkit.DAEMON})
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertIn("can't bound them", r.stderr)
        self.assertIn(_own("tpbj7sh"), r.stderr)


class PayUnlisted(unittest.TestCase):
    # box test B2
    def test_a_pay_tool_isnt_listed_and_a_call_to_it_is_refused_as_pay(self):
        from test_core import Broker, PassBook, serve
        stub = bkit.StubDaemon(lambda b: {"verdict": "refused", "line": "refused: it pays."} if b.get("class") == "pay"
                               else {"verdict": "ran"})
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        bench.pin()
        b = Broker(bench.loaded())
        ready = threading.Event()
        t = threading.Thread(target=serve, args=(b, ready.set), daemon=True)
        t.start()
        self.assertTrue(bkit.wait_ready(ready, t))
        self.addCleanup(t.join, 10)
        self.addCleanup(b.http.shutdown)
        secret, _ = PassBook(bench.config["state"]).grant("a", "claude-code", bench.config["address"])
        agent = bkit.Agent(bench.port, secret)
        names = [x["name"] for x in agent.rpc("tools/list")[1]["result"]["tools"]]
        pays = [n for n, e in GH.tools.items() if e.get("class") == "pay" and not e.get("hide")]
        self.assertEqual(sorted(pays), ["assign_copilot_to_issue", "request_copilot_review"])
        for n in pays:
            self.assertNotIn("github__" + n, names)
        self.assertIn("github__issue_read", names)
        j, _ = agent.call("github__assign_copilot_to_issue", {"owner": "acme", "repo": "site", "issue_number": 1})
        self.assertIn("it pays", j["result"]["content"][0]["text"])
        self.assertEqual(stub.bodies[-1]["class"], "pay")
        self.assertEqual(bench.fake_calls(), [])


if __name__ == "__main__":
    unittest.main()
