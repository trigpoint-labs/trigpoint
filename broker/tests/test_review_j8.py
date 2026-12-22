# SPDX-License-Identifier: Apache-2.0
"""Joint review J8, the broker's side: the wall's table replaces itself whole and a failing load leaves the old one
(item 5), the wall's checks (item 1), the proxy on 785 (item 4), push_files judged at its paths (item 7), a trailing .
refused (item 8), a lone surrogate refused (item 9), pin with a stand-in login (item 15), passes revoked whole after a
restore (item 12), one agent to a box (item 17), and the lows: open shapes, the server's log rotated, a server that
stops reading restarted, a slot kept to its pass, an allow given up on closed with its request id, the journal lines,
one teller thread, not dumpable, pin's counts and icons."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest

import bkit

from trigpoint_broker import maps as M
from trigpoint_broker.maps import DestRefused, ToolMap

GH = ToolMap.load(bkit.MAP)
DEPLOY = os.path.join(bkit.ROOT, "deploy")


def read(*p):
    with open(os.path.join(bkit.ROOT, *p)) as f:
        return f.read()


class WallFile(unittest.TestCase):
    """Item 5 in a private network namespace (root, unshare, nft): the table loaded twice is the table once, a row
    taken out is out of force after the next load, and a file naming a user the machine hasn't changes nothing."""

    def setUp(self):
        if os.geteuid() != 0 or not shutil.which("unshare") or not os.path.exists("/usr/sbin/nft"):
            self.skipTest("needs root, unshare and nft")
        d = os.path.join(bkit.SCRATCH, "wall-%d" % os.getpid())
        os.makedirs(d, exist_ok=True)
        self.dir = d
        text = read("deploy", "wall.nft")
        # the users the table names, as users this machine has (the names are what nft resolves)
        for a, b in (('"agent"', '"daemon"'), ('"trigpoint-egress"', '"games"'), ('"trigpoint-tools-github"', '"sys"'),
                     ('"trigpoint-tools-slack"', '"sync"'), ('"trigpoint-tools"', '"bin"')):
            text = text.replace(a, b)
        self.files = {}
        for name, t in (("good", text), ("edited", "\n".join(l for l in text.splitlines()
                                                           if '"sync" ip daddr' not in l) + "\n"),
                        ("bad", text.replace('"sys"', '"tpbj8-no-such-user"'))):
            p = os.path.join(d, name + ".nft")
            with open(p, "w") as f:
                f.write(t)
            self.files[name] = p

    def tearDown(self):
        for p in self.files.values():
            os.remove(p)
        os.rmdir(self.dir)

    def test_a_load_replaces_the_table_and_a_failing_load_changes_nothing(self):
        script = "\n".join([
            "nft -f %s || exit 10" % self.files["good"],
            "nft -f %s || exit 11" % self.files["good"],
            'echo "agent-rejects $(nft list chain inet trigpoint out | grep -c "skuid 1 counter name \\"agent_refused\\" reject")"',
            "nft -f %s || exit 12" % self.files["edited"],
            'echo "removed-row $(nft list chain inet trigpoint out | grep -c "skuid 4 ip daddr")"',
            "nft -f %s 2>/dev/null && exit 13" % self.files["bad"],
            'echo "after-bad $(nft list chain inet trigpoint out | grep -c "skuid 3 ip daddr 127.0.0.1 tcp dport 786")"',
            'echo "set $(nft list set inet trigpoint walled >/dev/null 2>&1 && echo yes || echo no)"'])
        r = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        got = dict(line.split() for line in r.stdout.splitlines())
        self.assertEqual(got, {"agent-rejects": "1", "removed-row": "0", "after-bad": "1", "set": "yes"})

    def test_the_file_and_the_units_say_what_deploy_says(self):
        t = read("deploy", "wall.nft")
        body = [l.strip() for l in t.splitlines() if l.strip() and not l.strip().startswith("#")]
        self.assertEqual(body[:2], ["table inet trigpoint {}", "delete table inet trigpoint"])
        self.assertIn('meta skuid "agent" ip daddr 127.0.0.1 tcp dport { 782, 783, 784 } accept', t)
        self.assertIn('meta skuid "trigpoint-tools-github" ip daddr 127.0.0.1 tcp dport 786 meta mark set 0x786 accept',
                      t)                                                    # Amendment 6
        self.assertIn('meta skuid "trigpoint-tools" ip daddr 127.0.0.1 tcp dport { 782, 785 } accept', t)
        self.assertIn('meta skuid "proxy" tcp dport 443 accept', t)
        # DEPLOY shows the same table
        dep = read("DEPLOY.md")
        for line in body:
            self.assertIn(line.split(" reject with")[0], dep, line)
        for unit in ("trigpoint-broker.service",):
            u = read("deploy", unit)
            for want in ("Requires=trigpoint-wall.service", "After=trigpoint-wall.service", "NFTSet=cgroup:inet:trigpoint:walled",
                         "ExecStartPre=+/usr/bin/python3 -I /opt/trigpoint-broker/bin/trigpoint-wall-check table",
                         "ExecStartPost=+/usr/bin/python3 -I /opt/trigpoint-broker/bin/trigpoint-wall-check member",
                         "[Install]", "WantedBy=multi-user.target", "PrivateIPC=yes", "TemporaryFileSystem=/dev/shm",
                         "LimitCORE=0", "OOMPolicy=continue", "StartLimitIntervalSec=0", "MemoryMax="):
                self.assertIn(want, u, (unit, want))
            for line in u.splitlines():
                if line.startswith("InaccessiblePaths="):
                    self.assertTrue(all(p.startswith("-") for p in line.split("=", 1)[1].split()), line)
        w = read("deploy", "trigpoint-wall.service")
        self.assertIn("ExecStart=/usr/sbin/nft -f /etc/trigpoint/wall.nft", w)
        self.assertIn("trigpoint-wall-check systemd", w)
        self.assertNotIn("flush ruleset", t)
        self.assertIn("never enable Ubuntu's stock `nftables.service`", dep.replace("Never", "never"))
        # no port above 1024 for the proxy anywhere it is named
        for p in ("DEPLOY.md", "README.md", "trigpoint_broker/config.py", "deploy/squid.conf", "deploy/wall.nft"):
            self.assertNotIn("3128", read(p), p)
        sq = read("deploy", "squid.conf")
        for want in ("http_port 127.0.0.1:785", "http_access deny !CONNECT", "http_access deny !tls",
                     "acl services dstdomain -n api.github.com uploads.github.com raw.githubusercontent.com slack.com", "http_access deny all",
                     "169.254.0.0/16"):
            self.assertIn(want, sq)


class FakeSystem:
    """nft and systemctl as the wall's checks see them."""

    def __init__(self, table=True, members=("system.slice/trigpoint-broker.service",), version=255):
        self.table, self.members, self.version = table, set(members), version
        self.cgroups = {"trigpoint-broker.service": "/system.slice/trigpoint-broker.service",
                        "agent.service": "/system.slice/agent.service"}
        self.active = {"trigpoint-broker.service"}
        self.restarted = []

    def run(self, argv, timeout=20):
        if argv[0].endswith("unshare"):                  # the wall's file, loaded apart to compare (J9 item 11)
            return self.run(["nft", "-j", "list", "table"], timeout) if self.table else (0, json.dumps({
                "nftables": [{"metainfo": {}}, {"table": {"name": "trigpoint"}}, {"set": {"name": "walled"}},
                             {"chain": {"name": "in"}}, {"chain": {"name": "out"}}]}))
        if argv[0].endswith("nft"):
            if not self.table:
                return 1, ""
            if argv[2:4] == ["list", "table"]:
                return 0, json.dumps({"nftables": [{"metainfo": {}}, {"table": {"name": "trigpoint"}},
                                                   {"set": {"name": "walled"}}, {"chain": {"name": "in"}},
                                                   {"chain": {"name": "out"}}]})
            return 0, json.dumps({"nftables": [{"set": {"name": "walled", "elem": sorted(self.members)}}]})
        if argv[1:3] == ["show", "-p"]:
            return 0, self.cgroups.get(argv[-1], "") + "\n"
        if argv[1] == "is-active":
            return (0, "active\n") if argv[2] in self.active else (3, "inactive\n")
        if argv[1] == "--version":
            return 0, "systemd %d (%d.1-1ubuntu1)\n" % (self.version, self.version)
        if argv[1] == "restart":
            self.restarted.append(argv[2])
            return 0, ""
        return 1, ""


class WallChecks(unittest.TestCase):
    # item 1, item 13
    def setUp(self):
        from trigpoint_broker import wall
        self.W = wall
        self.fake = FakeSystem()
        self.addCleanup(setattr, wall, "run", wall.run)
        self.addCleanup(setattr, wall, "STATE_DIR", wall.STATE_DIR)
        wall.run = self.fake.run
        wall.STATE_DIR = os.path.join(bkit.SCRATCH, "wallstate-%d" % os.getpid())
        self.addCleanup(lambda: shutil.rmtree(wall.STATE_DIR, True))

    def main(self, *argv):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            rc = self.W.main(list(argv))
        return rc, err.getvalue()

    def test_each_check_refuses_without_the_wall(self):
        self.assertEqual(self.main("systemd")[0], 0)
        self.fake.version = 254
        rc, err = self.main("systemd")
        self.assertEqual(rc, 1)
        self.assertIn("needs 255 or later", err)
        self.assertEqual(self.main("table")[0], 0)
        self.assertEqual(self.main("member", "trigpoint-broker.service")[0], 0)
        self.fake.members = set()
        self.W_wait = None
        rc, err = self.W.check_member("trigpoint-broker.service", wait=0.3)[0], ""
        self.assertFalse(rc)
        self.fake.table = False
        rc, err = self.main("table")
        self.assertEqual(rc, 1)
        self.assertIn("isn't loaded", err)
        self.assertIn("systemctl restart trigpoint-wall.service", err)

    def test_a_member_is_found_by_its_path_or_its_cgroup_id(self):
        self.assertTrue(self.W.in_set("system.slice/x.service", {"system.slice/x.service"}))
        self.assertFalse(self.W.in_set("system.slice/x.service", {"system.slice/y.service"}))
        self.assertFalse(self.W.in_set(None, {"x"}))

    def test_watch_loads_the_wall_again_when_the_table_or_a_member_is_gone(self):
        self.assertEqual(self.main("watch")[0], 0)
        self.assertEqual(self.fake.restarted, [])
        self.fake.members = set()                        # a set emptied (a reload by hand)
        rc, err = self.main("watch")
        self.assertEqual(rc, 1)
        self.assertEqual(self.fake.restarted, ["trigpoint-wall.service"])
        self.assertIn("isn't in the walled set", err)
        self.fake.table = False                          # flush ruleset
        self.main("watch")
        self.assertEqual(self.fake.restarted, ["trigpoint-wall.service"] * 2)
        # what status says, from the last check (not root) or nft (root)
        with open(os.path.join(self.W.STATE_DIR, "state.json")) as f:
            st = json.load(f)
        self.assertFalse(st["table"])
        line = self.W.status_line()
        self.assertIn("the wall", line)
        self.fake.table = True
        self.fake.members = {"system.slice/trigpoint-broker.service"}
        self.main("watch")
        if os.geteuid() == 0:
            # then what the units' SocketBind and AppArmor lines do here (J14 items 3, 4)
            self.assertTrue(self.W.status_line().startswith(
                "the wall: loaded; trigpoint-broker.service is in the walled set; "), self.W.status_line())
        src = read("trigpoint_broker", "cli.py")
        self.assertIn("print(status_line())", src)


class Spellings(unittest.TestCase):
    # item 8
    def test_a_trailing_dot_on_an_owner_or_repo_is_refused(self):
        for repo in ("prod.", "prod..", "prod.git.", "Prod.GIT.", "prod./"):
            with self.assertRaises(DestRefused, msg=repo):
                GH.dests("issue_write", {"method": "create", "owner": "acme", "repo": repo, "title": "x"})
        with self.assertRaises(DestRefused):
            GH.dests("issue_write", {"method": "create", "owner": "acme.", "repo": "prod", "title": "x"})
        self.assertEqual(GH.dests("issue_write", {"method": "create", "owner": "acme/", "repo": "prod.git",
                                                  "title": "x"}), ["github:acme/prod"])
        self.assertEqual(GH.dests("issue_write", {"method": "create", "owner": "acme", "repo": ".github",
                                                  "title": "x"}), ["github:acme/.github"])


class PushFiles(unittest.TestCase):
    # item 7
    def test_push_files_is_judged_at_its_paths_only(self):
        base = {"owner": "acme", "repo": "site", "branch": "main", "message": "m"}
        d = GH.dests("push_files", dict(base, files=[{"path": "docs/a.md", "content": "x"},
                                                     {"path": "docs/b/c.md", "content": "y"}]))
        self.assertEqual(d, ["github:acme/site/docs/a.md", "github:acme/site/docs/b/c.md"])
        d = GH.dests("push_files", dict(base, files=[{"path": "f%d" % i, "content": ""} for i in range(20)]))
        self.assertEqual(len(d), 20)
        with self.assertRaises(DestRefused):
            GH.dests("push_files", dict(base, files=[{"path": "f%d" % i, "content": ""} for i in range(21)]))
        with self.assertRaises(DestRefused):
            GH.dests("push_files", dict(base, files=[]))
        sys.path.insert(0, bkit.DAEMON)
        from trigpoint_daemon import tools as T
        tl = {"own": ["github:acme"], "servers": {"github": {"push_files": {"class": "write",
                                                                           "to": ["github:acme/site/docs/*"]}}}}
        self.assertEqual(T.judge(tl, "github", "push_files", ["github:acme/site/docs/a.md"])[0], "ran")
        d = GH.dests("push_files", dict(base, files=[{"path": "docs/a.md", "content": "x"},
                                                     {"path": ".github/workflows/x.yml", "content": "y"}]))
        self.assertEqual(T.judge(tl, "github", "push_files", d)[0], "refused")
        notes = dict(GH.notes())
        for t in ("push_files", "create_or_update_file", "delete_file"):
            self.assertIn("a folder", " ".join(line for n, line in GH.notes() if n == t), t)
        self.assertIn("never at the repo", notes["push_files"])


class Strict(unittest.TestCase):
    # item 9
    def test_a_lone_surrogate_is_not_strict_json(self):
        from trigpoint_broker.upstream import strict_problem
        self.assertIsNone(strict_problem({"title": "fine é \U0001f600"}))
        self.assertIn("lone surrogate", strict_problem({"title": "x\ud800y"}))
        self.assertIn("lone surrogate", strict_problem({"a": [{"b": "\udfff"}]}))
        self.assertIn("lone surrogate", strict_problem({"k\ud800": 1}))


class Served(unittest.TestCase):
    """On a broker in front of the stub daemon."""

    def setUp(self):
        from test_core import Broker, PassBook, serve
        self.verdict = lambda b: {"verdict": "ran"}
        self.stub = bkit.StubDaemon(lambda b: self.verdict(b))
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex())
        self.addCleanup(self.bench.close)
        self.bench.pin()
        self.broker = Broker(self.bench.loaded())
        self.broker.ASK_POLL_S = 0.1
        ready = threading.Event()
        t = threading.Thread(target=serve, args=(self.broker, ready.set), daemon=True)
        t.start()
        self.assertTrue(ready.wait(30))
        self.addCleanup(t.join, 10)
        self.addCleanup(self.broker.http.shutdown)
        self.book = PassBook(self.bench.config["state"])
        secret, self.pid = self.book.grant("agent1", "claude-code", self.bench.config["address"])
        self.agent = bkit.Agent(self.bench.port, secret)

    # item 9
    def test_a_call_with_a_lone_surrogate_is_refused_before_the_daemon_judges_it(self):
        body = ('{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"github__issue_read","arguments":'
                '{"owner":"acme","repo":"site","issue_number":1,"method":"get","x":"\\ud800"}}}')
        st, out, _ = self.agent.raw(body.encode())
        j = json.loads(out)
        self.assertTrue(j["result"]["isError"])
        self.assertIn("lone surrogate", j["result"]["content"][0]["text"])
        self.assertEqual(self.stub.bodies[-1].get("refuse"), "args")
        self.assertNotIn("input", self.stub.bodies[-1])
        self.assertEqual(self.bench.fake_calls(), [])

    # GEN-L2
    def test_an_ask_given_up_on_is_closed_with_its_request_id(self):
        import trigpoint_broker.daemon_link as DL
        self.verdict = lambda b: {"verdict": "ask", "ask": "g1", "line": "w"}
        self.broker.ask_wait = 0.6
        j, _ = self.agent.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 1,
                                                       "method": "get"})
        self.assertIn("no answer in time", j["result"]["content"][0]["text"])
        rid = [b for b in self.stub.bodies if b.get("input")][-1]["rid"]
        self.assertEqual(self.stub.asks["g1"], "gone")
        src = read("trigpoint_broker", "broker.py")
        self.assertIn("self.link.ask(ask_id, gone=True, refuse=stopped[0] if stopped else None, rid=rid)", src)
        self.assertTrue(rid)
        self.assertTrue(DL)

    # GEN-L7
    def test_a_connection_keeps_its_slot_for_its_first_pass_only(self):
        import http.client
        other, _ = self.book.grant("agent1", "other", self.bench.config["address"])
        c = http.client.HTTPConnection("127.0.0.1", self.bench.port, timeout=10)
        for bearer, want in ((self.agent.bearer, 200), (other, 503)):
            c.request("POST", "/mcp", body=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}),
                      headers={"Host": self.agent.host, "Authorization": "Bearer " + bearer,
                               "Content-Type": "application/json"})
            r = c.getresponse()
            r.read()
            self.assertEqual(r.status, want)
            if want == 503:
                break
        c.close()

    # item 17, item 12
    def test_one_agent_to_a_box_and_every_pass_revoked_after_a_restore(self):
        with self.assertRaises(ValueError) as e:
            self.book.grant("agent2", "claude-code", self.bench.config["address"])
        self.assertIn("one agent on a box", str(e.exception))
        self.book.grant("agent1", "langgraph", self.bench.config["address"])
        from trigpoint_broker import cli
        with contextlib.redirect_stdout(io.StringIO()) as out:
            self.assertEqual(cli.main(["pass", "revoke", "--all", "--config", self.bench.config_path]), 0)
        self.assertIn("revoked 2 pass(es)", out.getvalue())
        self.assertEqual(self.agent.rpc("ping")[0], 401)
        # now another agent may hold one
        self.book.grant("agent2", "claude-code", self.bench.config["address"])

    # item 6, BX-L14
    def test_the_journal_is_told_when_a_pin_doesnt_hold_and_a_pass_is_near_its_end(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.broker.say("pin:x", "x's pin doesn't match")
            self.broker.say("pin:x", "x's pin doesn't match")
            self.broker.clock = lambda: time.time() + 25 * 86400
            self.broker.passes.clock = self.broker.clock
            self.broker.note_passes()
            self.broker.note_passes()
        lines = err.getvalue().splitlines()
        self.assertEqual(lines[0], "trigpoint-broker: x's pin doesn't match")
        self.assertEqual(len([l for l in lines if "expires" in l]), 1)
        self.assertIn("within 7 days", lines[-1])
        src = read("trigpoint_broker", "broker.py")
        self.assertIn('self.say("pin:" + name', src)

    # FR-L5
    def test_one_thread_tells_the_daemon_everything_left(self):
        self.stub.tamper = "status"                      # the daemon away for a moment
        for i in range(30):
            self.broker._stop_later({"call": "c-%d" % i}, "unconfirmed", "github", "issue_read", "test")
        tellers = [t for t in threading.enumerate() if t.name == "tell-later"]
        self.assertEqual(len(tellers), 1)
        self.stub.tamper = None
        self.assertTrue(bkit.wait_for(lambda: len(self.stub.stopped) >= 30, 20), len(self.stub.stopped))


class Pin(unittest.TestCase):
    # item 15, GEN-L3, GEN-L4
    def test_pin_never_gives_the_server_the_login_and_counts_what_is_listed(self):
        from trigpoint_broker import cli, upstream
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        b = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(b.close)
        seen = []
        real = upstream.Upstream.__init__

        def spy(self_, name, conf, token=None, *a, **kw):
            seen.append(token)
            return real(self_, name, conf, token, *a, **kw)
        upstream.Upstream.__init__ = spy
        self.addCleanup(setattr, upstream.Upstream, "__init__", real)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
            rc = cli.main(["pin", "github", "--yes", "--config", b.config_path])
        self.assertEqual(rc, 0)
        login = b.secret
        self.assertTrue(seen and all(t != login for t in seen), "the server was given the login")
        pre = "github_pat_" if login.startswith("github_pat_") else login[:4]
        self.assertTrue(all(t.startswith(pre) and len(t) == len(login) for t in seen), (pre, len(login)))
        self.assertIn("listed to the agent (and 2 whose every call pays, not listed, refused if called: "
                      "assign_copilot_to_issue, request_copilot_review)", out.getvalue())
        from trigpoint_broker.upstream import stand_in
        self.assertEqual(stand_in("xoxb-123-456-abcDEF")[:5], "xoxb-")
        self.assertNotEqual(stand_in("xoxb-123-456-abcDEF"), "xoxb-123-456-abcDEF")
        lines = cli.tool_changes(None, {"name": "t", "icons": [{"src": "data:image/png;base64," + "A" * 5000}]})
        self.assertEqual(lines, ['+ icons: "(1 icons)"'])


class Lows(unittest.TestCase):
    # FR-L4
    def test_open_shapes_flag_objects_without_fields_and_arrays_of_anything(self):
        m = ToolMap({"server": "github", "tools": {"t": {"class": "write", "dest": [], "plain": ["a", "b", "c"]}}})
        tools = [{"name": "t", "inputSchema": {"type": "object", "properties": {
            "a": {"type": "object"}, "b": {"type": "array"}, "c": {"type": "array", "items": True}}}}]
        got = m.unjudged(tools)
        self.assertIn("t.a.* (its schema is open: an object that names no fields)", got)
        self.assertIn("t.b.* (its schema is open: an array whose items can be anything)", got)
        self.assertIn("t.c.* (its schema is open: an array whose items can be anything)", got)
        tools[0]["inputSchema"]["properties"]["a"]["additionalProperties"] = False
        self.assertNotIn("t.a.* (its schema is open: an object that names no fields)", m.unjudged(tools))
        # one the map lists as known was audited whole
        m = ToolMap({"server": "github", "tools": {"t": {"class": "write", "dest": [], "known": ["a", "b", "c"]}}})
        self.assertEqual([x for x in m.unjudged(tools) if "names no fields" in x or "anything" in x], [])
        from trigpoint_broker.connectors import slack_mcp
        with open(bkit.FIXTURE) as f:
            self.assertEqual(GH.unjudged(json.load(f)["tools"]), [])
        self.assertEqual(ToolMap.load(bkit.SLACK_MAP).unjudged(slack_mcp.TOOLS), [])

    # BX-L13
    def test_the_servers_log_moves_aside_past_its_size(self):
        from trigpoint_broker.upstream import Upstream
        d = os.path.join(bkit.SCRATCH, "log-%d" % os.getpid())
        os.makedirs(d)
        self.addCleanup(shutil.rmtree, d, True)
        u = Upstream("x", {"command": "/bin/true"}, None, None, os.path.join(d, "upstream-x.log"))
        u.LOG_MAX = 300
        for i in range(20):
            u._log("line %02d %s" % (i, "y" * 20))
        self.assertTrue(os.path.exists(os.path.join(d, "upstream-x.log.1")))
        self.assertLessEqual(os.path.getsize(os.path.join(d, "upstream-x.log")), 300)
        with open(os.path.join(d, "upstream-x.log")) as f:
            self.assertIn("line 19", f.read())

    # GEN-L5
    def test_a_server_that_stops_reading_is_restarted_never_holding_the_write_lock(self):
        from trigpoint_broker.upstream import Upstream, UpstreamError
        u = Upstream("x", {"command": "/bin/true"}, None, None, None)
        u.WRITE_TIMEOUT_S = 1
        r, w = os.pipe()
        self.addCleanup(os.close, r)
        p = subprocess.Popen(["sleep", "30"], stdin=subprocess.PIPE)
        self.addCleanup(p.kill)
        u.proc = p
        u.alive = True
        t0 = time.monotonic()
        with self.assertRaises(UpstreamError) as e:
            u._send({"jsonrpc": "2.0", "method": "x", "params": {"big": "z" * (1 << 20)}})
        self.assertLess(time.monotonic() - t0, 10)
        self.assertIn("stopped reading its input", str(e.exception))
        os.close(w)
        self.assertTrue(bkit.wait_for(lambda: p.poll() is not None, 10))

    # item 11
    def test_serve_makes_the_broker_not_dumpable(self):
        from trigpoint_broker import cli
        self.assertIn("    not_dumpable()", read("trigpoint_broker", "cli.py"))
        code = ("import sys; sys.path.insert(0, %r); from trigpoint_broker.cli import not_dumpable; "
                "print(not_dumpable(), open('/proc/self/status').read().split('\\n')[0] != '')") % bkit.ROOT
        r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
        self.assertEqual(r.stdout.split()[0], "True", r.stderr)
        code = ("import sys, ctypes; sys.path.insert(0, %r); from trigpoint_broker.cli import not_dumpable; "
                "not_dumpable(); print(ctypes.CDLL(None).prctl(3, 0, 0, 0, 0))") % bkit.ROOT    # PR_GET_DUMPABLE
        r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True)
        self.assertEqual(r.stdout.strip(), "0", r.stderr)
        self.assertTrue(cli)


class Docs(unittest.TestCase):
    def test_deploy_says_each_j8_step(self):
        dep = read("DEPLOY.md")
        for want in ("systemctl enable trigpoint-wall.service; systemctl enable --now trigpoint-wall-check.timer",
                     "echo agent >> /etc/cron.deny", "loginctl disable-linger agent", "pass revoke --all",
                     "store key (`store.key`) in two different", "systemctl disable --now apport.service",
                     "Storage=none", "255 is\nrequired", "80trigpoint-python", "squid -k parse",
                     "stand-in of the login's", "one agent on a box", "systemctl stop agent trigpoint-broker",
                     "abstract", "resolvectl query", "GitHub redirects it"):
            self.assertIn(want, dep, want)
        self.assertNotIn("ExecStartPost=+/usr/sbin/nft add element", dep)     # no fallback below 255 (item 13)


if __name__ == "__main__":
    unittest.main()
