# SPDX-License-Identifier: Apache-2.0
"""What the tool broker needs of the daemon: a call the broker stops itself is recorded as refused (one row, never
proposed), the broker's own server name is kept out of tool lists, and the hook passes the broker's calls on unasked
only while the managed MCP file names the broker, so each call is judged once (the broker's BL4)."""
import contextlib
import io
import json
import os
import shutil
import tempfile
import unittest

import test_approvals as TA

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T
from trigpoint_daemon.core import Refused


class Refuse(TA.Base):
    caps_extra = {"tools": TA.TOOLS}
    run_start = TA.Tools.run_start

    def test_a_call_the_broker_stops_is_one_refused_row_never_proposed(self):
        self.run_start()
        v = self.D.tool_call("github", "get_issue", ["github:acme/site"], refuse="pin")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("the tool broker stopped github/get_issue", v["line"])
        self.assertIn("pinned", v["line"])
        self.assertNotIn("propose", v["line"])
        self.k.flush()
        rows = self.calls()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["verdict"], rows[0]["why"], rows[0]["broker"]), ("refused", "broker", "pin"))
        self.assertEqual(len(rows[0]["to_hmac"]), 1)
        self.assertEqual(self.g.s.get("tools_wanted", []), [])
        # a listed tool and place: the broker's word still stops it, and the list isn't asked
        v = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], refuse="dest")
        self.assertEqual(v["verdict"], "refused")
        self.assertEqual([i for i in self.D.needs_you() if i["kind"] == "ask"], [])
        self.g.end_job_run("trip")
        self.assertEqual([p for p in self.D.proposals() if p["id"].startswith("tools-")], [])

    def test_two_reasons_for_one_call_are_two_rows_and_the_same_again_is_counted(self):
        self.run_start()
        self.D.tool_call("github", "get_issue", None, refuse="dest")
        self.D.tool_call("github", "get_issue", None, refuse="args")
        v = self.D.tool_call("github", "get_issue", None, refuse="args")
        self.assertIn("refused again", v["line"])
        self.k.flush()
        self.assertEqual([r.get("broker") for r in self.calls()], ["dest", "args"])

    def test_an_unknown_reason_is_other_and_still_refuses(self):
        v = self.D.tool_call("github", "get_issue", ["github:acme/site"], refuse="anything")
        self.assertEqual(v["verdict"], "refused")
        self.k.flush()
        self.assertEqual(self.calls()[-1]["broker"], "other")
        v = self.D.tool_call("github", "get_issue", ["github:acme/site"], refuse=["pin"])
        self.assertEqual(v["verdict"], "refused")

    def test_no_refuse_judges_as_before(self):
        self.assertEqual(self.D.tool_call("github", "get_issue", ["github:acme/site"])["verdict"], "ran")
        self.k.flush()
        self.assertNotIn("broker", self.calls()[-1])

    def test_a_bad_call_is_a_bad_row_never_a_brokers(self):
        """J1 item 5: what the hook's route can't carry (refuse) is recorded as a bad call, never as the broker's."""
        self.run_start()
        v = self.D.tool_call("github", "delete_repo", ["github:acme/prod"], bad="the hook's route can't say so")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("the hook's route can't say so", v["line"])
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row["why"]), ("refused", "bad"))
        self.assertNotIn("broker", row)
        self.g.end_job_run("trip")
        self.assertEqual([p for p in self.D.proposals() if p["id"].startswith("tools-")], [])

    def test_paused_says_paused(self):
        self.D.pause(by="the owner", surface="cli", reason="test")
        v = self.D.tool_call("github", "get_issue", ["github:acme/site"], refuse="pin")
        self.assertEqual(v["verdict"], "paused")


class BrokerAsks(TA.Base):
    """The broker asks with its own token: its asks are its own, so the agent's copy of tools.token (the hook's) can't
    share one, use it up or close it."""
    caps_extra = {"tools": TA.TOOLS}
    run_start = TA.Tools.run_start

    def test_an_ask_the_broker_waits_on_is_never_shared_looked_at_or_closed_by_the_hook(self):
        self.run_start()
        inp = {"owner": "acme", "repo": "scratch"}
        b = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp=inp, caller="broker")
        self.assertEqual(b["verdict"], "ask")
        # the same call from the hook is another ask, never the broker's
        h = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp=inp)
        self.assertEqual(h["verdict"], "ask")
        self.assertNotEqual(h["ask"], b["ask"])
        # the broker's own call again shares its own ask
        self.assertEqual(self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp=inp,
                                          caller="broker")["ask"], b["ask"])
        # the hook's token can't look at, close or use up the broker's ask, nor the broker's the hook's
        for gone in (False, True):
            with self.assertRaises(Refused) as e:
                self.D.ask_status(b["ask"], gone=gone)
            self.assertEqual(e.exception.code, 404)
            with self.assertRaises(Refused):
                self.D.ask_status(h["ask"], gone=gone, caller="broker")
        self.assertEqual(self.D.ask_status(b["ask"], caller="broker")["status"], "waiting")
        it = next(i for i in self.D.needs_you() if i["kind"] == "ask" and i["id"] == b["ask"])
        self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.D._ask_decided(it["id"], "approved")
        with self.assertRaises(Refused):
            self.D.ask_status(b["ask"])                  # the hook's token: no such ask, and nothing used up
        self.assertEqual(self.D.ask_status(b["ask"], caller="broker")["status"], "approved")
        self.assertEqual(self.D.ask_status(b["ask"], caller="broker")["status"], "used")
        self.assertEqual(self.D.ask_status(h["ask"])["status"], "waiting")

    def test_the_brokers_ask_is_shared_only_by_one_agents_identical_calls(self):
        """J1 item 9: the broker says whose call it is (a digest of the agent's pass and session): another agent's
        identical call is another ask, so it can't use up the first's allow."""
        self.run_start()
        inp = {"owner": "acme", "repo": "scratch"}

        def ask(who):
            v = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp=inp, caller="broker", who=who)
            self.assertEqual(v["verdict"], "ask")
            return v["ask"]
        a1 = ask("a" * 32)
        self.assertEqual(ask("a" * 32), a1)               # one agent's same call: one ask
        b1 = ask("b" * 32)
        self.assertNotEqual(b1, a1)                       # another agent's: its own
        n1 = ask(None)
        self.assertNotIn(n1, (a1, b1))
        self.assertEqual(ask("not hex!"), n1)             # a who that isn't one is none
        it = next(i for i in self.D.needs_you() if i["kind"] == "ask" and i["id"] == a1)
        self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.D._ask_decided(a1, "approved")
        self.assertEqual(self.D.ask_status(b1, caller="broker")["status"], "waiting")   # not the other's allow
        self.assertEqual(self.D.ask_status(a1, caller="broker")["status"], "approved")

    def test_a_tool_the_broker_doesnt_serve_is_a_refused_row(self):
        self.run_start()
        v = self.D.tool_call("github", "get_token", None, refuse="unknown", caller="broker")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("serves no tool of that name", v["line"])
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["server"], row["tool"], row["why"], row["broker"]),
                         ("github", "get_token", "broker", "unknown"))
        self.g.end_job_run("trip")
        self.assertEqual([p for p in self.D.proposals() if p["id"].startswith("tools-")], [])


    def test_a_connection_the_forwarder_refused_is_a_refused_row(self):
        """The broker's login-out forwarder refuses a connection from any user but its server's, and says so: one
        refused row, on the broker's own server, broker: forwarder (never "other")."""
        self.run_start()
        v = self.D.tool_call("trigpoint", "forwarder-github", None, refuse="forwarder", caller="broker")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("login forwarder", v["line"])
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["server"], row["tool"], row["why"], row["broker"]),
                         ("trigpoint", "forwarder-github", "broker", "forwarder"))
        self.g.end_job_run("trip")


class BrokerRoute(unittest.TestCase):
    """Over HTTP, on the agent's port: the broker's route takes broker.token only, its answers are MACed with it and
    signed with the daemon's answer key under their own label, and tools.token can't use it."""

    @classmethod
    def setUpClass(cls):
        import subprocess
        import sys
        import time
        from kit import ROOT, Rig, port
        cls.rig = Rig()
        cls.state = os.path.join(cls.rig.dir, "state")
        cls.port = port(7871) + 2
        cls.p = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "serve", "--place",
                                  cls.rig.place, "--log-key", cls.rig.log_key, "--state", cls.state, "--port",
                                  str(cls.port), "--agent-port", str(cls.port + 1)],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                 env=dict(os.environ, PYTHONPATH=ROOT))
        for _ in range(200):
            if os.path.exists(os.path.join(cls.state, "OPEN_LINK.txt")):
                break
            time.sleep(0.1)
        time.sleep(0.3)

    @classmethod
    def tearDownClass(cls):
        cls.p.kill()
        cls.p.wait()
        shutil.rmtree(cls.rig.dir, True)

    def token(self, name):
        with open(os.path.join(self.state, name)) as f:
            return f.read().strip()

    def post(self, path, body, kind, token):
        import hashlib
        import hmac
        import http.client
        import time
        raw = json.dumps(body).encode()
        nonce = "%010d" % int(time.time()) + os.urandom(11).hex()
        mac = hmac.new(token.encode(), b"%s-ask\n%s\n%s\n" % (kind.encode(), nonce.encode(), path.encode()) + raw,
                       hashlib.sha256).hexdigest()
        c = http.client.HTTPConnection("127.0.0.1", self.port + 1, timeout=20)
        c.request("POST", "/api/" + path, body=raw, headers={"Host": "localhost:%d" % (self.port + 1),
                                                             "X-TP-Kind": kind, "X-TP-Nonce": nonce, "X-TP-Mac": mac})
        r = c.getresponse()
        out = r.read()
        c.close()
        return r.status, out, r, nonce, raw

    def test_the_brokers_route_takes_its_own_token_and_signs_under_its_own_label(self):
        import hashlib
        import hmac
        from trigpoint_daemon import tpcrypto as C
        bt, tt = self.token("broker.token"), self.token("tools.token")
        self.assertNotEqual(bt, tt)
        import stat
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.state, "broker.token")).st_mode), 0o600)
        body = {"server": "github", "tool": "get_issue", "input": {"owner": "acme"}}
        st, out, r, nonce, raw = self.post("broker/check", body, "broker", bt)
        self.assertEqual(st, 200, out)
        self.assertEqual(json.loads(out)["verdict"], "refused")                # no tool list yet
        self.assertEqual(r.getheader("X-TP-Answer-Mac"), hmac.new(bt.encode(), b"answer\n%s\n" % nonce.encode() + out,
                                                                  hashlib.sha256).hexdigest())
        pub = bytes.fromhex(self.token("answer.pub"))
        sig = bytes.fromhex(r.getheader("X-TP-Answer-Sig"))
        msg = b"\n%s\n%s\n" % (nonce.encode(), hashlib.sha256(raw).hexdigest().encode()) + out
        self.assertTrue(C.ed25519_verify(pub, b"broker-answer" + msg, sig))
        self.assertFalse(C.ed25519_verify(pub, b"tools-answer" + msg, sig))   # never taken for the hook's answer
        # tools.token on the broker's route, and broker.token on the hook's, are refused
        self.assertEqual(self.post("broker/check", body, "broker", tt)[0], 401)
        self.assertEqual(self.post("broker/ask", {"id": "x"}, "broker", tt)[0], 401)
        self.assertEqual(self.post("tools/check", body, "tools", bt)[0], 401)
        self.assertEqual(self.post("broker/check", body, "tools", bt)[0], 404)
        # an ask id the broker doesn't hold: no such ask
        self.assertEqual(self.post("broker/ask", {"id": "abc"}, "broker", bt)[0], 404)

    def test_only_the_brokers_route_takes_refuse(self):
        """J1 item 5: the agent's copy of tools.token can't write rows saying the broker stopped a call."""
        bt, tt = self.token("broker.token"), self.token("tools.token")
        for code in ("pin", "down", "anything", None):
            st, out, r, nonce, raw = self.post("tools/check", {"server": "github", "tool": "delete_repo",
                                                               "to": ["github:acme/prod"], "refuse": code},
                                               "tools", tt)
            self.assertEqual(st, 400, (code, out))
            self.assertIn("broker's alone", json.loads(out)["error"])
        st, out, r, nonce, raw = self.post("broker/check", {"server": "github", "tool": "delete_repo",
                                                            "refuse": "pin"}, "broker", bt)
        self.assertEqual(st, 200, out)
        self.assertIn("the tool broker stopped", json.loads(out)["line"])


    def test_the_stopped_route_is_the_brokers_alone(self):
        """J2 item 3: only broker.token can mark a call stopped, and only one the daemon judged and gave an id."""
        bt, tt = self.token("broker.token"), self.token("tools.token")
        self.assertEqual(self.post("broker/stopped", {"call": "0" * 16, "refuse": "pin"}, "broker", bt)[0], 404)
        self.assertEqual(self.post("broker/stopped", {"ask": "abc", "refuse": "pin"}, "broker", bt)[0], 404)
        self.assertEqual(self.post("broker/stopped", {"call": "0" * 16, "refuse": "pin"}, "broker", tt)[0], 401)
        self.assertEqual(self.post("tools/stopped", {"call": "0" * 16}, "tools", tt)[0], 404)


class Names(unittest.TestCase):
    def test_the_brokers_server_name_is_never_a_listed_server(self):
        self.assertIn("keeps for its own marks", T.tools_problem({"servers": {"trigpoint": {
            "x": {"class": "read"}}}}))
        self.assertIsNone(T.tools_problem({"servers": {"github": {"x": {"class": "read"}}}}))


class Hook(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.st = os.path.join(self.d, "state")
        os.mkdir(self.st)
        for name, v in (("tools.token", "t" * 32), ("agent_port", "1"), ("answer.pub", "ab" * 32)):
            with open(os.path.join(self.st, name), "w") as f:
                f.write(v)
        self.mcp = os.path.join(self.d, "managed-mcp.json")
        self.real = (cli.MANAGED_MCP, cli._root_owned)
        cli.MANAGED_MCP = self.mcp
        cli._root_owned = lambda p: True                 # the bench runs as root in a temporary folder
        self.addCleanup(self.restore)

    def restore(self):
        cli.MANAGED_MCP, cli._root_owned = self.real

    def managed(self, servers):
        with open(self.mcp, "w") as f:
            json.dump({"mcpServers": servers}, f)

    def hook(self, tool, extra=()):
        raw = json.dumps({"tool_name": tool, "tool_input": {"owner": "acme", "repo": "site"}})
        real = cli.sys.stdin
        cli.sys.stdin = io.StringIO(raw)
        try:
            with contextlib.redirect_stderr(io.StringIO()) as err:
                rc = cli.main_safe(["tool-hook", "--state", self.st] + list(extra))
        finally:
            cli.sys.stdin = real
        return rc, err.getvalue()

    def test_the_brokers_calls_pass_unasked_only_while_the_managed_file_names_it(self):
        entry = cli.broker_mcp_entry(18810, "/etc/trigpoint/agent/broker.pass")["mcpServers"]
        self.managed(entry)
        # nothing answers on port 1: any call the hook asks about is refused, so a 0 here was never asked
        self.assertEqual(self.hook("mcp__trigpoint__github__get_issue", ["--broker-port", "18810"])[0], 0)
        # the other servers' calls are still judged by the hook
        self.assertEqual(self.hook("mcp__github__get_issue", ["--broker-port", "18810"])[0], 2)
        # a hook without --broker-port, or for another port, judges the broker's calls too (and so refuses them)
        self.assertEqual(self.hook("mcp__trigpoint__github__get_issue")[0], 2)
        self.assertEqual(self.hook("mcp__trigpoint__github__get_issue", ["--broker-port", "18811"])[0], 2)

    def test_a_managed_file_that_doesnt_name_the_broker_on_the_loopback_passes_nothing(self):
        for sv in ({"type": "http", "url": "http://evil.example:18810/mcp"},
                   {"type": "http", "url": "http://127.0.0.1:18810/other"},
                   {"type": "stdio", "command": "/usr/bin/true", "url": "http://127.0.0.1:18810/mcp"},
                   {"command": "/usr/bin/true"}, "x"):
            self.managed({"trigpoint": sv})
            self.assertEqual(self.hook("mcp__trigpoint__github__get_issue", ["--broker-port", "18810"])[0], 2, sv)
        os.remove(self.mcp)
        self.assertEqual(self.hook("mcp__trigpoint__github__get_issue", ["--broker-port", "18810"])[0], 2)
        cli._root_owned = lambda p: False                # a file the agent could have written counts for nothing
        self.managed(cli.broker_mcp_entry(18810, "/p")["mcpServers"])
        self.assertEqual(self.hook("mcp__trigpoint__github__get_issue", ["--broker-port", "18810"])[0], 2)


class Settings(unittest.TestCase):
    def test_broker_settings_allow_the_list_under_the_brokers_server_and_tell_the_hook(self):
        st = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, st, True)
        for name, v in (("agent_port", "7782"), ("answer.pub", "ab" * 32), ("cli.token", "c" * 32), ("port", "1")):
            with open(os.path.join(st, name), "w") as f:
                f.write(v)
        real = cli._call, cli.MANAGED_MCP
        cli._call = lambda *a, **k: {"caps": {"tools": TA.TOOLS}}
        cli.MANAGED_MCP = os.path.join(st, "none.json")
        try:
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = cli.main(["harness-settings", "--state", st, "--token", "/etc/trigpoint/agent/tools.token",
                               "--broker", "7790", "--pass-file", "/etc/trigpoint/agent/broker.pass"])
            self.assertEqual(rc, 0)
            got = json.loads(out.getvalue())
            # the broker's whole server is allowed (J1 item 3): every call reaches the broker, which judges it, a tool
            # off the list included (a refused row, and a proposal); the other servers' listed tools stay allowed
            # for the hook to judge (J1 L8)
            self.assertIn("mcp__trigpoint", got["permissions"]["allow"])
            self.assertIn("mcp__trigpoint__*", got["permissions"]["allow"])
            self.assertIn("mcp__github__get_issue", got["permissions"]["allow"])
            self.assertFalse([r for r in got["permissions"]["allow"] if r.startswith("mcp__trigpoint__github")])
            cmd = got["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
            self.assertTrue(cmd.endswith("--broker-port 7790"), cmd)
            self.assertEqual(got["env"]["CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT"], "660000")
            self.assertIn('"url": "http://127.0.0.1:7790/mcp"', err.getvalue())
            self.assertIn("broker.pass", err.getvalue())
            self.assertIn("isn't there", err.getvalue())          # no managed file: said
            # without --broker, nothing changes
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                cli.main(["harness-settings", "--state", st, "--token", "/etc/trigpoint/agent/tools.token"])
            got = json.loads(out.getvalue())
            self.assertIn("mcp__github__get_issue", got["permissions"]["allow"])
            self.assertNotIn("--broker-port", got["hooks"]["PreToolUse"][0]["hooks"][0]["command"])
            self.assertNotIn("env", got)
        finally:
            cli._call, cli.MANAGED_MCP = real

    def test_the_helper_prints_the_header_and_nothing_else(self):
        import subprocess
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d, True)
        pf = os.path.join(d, "broker.pass")
        with open(pf, "w") as f:
            f.write("tpp_canary\n")
        helper = cli.broker_mcp_entry(7790, pf)["mcpServers"]["trigpoint"]["headersHelper"]
        out = subprocess.run(helper, shell=True, capture_output=True, timeout=10)
        self.assertEqual(json.loads(out.stdout), {"Authorization": "Bearer tpp_canary"})


if __name__ == "__main__":
    unittest.main()
