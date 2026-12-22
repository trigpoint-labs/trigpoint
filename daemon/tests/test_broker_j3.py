# SPDX-License-Identifier: Apache-2.0
"""Joint review J3, the daemon's side: a place with an empty segment is never plain (item 1); a call naming a server
the daemon keeps for itself is never gathered, and a proposal drops only an entry it can't sign (item 2); a large call
the broker couldn't get judged is a refused row (item 3); the hook passes a call to the broker's server on before its
own limits on what it reads (item 4); an allowed ask the broker stops gives back the new places it counted (item 7);
what a broker's call counted is kept fifteen minutes, and no longer (item 8); a call carrying the "couldn't judge"
mark is never gathered (item 9); and the broker's "checking" reason (item 11)."""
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

TOOLS = json.loads(json.dumps(TA.TOOLS))
TOOLS["servers"]["github"]["read_any"] = {"class": "read", "any": 1, "ask": 1}
MARK = "hook:the-broker-cant-tell-where-this-call-acts"


class Plain(unittest.TestCase):
    def test_an_empty_segment_is_never_plain(self):
        for d in ("github:/infra", "GitHub:/infra", "gitlab:/x", "github:a//b", "github://x", "github:",
                  "github:/", "ssh://srv", "ssh:a//b"):
            self.assertFalse(T.plain(d), d)
            self.assertFalse(T.matches(d, ["github:acme/*", "github:*"]), d)
            self.assertTrue(T.pattern_problem(d, ["github:acme"]), d)
        for d in ("github:acme/site", "github:acme/site/docs/", "slack:c0general01", "github:acme",
                  "ssh:/srv/app"):                       # a path's root is no empty segment (round 20 M1)
            self.assertTrue(T.plain(d), d)
        t = {"own": ["github:acme"], "servers": {"github": {"w": {"class": "write", "to": ["github:acme/*"]}}}}
        self.assertEqual(T.judge(t, "github", "w", ["github:/infra"])[0], "refused")
        self.assertEqual(T.judge(t, "github", "w", ["github:acme/infra"])[0], "ran")


class Daemon(TA.Base):
    caps_extra = {"tools": TOOLS}
    run_start = TA.Tools.run_start

    def r(self):
        return self.g.s["runs"][self.g.open_run()]

    def allow(self, aid):
        it = next(i for i in self.D.needs_you() if i["kind"] == "ask" and i["id"] == aid)
        self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.D._ask_decided(aid, "approved")
        self.assertEqual(self.D.ask_status(aid, caller="broker")["status"], "approved")

    def tools_proposals(self):
        return [p for p in self.D.proposals() if p["id"].startswith("tools-")]

    # item 2
    def test_a_call_naming_a_reserved_server_never_takes_the_proposal_with_it(self):
        self.run_start()
        for server in ("trigpoint", "Bad", "hook"):
            v = self.D.tool_call(server, "list_resources", [])
            self.assertEqual(v["verdict"], "refused")
            self.assertIn("can't be proposed", v["line"], server)
            self.assertNotIn("You can propose it", v["line"])
        self.D.tool_call("github", "list_branches", ["github:acme/site"], inp={"a": 1}, caller="broker")
        self.assertEqual([w[0] for w in self.g.s.get("tools_wanted", [])], ["github"])
        self.g.end_job_run("trip")
        props = self.tools_proposals()
        self.assertEqual(len(props), 1)
        self.assertEqual(self.g.s["proposed_tools"][props[0]["id"]], [["github", "list_branches",
                                                                        "github:acme/site", "send"]])

    def test_an_entry_that_cant_be_signed_is_dropped_alone(self):
        self.run_start()
        self.D.tool_call("github", "list_branches", ["github:acme/site"], inp={"a": 1}, caller="broker")
        # one gathered before this fix, or by any other route: a server name no list can hold
        self.g.s["tools_wanted"].append(["trigpoint", "list_resources", None, "send"])
        self.g.end_job_run("trip")
        props = self.tools_proposals()
        self.assertEqual(len(props), 1)
        self.assertEqual([x[0] for x in self.g.s["proposed_tools"][props[0]["id"]]], ["github"])

    # item 3
    def test_a_call_the_broker_couldnt_get_judged_for_busy_is_a_refused_row(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse="busy", caller="broker")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("busy with other large calls", v["line"])
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row["why"], row["broker"]), ("refused", "broker", "busy"))
        v = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse="checking", caller="broker")
        self.assertIn("still reading it again", v["line"])

    # item 7
    def test_an_allowed_ask_the_broker_stops_gives_back_the_new_places_it_counted(self):
        self.run_start()
        v = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 1}, caller="broker")
        self.assertEqual(v["verdict"], "ask")
        self.assertNotIn("_pending", v)
        self.assertEqual(self.r()["new_dests"], ["github:acme/scratch"])
        self.allow(v["ask"])
        self.assertEqual(self.D.broker_stopped(ask=v["ask"], refuse="down"), {"ok": True})
        self.assertEqual(self.r().get("new_dests"), [])
        self.assertNotIn("github:acme/scratch", self.g.s["dests_seen"])
        # reached by another call meanwhile: it stays reached
        w = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 2}, caller="broker")
        self.D.tool_call("github", "create_issue", ["github:acme/scratch"], inp={"x": 3})
        self.allow(w["ask"])
        self.D.broker_stopped(ask=w["ask"], refuse="down")
        self.assertIn("github:acme/scratch", self.g.s["dests_seen"])

    # item 8
    def test_a_stopped_id_is_taken_only_within_fifteen_minutes(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/a1"], inp={"x": 1}, caller="broker")
        a = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 1}, caller="broker")
        self.allow(a["ask"])
        self.clock.t += 901
        for kw in ({"call": v["call"]}, {"ask": a["ask"]}):
            with self.assertRaises(Refused) as e:
                self.D.broker_stopped(refuse="down", **kw)
            self.assertEqual(e.exception.code, 404, kw)
        # it counts for good: nothing was taken back
        self.assertIn("github:acme/a1", self.r()["new_dests"])
        self.assertNotIn("stopped", [x["verdict"] for x in self.calls()])
        # and within the fifteen minutes, it is taken
        v = self.D.tool_call("github", "create_issue", ["github:acme/a2"], inp={"x": 2}, caller="broker")
        self.clock.t += 899
        self.assertEqual(self.D.broker_stopped(call=v["call"], refuse="down"), {"ok": True})

    def test_an_ask_never_answered_keeps_nothing_past_fifteen_minutes(self):
        self.run_start()
        self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 1}, caller="broker")
        self.assertEqual(len(self.g.s["broker_pending"]), 1)
        self.clock.t += 901
        self.D.tool_call("github", "create_issue", ["github:acme/a3"], inp={"x": 1}, caller="broker")
        self.assertEqual(self.g.s["broker_pending"], {})
        self.assertNotIn("github:acme/scratch", self.g.s.get("dest_first") or {})

    # item 9
    def test_a_call_with_the_mark_is_never_gathered(self):
        self.run_start()
        v = self.D.tool_call("github", "list_branches", ["github:acme/other", MARK], inp={"x": 1}, caller="broker")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("can't be listed or proposed", v["line"])
        self.assertEqual(self.g.s.get("tools_wanted", []), [])
        self.g.end_job_run("trip")
        self.assertEqual(self.tools_proposals(), [])


class HookFirst(unittest.TestCase):
    """Item 4: the hook passes a call to the broker's server on before its own limits on what it reads."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.d, True)
        self.st = os.path.join(self.d, "state")
        os.mkdir(self.st)
        for name, v in (("tools.token", "t" * 32), ("agent_port", "1"), ("answer.pub", "ab" * 32)):
            with open(os.path.join(self.st, name), "w") as f:
                f.write(v)
        self.mcp = os.path.join(self.d, "managed-mcp.json")
        real = (cli.MANAGED_MCP, cli._root_owned)
        cli.MANAGED_MCP = self.mcp
        cli._root_owned = lambda p: True
        self.addCleanup(lambda: (setattr(cli, "MANAGED_MCP", real[0]), setattr(cli, "_root_owned", real[1])))
        with open(self.mcp, "w") as f:
            json.dump(cli.broker_mcp_entry(18810, "/etc/trigpoint/agent/broker.pass"), f)

    def hook(self, raw, broker=True):
        real = cli.sys.stdin
        cli.sys.stdin = io.StringIO(raw)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                return cli.main_safe(["tool-hook", "--state", self.st] + (["--broker-port", "18810"] if broker else []))
        finally:
            cli.sys.stdin = real

    def test_a_large_or_deep_call_to_the_broker_is_passed_on(self):
        big = {"owner": "acme", "repo": "site", "method": "create", "title": "t", "body": "y" * 2200000}
        # the deep input is built and checked as text: Python 3.11's json can neither load nor dump an array 2,000 deep
        # (RecursionError), and the hook is what is under test here, not the test's own json
        nest = "[" * 2000 + "]" * 2000
        depth, most = 0, 0
        for ch in nest:                                  # 2,000 deep, balanced, read without recursion
            depth += 1 if ch == "[" else -1
            most = max(most, depth)
            self.assertGreaterEqual(depth, 0)
        self.assertEqual((depth, most), (0, 2000))
        name = json.dumps("mcp__trigpoint__github__issue_write")
        for inp in (json.dumps(big), '{"owner": "acme", "x": %s}' % nest):
            for order in (0, 1):
                parts = ['"tool_name": ' + name, '"tool_input": ' + inp]
                raw = "{" + ", ".join(reversed(parts) if order else parts) + "}"
                self.assertEqual(raw.count("issue_write"), 1)
                self.assertEqual(self.hook(raw), 0)
                # without the broker flag, or naming another server, the hook's own limits still refuse it
                self.assertEqual(self.hook(raw, broker=False), 2)
                self.assertEqual(self.hook(raw.replace("mcp__trigpoint__", "mcp__github__")), 2)
        # a resource tool naming the broker, large, is still the hook's to judge
        self.assertEqual(self.hook(json.dumps({"tool_name": "ReadMcpResourceTool",
                                               "tool_input": {"server": "trigpoint", "uri": "x" * 2200000}})), 2)

    def test_a_busy_daemon_is_waited_for(self):
        """Item 3 on the hook's route: a large call past the two the daemon reads at once waits for a place."""
        from unittest import mock
        n = [0]

        def busy_then(*a, **k):
            n[0] += 1
            if n[0] <= 3:
                raise cli.DaemonBusy()
            return {"verdict": "ran"}
        raw = json.dumps({"tool_name": "mcp__github__get_issue", "tool_input": {"owner": "acme", "repo": "site"}})
        with mock.patch.object(cli, "_call", busy_then):
            self.assertEqual(self.hook(raw), 0)
        self.assertEqual(n[0], 4)

        def always(*a, **k):
            raise cli.DaemonBusy()
        clock = iter(range(0, 10 ** 6, 7))
        with mock.patch.object(cli, "_call", always), mock.patch("time.time", lambda: next(clock)), \
                mock.patch("time.sleep", lambda s: None):
            err = io.StringIO()
            real = cli.sys.stdin
            cli.sys.stdin = io.StringIO(raw)
            try:
                with contextlib.redirect_stderr(err):
                    rc = cli.main_safe(["tool-hook", "--state", self.st])
            finally:
                cli.sys.stdin = real
        self.assertEqual(rc, 2)
        self.assertIn("busy with other large calls", err.getvalue())

    def test_the_name_is_read_at_the_top_level_only(self):
        f = cli.top_tool_name
        self.assertEqual(f(json.dumps({"tool_input": {"tool_name": "mcp__trigpoint__x"},
                                       "tool_name": "mcp__github__y"})), "mcp__github__y")
        self.assertIsNone(f('{"tool_name":"mcp__trigpoint__a","tool_name":"mcp__github__b"}'))   # twice
        self.assertIsNone(f('{"tool_name":"mcp__trigpoint__a"'))                                  # cut short
        self.assertIsNone(f('{"tool_name":["mcp__trigpoint__a"]}'))
        self.assertIsNone(f('["tool_name","mcp__trigpoint__a"]'))
        self.assertEqual(f(json.dumps({"n": 1, "tool_name": 'a"b', "s": '"tool_name":"x"'})), 'a"b')


if __name__ == "__main__":
    unittest.main()
