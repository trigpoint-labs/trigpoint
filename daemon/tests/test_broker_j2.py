# SPDX-License-Identifier: Apache-2.0
"""Joint review J2, the daemon's side: a call the tool broker stops after the daemon's verdict is that one call,
marked stopped by the id the daemon gave (item 3); the broker's own line says why a server was down (item 5); and
Claude Code's resource tools naming the broker are judged by the hook (item 6)."""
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


class Stopped(TA.Base):
    caps_extra = {"tools": TOOLS}
    run_start = TA.Tools.run_start

    def r(self):
        return self.g.s["runs"][self.g.open_run()]

    def test_a_ran_call_the_broker_stops_is_one_call_marked_stopped(self):
        self.run_start()
        v = self.D.tool_call("github", "get_issue", ["github:acme/site"], inp={"n": 1}, caller="broker")
        self.assertEqual(v["verdict"], "ran")
        self.assertRegex(v.get("call") or "", r"^[0-9a-f]{16}$")
        self.assertTrue(self.r().get("outside"))
        self.assertEqual(self.D.broker_stopped(call=v["call"], refuse="pin"), {"ok": True})
        self.k.flush()
        rows = self.calls()
        self.assertEqual([(x["verdict"], x.get("call"), x.get("broker")) for x in rows],
                         [("ran", v["call"], None), ("stopped", v["call"], "pin")])
        r = self.r()
        self.assertEqual((r["tool_calls"], r.get("tool_refused")), (1, 1))     # one call, refused: not two calls
        self.assertFalse(r.get("outside"))                                       # it brought nothing in
        # once only, and never an id the daemon didn't give
        for bad in (v["call"], "0" * 16, None, 5):
            with self.assertRaises(Refused) as e:
                self.D.broker_stopped(call=bad, refuse="pin")
            self.assertEqual(e.exception.code, 404)
        # the hook's calls carry no id: nothing it says can stop one
        self.assertNotIn("call", self.D.tool_call("github", "get_issue", ["github:acme/site"], inp={"n": 2}))
        self.g.end_job_run("trip")
        self.assertEqual([p for p in self.D.proposals() if p["id"].startswith("tools-")], [])

    def test_its_sends_and_new_places_are_taken_back_but_not_what_another_call_did_too(self):
        self.run_start()
        p = self.D.tool_call("github", "post", ["slack:acme/general"], inp={"t": 1}, caller="broker")
        c = self.D.tool_call("github", "create_issue", ["github:acme/new"], inp={"t": 1}, caller="broker")
        r = self.r()
        self.assertEqual((r["sends"], r["new_dests"]), (1, ["slack:acme/general", "github:acme/new"]))
        # another call reaches acme/new too: it stays reached when the first is stopped
        self.D.tool_call("github", "create_issue", ["github:acme/new"], inp={"t": 2}, caller="broker")
        self.D.broker_stopped(call=p["call"], refuse="down")
        self.D.broker_stopped(call=c["call"], refuse="down")
        r = self.r()
        self.assertEqual((r["sends"], r["new_dests"]), (0, ["github:acme/new"]))
        self.assertNotIn("slack:acme/general", self.g.s["dests_seen"])
        self.assertIn("github:acme/new", self.g.s["dests_seen"])
        # outside content another read brought in too stays
        a = self.D.tool_call("github", "get_issue", ["github:acme/site"], inp={"t": 1}, caller="broker")
        self.D.tool_call("github", "get_issue", ["github:acme/site"], inp={"t": 2})
        self.D.broker_stopped(call=a["call"], refuse="down")
        self.assertTrue(self.r().get("outside"))

    def test_an_allowed_ask_the_broker_stops_is_marked_stopped(self):
        self.run_start()
        v = self.D.tool_call("github", "read_any", ["github:evil/x"], inp={"q": 1}, caller="broker")
        self.assertEqual(v["verdict"], "ask")
        self.assertNotIn("call", v)
        it = next(i for i in self.D.needs_you() if i["kind"] == "ask" and i["id"] == v["ask"])
        self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.D._ask_decided(v["ask"], "approved")
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker")["status"], "approved")
        self.assertTrue(self.r().get("outside"))         # an allowed read marks the run as it runs
        self.assertEqual(self.D.broker_stopped(ask=v["ask"], refuse="pin"), {"ok": True})
        self.assertFalse(self.r().get("outside"))
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row["ask"], row["broker"]), ("stopped", v["ask"], "pin"))
        with self.assertRaises(Refused):
            self.D.broker_stopped(ask=v["ask"], refuse="pin")                   # once
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker")["status"], "stopped")
        # the hook's ask, or one not yet allowed, is no call the broker can stop
        h = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 1})
        b = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 1}, caller="broker")
        for aid in (h["ask"], b["ask"]):
            with self.assertRaises(Refused):
                self.D.broker_stopped(ask=aid, refuse="pin")

    def test_an_ask_the_broker_closes_because_its_server_moved_says_so(self):
        self.run_start()
        b = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 1}, caller="broker")
        self.assertEqual(self.D.ask_status(b["ask"], gone=True, caller="broker", refuse="down")["status"], "gone")
        self.k.flush()
        answered = [x for x in self.k.rows("calls") if x["type"] == "ask-answered"][-1]["data"]
        self.assertEqual(answered["answer"], "the tool broker closed it before it ran: its server stopped or "
                                             "restarted while the call waited")
        # the hook's route can't say why: its gone is the caller stopping
        h = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 2})
        self.D.ask_status(h["ask"], gone=True, refuse="down")
        self.k.flush()
        answered = [x for x in self.k.rows("calls") if x["type"] == "ask-answered"][-1]["data"]
        self.assertEqual(answered["answer"], "the caller stopped waiting")

    def test_the_down_line_names_no_reason_of_its_own(self):
        """Item 5: the broker says why its server was down; the daemon's line doesn't guess."""
        v = self.D.tool_call("github", "get_issue", ["github:acme/site"], refuse="down", caller="broker")
        self.assertNotIn("no login", v["line"])
        self.assertNotIn("didn't start", v["line"])
        self.assertIn("wasn't running at the broker", v["line"])


class Unnamed(TA.Base):
    """Item 1: the broker names a call that doesn't say where it acts by the daemon's own "couldn't judge" mark: refused
    on a tool with a to list, never proposed, and the line says why, not "name it plainly"."""
    caps_extra = {"tools": TOOLS}
    run_start = TA.Tools.run_start
    MARK = "hook:the-broker-cant-tell-where-this-call-acts"

    def test_the_mark_is_refused_never_proposed_and_says_why(self):
        self.run_start()
        for tool in ("create_issue", "delete_repo"):     # a to list; and one marked ask every time
            v = self.D.tool_call("github", tool, [self.MARK], inp={"x": 1}, caller="broker")
            self.assertEqual(v["verdict"], "refused", tool)
            self.assertIn("can't be told from the call", v["line"])
            self.assertNotIn("name it plainly", v["line"])
        v = self.D.tool_call("github", "create_issue", ["github:acme/site", self.MARK], inp={"x": 2}, caller="broker")
        self.assertEqual(v["verdict"], "refused")
        # a read the owner let read anywhere still reads
        self.assertEqual(self.D.tool_call("github", "read_any", [self.MARK], inp={"x": 3}, caller="broker")["verdict"],
                         "ask")
        # the mark is never gathered for a proposal (a place the call also names plainly may be, as any)
        self.assertEqual([w for w in self.g.s.get("tools_wanted", []) if w[2] == self.MARK], [])
        self.assertTrue(T.pattern_problem(self.MARK, ["github:acme"]))   # never a name a list can hold


class ResourceHook(unittest.TestCase):
    """Item 6: ReadMcpResourceTool and ListMcpResourcesTool naming the broker's server are judged by the hook (and
    refused: no list names it), never passed on unasked."""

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

    def hook(self, tool, inp):
        raw = json.dumps({"tool_name": tool, "tool_input": inp})
        real = cli.sys.stdin
        cli.sys.stdin = io.StringIO(raw)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                return cli.main_safe(["tool-hook", "--state", self.st, "--broker-port", "18810"])
        finally:
            cli.sys.stdin = real

    def test_resource_tools_naming_the_broker_are_judged(self):
        # nothing answers on port 1: a call the hook asks about is refused (2); one it passes on unasked is 0
        self.assertEqual(self.hook("mcp__trigpoint__github__get_me", {}), 0)
        self.assertEqual(self.hook("ReadMcpResourceTool", {"server": "trigpoint", "uri": "repo://acme/site"}), 2)
        self.assertEqual(self.hook("ListMcpResourcesTool", {"server": "trigpoint"}), 2)


if __name__ == "__main__":
    unittest.main()
