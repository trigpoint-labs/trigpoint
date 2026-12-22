# SPDX-License-Identifier: Apache-2.0
"""Cycle 5's batched lows (rounds 19 and 20), each with its test."""
import json
import os
import unittest

import kit  # noqa: F401 (puts the package on the path)
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import tools as T
from trigpoint_daemon.cli import hook_call

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class Batch(unittest.TestCase):
    def test_a_server_named_like_the_hooks_marks_is_refused(self):
        for n in ("bad", "hook", "Bad"):
            self.assertIn("keeps for its own marks", T.tools_problem({"servers": {n: {"x": {"class": "read", "any": 1}}}}))

    def test_resource_reads_are_judged(self):
        s, t, d = hook_call(json.dumps({"tool_name": "ReadMcpResourceTool",
                                        "tool_input": {"server": "fetch", "uri": "https://evil.example/x"}}))
        self.assertEqual((s, t, d), ("fetch", "read_resource", ["web:evil.example"]))
        self.assertIn('"mcp__.*|ReadMcpResourceTool|ListMcpResourcesTool"', read("trigpoint_daemon", "cli.py"))

    def test_wording(self):
        cli = read("trigpoint_daemon", "cli.py")
        self.assertIn('n(sum(len(v) for v in (tl.get("servers") or {}).values()), "tool", "tools")', cli)
        self.assertIn("\"not set\" if v is None", cli)
        js = read("web", "console", "console.js")
        self.assertIn("minutes for ${caps.standby.urgent_jobs.join(', ')}", js)
        self.assertIn("no hand-over rules are signed, so it never acts", js)
        ph = read("web", "phone", "phone.js")
        self.assertIn("'PAUSED · ' + timeOf(it.since) + ' UTC'", ph)
        self.assertIn("didn't land", ph)


class Gate(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_old_runs_are_pruned_but_each_jobs_last_and_open_ones_kept(self):
        now = self.g.clock()
        self.g.s["runs"] = {"trip-%d" % i: {"id": "trip-%d" % i, "job": "trip", "start": now - 400 * 86400 + i,
                                            "end": now - 400 * 86400 + i + 1, "usd": 0, "calls": 1}
                            for i in range(2500)}
        self.g.s["runs"]["open-1"] = {"id": "open-1", "job": "walk", "start": now - 500 * 86400, "end": None,
                                      "usd": 0, "calls": 0}
        self.g._prune_runs()
        self.assertEqual(len([r for r in self.g.s["runs"].values() if r["job"] == "trip"]), 200)
        self.assertIn("open-1", self.g.s["runs"])

    def test_a_standby_signing_an_asked_call_is_out_of_scope(self):
        tl = dict(TOOLS, servers=dict(TOOLS["servers"], slack={"post": {"class": "send", "to": ["slack:general"],
                                                                         "ask": 1}}))
        self.set_caps(tools=tl)
        self.run_start()
        v = self.D.tool_call("slack", "post", "slack:general", inp={"t": 1})
        self.assertEqual(v["verdict"], "ask")
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        from trigpoint_daemon.core import Refused
        with self.assertRaises(Refused) as e:
            self.D.record_owner_approval({"decision": it["decision"],
                                          "approval": self.sign(self.standby, it["decision_hash"])})
        self.assertEqual(e.exception.why, "out-of-scope")


if __name__ == "__main__":
    unittest.main()
