# SPDX-License-Identifier: Apache-2.0
"""Round 22 blind generalist's findings, each with the test that shows it fixed."""
import json
import os
import unittest

import kit  # noqa: F401 (puts the package on the path)
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import tools as T
from trigpoint_daemon.core import Daemon


class List22(unittest.TestCase):
    def test_M3_a_tool_reached_with_and_without_a_place_runs_both_ways_once_put_in(self):
        t = T.add_wanted(None, [("github", "search_issues", None, "read"),
                                ("github", "search_issues", "github:acme/site", "read")])
        e = t["servers"]["github"]["search_issues"]
        self.assertEqual((e["to"], e.get("none")), (["github:acme/site"], 1))
        self.assertEqual(T.judge(t, "github", "search_issues", [])[0], "ran")
        self.assertEqual(T.judge(t, "github", "search_issues", ["github:acme/site"])[0], "ran")
        self.assertEqual(T.judge(t, "github", "search_issues", ["github:evil/x"])[0], "refused")
        self.assertIsNone(T.tools_problem(t))

    def test_M3_a_tool_that_ran_with_no_place_keeps_running_when_one_is_added(self):
        t = {"servers": {"github": {"get_me": {"class": "read"}}}}
        self.assertEqual(T.judge(t, "github", "get_me", [])[0], "ran")
        t2 = T.add_wanted(t, [("github", "get_me", "github:acme/site", "read")])
        self.assertEqual(T.judge(t2, "github", "get_me", [])[0], "ran")
        self.assertEqual(t2["servers"]["github"]["get_me"].get("none"), 1)

    def test_M3_a_tool_with_places_only_stays_so(self):
        t = {"servers": {"slack": {"post": {"class": "send", "to": ["slack:general"]}}}}
        t2 = T.add_wanted(t, [("slack", "post", "slack:random", "send")])
        self.assertNotIn("none", t2["servers"]["slack"]["post"])
        self.assertEqual(T.judge(t2, "slack", "post", [])[0], "refused")


class Asks22(Base):
    caps_extra = {"tools": dict(TOOLS, servers=dict(TOOLS["servers"], slack={"post": {"class": "send",
                                                                                      "to": ["slack:general"],
                                                                                      "ask": 1}}))}
    run_start = Tools.run_start

    def test_L1_L2_an_asks_input_is_gone_once_it_closes_and_the_close_is_kept(self):
        self.run_start()
        v = self.D.tool_call("slack", "post", "slack:general", inp={"text": "SECRET-BODY-MARK"})
        self.assertEqual(v["verdict"], "ask")
        a = self.D.S["asks"][v["ask"]]
        a["polled"] = a["at"] - 10000                    # the caller stopped waiting
        self.D.needs_you()
        with open(os.path.join(self.D.state_dir, "state.json")) as f:
            on_disk = f.read()
        self.assertNotIn("SECRET-BODY-MARK", on_disk)
        self.assertIn('"gone"', on_disk)

    def test_L5_status_has_the_waiting_ids(self):
        self.D.agent_propose("p-weather", "paper:MAP.md", "Add: weather.\n")
        self.assertIn("p-weather", self.D.today()["waiting_ids"])

    def test_L8_a_cut_save_is_cleaned_at_start(self):
        stray = os.path.join(self.D.state_dir, "state.json.123.abcd.tmp")
        open(stray, "w").write("{}")
        self.D._stop = True
        D2 = Daemon(self.rig.place, self.rig.log_key, self.D.state_dir, clock=self.clock, watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        self.assertFalse(os.path.exists(stray))


if __name__ == "__main__":
    unittest.main()
