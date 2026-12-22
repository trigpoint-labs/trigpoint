# SPDX-License-Identifier: Apache-2.0
"""Round 15 reader findings, each with the test that shows it fixed (and pass lines 23, 25, 28 tested whole)."""
import json
import unittest

from test_approvals import TOOLS, Base, Tools, quiet_now

from trigpoint_daemon.cli import hook_call
from trigpoint_daemon.core import Refused


class Reader15(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_line_23_the_standbys_act_is_pushed_and_first_on_today(self):
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        v = self.D.standby_view()
        self.D.standby_approve(v["decision_hash"], self.sign(self.standby, v["decision_hash"]))
        self.k.flush()
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        self.clock.t = self.clock.t - self.clock.t % 86400 + 86400 + 3600
        self.assertTrue(self.D.digest_tick())
        self.assertEqual(self.pushed()[-1:], ["digest"])
        t = self.D.today()
        self.assertEqual(t["digest_view"]["standby"][0]["what"], "lifted once")

    def test_line_28_a_tools_change_signed_by_the_standby_is_refused_and_recorded(self):
        caps = dict(self.g.caps(), tools=dict(TOOLS, limits={"calls_per_min": 999}))
        d, h, _ = self.k.propose("caps", {"caps": caps})
        with self.assertRaises(Refused) as e:
            self.k.record(h, self.sign(self.standby, h), "cli")
        self.assertEqual(e.exception.why, "out-of-scope")
        self.assertIn("out-of-scope", self.refused())

    def test_line_25_a_hundred_calls_at_any_pace_ask_for_nothing(self):
        # at the default limits, all in the same second: the minute's burst default is above a hundred (r18 L1)
        self.set_caps(tools=dict(TOOLS, limits={}))
        self.run_start()
        for i in range(100):
            self.assertEqual(self.D.tool_call("github", "create_issue", "github:acme/x%d" % (i % 3))["verdict"],
                             "ran", i)

    def test_l6_a_repeat_while_its_proposal_waits_says_it_is_in_it(self):
        self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        self.clock.t = self.clock.t - self.clock.t % 86400 + 86400 + 3600
        self.D.digest_tick()
        self.assertIn("in the proposal of refused calls waiting", self.D.tool_call("github", "merge_pr", "github:acme/a")["line"])

    def test_l7_with_no_phone_the_digest_window_still_moves(self):
        self.D.S["devices"] = []
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        self.clock.t = self.clock.t - self.clock.t % 86400 + 86400 + 3600
        self.D.digest_tick()
        self.assertIsNotNone(self.D.S.get("digest_at"))

    def test_l8_an_empty_standby_block_is_rules_signed(self):
        self.set_caps(standby={})
        self.D.pause("the owner", "cli", "x")
        self.assertNotIn("no hand-over rules", self.D.standby_view().get("why_not") or "")

    def test_l9_one_destination_named_many_times_is_one(self):
        self.run_start()
        self.assertEqual(self.D.tool_call("github", "create_issue", ["github:acme/x"] * 21)["verdict"], "ran")

    def test_l12_a_time_under_to_isnt_a_place(self):
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__calendar__create_event", "tool_input": {
            "from": "2026-12-03T09:00", "to": "2026-12-03T10:00", "title": "x"}}))
        self.assertIsNone(d)


if __name__ == "__main__":
    unittest.main()
