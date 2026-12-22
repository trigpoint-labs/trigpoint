# SPDX-License-Identifier: Apache-2.0
"""Round 14 findings, each with the test that shows it fixed."""
import unittest

from test_approvals import TOOLS, Base, Tools, quiet_now

from trigpoint_daemon import tools as T
from trigpoint_daemon import standby as SB
from trigpoint_daemon.core import Refused


class Stranger14(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_a_pause_for_a_default_stays_with_a_person_when_the_limit_is_signed_after(self):
        self.set_caps(tools={"servers": {"github": {"get_issue": {"class": "read", "any": 1}}}})
        self.run_start()
        for i in range(T.LIMITS["calls_per_min"] + 1):     # one past the default
            v = self.D.tool_call("github", "get_issue", "github:x/%d" % i)
        self.assertEqual(v["verdict"], "paused")
        self.assertIn("haven't signed it", v["line"])
        self.assertEqual(self.k.latch().get("signed"), 0)
        self.set_caps(tools={"servers": {"github": {"get_issue": {"class": "read", "any": 1}}},
                             "limits": {"calls_per_min": 60}}, standby=dict(quiet_now(), wait_min=0))
        sv = self.D.standby_view()
        self.assertEqual(sv.get("item"), "keep")
        d, h = self.k.lift_object()
        with self.assertRaises(Refused):
            self.k.lift(h, self.sign(self.standby, h), "standby")
        self.assertTrue(self.k.latch()["paused"])

    def test_l5_the_standbys_keep_says_why_it_didnt_lift(self):
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        v = self.D.standby_view()
        self.D.standby_approve(v["decision_hash"], self.sign(self.standby, v["decision_hash"]))
        for i in range(3):
            self.D.tool_call("github", "get_issue", "github:x/%d" % (30 + i))
        v = self.D.standby_view()
        self.assertEqual(v["item"], "keep")
        self.D.standby_approve(v["decision_hash"], self.sign(self.standby, v["decision_hash"]))
        self.assertTrue([x for x in self.D.digest_view()["standby"] if "once already" in x["why"]])

    def test_l4_a_hand_pause_on_top_keeps_its_reason(self):
        self.burst_pause()
        self.D.pause("the owner", "cli", "checking")
        self.k.flush()
        self.assertTrue([x for x in self.D.record() if "checking" in x["detail"]])



class RedTeam14(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_quiet_hours_name_their_zone_and_nothing_unsigned_moves_them(self):
        self.assertIn("time zone", SB.standby_problem({"quiet_from": 0, "quiet_to": 60}))
        self.assertIsNone(SB.standby_problem({"quiet_from": 0, "quiet_to": 60, "tz": "UTC"}))
        self.assertFalse(hasattr(SB, "OWNER_TZ"))

    def test_l1_one_held_row_a_pause(self):
        self.burst_pause()
        for _ in range(5):
            self.D.pause("the owner", "phone", "again")
        self.k.flush()
        self.assertEqual(len([r for r in self.k.rows("daemon") if r["type"] == "held"]), 1)

    def test_l2_an_ask_closes_when_the_list_no_longer_asks_for_it(self):
        self.run_start()
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        self.set_caps(tools=dict(TOOLS, servers={"github": {k: v for k, v in TOOLS["servers"]["github"].items()
                                                            if k != "delete_repo"}}))
        self.assertFalse([i for i in self.D.needs_you() if i["kind"] == "ask"])
        self.assertEqual(self.D.ask_status(a["ask"])["status"], "overtaken")

    def test_l3_a_loops_repeat_count_is_kept(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 100000, "repeats_per_run": 3}))
        self.run_start()
        verdicts = []
        for i in range(4):
            verdicts.append(self.D.tool_call("github", "create_issue", "github:acme/x", inp={"same": 1})["verdict"])
        self.assertEqual(verdicts[-1], "paused")



class Reader14(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_a_body_that_opens_with_a_link_is_prose(self):
        import json
        from trigpoint_daemon.cli import hook_call
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__github__create_issue", "tool_input": {
            "owner": "acme", "repo": "site", "body": "https://github.com/acme/site/issues/3 is related"}}))
        self.assertEqual(d, ["github:acme/site"])
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__x__y", "tool_input": {"callback_url": "https://e.com/a b"}}))
        self.assertEqual(d, ["web:e.com"])               # round 16: the host is read, the space is in the path

    def test_l1_odd_names_past_fifty_are_counted_on_the_run(self):
        self.run_start()
        for _ in range(55):
            self.D.tool_call("github", "_ping")
        out = self.g.end_job_run("trip")
        self.assertEqual(out.get("refused_counted"), 5)

    def test_l2_a_refusal_while_a_proposal_waits_says_it_waits_for_the_next(self):
        self.run_start()
        self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.g.end_job_run("trip")
        self.run_start()
        self.assertIn("goes into the next", self.D.tool_call("github", "merge_pr", "github:acme/b")["line"])

    def test_l3_a_proposal_already_told_doesnt_push_again(self):
        self.D.agent_propose("p1", "paper:MAP.md", "Add: a line.\n")
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        day0 = self.clock.t - self.clock.t % 86400 + 86400
        self.clock.t = day0 + 3600
        self.D.digest_tick()
        self.clock.t += 86400
        self.D.digest_tick()
        self.assertEqual(self.pushed().count("digest"), 1)


if __name__ == "__main__":
    unittest.main()
