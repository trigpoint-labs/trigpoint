# SPDX-License-Identifier: Apache-2.0
"""Round 13 findings, each with the test that shows it fixed."""
import time
import unittest

from test_approvals import TOOLS, Base, Tools, quiet_now

from trigpoint_daemon import standby as SB


class Reader13(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_h1_what_a_digest_showed_is_still_there_when_the_owner_taps_it(self):
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        v = self.D.standby_view()
        self.D.standby_approve(v["decision_hash"], self.sign(self.standby, v["decision_hash"]))
        self.k.flush()
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        self.clock.t = self.clock.t - self.clock.t % 86400 + 86400 + 3600
        self.assertTrue(self.D.digest_tick())
        self.assertEqual(self.pushed()[-1:], ["digest"])
        self.assertEqual([x["what"] for x in self.D.digest_view()["standby"]], ["lifted once"])
        # the next day's digest has nothing new, so it doesn't go, and the item is still shown
        self.clock.t += 86400
        self.assertTrue(self.D.digest_tick())
        self.assertEqual(self.pushed().count("digest"), 1)
        self.assertEqual([x["what"] for x in self.D.digest_view()["standby"]], ["lifted once"])

    def test_l2_l3_reads_that_ran_or_name_no_place_count_as_outside(self):
        self.set_caps(tools=dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"], search={
            "class": "read"})}, limits={"calls_per_min": 500, "sends_per_run_outside": 1}))
        self.run_start()
        self.D.tool_call("github", "search", None)
        self.D.tool_call("github", "post", "slack:acme/general")
        self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "paused")

    def test_l1_a_refusal_past_what_the_proposal_holds_says_so(self):
        from trigpoint_daemon import limits as L
        line = None
        for run in range(7):                             # one proposal waits; the rest gather for the next
            self.run_start()
            for i in range(10):
                line = self.D.tool_call("github", "merge_pr", "github:acme/r%d-%d" % (run, i))["line"]
            self.g.end_job_run("trip")
        self.assertIn("isn't in it", line)

    def test_l4_the_record_says_the_standby_acted_and_why(self):
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        v = self.D.standby_view()
        self.D.standby_approve(v["decision_hash"], self.sign(self.standby, v["decision_hash"]))
        self.k.flush()
        labels = [x["detail"] for x in self.D.record()]
        self.assertTrue([x for x in labels if x.startswith("Pause lifted once by the standby approver (quiet")])
        self.assertTrue([x for x in labels if x.startswith("Tool call github/get_issue")])

    def test_l5_quiet_hours_name_their_zone(self):
        # round 14 red team M1: the zone is signed with the hours, never taken from the unsigned digest setting
        self.assertIsNotNone(SB.standby_problem({"quiet_from": 0, "quiet_to": 1}))

    def test_l6_an_ask_allowed_as_the_caller_gives_up_is_recorded_as_not_run(self):
        self.run_start()
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.D._ask_decided(it["id"], "approved")
        self.assertEqual(self.D.ask_status(a["ask"], gone=True)["status"], "gone")
        self.k.flush()
        self.assertTrue([r for r in self.calls() if "didn't run" in str(r.get("answer", ""))])



class Stranger13(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_a_repeat_refusal_promises_a_proposal_only_when_one_comes(self):
        self.run_start()
        self.D.tool_call("bank", "pay", "bank:x", cls="pay")
        self.assertIn("isn't proposed", self.D.tool_call("bank", "pay", "bank:x", cls="pay")["line"])
        self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.assertIn("it is in the proposal", self.D.tool_call("github", "merge_pr", "github:acme/a")["line"])
        self.D.tool_call("github", "create_issue", None)              # proposed now (round 23 fix reviewer M1)
        self.assertIn("it is in the proposal", self.D.tool_call("github", "create_issue", None)["line"])

    def test_l7_a_pause_for_a_default_says_so(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500}))
        self.run_start()
        line = None
        for i in range(25):
            v = self.D.tool_call("github", "post", "slack:acme/general")
            if v["verdict"] == "paused":
                line = v["line"]
                break
        self.assertIn("you haven't signed it", line)


if __name__ == "__main__":
    unittest.main()
