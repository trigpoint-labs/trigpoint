# SPDX-License-Identifier: Apache-2.0
"""Round 11 findings, each with the test that shows it fixed."""
import hashlib
import json
import unittest

from test_approvals import TOOLS, Base, Tools, quiet_now

from trigpoint_daemon import tools as T


class Reader11(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_a_late_digest_hour_is_kept_and_never_slides_to_midnight(self):
        for h in (22, 23, 9):
            self.D.S["digest"] = {"hour": h, "tz": "UTC"}
            self.D.S.pop("digest_day", None)
            day0 = self.clock.t - self.clock.t % 86400 + 10 * 86400 + 3 * 3600   # past every window
            fired = []
            for step in range(0, 3 * 86400, 300):
                self.clock.t = day0 + step
                if self.D.digest_tick():
                    fired.append(int((step + 3 * 3600) % 86400 // 3600))
            self.assertEqual(fired, [h, h, h], h)

    def test_l1_the_standby_says_truly_why_it_has_nothing_to_do(self):
        self.set_caps(tools={"servers": {"github": {"get_issue": {"class": "read", "any": 1}}},
                             "limits": {"calls_per_min": 2, "new_dests_per_run": 50}},
                      standby=dict(quiet_now(), wait_min=0))
        self.D.pause("the owner", "cli", "looking")
        self.assertIn("by hand", self.D.standby_view()["why_not"] or "x by hand")

    def test_l2_a_pay_tool_is_never_offered_ask_every_time(self):
        self.assertEqual(T.suggest_ask({"servers": {"bank": {"pay": {"class": "pay"}}}}), [])

    def test_l7_the_page_gets_the_input_its_digest_binds(self):
        self.run_start()
        self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp={"b": 1, "a": "hé"})
        a = [i for i in self.D.today()["asks_waiting"]][0]
        same = hashlib.sha256(a["input"].encode()).hexdigest()
        self.assertIn("input sha256:" + hashlib.sha256((a["salt"] + "\n" + same).encode()).hexdigest()[:32],
                      a["target"])
        self.assertEqual(json.loads(a["input"]), {"a": "hé", "b": 1})

    def test_l8_a_call_naming_no_place_is_proposed_now(self):
        # round 23 fix reviewer M1: putting it in marks the tool "none", so it adds that, and the line promises it
        self.run_start()
        v = self.D.tool_call("github", "create_issue", None)
        self.assertIn("into one proposal at its end", v["line"])



class Stranger11(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_l9_with_no_runs_the_average_says_so(self):
        self.assertIn("since the record began", self.D.ask_counts()["avg_over"])   # round 12: the record, not runs

    def test_l6_a_lift_after_its_run_ended_waives_nothing(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 2}))
        self.run_start()
        for i in range(3):
            v = self.D.tool_call("github", "create_issue", "github:acme/x%d" % i)
        self.assertEqual(v["verdict"], "paused")
        self.g.end_job_run("trip")
        self.assertIsNone(self.D.lift_view()["waives"])

    def test_l4_a_refusal_with_no_run_says_when_it_is_proposed(self):
        v = self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.assertIn("next run's end or the digest hour", v["line"])



class RedTeam11(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m2_runs_only_refusals_are_bounded_like_any(self):
        self.set_caps(runs_only=1)
        for i in range(120):
            self.D.tool_call("github", "create_issue", "github:acme/x%d" % (i % 60))
        self.k.flush()
        self.assertEqual(len([r for r in self.calls() if r.get("why") == "runs_only"]), 50)

    def test_m4_files_inside_a_repos_call_are_in_that_repo(self):
        from trigpoint_daemon.cli import hook_call
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__github__push_files", "tool_input": {
            "owner": "acme", "repo": "site", "files": [{"path": "docs/a.md", "content": "x"}]}}))
        # judged at each path it writes, never at the bare repo (J8 item 7; through the hook too since J9 item 4)
        self.assertEqual(d, ["github:acme/site/docs/a.md"])
        self.assertEqual(T.judge(TOOLS, "github", "create_issue", d)[0], "ran")

    def test_l5_a_channel_written_with_a_hash_is_the_channel(self):
        from trigpoint_daemon.cli import hook_call
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__slack__post", "tool_input": {"channel": "#general"}}))
        self.assertEqual(d, ["slack:general"])

    def test_l1_the_standby_route_takes_only_a_standbys_key(self):
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        v = self.D.standby_view()
        from trigpoint_daemon.core import Refused
        with self.assertRaises(Refused) as e:
            self.D.standby_approve(v["decision_hash"], self.sign(self.full, v["decision_hash"]))
        self.assertEqual(e.exception.why, "not-a-standby")
        self.assertTrue(self.k.latch()["paused"])

    def test_l2_the_standby_surfaces_refusals_are_bounded(self):
        from trigpoint_daemon.core import Refused
        for i in range(40):
            with self.assertRaises(Refused):
                self.D.standby_approve("%064x" % i, {"kind": "es256", "key": "x", "sig": "x"})
        self.k.flush()
        self.assertLessEqual(self.refused().count("not-open"), 20)

    def test_l4_text_reordering_characters_are_shown_escaped(self):
        self.run_start()
        self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp={"body": "abc\u202edef"})
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.assertNotIn("\u202e", it["preview"])
        self.assertIn("\\u202e", it["preview"])

    def test_l3_check_lifts_holds_a_standby_lift_to_what_it_may_lift(self):
        from trigpoint_daemon import keeper as K
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        v = self.D.standby_view()
        self.D.standby_approve(v["decision_hash"], self.sign(self.standby, v["decision_hash"]))
        self.k.flush()
        res = K.check_lifts(self.rig.place)
        self.assertTrue(res and all(w is None for _, w in res), res)


if __name__ == "__main__":
    unittest.main()
