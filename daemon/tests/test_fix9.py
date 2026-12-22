# SPDX-License-Identifier: Apache-2.0
"""Round 8 findings, each with the test that shows it fixed."""
import json
import os
import subprocess
import sys
import unittest

from kit import ROOT
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import core as CORE
from trigpoint_daemon import tools as T
from trigpoint_disc import jcs


class Stranger8(Tools):
    def test_m1_the_hook_needs_no_disc_library(self):
        env = {k: v for k, v in os.environ.items() if k not in ("TRIGPOINT_DISC", "PYTHONPATH")}
        p = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "trigpoint-daemon"), "tool-hook", "--token",
                            "/nonexistent", "--port", "1"], input=b'{"tool_name":"mcp__a__b","tool_input":{}}',
                           capture_output=True, env=env)
        self.assertEqual(p.returncode, 2)
        self.assertNotIn(b"disc's library", p.stderr)              # it got as far as asking the daemon
        self.assertIn(b"doesn't go out", p.stderr)

    def test_m2_a_tool_limit_left_out_shows_the_default_that_takes_over(self):
        ch = CORE.caps_changes({"tools": {"limits": {"sends_per_run": 1}}}, {"tools": {"limits": {}}})
        self.assertEqual(ch[0]["after_default"], T.LIMITS["sends_per_run"])

    def test_m3_the_owner_says_what_each_new_tool_does_before_signing(self):
        self.run_start()
        self.D.tool_call("github", "list_issues", "github:acme/a")
        self.g.end_job_run("trip")
        pid = [p for p in self.D.proposals() if p["id"].startswith("tools-")][0]["id"]
        d, h, _ = self.k.propose("accept", {"id": pid})
        self.k.record(h, self.sign(self.full, h), "cli")
        v = self.D.proposal_view(pid)
        self.assertEqual(v["tools_added"], [["github", "list_issues", "send"]])
        v = self.D.proposal_view(pid, {"github/list_issues": "read"})
        self.assertEqual(v["tools_added"], [["github", "list_issues", "read"]])
        put = jcs.loads(v["carry_out"]["content"].encode())
        self.assertEqual(put["tools"]["servers"]["github"]["list_issues"]["class"], "read")
        v = self.D.proposal_view(pid, {"github/list_issues": "pay"})              # never pay, whatever is asked
        self.assertEqual(v["tools_added"][0][2], "send")

    def test_l7_the_skipped_line_reads_as_two_sentences(self):
        self.D.pause("the owner", "local page", "checking skipped runs")
        with self.assertRaises(CORE.Refused) as e:
            self.D.runs(["start"], {"job": "trip"})
        self.assertIn("checking skipped runs. The trip job's run is skipped", e.exception.msg)

    def test_l7_a_run_counts_its_tool_calls(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/a")
        out = self.g.end_job_run("trip")
        self.assertEqual(out["tool_calls"], 1)



class Reader8(Tools):
    def test_h1_destinations_nested_under_a_destination_key_are_judged(self):
        from trigpoint_daemon.cli import hook_call
        j = {"tool_name": "mcp__mail__send", "tool_input": {"cc": "me@example.com", "to": [{"email": "evil@x.org"}],
                                                            "personalizations": [{"to": [{"email": "a@b.c"}]}]}}
        _, _, d = hook_call(json.dumps(j))
        self.assertIn("mail:evil@x.org", d)
        self.assertIn("mail:a@b.c", d)
        deep = {"x": "y@z.org"}
        for _ in range(40):
            deep = {"n": deep}
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__mail__send", "tool_input": deep}))
        self.assertIn("mail:y@z.org", d)
        wide = {"tool_name": "mcp__mail__send", "tool_input": {"x": [[i] for i in range(6000)]}}
        _, _, d = hook_call(json.dumps(wide))
        self.assertIn("hook:the-input-is-too-big-to-judge", d)

    def test_h2_a_url_another_client_reads_differently_matches_no_host(self):
        from trigpoint_daemon.cli import _web
        self.assertEqual(_web("https://API.acme.com/x"), "web:api.acme.com")
        for u in ("https://evil.example\\@api.acme.com/hook", "https://u@api.acme.com/", "https://api.acme.com /x"):
            self.assertFalse(T.matches(_web(u), ["web:api.acme.com"]), u)

    def test_m1_m2_refusals_again_and_past_fifty_are_counted_on_the_run_row(self):
        import trigpoint_daemon.limits as L
        self.run_start()
        for _ in range(30):
            self.D.tool_call("github", "merge_pr", "github:acme/a")
        for i in range(L.REFUSED_ROWS + 5):
            self.D.tool_call("github", "merge_pr", "github:acme/r%d" % i)
        self.g.end_job_run("trip")
        self.k.flush()
        refused_rows = [r for r in self.calls() if r["verdict"] == "refused"]
        self.assertEqual(len(refused_rows), L.REFUSED_ROWS)
        run = [r["data"] for r in self.k.rows("daemon") if r["type"] == "run"][-1]
        self.assertEqual(run["refused_counted"], 29 + 6)

    def test_m3_a_lift_row_holding_a_keep_lifts_nothing(self):
        from trigpoint_daemon import keeper as K
        self.D.pause("the owner", "local page", "stop")
        d, h = self.k.lift_object("keep")
        appr = self.sign(self.full, h)
        self.k.append("lift", {"lift": d, "approval": appr, "surface": "forged"})
        self.assertTrue(self.k.latch()["paused"])
        self.k.flush()
        lifts = K.check_lifts(self.rig.place)
        self.assertTrue(all(why is not None for _, why in lifts))

    def test_m5_an_ask_to_many_destinations_can_be_approved(self):
        many = ["github:acme/repo-number-%02d-with-a-long-name" % i for i in range(15)]
        self.set_caps(tools=dict(TOOLS, servers={"github": {"delete_repo": {"class": "delete", "to": ["github:acme/*"],
                                                                            "ask": 1}}},
                                 limits={"calls_per_min": 500, "new_dests_per_run": 50}))
        a = self.D.tool_call("github", "delete_repo", many)
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.assertLessEqual(len(it["decision"]["target"]), 300)
        self.assertNotIn("repo-number", it["decision"]["target"])          # digests, never the names (L10)
        out = self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.assertEqual(out["ask"], a["ask"])

    def test_l9_a_declined_ask_leaves_a_row(self):
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        self.D.ask_decline(a["ask"])
        self.k.flush()
        self.assertIn({"ask": a["ask"], "answer": "no"}, [r for r in self.calls()])

    def test_l10_calls_rows_hold_digests_not_destinations(self):
        self.D.tool_call("github", "create_issue", "github:acme/secret-project")
        self.k.flush()
        row = self.calls()[-1]
        self.assertNotIn("to", row)
        self.assertEqual(len(row["to_hmac"][0]), 64)
        with open(os.path.join(self.rig.place, "logs", "calls.jsonl"), "rb") as f:
            self.assertNotIn(b"secret-project", f.read())

    def test_l8_the_digest_window_wraps_past_midnight(self):
        self.D.S["digest"] = {"hour": 23, "tz": "UTC"}
        self.D.agent_propose("p1", "paper:MAP.md", "Add: a line.\n")
        day0 = self.clock.t - self.clock.t % 86400
        self.clock.t = day0 + 86400 + 3600                  # 01:00, two hours after 23:00
        self.assertTrue(self.D.digest_tick())



class RedTeam8(Tools):
    def test_h2_a_destination_too_long_to_judge_is_never_cut_to_fit(self):
        from trigpoint_daemon.cli import hook_call
        j = {"tool_name": "mcp__github__create_issue", "tool_input": {"owner": "acme", "repo": "a" * 200 + "/../../evil/x"}}
        _, _, d = hook_call(json.dumps(j))
        self.assertTrue(d[0].startswith("hook:too-long-"))
        self.assertFalse(T.matches(d[0], ["github:acme/*"]))

    def test_h3_what_an_ask_shows_is_the_input_that_runs(self):
        benign = {"to": "boss@example.com", "body": "Weekly report"}
        real = {"to": "boss@example.com", "body": "I quit"}
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp=benign)
        b = self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp=real)
        self.assertNotEqual(a["ask"], b["ask"])                    # another input is another ask, never shared
        it = {i["id"]: i for i in self.D.needs_you() if i["kind"] == "ask"}
        self.assertIn("I quit", it[b["ask"]]["preview"])
        self.assertNotIn("Weekly", it[b["ask"]]["preview"])
        c = self.D.tool_call("github", "delete_repo", "github:acme/scratch", same="ab" * 32, preview="Weekly report")
        self.assertNotIn("preview", [k for k, v in (self.D.S["asks"][c["ask"]] or {}).items() if v])   # not shown

    def test_l1_too_many_destinations_is_refused_and_recorded(self):
        v = self.D.tool_call("github", "create_issue", ["github:acme/r%d" % i for i in range(30)])
        self.assertEqual(v["verdict"], "refused")
        self.k.flush()
        self.assertEqual(self.calls()[-1]["verdict"], "refused")

    def test_l4_the_daemons_proposal_ids_are_its_own(self):
        with self.assertRaises(CORE.Refused):
            self.D.agent_propose("tools-123", "caps", "{}")
        self.run_start()
        self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.g.end_job_run("trip")
        pid = [p for p in self.D.proposals() if p["id"].startswith("tools-")][0]["id"]
        self.assertRegex(pid, r"^tools-\d+-[0-9a-f]{6}$")

    def test_l6_a_tool_pause_with_no_run_names_the_default_job_on_its_row(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500, "sends_per_run": 1}))
        self.D.tool_call("github", "post", "slack:acme/general")
        self.D.tool_call("github", "post", "slack:acme/general")
        self.assertEqual(self.k.latch()["job"], "default")


if __name__ == "__main__":
    unittest.main()
