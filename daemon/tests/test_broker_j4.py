# SPDX-License-Identifier: Apache-2.0
"""Joint review J4, the daemon's side: a call the broker held past the ran path's short window is confirmed again by
its id, and marked stopped if the agent was paused or the list no longer lets it run meanwhile (item 2); the path
inside a GitHub repo is compared exactly, its owner and repo without letter case (item 7); a refusal that passes is
said so, and another call's input isn't "again" (item 8); a call the broker says pays is refused and never proposed
(item 9); and Amendment 11: the standby's lift of a burst waives it for the rest of the run (or the day), as an
owner's lift does (item 15)."""
import json
import unittest

import test_approvals as TA

from trigpoint_daemon import cli
from trigpoint_daemon import keeper as K
from trigpoint_daemon import tools as T
from trigpoint_daemon.core import Refused
from trigpoint_disc import approval as A

TOOLS = json.loads(json.dumps(TA.TOOLS))
TOOLS["servers"]["github"]["get_file"] = {"class": "read", "to": ["github:acme/site/docs/*"], "outside": 1}
TOOLS["servers"]["github"]["put_file"] = {"class": "write", "to": ["github:acme/site/Docs/*"],
                                          "ask": ["github:acme/site/Docs/secret/*"]}
TOOLS["servers"]["github"]["copilot"] = {"class": "write", "to": ["github:acme/*"]}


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

    # item 2
    def test_a_held_call_still_let_run_is_confirmed_and_kept(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/a1"], inp={"x": 1}, caller="broker")
        self.assertEqual(self.D.broker_confirm(call=v["call"]), {"ok": True})
        self.assertEqual(self.D.broker_confirm(call=v["call"]), {"ok": True})     # kept: it may still be stopped
        self.assertEqual(self.D.broker_stopped(call=v["call"], refuse="down"), {"ok": True})
        with self.assertRaises(Refused) as e:
            self.D.broker_confirm(call=v["call"])
        self.assertEqual(e.exception.code, 404)

    def test_a_held_call_paused_meanwhile_is_stopped_with_a_row(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/a1"], inp={"x": 1}, caller="broker")
        self.assertEqual(self.r()["new_dests"], ["github:acme/a1"])
        self.D.pause("cli", "owner", "stop everything")
        out = self.D.broker_confirm(call=v["call"])
        self.assertFalse(out["ok"])
        self.assertIn("paused", out["line"])
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row["broker"], row["call"]), ("stopped", "paused", v["call"]))
        self.assertEqual(self.r().get("new_dests"), [])                          # taken back, as stopped is
        with self.assertRaises(Refused):
            self.D.broker_confirm(call=v["call"])                                # once

    def test_an_allowed_ask_held_while_paused_is_stopped_by_its_ask(self):
        self.run_start()
        a = self.D.tool_call("github", "delete_repo", ["github:acme/scratch"], inp={"x": 1}, caller="broker")
        self.allow(a["ask"])
        self.assertEqual(self.D.broker_confirm(ask=a["ask"]), {"ok": True})
        self.D.pause("cli", "owner", "stop everything")
        out = self.D.broker_confirm(ask=a["ask"])
        self.assertFalse(out["ok"])
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row["broker"], row["ask"]), ("stopped", "paused", a["ask"]))
        self.assertEqual(self.D.S["asks"][a["ask"]]["status"], "stopped")

    def test_a_held_call_the_list_no_longer_lets_run_is_stopped(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/a1"], inp={"x": 1}, caller="broker")
        servers = dict(TOOLS["servers"]["github"])
        servers.pop("create_issue")
        self.set_caps(tools=dict(TOOLS, servers={"github": servers}))
        out = self.D.broker_confirm(call=v["call"])
        self.assertFalse(out["ok"])
        self.assertIn("tool list", out["line"])
        self.k.flush()
        self.assertEqual((self.calls()[-1]["verdict"], self.calls()[-1]["broker"]), ("stopped", "list"))

    def test_confirm_is_the_brokers_route_alone_and_past_fifteen_minutes_is_no_call(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/a1"], inp={"x": 1}, caller="broker")
        h = self.D.tool_call("github", "create_issue", ["github:acme/a2"], inp={"x": 1})   # the hook's: no id
        self.assertNotIn("call", h)
        self.clock.t += 901
        with self.assertRaises(Refused) as e:
            self.D.broker_confirm(call=v["call"])
        self.assertEqual(e.exception.code, 404)
        for bad in ({}, {"call": 5}, {"ask": "nope"}):
            with self.assertRaises(Refused):
                self.D.broker_confirm(**bad)

    # item 7
    def test_the_path_inside_a_repo_is_compared_exactly(self):
        self.assertEqual(T.canon("GitHub:Acme/Site/DOCS/Read.md"), "github:acme/site/DOCS/Read.md")
        self.assertEqual(T.canon("github:Acme/Site"), "github:acme/site")
        self.assertEqual(T.canon("SLACK:C0ABC/X/Y"), "slack:c0abc/x/y")
        self.assertTrue(T.matches("github:acme/site/docs/x", ["github:acme/site/docs/*"]))
        self.assertTrue(T.matches("github:ACME/Site/docs/x", ["github:acme/site/docs/*"]))
        self.assertFalse(T.matches("github:acme/site/DOCS/x", ["github:acme/site/docs/*"]))
        self.assertFalse(T.matches("github:acme/site/Docs/x", ["github:acme/site/docs/*"]))
        self.assertTrue(T.matches("github:acme/site/Docs/x", ["github:acme/site/Docs/*"]))
        self.assertTrue(T.matches("github:acme/site/DOCS/x", ["github:acme/*"]))
        self.assertTrue(T.matches("github:acme/site/DOCS/x", ["github:acme/site"]))   # a repo covers its files
        self.assertFalse(T.matches("github:acme/site/README.md", ["github:acme/site/readme.md"]))
        self.run_start()
        ok = self.D.tool_call("github", "get_file", ["github:Acme/Site/docs/x"], inp={"x": 1}, caller="broker")
        no = self.D.tool_call("github", "get_file", ["github:acme/site/DOCS/x"], inp={"x": 1}, caller="broker")
        self.assertEqual((ok["verdict"], no["verdict"]), ("ran", "refused"))
        # an ask list compares the path the same way, and what is gathered keeps the path's case
        self.assertEqual(self.D.tool_call("github", "put_file", ["github:acme/site/Docs/secret/k"], inp={"x": 1},
                                          caller="broker")["verdict"], "ask")
        self.assertEqual(self.D.tool_call("github", "put_file", ["github:acme/site/Docs/open/k"], inp={"x": 1},
                                          caller="broker")["verdict"], "ran")
        self.assertIn(["github", "get_file", "github:acme/site/DOCS/x", "send"], self.g.s.get("tools_wanted", []))

    def test_the_hook_keeps_the_paths_case_and_drops_the_repos(self):
        # (a write: GitHub's repo-wide reads are judged at the repo since J5 item 7)
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__github__create_or_update_file", "tool_input": {
            "owner": "Acme", "repo": "Site", "path": "/DOCS/Read.md"}}))
        self.assertEqual(d, ["github:acme/site/DOCS/Read.md"])
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__github__push_files", "tool_input": {
            "owner": "Acme", "repo": "Site", "files": [{"path": "Docs/X", "content": "y"}]}}))
        self.assertIn("github:acme/site/Docs/X", d)
        # the hook's own rules still hold: letter case elsewhere, dots, odd characters
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__mail__send", "tool_input": {"to": "Boss@Example.COM"}}))
        self.assertEqual(d, ["mail:boss@example.com"])
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__github__get_file_contents", "tool_input": {
            "owner": "acme", "repo": "site", "path": "docs/../secrets/x"}}))
        self.assertFalse(T.matches(d[0], ["github:acme/*"]))
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__github__get_file_contents", "tool_input": {
            "owner": "acme", "repo": "site", "path": "docs/x\ty"}}))
        self.assertFalse(T.matches(d[0], ["github:acme/*"]))

    # item 8
    def test_a_refusal_that_passes_says_so_and_another_calls_input_isnt_again(self):
        self.run_start()
        a, b = "a" * 64, "b" * 64
        v1 = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse="busy", caller="broker", same=a)
        v2 = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse="busy", caller="broker", same=b)
        v3 = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse="busy", caller="broker", same=b)
        for v in (v1, v2, v3):
            self.assertIn("That passes: make the call again in a moment.", v["line"])
            self.assertNotIn("ends here", v["line"])
        self.assertTrue(v1["line"].startswith("refused: "))
        self.assertTrue(v2["line"].startswith("refused: "))                    # another call: not "again"
        self.assertTrue(v3["line"].startswith("refused again: "))              # the same call again: counted
        self.k.flush()
        self.assertEqual(len([r for r in self.calls() if r.get("broker") == "busy"]), 2)
        c = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse="checking", caller="broker")
        self.assertIn("That passes", c["line"])
        # a reason that doesn't pass is said as before
        d = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse="dest", caller="broker")
        self.assertNotIn("That passes", d["line"])
        # a digest that isn't one is dropped
        self.D.tool_call("github", "create_issue", ["github:acme/x"], refuse="busy", caller="broker", same="zz")
        self.assertTrue(all("#zz" not in k for k in self.r().get("refused_keys", {})))

    # item 9
    def test_a_call_the_broker_says_pays_is_refused_and_never_proposed(self):
        self.run_start()
        v = self.D.tool_call("github", "copilot", ["github:acme/site"], "pay", inp={"x": 1}, caller="broker")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("pays, and paying is never allowed in v0", v["line"])
        w = self.D.tool_call("github", "copilot_unlisted", ["github:acme/site"], "pay", inp={"x": 1},
                             caller="broker")
        self.assertEqual(w["verdict"], "refused")
        self.k.flush()
        self.assertEqual(self.calls()[-1]["why"], "pay")
        self.assertEqual(self.g.s.get("tools_wanted", []), [])
        self.assertEqual(self.D.tool_call("github", "copilot", ["github:acme/site"], "write", inp={"x": 2},
                                          caller="broker")["verdict"], "ran")


class Standby11(TA.Base):
    """Amendment 11 (D22): the standby's lift of a burst waives calls_per_min for the rest of its period."""
    caps_extra = {"standby": TA.quiet_now()}

    def standby_lift(self):
        v = self.D.standby_view()
        self.assertEqual(v.get("item"), "lift", v)
        h = A.decision_hash(v["decision"]).hex()
        return self.D.standby_approve(h, self.sign(self.standby, h))

    def burst(self, n, first=0):
        return [self.D.tool_call("github", "get_issue", "github:x/%d" % (first + i))["verdict"] for i in range(n)]

    def test_a_second_burst_in_the_run_after_a_standby_lift_doesnt_pause_and_the_next_runs_does(self):
        self.set_caps(tools={"servers": {"github": {"get_issue": {"class": "read", "any": 1}}},
                             "limits": {"calls_per_min": 2}})
        rid = self.g.start_job_run("trip")
        self.assertEqual(self.burst(3), ["ran", "ran", "paused"])
        self.assertIn("carries on to the end of its run", self.D.today()["standby_note"])
        self.standby_lift()
        self.assertFalse(self.k.latch()["paused"])
        self.assertIn(("calls_per_min", "run:" + rid), self.k.waived())
        self.assertEqual(self.burst(6, 20), ["ran"] * 6)                       # the run goes on to its end
        self.assertFalse(self.k.latch()["paused"])
        dg = self.D.digest_view()["standby"][0]
        self.assertEqual(dg["what"], "lifted once")
        self.assertIn("carries on to the end of its run", dg["after"])
        self.g.end_job_run("trip")
        self.clock.t += 61                               # a minute on: the last run's calls out of the window
        self.g.start_job_run("trip")
        self.assertEqual(self.burst(3, 40), ["ran", "ran", "paused"])          # the next run's burst pauses
        self.assertEqual(self.D.standby_view().get("item"), "lift")             # and its own period's lift is open

    def test_with_no_run_open_it_waives_the_burst_for_the_utc_day(self):
        self.burst_pause()
        self.standby_lift()
        self.assertIn(("calls_per_min", self.g.day_period()), self.k.waived())
        self.assertEqual(self.burst(6, 20), ["ran"] * 6)
        self.assertFalse(self.k.latch()["paused"])

    def test_a_standby_still_lifts_only_a_burst_and_every_other_pause_stays_the_owners(self):
        self.set_caps(day_calls=1)
        self.g.check("m", 10)
        with self.assertRaises(Exception):
            self.g.check("m", 10)
        self.assertEqual(self.D.standby_view().get("item"), "keep")
        self.assertEqual(self.k.waived(), set())

    def test_a_limits_change_signed_after_the_lift_ends_its_waiver(self):
        self.burst_pause()
        self.standby_lift()
        self.assertTrue(self.k.waived())
        self.set_caps(tools={"servers": {"github": {"get_issue": {"class": "read", "any": 1}}},
                             "limits": {"calls_per_min": 3}})
        self.assertEqual(self.k.waived(), set())


if __name__ == "__main__":
    unittest.main()
