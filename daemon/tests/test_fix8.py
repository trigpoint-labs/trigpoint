# SPDX-License-Identifier: Apache-2.0
"""Round 7 findings, each with the test that shows it fixed."""
import json
import os
import subprocess
import sys
import time
import unittest
from unittest import mock

from kit import ROOT
from test_approvals import TOOLS, Base, Tools, quiet_now

from trigpoint_daemon import keeper as K
from trigpoint_daemon import limits as L
from trigpoint_daemon import standby as SB
from trigpoint_daemon import tools as T
from trigpoint_daemon.cli import hook_call
from trigpoint_daemon.core import Refused
from trigpoint_disc import approval as A
from trigpoint_disc import jcs


def hook(raw, state):
    p = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "tool-hook", "--state", state],
                       input=raw.encode(), capture_output=True,
                       env=dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ["TRIGPOINT_DISC"]))
    return p.returncode, p.stderr.decode()


class Hook(unittest.TestCase):
    def test_h1_the_hook_blocks_whenever_the_daemon_doesnt_judge(self):
        import tempfile
        st = tempfile.mkdtemp()
        with open(os.path.join(st, "tools.token"), "w") as f:
            f.write("t" * 32)
        with open(os.path.join(st, "agent_port"), "w") as f:
            f.write("1")                                          # nothing answers there
        rc, err = hook(json.dumps({"tool_name": "mcp__mail__send", "tool_input": {"to": "x@y.z"}}), st)
        self.assertEqual(rc, 2, err)
        self.assertIn("doesn't go out", err)

    def test_h1_odd_characters_make_a_destination_that_matches_nothing(self):
        for v in ("x@evil.example\t", "boss@example.com\nbcc: x", "bоss@example.com"):     # a tab, a newline, a Cyrillic o
            _, _, d = hook_call(json.dumps({"tool_name": "mcp__mail__send", "tool_input": {"to": v}}))
            self.assertTrue(all(T.DEST.fullmatch(x) for x in d), d)
            self.assertFalse(T.matches(d[0], ["mail:boss@example.com", "mail:x@evil.example"]))

    def test_h2_every_destination_in_the_input_is_gathered(self):
        j = {"tool_name": "mcp__mail__send", "tool_input": {"to": "boss@example.com", "bcc": ["a@evil.example"],
                                                            "body": {"note": "cc me@else.example", "x": "y@z.example"}}}
        _, _, d = hook_call(json.dumps(j))
        self.assertIn("mail:a@evil.example", d)
        self.assertIn("mail:y@z.example", d)
        self.assertEqual(T.judge(TOOLS | {"servers": {"mail": {"send": {"class": "send", "to": ["mail:boss@example.com"]}}}},
                                 "mail", "send", d)[0], "refused")

    def test_h2_paths_and_dots_never_reach_inside_a_pattern(self):
        self.assertFalse(T.matches("github:acme/../evil/stolen", ["github:acme/*"]))
        self.assertFalse(T.matches("github:acme/./x", ["github:acme/*"]))
        self.assertTrue(T.matches("github:acme/x", ["github:acme/*"]))
        self.assertTrue(T.pattern_problem("web:acme.com.*", ["web:acme.com"]))


class Tools8(Tools):
    def test_m1_with_no_run_open_the_run_limits_still_hold(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500, "sends_per_run": 3}))
        for _ in range(3):
            self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "ran")
        v = self.D.tool_call("github", "post", "slack:acme/general")
        self.assertEqual(v["verdict"], "paused")
        self.assertIn("with no run open", v["line"])

    def test_m1_runs_only_refuses_tool_calls_outside_a_run(self):
        self.set_caps(runs_only=1)
        v = self.D.tool_call("github", "create_issue", "github:acme/x")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("runs only", v["line"])

    def test_m6_a_destination_that_cant_be_signed_never_blocks_the_proposals_after_it(self):
        self.run_start()
        self.assertEqual(self.D.tool_call("github", "merge_pr", "github:other/*")["verdict"], "refused")
        self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.g.end_job_run("trip")
        props = [p for p in self.D.proposals() if p["id"].startswith("tools-")]
        self.assertEqual(len(props), 1)
        self.assertEqual([w["to"] for w in self.D.proposal_view(props[0]["id"])["tools_wanted"]], ["github:acme/a"])
        d, h, _ = self.k.propose("accept", {"id": props[0]["id"]})
        self.k.record(h, self.sign(self.full, h), "cli")
        new = jcs.loads(self.D.proposal_view(props[0]["id"])["carry_out"]["content"].encode())
        self.assertEqual(new["tools"]["servers"]["github"]["merge_pr"]["to"], ["github:acme/a"])
        self.assertEqual(new["tools"]["servers"]["github"]["merge_pr"]["class"], "send")   # L3: never the agent's say

    def test_m7_asks_past_a_few_a_run_pause_instead(self):
        self.set_caps(tools=dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"], delete_repo={
            "class": "delete", "to": ["github:acme/*"], "ask": 1})}, limits={"calls_per_min": 500, "asks_per_run": 3,
                                                                            "new_dests_per_run": 50}))
        self.run_start()
        for i in range(3):
            self.assertEqual(self.D.tool_call("github", "delete_repo", "github:acme/r%d" % i)["verdict"], "ask")
        v = self.D.tool_call("github", "delete_repo", "github:acme/r9")
        self.assertEqual(v["verdict"], "paused")
        self.assertIn("asks_per_run", v["line"])

    def test_m8_a_flood_of_refused_calls_is_bounded(self):
        self.run_start()
        for i in range(L.REFUSED_ROWS + 30):
            self.D.tool_call("github", "merge_pr", "github:acme/r%d" % i)
        self.k.flush()
        self.assertEqual(len(self.calls()), L.REFUSED_ROWS)
        self.assertLessEqual(len(self.g.s["tools_wanted"]), L.WANTED_MAX)
        self.assertFalse(self.k.latch()["paused"])

    def test_l4_an_ask_the_agent_was_told_no_to_cant_be_approved_after(self):
        self.run_start()
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        d, h = self.k.call_object(a["ask"], "github/delete_repo to github:acme/scratch")
        self.D.ask_decline(a["ask"])
        with self.assertRaises(Refused):
            self.k.record_call(h, self.sign(self.full, h), "cli")

    def test_l6_putting_in_adds_only_what_was_proposed(self):
        self.run_start()
        self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.g.end_job_run("trip")
        pid = [p for p in self.D.proposals() if p["id"].startswith("tools-")][0]["id"]
        d, h, _ = self.k.propose("accept", {"id": pid})
        self.k.record(h, self.sign(self.full, h), "cli")
        servers = dict(TOOLS["servers"]["github"])
        servers.pop("delete_repo")                               # the owner removes a tool meanwhile
        self.set_caps(tools=dict(TOOLS, servers={"github": servers}))
        put = jcs.loads(self.D.proposal_view(pid)["carry_out"]["content"].encode())
        self.assertNotIn("delete_repo", put["tools"]["servers"]["github"])
        self.assertIn("merge_pr", put["tools"]["servers"]["github"])


class Standby8(Base):
    caps_extra = {"standby": quiet_now()}

    def pause_for(self, **caps):
        self.set_caps(**caps)
        self.g.check("m", 10)
        with self.assertRaises(L.Paused):
            self.g.check("m", 10)

    def standby_lift(self):
        v = self.D.standby_view()
        self.assertEqual(v.get("item"), "lift", v)
        h = A.decision_hash(v["decision"]).hex()
        return self.D.standby_approve(h, self.sign(self.standby, h))

    def test_m2_a_standby_lift_waives_the_burst_for_its_period_and_comes_once_a_period(self):
        # Amendment 11 (3 Dec 2026): the standby's lift of a burst waives it for the rest of its period, as an owner's
        # lift does (before it, it waived nothing and the next burst paused again)
        self.burst_pause()
        self.standby_lift()
        self.assertFalse(self.k.latch()["paused"])
        self.assertEqual(self.k.waived(), {("calls_per_min", self.g.day_period())})
        for i in range(4):
            self.assertEqual(self.D.tool_call("github", "get_issue", "github:x/%d" % (20 + i))["verdict"], "ran")
        self.assertFalse(self.k.latch()["paused"])
        self.assertIsNone(self.D.standby_view().get("item"))          # nothing paused: nothing for it to sign

    def test_m3_a_limit_the_owner_never_signed_waits_for_a_person(self):
        self.assertFalse(SB.liftable({"limit": "calls_per_min", "job": None}, {"day_cents": 1}))
        self.assertTrue(SB.liftable({"limit": "calls_per_min", "job": None}, {"tools": {"limits": {"calls_per_min": 5}}}))
        self.assertFalse(SB.liftable({"limit": "day_cents", "job": None}, {"day_cents": 1}))    # adds up: kept (L11)

    def test_m4_the_owners_signed_keep_holds_against_the_standby(self):
        self.pause_for(day_calls=1)
        d, h = self.k.lift_object("keep")
        self.k.lift(h, self.sign(self.full, h), "local page")
        self.assertNotIn("decision", self.D.standby_view())
        d, h = self.k.lift_object()
        with self.assertRaises(Refused) as e:
            self.k.lift(h, self.sign(self.standby, h), "standby")
        self.assertEqual(e.exception.why, "kept-by-owner")
        self.assertTrue(self.k.latch()["paused"])

    def test_l2_urgent_jobs_is_a_list(self):
        self.assertTrue(SB.standby_problem({"urgent_jobs": 5}))
        self.assertTrue(SB.standby_problem({"urgent_jobs": "tripwire"}))
        self.assertIsNone(SB.due({"urgent_jobs": "tripwire"}, {"since": time.time(), "job": "trip"}, time.time()))


class Stranger7(Base):
    caps_extra = {"standby": {"tz": "UTC", "quiet_from": 0, "quiet_to": 1439}, "tools": TOOLS}

    def test_m4_the_standby_keeps_a_pause_once(self):
        # the quiet hours' clock held at 12:00 UTC: 0 to 1439 leaves 23:59 out (quiet_to's own minute isn't quiet), so
        # on the wall clock this failed in the day's last minute
        with mock.patch.object(SB, "local_minutes", lambda b, now: 720):
            self.D.pause("the owner", "local page", "lunch")
            v = self.D.standby_view()
            h = A.decision_hash(v["decision"]).hex()
            self.D.standby_approve(h, self.sign(self.standby, h))
            self.assertNotIn("decision", self.D.standby_view())
        with mock.patch.object(SB, "local_minutes", lambda b, now: 1439):          # the minute it failed in
            self.assertFalse(SB.in_quiet(self.caps_extra["standby"], 0))

    def test_m5_with_no_phone_no_push_is_counted_and_the_digest_keeps_its_items(self):
        self.D.S["devices"] = []
        self.D.agent_propose("p1", "paper:MAP.md", "Add: a line.\n")
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        self.clock.t = self.clock.t - self.clock.t % 86400 + 3600
        self.D.digest_tick()
        self.assertEqual(self.D.S.get("pushes", []), [])
        # round 15 reader L7: the window moves with no phone, and what the digest showed stays until the next one
        self.assertIn("p1", self.D.digest_view()["waiting"])

    def test_l7_a_standby_is_never_the_second_approver(self):
        self.assertFalse(self.D.today()["second_approver"])    # the Mac passkey and the full key
        allk = K.Keeper.approvers(self.k)
        keep = {k: v for k, v in allk.items() if v.scope is not None}
        one = next(k for k, v in allk.items() if v.scope is None)
        keep[one] = allk[one]
        self.k.approvers = lambda: keep
        self.assertEqual(len(keep), 2)
        self.assertTrue(self.D.today()["second_approver"])     # one that can approve, and a standby

    def test_l5_tool_limits_held_by_default_are_marked_unsigned(self):
        self.assertIn("tools.limits.sends_per_run", self.g.unsigned())
        self.assertNotIn("tools.limits.calls_per_min", self.g.unsigned())

    def test_l8_an_ask_shows_its_input_and_binds_it(self):
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp={"name": "x"})
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.assertIn("· input sha256:", it["decision"]["target"])
        self.assertIn('"name": "x"', it["preview"])
        b = self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp={"name": "y"})
        self.assertNotEqual(a["ask"], b["ask"])                    # another input is another ask

    def test_l1_a_standby_is_added_through_the_owner_key_with_its_scope(self):
        from trigpoint_disc import roles as R
        new = R.LocalKey("es256", 0x777123)
        out = self.D.add_standby(R.Key("es256", new.public).entry())
        with open(out["decision_file"]) as f:
            df = json.load(f)
        added = [e for e in df["statement"]["approvers"] if e["fingerprint"] == out["fingerprint"]]
        self.assertEqual(added[0]["scope"], ["lift_once", "keep_paused"])
        from test_fix5 import cli
        rc, so, se = cli("check-decision", out["decision_file"])
        self.assertEqual(rc, 0, se)
        self.assertIn("may sign only: lift_once, keep_paused", so)


class Reader7(Base):
    def test_h1_the_standby_is_never_a_daemon_command(self):
        from test_fix5 import cli
        rc, so, se = cli("standby", "--key", self.rig.owner_key, "--state", self.D.state_dir)
        self.assertEqual(rc, 2)
        self.assertIn("never reads an approver's key", se)

    def test_l1_refusals_past_twenty_an_hour_leave_a_row_with_their_count(self):
        real = time.time
        try:
            for _ in range(25):
                self.k.refuse("unpaired", "sha256:" + "0" * 64, "phone", "lost")
            time.time = lambda: real() + 3600
            self.k.refuse("unpaired", "sha256:" + "0" * 64, "phone", "lost")
        finally:
            time.time = real
        self.k.flush()
        rows = [r["data"] for r in self.k.rows(K.DAEMON_LOG) if r["type"] == "refused"]
        self.assertIn({"why": "more-from-device", "surface": "phone", "device": "lost", "count": 5,
                       "hour": int(real() // 3600)}, rows)

    def test_l3_a_tool_pause_with_no_run_open_names_the_default_job(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500, "sends_per_run": 1}))
        self.D.tool_call("github", "post", "slack:acme/general")
        v = self.D.tool_call("github", "post", "slack:acme/general")
        self.assertIn("the default job", v["line"])

    def test_l6_an_owners_space_is_one_account_on_one_service(self):
        self.assertTrue(T.tools_problem({"own": ["github"], "servers": {}}))
        self.assertIsNone(T.tools_problem({"own": ["github:acme"], "servers": {}}))

    def test_reading_anywhere_is_a_read_only_mark_and_never_a_run_of_new_places(self):
        self.assertTrue(T.tools_problem({"servers": {"web": {"post": {"class": "send", "any": 1}}}}))
        t = {"servers": {"web": {"fetch": {"class": "read", "any": 1}}}, "limits": {"new_dests_per_run": 2}}
        self.set_caps(tools=t)
        self.g.start_job_run("trip")
        for i in range(10):
            self.assertEqual(self.D.tool_call("web", "fetch", "web:h%d.example" % i)["verdict"], "ran")

    def test_l14_the_digest_comes_at_its_hour_never_late_at_night(self):
        self.D.S["digest"] = {"hour": 9, "tz": "UTC"}
        self.D.agent_propose("p1", "paper:MAP.md", "Add: a line.\n")
        day0 = self.clock.t - self.clock.t % 86400
        self.clock.t = day0 + 23 * 3600
        self.assertFalse(self.D.digest_tick())
        self.clock.t = day0 + 86400 + 9 * 3600 + 60
        self.assertTrue(self.D.digest_tick())


class CheckDecision8(Base):
    def test_m5_a_scope_change_in_an_approver_kept_fails_the_check(self):
        from test_fix5 import cli
        from kit import passkey
        pk = passkey(os.path.join(self.rig.dir, "p.json"))
        out = self.D._pend("Laptop", "local page", pk)
        with open(out["decision_file"]) as f:
            df = json.load(f)
        self.assertEqual(cli("check-decision", out["decision_file"])[0], 0)
        for e in df["statement"]["approvers"]:
            if e.get("scope"):
                e.pop("scope")                                   # the standby made a full approver
        from trigpoint_disc import fmt
        df["decision"]["after_sha256"] = fmt.digest(jcs.dumps(df["statement"]))
        bad = os.path.join(self.rig.dir, "bad.json")
        with open(bad, "w") as f:
            json.dump(df, f)
        rc, so, se = cli("check-decision", bad)
        self.assertEqual(rc, 1)
        self.assertIn("changes an approver it keeps", se)


if __name__ == "__main__":
    unittest.main()
