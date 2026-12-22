# SPDX-License-Identifier: Apache-2.0
"""The owner's approvals decision (1 Dec 2026): pass lines 22 to 30 of the prereg, and the rest of what it asks for.
An owner approves changes to the agent, not its everyday work."""
import json
import os
import shutil
import time
import unittest

from kit import Rig

from trigpoint_daemon import keeper as K
from trigpoint_daemon import limits as L
from trigpoint_daemon import standby as SB
from trigpoint_daemon import tools as T
from trigpoint_daemon.core import Daemon, Refused
from trigpoint_disc import approval as A
from trigpoint_disc import fmt, jcs, place
from trigpoint_disc import roles as R

TOOLS = {"own": ["github:acme"],
         "servers": {"github": {"get_issue": {"class": "read", "to": ["github:acme/*"], "outside": 1},
                                "create_issue": {"class": "write", "to": ["github:acme/*"]},
                                "post": {"class": "send", "to": ["slack:acme/general"]},
                                "delete_repo": {"class": "delete", "to": ["github:acme/scratch"], "ask": 1}}},
         "limits": {"calls_per_min": 200}}


def quiet_now():
    """Quiet hours around the moment the test runs (two hours either side), so the test holds at any time of day
    (round 8 reader L12)."""
    m = int(time.time() // 60) % 1440
    return {"tz": "UTC", "quiet_from": (m - 120) % 1440, "quiet_to": (m + 120) % 1440}


class Clock:
    def __init__(self):
        self.t = time.time()

    def __call__(self):
        return self.t


class Base(unittest.TestCase):
    caps_extra = {}

    def setUp(self):
        self.rig = Rig()
        self.addCleanup(shutil.rmtree, self.rig.dir, True)
        P = place.Place(self.rig.place)
        owner = R.LocalKey.from_file(self.rig.owner_key)
        self.full = R.LocalKey("es256", 0x5eed1234567)
        self.standby = R.LocalKey("es256", 0x5eed7654321)
        roles = P.roles_in_force()
        P.change_roles(roles["log"], list(roles["owners"].values()),
                       list(roles["approvers"].values()) + [R.Key("es256", self.full.public),
                                                            R.Key("es256", self.standby.public,
                                                                  scope=["lift_once", "keep_paused"])], owner)
        caps = dict(jcs.loads(P.read("lock/caps.json")), **self.caps_extra)
        if caps != jcs.loads(P.read("lock/caps.json")):
            P.change_caps(caps, self.full)
        P.checkpoint(self.rig.seed)
        P.sign(self.rig.seed)
        self.clock = Clock()
        self.D = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock,
                        watch=False)
        self.addCleanup(setattr, self.D, "_stop", True)
        self.k, self.g = self.D.k, self.D.gate
        # a paired phone with a push subscription, and a push service that takes every push
        from trigpoint_daemon import core as CORE
        real = CORE.webpush.send
        CORE.webpush.send = lambda *a, **k: 201
        self.addCleanup(setattr, CORE.webpush, "send", real)
        gap = CORE.PUSH_GAP_S
        CORE.PUSH_GAP_S = 0                              # every push goes at once here; the gap has its own tests
        self.addCleanup(setattr, CORE, "PUSH_GAP_S", gap)
        self.D.S["devices"].append({"id": "ph", "name": "phone", "active": True,
                                    "push": {"endpoint": "https://x.push.apple.com/p", "keys": {}}})

    def sign(self, key, h):
        return key.approve(bytes.fromhex(h))

    def set_caps(self, **extra):
        caps = dict(self.g.caps(), **extra)
        caps = {k: v for k, v in caps.items() if v is not None}
        d, h, _ = self.k.propose("caps", {"caps": caps})
        self.k.record(h, self.sign(self.full, h), "cli")

    def pushed(self):
        """The pushes a phone's push service took (counted in the sending thread)."""
        time.sleep(0.4)
        return [x["kind"] for x in self.D.S.get("pushes", [])]

    def refused(self):
        return [r["data"]["why"] for r in self.k.rows(K.DAEMON_LOG) if r["type"] == "refused"]

    def calls(self):
        return [r["data"] for r in self.k.rows("calls")]

    def burst_pause(self):
        """A pause for a signed limit a standby can lift once: a minute's burst of tool calls."""
        self.set_caps(tools={"servers": {"github": {"get_issue": {"class": "read", "any": 1}}},
                             "limits": {"calls_per_min": 2}})
        for i in range(2):
            self.assertEqual(self.D.tool_call("github", "get_issue", "github:x/%d" % i)["verdict"], "ran")
        self.assertEqual(self.D.tool_call("github", "get_issue", "github:x/9")["verdict"], "paused")
        self.assertTrue(self.k.latch()["paused"])

    def limit_pause(self):
        """A pause the limits make, for a signed limit: the day's calls."""
        self.set_caps(day_calls=1)
        self.g.check("m", 10)
        with self.assertRaises(L.Paused):
            self.g.check("m", 10)
        self.assertTrue(self.k.latch()["paused"])


class Scope(Base):
    def test_22_a_scoped_approvers_signature_on_a_paper_change_is_refused_and_recorded(self):
        d, h, _ = self.k.propose("caps", {"caps": dict(self.g.caps(), day_cents=900)})
        with self.assertRaises(Refused) as e:
            self.k.record(h, self.sign(self.standby, h), "cli")
        self.assertEqual(e.exception.why, "out-of-scope")
        self.assertIn("out-of-scope", self.refused())
        self.assertEqual(self.g.caps()["day_cents"], 500)
        self.rig.propose("p1", b"Add: one line.\n")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        with self.assertRaises(Refused):
            self.k.record(h, self.sign(self.standby, h), "cli")
        self.assertEqual(self.refused().count("out-of-scope"), 2)

    def test_24_with_no_standby_set_nothing_approves_itself_however_long_it_waits(self):
        self.limit_pause()
        v = self.D.standby_view()
        self.assertNotIn("decision", v)                    # nothing for a standby to sign
        d, h = self.k.lift_object()
        appr = self.sign(self.standby, h)
        with self.assertRaises(Refused) as e:
            self.k.standby_reason("lift", appr, now=time.time() + 10 ** 8)
        self.assertEqual(e.exception.why, "standby-not-due")
        with self.assertRaises(Refused):
            self.k.lift(h, appr, "standby")
        self.assertTrue(self.k.latch()["paused"])
        self.assertIn("standby-not-due", self.refused())


class Standby(Base):
    caps_extra = {"standby": quiet_now()}

    def test_23_in_quiet_hours_the_standby_lifts_once_with_its_reason_first_in_the_digest(self):
        self.burst_pause()
        v = self.D.standby_view()
        self.assertEqual((v["item"], v["due"]), ("lift", "quiet hours"))
        h = A.decision_hash(v["decision"]).hex()
        out = self.D.standby_approve(h, self.sign(self.standby, h))
        self.assertEqual(out["standby"], "quiet hours")
        self.assertFalse(self.k.latch()["paused"])
        lift = [r for r in self.k.rows(K.DAEMON_LOG) if r["type"] == "lift"][-1]
        self.assertEqual(lift["data"]["standby"], "quiet hours")
        dg = self.D.digest_view()
        self.assertEqual(dg["standby"][0]["what"], "lifted once")
        self.assertEqual(dg["standby"][0]["undo"], "pause")
        self.k.flush()
        self.assertTrue(all(why is None for _, why in K.check_lifts(self.rig.place)))

    def test_a_pause_that_adds_up_is_kept_never_lifted_into_a_loop(self):
        self.limit_pause()                                   # the day's calls: a lift would pause on the next call
        self.assertEqual(self.D.standby_view()["item"], "keep")

    def test_a_standby_keeps_a_pause_by_hand_and_never_lifts_it(self):
        self.D.pause("the owner", "local page", "lunch")
        v = self.D.standby_view()
        self.assertEqual(v["item"], "keep")
        h = A.decision_hash(v["decision"]).hex()
        self.D.standby_approve(h, self.sign(self.standby, h))
        self.assertTrue(self.k.latch()["paused"])
        d, h = self.k.lift_object()
        with self.assertRaises(Refused) as e:
            self.k.lift(h, self.sign(self.standby, h), "standby")
        self.assertEqual(e.exception.why, "standby-not-liftable")
        self.assertTrue(self.k.latch()["paused"])

    def test_a_standby_signs_nothing_but_a_lift_or_keep(self):
        d, h, _ = self.k.propose("caps", {"caps": dict(self.g.caps(), day_cents=900)})
        with self.assertRaises(Refused):
            self.D.standby_approve(h, self.sign(self.standby, h))


class HandOver(unittest.TestCase):
    def test_quiet_hours_wait_and_urgent_jobs(self):
        b = {"tz": "UTC", "quiet_from": 1320, "quiet_to": 420, "wait_min": 60, "urgent_min": 10,
             "urgent_jobs": ["trip"]}
        noon = 1_800_000_000 - 1_800_000_000 % 86400 + 12 * 3600
        self.assertIsNone(SB.due(b, {"since": noon - 60, "job": "write"}, noon))
        self.assertEqual(SB.due(b, {"since": noon - 61 * 60, "job": "write"}, noon), "unanswered 61 minutes")
        self.assertIn("urgent", SB.due(b, {"since": noon - 11 * 60, "job": "trip"}, noon))
        self.assertEqual(SB.due(b, {"since": noon, "job": None}, noon + 11 * 3600), "quiet hours")
        self.assertIsNone(SB.due(None, {"since": 0, "job": None}, noon))
        self.assertTrue(SB.standby_problem({"quiet_from": 1}))
        self.assertTrue(SB.standby_problem({"tz": "Nowhere/Never"}))
        self.assertIsNone(SB.standby_problem(b))


class Tools(Base):
    caps_extra = {"tools": TOOLS}

    def run_start(self):
        self.g.start_job_run("trip")

    def asked(self):
        return [i for i in self.D.needs_you() if i["kind"] in ("ask", "proposal", "alert")]

    def test_25_a_run_of_100_calls_inside_the_papers_asks_for_nothing_and_records_100_rows(self):
        self.run_start()
        for i in range(100):
            self.clock.t += 1
            v = self.D.tool_call("github", ("get_issue", "create_issue")[i % 2], "github:acme/repo%d" % (i % 3))
            self.assertEqual(v["verdict"], "ran", v)
        self.k.flush()
        self.assertEqual(len(self.calls()), 100)
        self.assertEqual(self.asked(), [])
        self.assertEqual(self.D.S.get("pushes", []), [])
        self.assertFalse(self.k.latch()["paused"])

    def test_26_an_unlisted_tool_or_destination_is_refused_recorded_and_asks_nothing(self):
        self.run_start()
        v = self.D.tool_call("github", "merge_pr", "github:acme/x")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("isn't on the agent's tool list", v["line"])
        self.assertIn("propose it in your papers", v["line"])
        v = self.D.tool_call("github", "create_issue", "github:evil/x")
        self.assertEqual(v["verdict"], "refused")
        self.assertEqual([c["verdict"] for c in self.calls()], ["refused", "refused"])
        self.assertEqual(self.asked(), [])
        self.assertEqual(self.D.S.get("pushes", []), [])

    def test_29_ten_refused_calls_in_one_run_make_one_proposal_and_no_pause(self):
        self.run_start()
        for i in range(10):
            v = self.D.tool_call("github", "merge_pr", "github:acme/r%d" % i)   # ten different calls (r18 L2)
            self.assertEqual(v["verdict"], "refused")
        self.assertIn("refused again", self.D.tool_call("github", "merge_pr", "github:acme/r0")["line"])
        self.assertFalse(self.k.latch()["paused"])
        self.g.end_job_run("trip")
        props = [p for p in self.D.proposals() if p["id"].startswith("tools-")]
        self.assertEqual(len(props), 1)
        self.assertFalse(self.k.latch()["paused"])
        v = self.D.proposal_view(props[0]["id"])
        self.assertEqual(sorted(w["to"] for w in v["tools_wanted"] if w["tool"] == "github/merge_pr"),
                         ["github:acme/r%d" % i for i in range(10)])
        self.assertNotIn("acme/r0", v["text"])          # the signed text holds digests, never the places (round 9 L4)
        self.assertIn("Add 10 tools", self.D.summary(props[0]["id"])["text"])
        # accepted, it is put in on the tool list as it is now, never undoing another change
        d, h, _ = self.k.propose("accept", {"id": props[0]["id"]})
        self.k.record(h, self.sign(self.full, h), "cli")
        self.set_caps(day_cents=700)
        v = self.D.proposal_view(props[0]["id"])
        put = jcs.loads(v["carry_out"]["content"].encode())
        self.assertEqual(put["day_cents"], 700)
        self.assertIn("merge_pr", put["tools"]["servers"]["github"])
        self.assertIn("delete_repo", put["tools"]["servers"]["github"])

    def test_30_a_tool_marked_ask_every_time_asks_on_each_call_and_no_mark_asks_nothing(self):
        self.run_start()
        a1 = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        again = self.D.tool_call("github", "delete_repo", "github:acme/scratch")     # the same call, still waiting
        self.assertEqual((a1["verdict"], again["verdict"], again["ask"]), ("ask", "ask", a1["ask"]))
        self.assertEqual(self.pushed(), ["ask"])           # one ask, one push (round 7 M7)
        a2 = self.D.tool_call("github", "delete_repo", "github:acme/other")
        self.assertEqual(a2["verdict"], "refused")                                    # not a listed destination
        self.set_caps(tools=dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"], delete_repo={
            "class": "delete", "to": ["github:acme/scratch", "github:acme/old"], "ask": 1})}))
        a2 = self.D.tool_call("github", "delete_repo", "github:acme/old")
        self.assertEqual(a2["verdict"], "ask")
        self.assertNotEqual(a1["ask"], a2["ask"])
        asks = [i for i in self.D.needs_you() if i["kind"] == "ask"]
        self.assertEqual(len(asks), 2)
        self.assertEqual(self.pushed(), ["ask", "ask"])
        self.assertEqual(self.D.tool_call("github", "create_issue", "github:acme/x")["verdict"], "ran")
        self.assertEqual(len([i for i in self.D.needs_you() if i["kind"] == "ask"]), 2)
        # approved, once: a call decision binds the lock row and expires in ten minutes, like a lift
        it = asks[0]
        self.assertEqual(it["decision"]["item"], "call:" + it["id"])
        self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.D._ask_decided(it["id"], "approved")
        self.assertEqual(self.D.ask_status(it["id"])["status"], "approved")
        self.assertEqual(self.D.ask_status(it["id"])["status"], "used")
        self.D.ask_decline(asks[1]["id"])
        self.assertEqual(self.D.ask_status(asks[1]["id"])["status"], "declined")
        # a standby's key can't approve a call (its scope holds no "call")
        a3 = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        d, h = self.k.call_object(a3["ask"], "github/delete_repo to github:acme/scratch")
        with self.assertRaises(Refused):
            self.k.record_call(h, self.sign(self.standby, h), "cli")

    def test_paying_is_never_allowed_and_isnt_proposed(self):
        caps = dict(TOOLS, servers=dict(TOOLS["servers"], bank={"pay": {"class": "pay"}}))
        self.set_caps(tools=caps)
        self.run_start()
        v = self.D.tool_call("bank", "pay")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("never allowed", v["line"])
        self.g.end_job_run("trip")
        self.assertFalse([p for p in self.D.proposals() if p["id"].startswith("tools-")])

    def test_bursts_mass_sends_and_new_destinations_pause_once(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 200, "sends_per_run": 3, "new_dests_per_run": 4,
                                                "sends_per_run_outside": 1}))
        self.run_start()
        for i in range(3):
            self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "ran")
        v = self.D.tool_call("github", "post", "slack:acme/general")
        self.assertEqual(v["verdict"], "paused")
        self.assertIn("over the 3 sends_per_run limit", v["line"])
        self.assertEqual(self.calls()[-1]["verdict"], "paused")

    def test_the_same_call_again_and_again_is_a_loop_and_pauses_once(self):
        self.run_start()
        for i in range(10):
            self.assertEqual(self.D.tool_call("github", "get_issue", "github:acme/a", same="x")["verdict"], "ran")
        v = self.D.tool_call("github", "get_issue", "github:acme/a", same="x")
        self.assertIn("over the 10 repeats_per_run limit", v["line"])

    def test_reading_outside_content_tightens_sends(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 200, "sends_per_run_outside": 1}))
        self.run_start()
        self.D.tool_call("github", "get_issue", "github:acme/a")
        self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "ran")
        v = self.D.tool_call("github", "post", "slack:acme/general")
        self.assertIn("after reading outside content", v["line"])
        self.assertEqual(self.asked()[-1]["kind"], "alert")          # one pause, one lift: no run of approvals

    def test_28_a_tools_block_changed_without_the_owners_signature_is_refused(self):
        p = os.path.join(self.rig.place, "lock", "caps.json")
        caps = jcs.loads(open(p, "rb").read())
        caps["tools"]["servers"]["github"]["merge_pr"] = {"class": "write", "to": ["github:acme/*"]}
        with open(p, "wb") as f:
            f.write(jcs.dumps(caps))
        v = self.D.tool_call("github", "merge_pr", "github:acme/x")
        self.assertNotEqual(v["verdict"], "ran")
        with self.assertRaises(L.Paused):
            self.g.check("m", 10)
        self.assertTrue(self.k.unsound)

    def test_28_a_tools_change_through_the_owners_page_waits_for_a_signature(self):
        new = dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"],
                                                  merge_pr={"class": "write", "to": ["github:acme/*"]})})
        v = self.D.caps_view(dict(self.g.caps(), tools=new))
        self.assertIn("decision_hash", v)
        self.assertEqual(self.D.tool_call("github", "merge_pr", "github:acme/x")["verdict"], "refused")

    def test_a_pattern_outside_the_owners_space_is_refused_as_a_limit(self):
        self.assertIn("isn't inside the owner's own space",
                      L.caps_problem({"tools": {"own": ["github:acme"], "servers": {"g": {"t": {
                          "class": "write", "to": ["github:*"]}}}}}))
        self.assertIsNone(L.caps_problem({"tools": TOOLS}))
        self.assertTrue(L.caps_problem({"tools": {"servers": {"g": {"t": {"class": "fly"}}}}}))


class FirstRuns(Base):
    def test_with_no_list_the_first_run_proposes_the_whole_list_in_one_go(self):
        self.g.start_job_run("trip")
        for tool, to in (("get_issue", "github:acme/a"), ("create_issue", "github:acme/a"), ("post", "slack:acme/x")):
            self.assertEqual(self.D.tool_call("github", tool, to)["verdict"], "refused")
        self.g.end_job_run("trip")
        props = [p for p in self.D.proposals() if p["id"].startswith("tools-")]
        self.assertEqual(len(props), 1)
        wanted = [tuple(x) for x in self.g.s["proposed_tools"][props[0]["id"]]]
        new = dict(jcs.loads(self.k.P().read("lock/caps.json")), tools=T.add_wanted(None, wanted))
        self.assertEqual(sorted(new["tools"]["servers"]["github"]), ["create_issue", "get_issue", "post"])
        self.assertIsNone(L.caps_problem(new))


class Pushes(Base):
    def test_proposals_wait_for_the_days_one_push_and_a_pause_pushes_at_once(self):
        for i in range(3):
            self.D.agent_propose("p%d" % i, "paper:MAP.md", "Add: %d.\n" % i, summary="Adds line %d" % i)
        self.assertEqual(self.D.S.get("pushes", []), [])
        self.assertEqual(self.D.summary("p1"), {"by": "agent", "text": "Adds line 1"})
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        self.clock.t = self.clock.t - self.clock.t % 86400 + 3600          # 01:00 UTC, inside the digest's hours
        self.assertTrue(self.D.digest_tick())
        self.assertFalse(self.D.digest_tick())             # once a day
        self.assertEqual(self.pushed(), ["digest"])
        self.D.pause("the owner", "local page", "stop")
        self.D.push_all("pause", pause_row=self.k.latch()["pause_row"])
        self.assertEqual(self.pushed(), ["digest", "pause"])

    def test_a_push_for_a_pause_already_lifted_is_never_sent(self):
        self.limit_pause()
        row = self.k.latch()["pause_row"]
        d, h = self.k.lift_object()
        self.k.lift(h, self.sign(self.full, h), "cli")
        self.D.push_all("pause", pause_row=row)
        self.assertEqual(self.D.S.get("pushes", []), [])

    def test_27_a_healthy_week_pushes_at_most_once_a_day(self):
        """A real agent's pattern, from its box's report of 28 Nov 2026: one trip a day at
        06:00 UTC, 55 to 83 s, US$0.03 to 0.08 a day under a US$1 day cap and 600 calls, about ten hosts read a trip
        and one draft written to its queue; and, from the job limits it runs to, one
        reflection (writing) run and one planning run a week, the reflection making two paper proposals. Inside the
        limits, so no pause: at most one push a day."""
        self.D.S["digest"] = {"hour": 9, "tz": "UTC"}
        hosts = ["web:host%d.example" % i for i in range(40)]
        self.set_caps(day_cents=100, day_calls=600,
                      jobs={"trip": {"run_cents": 60, "run_calls": 150, "run_s": 1500},
                            "write": {"run_cents": 50, "run_calls": 120, "run_s": 3600},
                            "plan": {"run_cents": 100, "run_calls": 60, "run_s": 900}},
                      tools={"own": ["files:notes"],
                             "servers": {"web": {"fetch": {"class": "read", "any": 1, "outside": 1}},
                                         "files": {"write": {"class": "write", "to": ["files:notes/*"]}}}})
        day0 = self.clock.t - self.clock.t % 86400
        for day in range(7):
            runs = [(6 * 3600, "trip", 25, 70)]
            if day == 2:
                runs.append((16 * 3600, "plan", 20, 600))
            if day == 5:
                runs.append((20 * 3600, "write", 30, 169))
            for at, job, calls, secs in runs:
                self.clock.t = day0 + day * 86400 + at
                self.D.digest_tick()
                self.g.start_job_run(job)
                for i in range(calls):
                    h = self.g.check("m", 100)
                    self.g.settle(h, 0.002, 50)
                    if job == "trip" and i < 10:
                        self.assertEqual(self.D.tool_call("web", "fetch", hosts[(day * 10 + i) % 40])["verdict"], "ran")
                if job == "trip":
                    self.assertEqual(self.D.tool_call("files", "write", "files:notes/queue/day%d.md" % day)["verdict"],
                                     "ran")
                if job == "write":
                    for n in range(2):
                        self.D.agent_propose("lesson-%d-%d" % (day, n), "paper:MAP.md", "Add: what day %d taught.\n" % day)
                self.clock.t += secs
                self.g.end_job_run(job)
            for hour in (9, 10, 13, 23):
                self.clock.t = day0 + day * 86400 + hour * 3600
                self.D.digest_tick()
        self.assertFalse(self.k.latch()["paused"])
        per_day = {}
        self.pushed()
        for x in self.D.S.get("pushes", []):
            per_day.setdefault(int(x["t"] // 86400), []).append(x["kind"])
        self.assertTrue(per_day)                               # the proposals did make one push
        self.assertTrue(all(len(v) <= 1 for v in per_day.values()), per_day)
        self.assertLessEqual(self.D.ask_counts()["pushes_week"], 7)


class Counting(Base):
    def test_the_ask_counter_says_when_the_limits_are_wrong(self):
        self.set_caps(day_calls=1)
        for _ in range(5):
            self.g.check("m", 10)
            with self.assertRaises(L.Paused):
                self.g.check("m", 10)
            d, h = self.k.lift_object()
            self.k.lift(h, self.sign(self.full, h), "cli")
            self.clock.t += 86400                       # a new day, so the limit holds again
        c = self.D.ask_counts()
        self.assertGreaterEqual(c["pauses"], 1)
        self.assertGreaterEqual(c["pauses_avg"], 4)
        self.assertTrue(c["limits_wrong"])
        self.assertIn("asks", self.D.status_line())

    def test_a_run_due_while_paused_is_skipped_and_noted(self):
        self.D.pause("the owner", "local page", "stop")
        with self.assertRaises(Refused) as e:
            self.D.runs(["start"], {"job": "trip"})
        self.assertIn("skipped", e.exception.msg)
        self.k.flush()
        rows = [r for r in self.k.rows(K.DAEMON_LOG) if r["type"] == "skipped"]
        self.assertEqual(rows[-1]["data"], {"job": "trip", "why": "paused"})
        self.assertEqual(self.D.digest_view()["skipped"][0]["job"], "trip")

    def test_status_asks_for_a_second_approver(self):
        self.assertFalse(self.D.today()["second_approver"])     # this rig has three


class Harness(unittest.TestCase):
    def test_the_hook_reads_claude_codes_tool_call(self):
        from trigpoint_daemon.cli import hook_call
        j = {"tool_name": "mcp__github__create_issue", "tool_input": {"owner": "acme", "repo": "site", "title": "x"}}
        self.assertEqual(hook_call(json.dumps(j)), ("github", "create_issue", ["github:acme/site"]))
        self.assertEqual(hook_call(json.dumps({"tool_name": "Bash", "tool_input": {}})), (None, None, None))
        self.assertEqual(hook_call("not json"), (None, None, None))
        j = {"tool_name": "mcp__web__fetch", "tool_input": {"url": "https://example.org/a"}}
        self.assertEqual(hook_call(json.dumps(j)), ("web", "fetch", ["web:example.org"]))

    def test_the_setup_page_suggests_ask_for_what_cant_be_undone(self):
        self.assertEqual(T.suggest_ask(TOOLS), [("github", "post")])     # delete_repo is marked already


if __name__ == "__main__":
    unittest.main()
