# SPDX-License-Identifier: Apache-2.0
"""Pass lines 15 to 20: the owner's limits, as the disc's caps."""
import os
import shutil
import unittest

from kit import Rig, tool

from trigpoint_daemon import keeper as K
from trigpoint_daemon import limits as L
from trigpoint_disc import jcs, place


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


class Limits(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()
        self.addCleanup(shutil.rmtree, self.rig.dir, True)
        self.k = K.Keeper(self.rig.place, self.rig.log_key)
        self.clock = Clock()
        self.g = L.Gate(self.k, os.path.join(self.rig.dir, "limits.json"), clock=self.clock)

    def approve(self, h):
        return K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(h))

    def set_caps(self, **kw):
        caps = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")), **kw)
        d, h, _ = self.k.propose("caps", {"caps": caps})
        self.k.record(h, self.approve(h), "local page")

    def lift(self):
        d, h = self.k.lift_object()
        self.k.lift(h, self.approve(h), "local page")

    def paused_line(self, fn, *a):
        with self.assertRaises(L.Paused) as e:
            fn(*a)
        self.assertTrue(self.k.latch()["paused"])
        self.assertEqual(self.k.latch()["reason"], e.exception.line)     # line 20: the same line both ways
        return e.exception.line

    def test_15_caps_change_only_with_an_approval(self):
        caps = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")), day_cents=50000)
        d, h, _ = self.k.propose("caps", {"caps": caps})
        forged = {"kind": "webauthn-es256", "key": self.rig.mac_key.fingerprint, "sig": "AA==",
                  "credential_id": "AA==", "authenticator_data": "AA==", "client_data_json": "AA=="}
        with self.assertRaises(K.Refused):
            self.k.record(h, forged, "cli")
        self.assertEqual(self.g.caps()["day_cents"], 500)
        # writing caps.json by hand is not a change: the disc fails, and the place refuses to be signed over it
        with open(os.path.join(self.rig.place, "lock", "caps.json"), "wb") as f:
            f.write(jcs.dumps(caps))
        self.assertNotEqual(tool("trigpoint-verify", "--quiet", self.rig.place)[0], 0)
        with self.assertRaises(Exception):
            self.k.pause("x", "cli", "x")

    def test_16_day_month_calls_and_reply_limits(self):
        caps = jcs.loads(place.Place(self.rig.place).read("lock/caps.json"))
        self.set_caps(day_cents=100, month_cents=300, day_calls=10, reply_tokens=32000,
                      jobs=dict(caps["jobs"], trip={"run_cents": 10000, "run_calls": 1000, "run_s": 86400}))
        r = self.g.run_start("trip")
        line = self.paused_line(self.g.check_call, r, "m", 40000)
        self.assertIn("40000 output tokens", line)
        self.assertIn("32000 reply limit", line)
        self.lift()
        self.g.record_usage(r, 1.0)
        line = self.paused_line(self.g.check_call, r, "m", 1000)
        self.assertIn("US$1.00 of the US$1.00 day limit", line)
        self.lift()
        self.clock.t += 86400                                   # a new day, same month
        r = self.g.run_start("trip")
        self.g.record_usage(r, 0.9, calls=10)
        line = self.paused_line(self.g.check_call, r, "m", 1000)
        self.assertIn("10 of the 10 day limit", line)
        self.lift()
        self.clock.t += 86400
        for _ in range(2):
            r = self.g.run_start("trip")
            self.g.record_usage(r, 0.6)
            self.g.run_end(r)
            self.clock.t += 86400
        r = self.g.run_start("trip")
        line = self.paused_line(self.g.check_call, r, "m", 1000)
        self.assertIn("month limit", line)

    def test_17_two_runs_five_minutes_apart_are_two_runs(self):
        a = self.g.run_start("trip")
        self.clock.t += 60
        self.g.run_end(a)
        self.clock.t += 300
        b = self.g.run_start("trip")
        self.assertNotEqual(a, b)
        self.clock.t += 500
        self.assertIsNone(self.g.check_call(b, "m", 1000))      # 500 s into its own run, not 860 s

    def test_18_learning_then_one_proposal_nothing_changes_until_accepted(self):
        lim, learning, _ = self.g.job_caps("trip")
        self.assertTrue(learning)
        self.assertEqual(lim, L.LEARNING)
        for i in range(5):
            r = self.g.run_start("trip")
            self.g.record_usage(r, 0.05 + i * 0.01, calls=10 + i)
            self.clock.t += 400 + i * 10
            self.g.run_end(r)
            self.clock.t += 1000
        props = [p for p in self.k.proposals() if p["target"] == "caps"]
        self.assertEqual(len(props), 1)
        new = jcs.loads(self.k.proposal_text(props[0]["id"]))
        self.assertEqual(new["jobs"]["trip"], {"run_cents": 50, "run_calls": 42, "run_s": 1320})
        self.assertTrue(self.g.job_caps("trip")[1], "still learning until the owner accepts")
        r = self.g.run_start("trip")                          # a sixth run writes no second proposal
        self.g.run_end(r)
        self.assertEqual(len([p for p in self.k.proposals() if p["target"] == "caps"]), 1)
        d, h, _ = self.k.propose("accept", {"id": props[0]["id"]})
        self.k.record(h, self.approve(h), "local page")
        d, h, _ = self.k.propose("caps", {"caps": new, "growth": props[0]["id"]})
        self.k.record(h, self.approve(h), "local page")
        lim, learning, _ = self.g.job_caps("trip")
        self.assertFalse(learning)
        self.assertEqual(lim["run_calls"], 42)

    def test_19_models_named_need_nothing_others_pause(self):
        caps = jcs.loads(place.Place(self.rig.place).read("lock/caps.json"))
        self.set_caps(jobs=dict(caps["jobs"], plan={"models": ["haiku", "opus"]}))
        r = self.g.run_start("plan")
        self.assertIsNone(self.g.check_call(r, "haiku", 1000))
        self.assertIsNone(self.g.check_call(r, "opus", 1000))
        line = self.paused_line(self.g.check_call, r, "sonnet", 1000)
        self.assertEqual(line, "paused: the plan job asked for the model sonnet, which its limits don't name "
                               "(haiku, opus).")

    def test_20_run_limit_lines_name_job_number_and_limit(self):
        r = self.g.run_start("trip")
        self.clock.t += 3700
        line = self.paused_line(self.g.check_call, r, "m", 1000)
        self.assertEqual(line, "paused: the trip job used 3700 s of its 3600 s run limit (learning).")
        with self.assertRaises(L.Paused) as e:                   # paused: every call after it gets the same line
            self.g.run_start("trip")
        self.assertEqual(e.exception.line, line)

    def test_h1_holds_stop_calls_sent_together(self):
        self.set_caps(day_cents=100, call_hold_cents=5)
        self.g.s["usage"].append({"t": self.clock(), "usd": 0.9, "calls": 1, "job": "default"})
        holds, lines = [], []
        for _ in range(30):                                       # thirty calls in flight at once
            try:
                holds.append(self.g.check("m", 1000))
            except L.Paused as e:
                lines.append(e.line)
                break
        self.assertEqual(len(holds), 2)                           # 0.90 + 2 x 0.05 = 1.00; a third would pass it
        self.assertIn("day limit", lines[0])
        for h in holds:
            self.g.settle(h, 0.05)
        self.assertEqual(round(sum(u["usd"] for u in self.g.s["usage"]), 6), 1.0)

    def test_h2_runs_only_and_one_run_at_a_time(self):
        self.set_caps(runs_only=1)
        with self.assertRaises(L.Paused) as e:
            self.g.check("m", 1000)
        self.assertIn("no run open", e.exception.line)
        self.assertTrue(e.exception.line.startswith("refused:"))      # refused, not paused (D11)
        self.assertFalse(self.k.latch()["paused"])
        self.g.start_job_run("trip")
        with self.assertRaises(ValueError):
            self.g.start_job_run("plan")
        h = self.g.check("m", 1000)
        self.g.settle(h, 0.01)
        self.assertEqual(self.g.s["runs"][self.g.open_run()]["calls"], 1)

    def test_l10_a_lifted_limit_is_waived_for_its_period(self):
        self.set_caps(day_calls=2)
        for _ in range(2):
            self.g.settle(self.g.check("m", 1000), 0.0)
        with self.assertRaises(L.Paused):
            self.g.check("m", 1000)
        self.lift()                                               # the owner lets today go past it
        self.g.settle(self.g.check("m", 1000), 0.0)
        self.clock.t += 86400                                     # tomorrow the limit holds again
        for _ in range(2):
            self.g.settle(self.g.check("m", 1000), 0.0)
        with self.assertRaises(L.Paused):
            self.g.check("m", 1000)

    def test_m4_job_names_that_would_break_a_proposal_id_are_refused(self):
        for bad in ("x" * 33, "Trip", "do-not-name-x", "trip job", "", "t\u00e9"):
            with self.assertRaises(ValueError):
                self.g.start_job_run(bad)
        self.g.start_job_run("a" * 32)

    def test_l1_a_model_name_the_disc_would_refuse_still_pauses(self):
        caps = jcs.loads(place.Place(self.rig.place).read("lock/caps.json"))
        self.set_caps(jobs=dict(caps["jobs"], default={"models": ["haiku"]}))
        for weird in ("PRIVATE+KEY+x", "\ud800", "a" * 500):
            with self.assertRaises(L.Paused) as e:
                self.g.check(weird, 1000)
            self.assertIn("won't repeat", e.exception.line)
            self.assertTrue(self.k.latch()["paused"])
            self.lift()

    def test_m3_an_accepted_limits_proposal_is_put_in_from_the_page(self):
        from trigpoint_daemon.core import Daemon
        D = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "st"), clock=self.clock)
        self.addCleanup(setattr, D, "_stop", True)
        D.gate = self.g
        for i in range(5):
            r = self.g.run_start("trip")
            self.g.record_usage(r, 0.05, calls=10)
            self.clock.t += 400
            self.g.run_end(r)
        pid = [p for p in self.k.proposals() if p["target"] == "caps"][0]["id"]
        v = D.proposal_view(pid)
        D.k.record(v["decision_hash"], self.approve(v["decision_hash"]), "local page")
        v = D.proposal_view(pid)
        self.assertIn("carry_out", v)
        co = v["carry_out"]
        self.assertEqual(co["decision"]["after_sha256"], "sha256:" + __import__("hashlib").sha256(
            v["text"].encode()).hexdigest())
        D.k.record(co["decision_hash"], self.approve(co["decision_hash"]), "local page")
        self.assertFalse(self.g.job_caps("trip")[1])
        self.assertNotIn("carry_out", D.proposal_view(pid))
        runs = [r for r in self.k.rows("daemon") if r["type"] == "run"]
        self.assertEqual(len(runs), 5)                            # every run is on the record (D11)


if __name__ == "__main__":
    unittest.main()
