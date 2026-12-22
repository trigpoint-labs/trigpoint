# SPDX-License-Identifier: Apache-2.0
"""Round 17 stranger findings, each with the test that shows it fixed."""
import os
import time
import unittest

from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import standby as SB

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class NextDue(unittest.TestCase):
    """L5: when the owner's rules next hand a pause over."""

    def test_the_wait_and_the_quiet_hours_soonest_first(self):
        now = 1_800_000_000.0                            # a fixed moment
        m = int(now // 60) % 1440
        b = {"tz": "UTC", "quiet_from": (m + 30) % 1440, "quiet_to": (m + 90) % 1440, "wait_min": 60}
        at, why = SB.next_due(b, {"since": now}, now)
        self.assertEqual(why, "quiet hours begin")
        self.assertAlmostEqual(at, now - now % 60 + 30 * 60, delta=1)
        b["wait_min"] = 10
        at, why = SB.next_due(b, {"since": now}, now)
        self.assertEqual((at, why), (now + 600, "unanswered 10 minutes"))

    def test_quiet_hours_already_past_today_are_tomorrows(self):
        now = 1_800_000_000.0
        m = int(now // 60) % 1440
        b = {"tz": "UTC", "quiet_from": (m - 30) % 1440, "quiet_to": (m - 10) % 1440, "wait_min": 100000}
        at, why = SB.next_due(b, {"since": now}, now)
        self.assertEqual(why, "quiet hours begin")
        self.assertAlmostEqual(at, now - now % 60 - 30 * 60 + 86400, delta=1)

    def test_never_for_a_pause_the_owner_kept_or_held(self):
        self.assertIsNone(SB.next_due({"wait_min": 1}, {"since": 0, "kept_by_owner": True}, 10))
        self.assertIsNone(SB.next_due({"wait_min": 1}, {"since": 0, "held_by_hand": True}, 10))
        self.assertIsNone(SB.next_due(None, {"since": 0}, 10))

    def test_the_time_is_in_the_rules_own_zone(self):
        self.assertTrue(SB.when_text({"tz": "Europe/Berlin"}, 1_800_000_000).endswith(" Europe/Berlin"))
        self.assertTrue(SB.when_text({}, 1_800_000_000).endswith(" UTC"))


class Stranger17(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_L5_today_and_the_standby_say_when_it_may_step_in(self):
        self.burst_pause()
        self.set_caps(standby={"wait_min": 600})
        v = self.D.standby_view()
        self.assertIsNone(v.get("decision"))
        self.assertIn("they do at", v["why_not"])
        self.assertIn("unanswered 600 minutes", v["why_not"])
        note = self.D.today()["standby_note"]
        self.assertIn("A standby may step in at", note)
        self.assertIn("UTC", note)

    def test_L5_no_note_without_a_standby_rule_or_a_pause(self):
        self.assertIsNone(self.D.today()["standby_note"])
        self.burst_pause()
        self.assertIsNone(self.D.today()["standby_note"])

    def test_L5_the_standby_program_times_its_act_lines(self):
        self.assertIn('"%s: %s: %s (daemon row %d)"', read("trigpoint_daemon", "standby_run.py"))

    def test_M1_a_sync_says_whether_this_phone_takes_pushes(self):
        sent = []
        self.D._send_device = lambda d, m: sent.append(m) or 200
        dev = self.D.S["devices"][0]
        self.D.sync_device(dev)
        self.assertIs(sent[-1]["push"], True)
        dev.pop("push")
        self.D.sync_device(dev)
        self.assertIs(sent[-1]["push"], False)

    def test_M1_the_local_page_says_a_paired_phone_takes_no_pushes(self):
        self.D.S["devices"][0].pop("push")
        t = self.D.today()
        self.assertEqual((t["phones"], t["phones_pushing"]), (1, 0))
        self.assertIn("no paired phone takes pushes: turn alerts on from the phone", read("web", "console", "console.js"))


class Pages(unittest.TestCase):
    def test_M1_the_phone_never_claims_alerts_it_doesnt_get(self):
        js = read("web", "phone", "phone.js")
        self.assertNotIn("This phone gets alerts now", js)
        self.assertIn("P.pushOn = m.push === true", js)
        self.assertIn("'Turn on alerts'", js)
        # tried again on every load once allowed, not only on pairing
        self.assertIn("Notification.permission === 'granted') subscribePush(false)", js)

    def test_L1_the_phone_names_an_ask_by_its_destinations(self):
        self.assertIn("'ASKS · ' + it.target.split(' to ')[0]", read("web", "phone", "phone.js"))

    def test_L2_the_local_page_shows_local_days(self):
        js = read("web", "console", "console.js")
        self.assertIn("'proposed ' + localDay(p.proposed_at)", js)
        self.assertIn("'This computer, ' + localDay(", js)

    def test_L3_status_names_model_calls(self):
        self.assertIn('"model call", "model calls"', read("trigpoint_daemon", "cli.py"))

    def test_L6_raise_for_this_job_is_a_named_difference(self):
        self.assertIn("Raise for this job isn't a button", read("DAEMON_SPEC_V01.md"))


if __name__ == "__main__":
    unittest.main()
