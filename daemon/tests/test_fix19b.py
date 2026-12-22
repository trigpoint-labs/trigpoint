# SPDX-License-Identifier: Apache-2.0
"""Round 18 reader findings, each with the test that shows it fixed."""
import os
import time
import unittest

from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import keeper as K
from trigpoint_daemon import standby as SB
from trigpoint_daemon import tools as T
from trigpoint_daemon.core import Refused

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class Standby18(unittest.TestCase):
    def test_L4_equal_quiet_hours_are_refused_and_never_named(self):
        self.assertIn("same minute", SB.standby_problem({"tz": "UTC", "quiet_from": 0, "quiet_to": 0}))
        self.assertIsNone(SB.next_due({"tz": "UTC", "quiet_from": 0, "quiet_to": 0, "wait_min": 600},
                                      {"since": 1_800_000_000}, 1_800_000_000))

    def test_L5_next_due_agrees_with_due_across_a_clock_change(self):
        # Europe/London, clocks forward at 01:00 UTC on 28 Mar 2027: 01:30 local doesn't exist that night
        import datetime as dt
        b = {"tz": "Europe/London", "quiet_from": 90, "quiet_to": 300, "wait_min": 100000}
        now = dt.datetime(2027, 3, 27, 22, 0, tzinfo=dt.timezone.utc).timestamp()
        at, why = SB.next_due(b, {"since": now}, now)
        self.assertEqual(why, "quiet hours begin")
        self.assertTrue(SB.due(b, {"since": now}, at))
        self.assertFalse(SB.due(b, {"since": now}, at - 60))

    def test_L5_the_time_names_its_date(self):
        self.assertRegex(SB.when_text({"tz": "UTC"}, 1_800_000_000), r"^\w{3} \d{2} \w{3} \d{2}:\d{2} UTC$")

    def test_L6_an_unreadable_block_hands_nothing_over_and_says_so(self):
        b = {"quiet_from": "22:00", "quiet_to": 360, "tz": "UTC"}
        self.assertIsNone(SB.due(b, {"since": 0}, 10))
        self.assertIsNone(SB.next_due(b, {"since": 0}, 10))


class Reader18(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_L6_today_answers_with_an_unreadable_block_signed(self):
        self.burst_pause()
        caps = dict(self.g.caps(), standby={"quiet_from": "22:00", "quiet_to": 360, "tz": "UTC"})
        # the page refuses such a block, so it is put in the gate's view directly, as a disc signed elsewhere is
        real = self.g.caps
        self.g.caps = lambda: caps
        try:
            self.assertIn("never acts", self.D.today()["standby_note"])
            self.assertIn("aren't ones the daemon can read", self.D.standby_view()["why_not"])
        finally:
            self.g.caps = real

    def test_L3_a_standby_signing_a_caps_change_on_its_route_is_out_of_scope(self):
        caps = dict(self.g.caps(), day_cents=777)
        d, h, _ = self.k.propose("caps", {"caps": caps})
        with self.assertRaises(Refused) as e:
            self.D.standby_approve(h, self.sign(self.standby, h))
        self.assertEqual(e.exception.why, "out-of-scope")
        self.assertIn("out-of-scope", self.refused())

    def test_L1_the_minute_default_is_above_a_hundred(self):
        self.assertGreater(T.LIMITS["calls_per_min"], 100)

    def test_L8_a_timer_left_from_a_signed_batch_waits_for_the_new_one(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.k.flush()
        self.D.tool_call("github", "create_issue", "github:acme/r2")
        self.k._dirty_since = time.time()                # a fresh batch
        n = self.k._dirty
        self.k._timed_flush()
        self.assertEqual(self.k._dirty, n)               # not signed yet: it re-armed for its own wait
        self.assertTrue(self.k._flush_due)
        self.k._dirty_since = time.time() - K.FLUSH_S
        self.k._timed_flush()
        self.assertEqual(self.k._dirty, 0)

    def test_L7_L9_wording(self):
        self.assertIn("a read that names no place (a search)", read("DAEMON_SPEC_V01.md"))
        self.assertNotIn("within two seconds: a place checked", read("trigpoint_daemon", "cli.py"))
        self.assertNotIn("unless it deletes", read("trigpoint_daemon", "tools.py"))


if __name__ == "__main__":
    unittest.main()
