# SPDX-License-Identifier: Apache-2.0
"""Round 18 stranger findings fixed at cycle 4's end, each with its test."""
import os
import unittest

from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import limits as L
from trigpoint_daemon import standby as SB

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class Stranger18(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_L2_an_asks_pause_at_the_default_says_so(self):
        tl = dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"], delete_repo={
            "class": "delete", "to": ["github:acme/*"], "ask": 1})}, limits={"calls_per_min": 500,
                                                                            "new_dests_per_run": 50})
        self.set_caps(tools=tl)
        self.run_start()
        v = None
        for i in range(10):
            v = self.D.tool_call("github", "delete_repo", "github:acme/r%d" % i)
            if v["verdict"] == "paused":
                break
        self.assertEqual(v["verdict"], "paused")
        self.assertIn("a default the daemon holds", v["line"])
        self.assertIn("6th ask", v["line"])

    def test_L3_a_push_given_up_on_is_counted(self):
        self.D.S["pushes_failed"] = [{"t": self.g.clock(), "kind": "pause", "code": 0}]
        self.assertEqual(self.D.ask_counts()["pushes_failed_week"], 1)

    def test_L10_one_minute(self):
        self.assertEqual(SB.due({"wait_min": 1}, {"since": 0}, 61), "unanswered 1 minute")
        self.assertEqual(L._nth(1), "1st")
        self.assertEqual(L._nth(12), "12th")
        self.assertEqual(L._nth(23), "23rd")


class Pages18(unittest.TestCase):
    def test_L1_today_is_named_a_utc_day_with_its_end(self):
        js = read("web", "console", "console.js")
        self.assertIn("Spend today (UTC day)", js)
        self.assertIn("utcDayEnds()", js)
        self.assertIn("export function utcDayEnds", read("web", "shared", "tp.js"))

    def test_L4_the_phone_says_when_alerts_are_on(self):
        self.assertIn("Alerts are on", read("web", "phone", "phone.js"))

    def test_L6_L7_status_names_defaults_and_the_digest_hour(self):
        cli = read("trigpoint_daemon", "cli.py")
        self.assertIn('"the day\'s one push: %02d:00 %s"', cli)
        self.assertIn("'defaults':", read("trigpoint_daemon", "server.py"))


if __name__ == "__main__":
    unittest.main()
