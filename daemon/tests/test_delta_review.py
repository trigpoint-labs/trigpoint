# SPDX-License-Identifier: Apache-2.0
"""The blind review of the 16 Dec delta, the daemon's side.

M-1 an ask-every-time tool the owner signed as "write" that the broker's map calls a "send": the allowed send is
    judged with the class it was asked with, so it counts against sends_per_run when the allow releases it, and past
    the limit the agent pauses and it doesn't run (the reviewer's probe_h1_class.py); its control, the same tool with
    no ask, is counted by tool_check (probe_h1_control.py)
L-3 the owner's page: a change event's redraw dropped because the owner clicked while it was being made is tried
    again once they are idle; the owner's own navigation is never discarded by a redraw they didn't ask for; a
    decision open to sign is never drawn over (tests/console_redraw.js, from the reviewer's console_probe.js)"""
import json
import os
import shutil
import subprocess
import unittest

from kit import ROOT
from test_approvals import Base

CAPS_ASK = {"tools": {"own": ["slack:ops"], "servers": {"slack": {
    "post_message": {"class": "write", "to": ["slack:ops"], "ask": 1}}},
    "limits": {"calls_per_min": 200, "sends_per_run": 1, "repeats_per_run": 30}}}
CAPS_NOASK = {"tools": {"own": ["slack:ops"], "servers": {"slack": {
    "post_message": {"class": "write", "to": ["slack:ops"]}}},
    "limits": {"calls_per_min": 200, "sends_per_run": 1, "repeats_per_run": 30}}}


def call(D, i):
    return D.tool_call("slack", "post_message", ["slack:ops"], "send", caller="broker", inp={"text": str(i)},
                       rid="%016x" % (i + 1), who="w" * 64)


class M1AskedSendOfAStricterClass(Base):
    caps_extra = CAPS_ASK

    def test_m1_an_allowed_send_the_map_calls_a_send_counts_and_pauses_past_the_limit(self):
        self.g.start_job_run("trip")
        statuses = []
        for i in range(3):
            v = call(self.D, i)
            if v["verdict"] != "ask":
                statuses.append(v["verdict"])
                continue
            self.D._ask_decided(v["ask"], "approved")
            statuses.append(self.D.ask_status(v["ask"], caller="broker", rid="%016x" % (i + 1))["status"])
        # the first is the run's one send; the second would pass sends_per_run 1: paused, it doesn't run; the third
        # is refused at once, the agent being paused
        self.assertEqual(statuses[:2], ["approved", "paused"], statuses)
        self.assertEqual(statuses.count("approved"), 1, statuses)
        r = self.g.s["runs"][self.g.open_run()]
        self.assertEqual(r.get("sends"), 1)
        self.assertTrue(self.k.latch()["paused"])


class M1Control(Base):
    caps_extra = CAPS_NOASK

    def test_m1_control_the_same_tool_unasked_is_counted_as_a_send(self):
        self.g.start_job_run("trip")
        out = [call(self.D, i)["verdict"] for i in range(3)]
        self.assertEqual(out, ["ran", "paused", "paused"])


@unittest.skipUnless(shutil.which("node"), "node is not installed")
class L3PageRedraw(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        here = os.path.join(ROOT, "tests", "console_redraw.js")
        out = subprocess.run(["node", here, os.path.join(ROOT, "web", "console", "console.js")],
                             capture_output=True, text=True, timeout=60, check=True).stdout
        cls.got = json.loads(out)

    def test_l3_a_redraw_dropped_for_a_click_is_tried_again_once_the_owner_is_idle(self):
        self.assertEqual(self.got["clickMidFetch"]["drawn"][-1], "today:NEW", self.got["clickMidFetch"])

    def test_l3_with_no_click_it_is_drawn_once(self):
        self.assertEqual(self.got["noClick"]["drawn"], ["today:old", "today:NEW"])

    def test_l3_the_owners_own_navigation_is_never_discarded_by_a_redraw(self):
        g = self.got["ownNavigationNotDiscarded"]
        self.assertEqual(g["unasked"], "dropped", g)
        self.assertEqual(g["asked"], "drawn", g)
        self.assertTrue(g["afterNav"][-1].startswith("record:"), g)
        self.assertEqual(g["drawn"][-1], "record:NEW", g)
        g = self.got["navigationWithoutClick"]
        self.assertEqual(g["asked"], "drawn", g)
        self.assertEqual(g["drawn"][-1], "record:NEW", g)

    def test_l3_a_decision_open_to_sign_is_never_drawn_over(self):
        g = self.got["openDecisionKept"]
        self.assertEqual(g["drawn"], ["today:old"], g)


if __name__ == "__main__":
    unittest.main()
