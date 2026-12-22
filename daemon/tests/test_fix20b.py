# SPDX-License-Identifier: Apache-2.0
"""Round 19 surfaces specialist findings, each with the test that shows it fixed."""
import os
import unittest

from test_approvals import TOOLS, Base, Tools, quiet_now

from trigpoint_daemon import keeper as K

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class Surfaces19(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_M1_a_nearly_full_disc_is_on_every_surface(self):
        self.k.disc_full = lambda: (95000, 100000)
        self.assertEqual(self.D.status_line()["disc_full"], (95000, 100000))
        self.assertEqual(self.D.today()["disc_full"], (95000, 100000))
        js = read("web", "console", "console.js")
        self.assertIn("'DISC FULL'", js)
        self.assertIn("its disc is nearly full", js)
        self.assertIn("st.disc_full", read("web", "phone", "phone.js"))

    def test_M2_asks_go_to_the_phone_before_proposals_and_the_rest_is_counted(self):
        sent = []
        self.D._send_device = lambda d, m: sent.append(m) or 200
        items = [{"kind": "proposal", "id": "p%d" % i, "pad": "x" * 6000} for i in range(12)] + \
            [{"kind": "ask", "id": "a1", "pad": "y" * 5800}]
        self.D.needs_you = lambda max_proposals=None: list(items)
        self.D.sync_device(self.D.S["devices"][0])
        m = sent[-1]
        self.assertEqual(m["items"][0]["kind"], "ask")
        self.assertEqual(len(m["items"]) + m["more"], 13)
        js = read("web", "phone", "phone.js")
        self.assertIn("more = m.more || 0", js)
        self.assertIn("wait'} on your computer", js)

    def test_M3_the_standby_note_says_keep_for_a_burst_over_a_default(self):
        self.set_caps(tools={"servers": {"github": {"get_issue": {"class": "read", "any": 1}}}},
                      standby=dict(quiet_now(), wait_min=0))
        self.run_start()
        v = None
        for i in range(200):
            v = self.D.tool_call("github", "get_issue", "github:x/%d" % i)
            if v["verdict"] == "paused":
                break
        self.assertEqual(v["verdict"], "paused")
        note = self.D.today()["standby_note"]
        self.assertIn("keeps this pause for you", note)
        self.assertNotIn("lifts this burst", note)

    def test_M3_and_lift_for_a_signed_burst(self):
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        self.assertIn("it lifts this burst once", self.D.today()["standby_note"])

    def test_L1_line_25_at_the_defaults_with_writes_and_sends(self):
        tl = {"own": ["github:acme"], "servers": {
            "github": {"get_issue": {"class": "read", "to": ["github:acme/*"]},
                       "create_issue": {"class": "write", "to": ["github:acme/*"]}},
            "slack": {"post": {"class": "send", "to": ["slack:acme/general"]}}}}
        self.set_caps(tools=tl)
        self.run_start()
        for i in range(100):
            if i % 10 == 0:
                v = self.D.tool_call("slack", "post", "slack:acme/general", inp={"n": i})
            elif i % 2:
                v = self.D.tool_call("github", "create_issue", "github:acme/r%d" % (i % 4), inp={"n": i})   # with the channel: 5 new places
            else:
                v = self.D.tool_call("github", "get_issue", "github:acme/r%d" % (i % 7), inp={"n": i})
            self.assertEqual(v["verdict"], "ran", (i, v))
        self.k.flush()
        self.assertEqual(len([c for c in self.calls() if c.get("verdict") == "ran"]), 100)
        self.assertFalse(self.k.latch()["paused"])
        self.assertEqual([i for i in self.D.needs_you() if i["kind"] == "ask"], [])
        self.assertEqual(self.D.S.get("pushes", []), [])


if __name__ == "__main__":
    unittest.main()
