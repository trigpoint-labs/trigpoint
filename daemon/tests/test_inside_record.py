# SPDX-License-Identifier: Apache-2.0
"""The inside review of 11 Dec: every refusal the daemon or the door makes is on the record.

H1  a call tried while paused (the hook's route, the broker's route and its forwarder reports, the door's model calls)
    is one refused row (why "paused") per distinct call per pause; the same again is counted, and the count is one
    refused-count row when the pause is lifted or kept; past PAUSED_ROWS distinct calls, counted too
H2  the door's own refusals reach the record through the door's route: a row per distinct refusal, repeats and what
    the door lost counted (D5); nothing the agent wrote is in a row
M1  the daemon's own refusals before a gate (an unknown path on the agent's port, a token that isn't the route's): the
    first of each kind a day a row, the rest counted onto the day's refused-count row
"""
import os
import unittest

from test_approvals import Base
from trigpoint_daemon import limits as L


class PausedIsRecorded(Base):
    caps_extra = {"tools": {"servers": {"github": {"get_issue": {"class": "read", "any": 1}}}}}

    def paused_rows(self):
        return [c for c in self.calls() if c.get("why") == "paused" and "count" not in c]

    def lift(self):
        d, h = self.k.lift_object()
        self.k.lift(h, self.sign(self.full, h), "cli")
        self.assertFalse(self.k.latch()["paused"])

    def test_every_route_while_paused_is_a_row_and_repeats_are_counted_onto_the_lift(self):
        self.D.pause("the owner", "local page", "a test pause")
        # the hook's route: an off-list call, then the same again
        for _ in range(3):
            self.assertEqual(self.D.tool_call("slack", "post_message", "slack:ops")["verdict"], "paused")
        # an on-list call is refused too while paused, and is a row of its own
        self.assertEqual(self.D.tool_call("github", "get_issue", "github:acme/site")["verdict"], "paused")
        # the broker's route: a call the broker stopped itself (its forwarder reports come this way too)
        self.assertEqual(self.D.tool_call("github", "get_me", refuse="pin",
                                          caller="broker")["verdict"], "paused")
        # the door's model calls, twice the same model
        for _ in range(2):
            with self.assertRaises(L.Paused):
                self.g.check("some-model", 100)
        rows = self.paused_rows()
        self.assertEqual(sorted(((r.get("server"), r.get("tool"), r.get("model"), r.get("broker")) for r in rows), key=str),
                         sorted([("github", "get_issue", None, None), ("slack", "post_message", None, None),
                                 ("github", "get_me", None, "pin"),
                                 (None, None, "some-model", None)], key=str))
        self.assertTrue(all(r["verdict"] == "refused" for r in rows))
        self.lift()
        counts = [c for c in self.calls() if c.get("why") == "paused" and "count" in c]
        self.assertEqual(len(counts), 1)
        self.assertEqual(counts[0]["count"], 3)          # two slack repeats, one model repeat
        self.assertEqual(counts[0]["ended"], "lifted")
        self.assertTrue(counts[0]["period"].startswith("pause:"))
        # after the lift, a new pause: the same call is a row again
        self.D.pause("the owner", "local page", "again")
        self.D.tool_call("slack", "post_message", "slack:ops")
        self.assertEqual(len(self.paused_rows()), 5)

    def test_a_forwarder_refusal_reported_while_paused_is_a_row(self):
        # the broker's login forwarder reports a caller it turned away (refuse "forwarder"); while paused, a row too
        self.D.pause("the owner", "local page", "a test pause")
        for _ in range(2):
            self.assertEqual(self.D.tool_call("trigpoint", "forwarder-github", refuse="forwarder",
                                              caller="broker")["verdict"], "paused")
        rows = [r for r in self.paused_rows() if r.get("broker") == "forwarder"]
        self.assertEqual([(r["server"], r["tool"]) for r in rows], [("trigpoint", "forwarder-github")])
        self.lift()
        self.assertEqual([c["count"] for c in self.calls() if c.get("why") == "paused" and "count" in c], [1])

    def test_a_kept_pause_writes_its_count_and_keeps_its_calls_known(self):
        self.D.pause("the owner", "local page", "a test pause")
        for _ in range(4):
            self.D.tool_call("slack", "post_message", "slack:ops")
        d, h = self.k.lift_object(item="keep")
        self.k.lift(h, self.sign(self.full, h), "cli")
        self.assertTrue(self.k.latch()["paused"])
        counts = [c for c in self.calls() if c.get("why") == "paused" and "count" in c]
        self.assertEqual([(c["count"], c["ended"]) for c in counts], [(3, "kept")])
        self.D.tool_call("slack", "post_message", "slack:ops")   # known: counted, not a second row
        self.assertEqual(len(self.paused_rows()), 1)
        self.lift()
        counts = [c for c in self.calls() if c.get("why") == "paused" and "count" in c]
        self.assertEqual([(c["count"], c["ended"]) for c in counts], [(3, "kept"), (1, "lifted")])

    def test_a_flood_while_paused_is_bounded(self):
        self.D.pause("the owner", "local page", "a test pause")
        for i in range(L.PAUSED_ROWS + 30):
            self.D.tool_call("slack", "post_message", "slack:c%d" % i)
        self.assertEqual(len(self.paused_rows()), L.PAUSED_ROWS)
        self.lift()
        counts = [c for c in self.calls() if c.get("why") == "paused" and "count" in c]
        self.assertEqual(counts[0]["count"], 30)


class DoorRefusals(Base):
    def test_the_doors_refusals_are_rows_and_repeats_are_counted(self):
        a = {"kind": "auth_refused", "digest": "a" * 32, "agent": "-", "count": 3}
        b = {"kind": "model_refused", "digest": "b" * 32, "agent": "agent1", "count": 1}
        c = {"kind": "<script>", "digest": "not hex", "agent": "a b c", "count": 1}
        out = self.g.door_refused([a, b, c], lost=5)
        self.assertEqual(out["written"], 3)
        rows = [r for r in self.calls() if r.get("door")]
        self.assertEqual(sorted(r["door"] for r in rows), ["auth_refused", "model_refused", "other"])
        bad = [r for r in rows if r["door"] == "other"][0]
        self.assertEqual((bad["digest"], bad["agent"]), ("-", "-"))   # nothing the agent wrote reaches a row
        self.g.door_refused([a])                          # the same again: counted
        self.assertEqual(len([r for r in self.calls() if r.get("door")]), 3)
        fr = self.g.s["free"][self.g.day_period()]
        self.assertEqual(fr["refused_counted"], 2 + 5 + 3)   # a's two repeats, the five lost, a again (3)
        with self.assertRaises(ValueError):
            self.g.door_refused("not a list")


class Probes(Base):
    def test_the_daemons_own_refusals_are_counted(self):
        for _ in range(4):
            self.g.probe_refused("not-the-tools")
        self.g.probe_refused("agent-port-unknown")
        self.g.probe_refused("anything else")
        rows = [r for r in self.calls() if r.get("probe")]
        self.assertEqual(sorted(r["probe"] for r in rows), ["agent-port-unknown", "not-the-tools", "other"])
        # a later day: the counts beyond each first go on the record as one row
        day = self.g.day_period()
        self.g.s["probes"] = {"day:2000-01-01": self.g.s["probes"][day]}
        self.g.probe_refused("not-the-door")
        counts = [r for r in self.calls() if r.get("why") == "probe"]
        self.assertEqual([(c["period"], c["count"]) for c in counts], [("day:2000-01-01", 3)])


if __name__ == "__main__":
    unittest.main()
