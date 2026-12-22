# SPDX-License-Identifier: Apache-2.0
"""The outside review of 12 Dec, the daemon's side.

H1 a send the owner allows through an ask counts against sends_per_run when the allow releases it: with
   sends_per_run 1, the second allowed send pauses and doesn't run (the hook's route and the broker's); a broker's
   allowed send it stops before sending is taken back
L2 a batch of the door's refusals longer than the daemon takes in one call is counted, never dropped
M4 the broker's route, which sends no input digest, has its repeats counted from the call's input
M6 a forwarder's refusal report with a count (the broker's M6 fix): one row, the rest counted; while paused, one paused
   row and the rest counted onto the pause (broker-preview)"""
import unittest

from test_approvals import Base

from trigpoint_daemon import limits as L

CAPS = {"tools": {"own": ["slack:ops"], "servers": {"slack": {
    "post_message": {"class": "send", "to": ["slack:ops"], "ask": 1},
    "list_channels": {"class": "read", "any": 1}}},
    "limits": {"calls_per_min": 200, "sends_per_run": 1, "repeats_per_run": 3}}}


class AskedSends(Base):
    caps_extra = CAPS

    def allow(self, v):
        self.assertEqual(v["verdict"], "ask", v)
        self.D._ask_decided(v["ask"], "approved")

    def test_h1_the_hooks_route_a_second_allowed_send_pauses(self):
        self.g.start_job_run("trip")
        v = self.D.tool_call("slack", "post_message", ["slack:ops"], "send", inp={"text": "one"})
        self.allow(v)
        self.assertEqual(self.D.ask_status(v["ask"])["status"], "approved")
        r = self.g.s["runs"][self.g.open_run()]
        self.assertEqual(r.get("sends"), 1)
        v = self.D.tool_call("slack", "post_message", ["slack:ops"], "send", inp={"text": "two"})
        self.allow(v)
        got = self.D.ask_status(v["ask"])
        self.assertEqual(got["status"], "paused", got)
        self.assertIn("sends_per_run", got["line"])
        self.assertTrue(self.k.latch()["paused"])
        self.assertIn({"ask": v["ask"], "answer": "allowed, but it would pass a sends limit: paused, it didn't run"},
                      [x for x in self.calls() if x.get("ask") == v["ask"]])

    def test_h1_the_brokers_route_counts_and_a_stop_takes_it_back(self):
        self.g.start_job_run("trip")
        v = self.D.tool_call("slack", "post_message", ["slack:ops"], "send", caller="broker", inp={"text": "one"},
                             rid="a" * 16, who="w" * 64)
        self.allow(v)
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid="a" * 16)["status"], "approved")
        r = self.g.s["runs"][self.g.open_run()]
        self.assertEqual(r.get("sends"), 1)
        # the broker stops it before it is sent: the send is taken back
        self.D.ask_status(v["ask"], caller="broker", rid="a" * 16, gone=True)
        self.assertEqual(self.g.s["runs"][self.g.open_run()].get("sends"), 0)
        # so the next allowed send is the run's first, and runs
        v = self.D.tool_call("slack", "post_message", ["slack:ops"], "send", caller="broker", inp={"text": "two"},
                             rid="b" * 16, who="w" * 64)
        self.allow(v)
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid="b" * 16)["status"], "approved")
        v = self.D.tool_call("slack", "post_message", ["slack:ops"], "send", caller="broker", inp={"text": "three"},
                             rid="c" * 16, who="w" * 64)
        self.allow(v)
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid="c" * 16)["status"], "paused")


class Repeats(Base):
    caps_extra = CAPS

    def test_m4_the_brokers_route_counts_repeats_from_the_input(self):
        self.g.start_job_run("trip")
        for i in range(3):
            v = self.D.tool_call("slack", "list_channels", [], "read", caller="broker", inp={"limit": 5},
                                 rid="%016x" % (i + 1), who="w" * 64)
            self.assertEqual(v["verdict"], "ran", v)
        v = self.D.tool_call("slack", "list_channels", [], "read", caller="broker", inp={"limit": 5},
                             rid="%016x" % 9, who="w" * 64)
        self.assertEqual(v["verdict"], "paused", v)
        self.assertIn("repeats_per_run", v["line"])


class ForwarderCount(Base):
    def fwd(self, count):
        return self.D.tool_call("trigpoint", "forwarder-github", refuse="forwarder", caller="broker", count=count)

    def test_m6_one_report_with_count_50_is_one_row_and_49_counted(self):
        self.g.start_job_run("trip")
        v = self.fwd(50)
        self.assertEqual(v["verdict"], "refused", v)
        rows = [r for r in self.calls() if r.get("tool") == "forwarder-github"]
        self.assertEqual(len(rows), 1)
        r = self.g.s["runs"][self.g.open_run()]
        self.assertEqual(r.get("refused_counted"), 49)
        self.assertEqual(r.get("tool_refused"), 50)
        self.fwd(10)                                     # the next minute's repeats: all counted, no row
        self.assertEqual(len([r for r in self.calls() if r.get("tool") == "forwarder-github"]), 1)
        self.assertEqual(self.g.s["runs"][self.g.open_run()].get("refused_counted"), 59)

    def test_m6_while_paused_one_row_and_the_rest_counted_onto_the_pause(self):
        self.k.pause("the owner", "cli", "x")
        v = self.fwd(50)
        self.assertEqual(v["verdict"], "paused", v)
        rows = [r for r in self.calls() if r.get("tool") == "forwarder-github"]
        self.assertEqual([r.get("why") for r in rows], ["paused"])
        self.assertEqual(self.g.s["paused_refusals"]["counted"], 49)


class DoorBatch(Base):
    def test_l2_a_long_batch_is_counted_never_dropped(self):
        items = [{"kind": "auth_refused", "digest": "%032x" % i, "agent": "-", "count": 1}
                 for i in range(L.DOOR_BATCH_MAX + 10)]
        out = self.g.door_refused(items, lost=0)
        self.assertEqual(out["written"], L.REFUSED_ROWS)          # rows up to the day's bound, the rest counted
        f = self.g._free_run()
        self.assertEqual(f.get("door_refused"), L.DOOR_BATCH_MAX + 10)
        self.assertEqual(f.get("refused_counted"), L.DOOR_BATCH_MAX + 10 - L.REFUSED_ROWS)


if __name__ == "__main__":
    unittest.main()
