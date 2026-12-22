# SPDX-License-Identifier: Apache-2.0
"""Joint review J24, the daemon's side: an allowed broker ask that no call takes (every holder gone; past 64 holders no
caller's close ends it) closes as gone ASK_GONE_S after the allow, with a row saying it didn't run (fix reviewer F-L4);
and agent-verdict counts a response only when the call it settles was forwarded in the look-back or the run (box team
BX-L1)."""
import time
import unittest

from test_broker_j15 import AGENT, ago
from test_broker_j16b import HAVE_DOOR, Base as VerdictBase
from test_broker_j22 import J22

from trigpoint_daemon.core import ASK_GONE_S, ASK_HOLDERS_MAX


class AllowNobodyTook(J22):
    def answered(self):
        self.k.flush()
        return [x["data"] for x in self.k.rows("calls") if x["type"] == "ask-answered"]

    def test_past_the_holders_an_allow_after_all_left_closes_with_a_row(self):
        self.g.start_job_run("trip")
        rids = ["%016x" % (i + 1) for i in range(ASK_HOLDERS_MAX + 1)]
        aid = self.ask(rids[0])["ask"]
        self.assertEqual(self.ask(rids[1])["ask"], aid)
        for r in rids[2:]:
            self.D._join_ask(aid, r)
        for r in rids:                                   # every caller leaves: none of their closes ends it
            self.D.ask_status(aid, gone=True, caller="broker", rid=r)
        self.assertEqual(self.D.S["asks"][aid]["status"], "waiting")
        self.clock.t += ASK_GONE_S - 5
        self.D._ask_decided(aid, "approved")            # the owner allows it within the 45 seconds
        self.clock.t += 10
        self.D._asks_waiting()
        self.assertEqual(self.D.S["asks"][aid]["status"], "approved")   # not yet: 10 s after the allow
        self.clock.t += ASK_GONE_S
        self.D._asks_waiting()
        self.assertEqual(self.D.S["asks"][aid]["status"], "gone")
        self.assertIn({"ask": aid, "answer": "allowed after the caller stopped waiting; it didn't run"}, self.answered())
        # and no call can take it after
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid=rids[0])["status"], "gone")

    def test_a_caller_not_named_leaving_never_ends_it_under_another(self):
        # two past the 64 kept by name: the first of them leaving (the named list empty by then) leaves it waiting
        self.g.start_job_run("trip")
        rids = ["%016x" % (i + 1) for i in range(ASK_HOLDERS_MAX + 2)]
        aid = self.ask(rids[0])["ask"]
        self.assertEqual(self.ask(rids[1])["ask"], aid)
        for r in rids[2:]:
            self.D._join_ask(aid, r)
        for r in rids[:-1]:
            self.D.ask_status(aid, gone=True, caller="broker", rid=r)
        self.assertEqual(self.D.S["asks"][aid]["status"], "waiting")
        self.D._ask_decided(aid, "approved")
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid=rids[-1])["status"], "approved")

    def test_an_allow_taken_in_time_runs(self):
        self.g.start_job_run("trip")
        aid = self.ask("a" * 16)["ask"]
        self.D._ask_decided(aid, "approved")
        self.clock.t += ASK_GONE_S - 1
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid="a" * 16)["status"], "approved")
        self.assertEqual(self.D.S["asks"][aid]["status"], "used")


GOOD = {"lane": "main", "status": 200, "finish": "end_turn", "parse_ok": True}


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class LateAnswer(VerdictBase):
    """Box team BX-L1: a late answer to an earlier run's call (its connection broke, relay_broken; the door's response
    row lands in this run) isn't this run's answer: a response counts only when the call it settles was forwarded in the
    look-back or the run."""

    def test_an_earlier_runs_call_answered_late_is_no_call_answered(self):
        t0 = round(ago(60), 3)
        self.rows([(AGENT, "forwarded", {"lane": "main", "fid": "old1", "ts": round(t0 - 300, 3)}),
                   (AGENT, "relay_broken", {"err": "x", "side": "client", "ts": round(t0 - 299, 3)}),
                   (AGENT, "response", dict(GOOD, settles="old1", ts=round(t0 + 1, 3)))])
        rc, line, err = self.verdict(t0, t0 + 10)
        self.assertEqual(rc, 4, (line, err))

    def test_a_call_of_the_run_or_the_look_back_counts(self):
        # a minute back, as the other verdict tests, and never before the boot (ago)
        t0 = round(ago(60), 3)
        self.rows([(AGENT, "forwarded", {"lane": "main", "fid": "lb", "ts": round(t0 - 1, 3)}),
                   (AGENT, "response", dict(GOOD, settles="lb", ts=round(t0 + 1, 3)))])
        self.assertEqual(self.verdict(t0, t0 + 10)[0], 0)
        self.setUp()
        self.rows([(AGENT, "forwarded", {"lane": "main", "fid": "f1", "ts": round(t0 + 1, 3)}),
                   (AGENT, "response", dict(GOOD, settles="f1", ts=round(t0 + 2, 3)))])
        self.assertEqual(self.verdict(t0, t0 + 10)[0], 0)


if __name__ == "__main__":
    unittest.main()
