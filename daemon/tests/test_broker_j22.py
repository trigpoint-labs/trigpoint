# SPDX-License-Identifier: Apache-2.0
"""Joint review J22, the daemon's side: one judgement per call when an answer is lost (L4, generalist G-L2): a check
is idempotent by its request id, kept over a restart, and a stop by that id writes no second row; an ask closes only
when no call told to wait on it is left (L5)."""
import os
import shutil
import tempfile
import unittest

from test_approvals import Base
from test_broker_j19 import BROKER_MAPS, sha
from test_broker_j20 import TL, page

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T

from trigpoint_daemon.core import Daemon, Refused

CAPS = {"tools": {"own": ["github:acme"], "servers": {"github": {
    "create_issue": {"class": "write", "to": ["github:acme/site"]},
    "delete_repository": {"class": "delete", "to": ["github:acme/*"], "ask": 1}}},
    "limits": {"calls_per_min": 200}}}


class J22(Base):
    caps_extra = CAPS

    def restart(self):
        self.D.S["devices"] = [d for d in self.D.S["devices"] if "inbox_seed" in d]   # the test's own phone
        self.D.save()
        self.D._stop = True
        D2 = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock,
                    watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        self.D, self.k, self.g = D2, D2.k, D2.gate
        return D2

    def refused(self, rid):
        return self.D.tool_call("github", "create_issue", ["github:evil/x"], "write", caller="broker",
                                inp={"owner": "evil", "repo": "x"}, rid=rid)

    def ask(self, rid, who="w" * 64):
        return self.D.tool_call("github", "delete_repository", ["github:acme/s"], "delete", caller="broker",
                                inp={"owner": "acme", "repo": "s"}, rid=rid, who=who)

    def tool_rows(self):
        return [r for r in self.calls() if r.get("server") == "github"]


class OneJudgement(J22):
    """L4, G-L2: a check judged refused (or paused) whose answer was lost: the broker's stop by its request id is told
    the verdict, and no row is written; asked again, the check gets the same verdict and no row; a restart in between
    changes neither."""

    def test_a_refused_check_stopped_by_its_id(self):
        self.g.start_job_run("trip")
        rid = "e" * 16
        v = self.refused(rid)
        self.assertEqual(v["verdict"], "refused")
        n = len(self.tool_rows())
        got = self.D.broker_stopped(call=rid, refuse="unconfirmed")
        self.assertEqual(got["judged"], "refused")
        self.assertTrue(got["ok"])
        self.assertEqual(got["line"], v["line"])
        self.assertEqual(len(self.tool_rows()), n)
        again = self.refused(rid)
        self.assertEqual(again["verdict"], "refused")
        self.assertEqual(len(self.tool_rows()), n)

    def test_over_a_restart(self):
        self.g.start_job_run("trip")
        rid = "f" * 16
        self.refused(rid)
        a = self.ask("a" * 16)
        n = len(self.tool_rows())
        self.restart()
        self.assertFalse(getattr(self.D, "_rids", None))
        got = self.D.broker_stopped(call=rid, refuse="unconfirmed")
        self.assertEqual(got["judged"], "refused")
        self.assertEqual(self.refused(rid)["verdict"], "refused")
        self.assertEqual(self.D.broker_stopped(call="a" * 16, refuse="unconfirmed"), {"ok": True, "ask": a["ask"]})
        b = self.ask("a" * 16)
        self.assertEqual((b["verdict"], b["ask"]), ("ask", a["ask"]))
        self.assertEqual(len(self.tool_rows()), n)

    def test_a_check_never_judged_is_still_no_such_call(self):
        with self.assertRaises(Refused):
            self.D.broker_stopped(call="9" * 16, refuse="unconfirmed")

    def test_kept_half_an_hour(self):
        self.g.start_job_run("trip")
        rid = "d" * 16
        self.refused(rid)
        self.D._rids = {}
        self.clock.t += self.g.JUDGED_KEPT_S + 1
        with self.assertRaises(Refused):
            self.D.broker_stopped(call=rid, refuse="unconfirmed")


class AskHolders(J22):
    """L5: two identical calls share one ask; one lets go (its answer lost, then busy; or it stopped waiting): the
    ask stays open for the other, counted as it was told to wait, not when it started waiting."""

    def test_open_while_another_holds_it(self):
        self.g.start_job_run("trip")
        a, b = self.ask("a" * 16), self.ask("b" * 16)
        self.assertEqual(a["ask"], b["ask"])
        aid = a["ask"]
        self.assertEqual(self.D.broker_stopped(call="a" * 16, refuse="unconfirmed"), {"ok": True, "ask": aid})
        got = self.D.ask_status(aid, gone=True, caller="broker", rid="a" * 16)
        self.assertEqual(got["status"], "waiting")
        self.assertEqual(self.D.S["asks"][aid]["status"], "waiting")
        # the other lets go too: now it closes
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", rid="b" * 16)["status"], "gone")
        self.assertEqual(self.D.S["asks"][aid]["status"], "gone")

    def test_the_last_to_let_go_closes_it_mine_or_not(self):
        # two callers leaving together, each told by its broker that the other still waits (mine): never left open
        self.g.start_job_run("trip")
        aid = self.ask("a" * 16)["ask"]
        self.ask("b" * 16)
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", rid="b" * 16, mine=True)["status"],
                         "waiting")
        self.D.ask_status(aid, gone=True, caller="broker", rid="a" * 16, mine=True)
        self.assertEqual(self.D.S["asks"][aid]["status"], "gone")

    def test_a_stranger_rid_never_closes_it(self):
        self.g.start_job_run("trip")
        aid = self.ask("a" * 16)["ask"]
        self.D.ask_status(aid, gone=True, caller="broker", rid="c" * 16)
        self.assertEqual(self.D.S["asks"][aid]["status"], "waiting")

    def test_the_one_holder_closes_it(self):
        self.g.start_job_run("trip")
        aid = self.ask("a" * 16)["ask"]
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", rid="a" * 16)["status"], "gone")

    def test_an_allow_waits_for_the_holder_still_there(self):
        self.g.start_job_run("trip")
        aid = self.ask("a" * 16)["ask"]
        self.ask("b" * 16)
        self.D._ask_decided(aid, "approved")
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", rid="a" * 16)["status"], "approved")
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid="b" * 16)["status"], "approved")
        self.assertEqual(self.D.S["asks"][aid]["status"], "used")


class PinsSaid(J22):
    """Box team BX-M1 (the third time status wording guessed): the broker says its pinned maps' hashes, and whether
    each pin holds, when it starts and after each pin; status and the page say what judge does with what the daemon
    holds then, never "unmatched" or "unknown" after an upgrade the broker has started on. The box team's upgrade case
    (scratch_boxrt/sd_trial/upg.sh, sections 4 to 6): a map changed by B's upgrade block, the broker restarted on it
    (its pin doesn't hold), then pinned again, then the agent's first call."""

    def setUp(self):
        super().setUp()
        d = tempfile.mkdtemp(prefix="tpd-j22-")
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(os.path.join(BROKER_MAPS, "github.json"), os.path.join(d, "github.json"))
        self.addCleanup(setattr, T, "MAPS_DIR", T.MAPS_DIR)
        self.addCleanup(T.PINNED_MAPS.clear)
        self.addCleanup(T.BROKER_PINS.clear)
        T.MAPS_DIR = d
        T.PINNED_MAPS.clear()
        T.BROKER_PINS.clear()
        self.map = os.path.join(d, "github.json")

    def kinds(self):
        return {t: k for _, t, _, k in T.ask_notes(TL)}

    def test_the_upgrade_case(self):
        old = sha(self.map)
        self.assertEqual(set(self.kinds().values()), {"unknown"})          # the broker never started yet
        self.D.broker_maps({"github": {"sha256": old, "holds": True}})       # it starts: known before any check
        self.assertEqual(self.kinds()["issue_read"], "none")
        self.assertEqual(self.kinds()["get_commit"], "reaching")
        # B's upgrade block: the new map on disk, the broker restarted on it; its pin doesn't hold (the map changed)
        with open(self.map, "ab") as f:
            f.write(b" ")
        self.D.broker_maps({"github": {"sha256": old, "holds": False}})
        self.assertEqual(set(self.kinds().values()), {"unpinned"})
        lines = cli.ask_lines(T.ask_notes(TL)) + cli.shape_lines(T.shape_notes(TL))
        for x in lines:
            self.assertNotIn("isn't known until", x)
            self.assertNotIn("first check", x)
        self.assertTrue(any("refuses every call" in x for x in lines))
        # pinned again: the broker says the new hash, and status says what judge then does, before any call
        new = sha(self.map)
        self.D.broker_maps({"github": {"sha256": new, "holds": True}})
        self.assertEqual(self.kinds()["issue_read"], "none")
        self.assertEqual(T.judge(TL, "github", "issue_read", ["github:acme/site"])[0], "ran")
        self.assertEqual(T.judge(TL, "github", "get_commit", ["github:acme/site"])[0], "ask")
        # kept over a daemon restart
        self.restart()
        T.PINNED_MAPS.clear()
        T.BROKER_PINS.clear()
        self.restart()
        self.assertEqual(self.kinds()["issue_read"], "none")
        self.assertEqual(self.D.S["pinned_maps"]["github"], new)

    def test_a_pin_said_not_to_hold_holds_again_on_a_check(self):
        old = sha(self.map)
        self.D.broker_maps({"github": {"sha256": old, "holds": False}})
        self.assertEqual(self.kinds()["issue_read"], "unpinned")
        self.g.start_job_run("trip")
        self.D.tool_call("github", "issue_read", ["github:acme/site"], "read", caller="broker",
                         inp={"owner": "acme"}, rid="1" * 16, map_sha256=old)
        self.assertEqual(self.kinds()["issue_read"], "none")

    def test_what_isnt_a_report_changes_nothing(self):
        for bad in (None, [], {"GitHub!": {"sha256": "0" * 64}}, {"github": "x"}, {"github": {"sha256": "zz"}}):
            self.D.broker_maps(bad)
        self.assertEqual(set(self.kinds().values()), {"unknown"})
        self.D.broker_maps({"github": {"sha256": None, "holds": True}})      # no pin at all: it doesn't hold
        self.assertEqual(set(self.kinds().values()), {"unpinned"})

    def test_the_page_says_the_same(self):
        p = page()
        self.assertIn(cli.ASK_KINDS["unpinned"], p)
        for x in cli.shape_lines([("github", "a", "to", "github:x/y/z", "unpinned")]):
            self.assertIn(x.rsplit(": github/", 1)[0], p)
        src = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "trigpoint_daemon",
                                "server.py")).read()
        self.assertIn("parts == ['broker', 'maps']", src)


if __name__ == "__main__":
    unittest.main()
