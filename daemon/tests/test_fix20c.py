# SPDX-License-Identifier: Apache-2.0
"""Round 19 state specialist findings, each with the test that shows it fixed."""
import json
import os
import time
import unittest

from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import keeper as K
from trigpoint_daemon import limits as L
from trigpoint_daemon.core import Daemon
from trigpoint_disc import check as checker
from trigpoint_disc import fmt, jcs


class State19(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def state(self, *p):
        return os.path.join(self.rig.dir, "state", *p)

    def restart(self):
        self.D._stop = True
        D2 = Daemon(self.rig.place, self.rig.log_key, self.state(), clock=self.clock, watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        return D2

    def test_M5_rows_added_after_a_stop_with_rows_waiting_are_never_signed(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        with open(self.state("writing")) as f:
            self.assertEqual(json.load(f)["state"], "idle")
        # someone appends a row while the daemon is down
        from trigpoint_disc import place as PL
        PL.Place(self.rig.place).append("calls", "tool", {"server": "x", "tool": "y", "verdict": "ran"}, fmt.now())
        D2 = self.restart()
        self.assertIn("isn't what the daemon wrote", D2.k.unsound or "")

    def test_M5_rows_waiting_alone_still_heal(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        D2 = self.restart()
        self.assertIsNone(D2.k.unsound)
        self.assertEqual(checker.check(*checker.read_place(self.rig.place)).failures, [])

    def test_M2_a_stop_between_a_change_row_and_its_member_writes_the_member_at_start(self):
        caps = dict(jcs.loads(self.k.P().read("lock/caps.json")), day_cents=701)
        d, h, _ = self.k.propose("caps", {"caps": caps})
        from trigpoint_disc import place as PL
        real = PL.Place._put

        def cut(self_, rel, data):
            if rel == "lock/caps.json":
                raise SystemExit("stopped before the member")
            return real(self_, rel, data)
        PL.Place._put = cut
        try:
            self.k.record(h, self.sign(self.full, h), "cli")
        except SystemExit:
            pass
        finally:
            PL.Place._put = real
        self.assertTrue(os.path.exists(self.state("change.pending")))
        D2 = self.restart()
        self.assertIsNone(D2.k.unsound)
        self.assertEqual(D2.gate.caps()["day_cents"], 701)
        self.assertEqual(checker.check(*checker.read_place(self.rig.place)).failures, [])

    def test_M1_writer_debris_from_a_cut_write_is_moved_out(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.k.flush()
        self.D._stop = True
        with open(os.path.join(self.rig.place, "logs", "~tmp-0123456789abcdef"), "wb") as f:
            f.write(b"half a write")
        os.makedirs(os.path.join(self.rig.place, "witness", "calls2"), exist_ok=True)
        with open(self.state("writing"), "w") as f:
            f.write(json.dumps({"state": "writing", "logs": {}}))
        D2 = self.restart()
        self.assertIsNone(D2.k.unsound)
        self.assertTrue(os.listdir(self.state("torn")))
        self.assertEqual(checker.check(*checker.read_place(self.rig.place)).failures, [])

    def test_M1_debris_with_an_idle_marker_is_never_moved(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.D._stop = True
        with open(os.path.join(self.rig.place, "logs", "~tmp-0123456789abcdef"), "wb") as f:
            f.write(b"planted")
        D2 = self.restart()
        self.assertTrue(D2.k.unsound)

    def test_M4_a_door_check_past_its_deadline_holds_nothing(self):
        n = len(self.g.s.get("holds") or {})
        with self.assertRaises(L.Late):
            self.g.check("m", 100, deadline=time.time() - 1)
        self.assertEqual(len(self.g.s.get("holds") or {}), n)

    def test_M3_a_clean_stop_lets_the_next_start_skip_the_whole_check(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.k.leave()
        self.assertTrue(os.path.exists(self.state("left.fp")))
        self.assertTrue(os.path.exists(self.state("checked.bin")))
        from trigpoint_disc import check as C
        real = C.check
        C.check = lambda *a, **k: (_ for _ in ()).throw(AssertionError("the whole check ran"))
        try:
            D2 = self.restart()
        finally:
            C.check = real
        self.assertIsNone(D2.k.unsound)
        self.assertFalse(os.path.exists(self.state("left.fp")))           # used once

    def test_M3_a_place_changed_after_a_clean_stop_is_checked_whole(self):
        self.k.leave()
        with open(os.path.join(self.rig.place, "lock", "caps.json"), "ab") as f:
            f.write(b" ")
        D2 = self.restart()
        self.assertTrue(D2.k.unsound)

    def test_L2_a_save_retries_a_state_changed_while_it_is_walked(self):
        import json as J
        real = J.dumps
        calls = {"n": 0}

        def flaky(*a, **k):
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("dictionary changed size during iteration")
            return real(*a, **k)
        J.dumps = flaky
        try:
            self.D.save()
        finally:
            J.dumps = real
        self.assertGreaterEqual(calls["n"], 2)


if __name__ == "__main__":
    unittest.main()
