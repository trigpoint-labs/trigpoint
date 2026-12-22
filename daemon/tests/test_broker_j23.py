# SPDX-License-Identifier: Apache-2.0
"""Joint review J23, the daemon's side: a call that joins a shared ask is saved as its holder at once (generalist G-L3),
so a restart in between never lets another holder's leaving close the ask under it."""
import os
import unittest

from test_broker_j22 import J22

from trigpoint_daemon.core import Daemon


class JoinSaved(J22):
    def test_a_restart_keeps_the_second_holder(self):
        self.D.S["devices"] = [d for d in self.D.S["devices"] if "inbox_seed" in d]   # the test's own phone
        self.D.save()
        self.g.start_job_run("trip")
        aid = self.ask("a" * 16)["ask"]
        self.assertEqual(self.ask("b" * 16)["ask"], aid)
        # the daemon stops right after the second was told: nothing more saved (a crash, a kill)
        self.D._stop = True
        D2 = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock,
                    watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        self.D, self.k, self.g = D2, D2.k, D2.gate
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", rid="a" * 16)["status"], "waiting")
        self.assertEqual(self.D.S["asks"][aid]["status"], "waiting")
        self.D.ask_status(aid, gone=True, caller="broker", rid="b" * 16)
        self.assertEqual(self.D.S["asks"][aid]["status"], "gone")


    def test_past_the_holders_it_keeps_no_close_ends_it(self):
        # F-L3: the 65th identical call isn't kept by name; no caller's leaving closes the ask under it
        from trigpoint_daemon.core import ASK_HOLDERS_MAX
        self.g.start_job_run("trip")
        rids = ["%016x" % (i + 1) for i in range(ASK_HOLDERS_MAX + 1)]
        aid = self.ask(rids[0])["ask"]
        self.assertEqual(self.ask(rids[1])["ask"], aid)
        for r in rids[2:]:
            self.D._join_ask(aid, r)                     # as the shared path does for each identical call told
        for r in rids[:ASK_HOLDERS_MAX]:
            self.D.ask_status(aid, gone=True, caller="broker", rid=r)
        self.assertEqual(self.D.S["asks"][aid]["status"], "waiting")       # the 65th still holds it
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid=rids[-1])["status"], "waiting")



class LiftShow(J22):
    """The release tree's AGENTS.md lifted a pause by calling the CLI's private _call: `trigpoint-daemon lift show`
    writes the open lift's decision (the local page's own GET, no new authority); an approver key signs it with the
    disc's own approve, and owner-approval records it."""

    def cli(self, *argv):
        import contextlib
        import io
        import sys
        from trigpoint_daemon import cli

        def call(state, method, path, body=None, **k):
            from trigpoint_daemon.core import Refused
            try:
                return route(method, path, body)
            except Refused as e:
                print("refused: %s" % e, file=sys.stderr)
                raise SystemExit(1)

        def route(method, path, body):
            if (method, path) == ("GET", "latch/lift"):
                return self.D.lift_view()
            if (method, path) == ("GET", "latch/keep"):
                return self.D.lift_view("keep")
            if (method, path) == ("POST", "approvers/owner-approval"):
                return self.D.record_owner_approval(body)
            raise AssertionError((method, path))
        real = cli._call
        cli._call = call
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    rc = cli.main(list(argv))
                except SystemExit as e:
                    rc = e.code
        finally:
            cli._call = real
        return rc, out.getvalue(), err.getvalue()

    def test_show_sign_record(self):
        import json
        self.D.pause("a test pause", "cli")
        out = os.path.join(self.rig.dir, "lift.decision.json")
        rc, so, se = self.cli("lift", "show", "--state", self.rig.dir, "--out", out)
        self.assertEqual(rc in (0, None), True, se)
        self.assertIn("a test pause", so)
        self.assertIn("owner-approval", so)
        d = json.load(open(out))
        self.assertEqual(d["decision"]["item"], "lift")
        # signed where the key is, with the disc's own library (its approve signs the disc's own decisions only)
        from trigpoint_disc import approval, roles
        appr = os.path.join(self.rig.dir, "lift.approval.json")
        sig = roles.LocalKey.from_file(self.rig.owner_key).approve(approval.decision_hash(d["decision"]))
        json.dump({"decision": d["decision"], "approval": sig}, open(appr, "w"))
        rc, so, se = self.cli("owner-approval", appr, "--state", self.rig.dir)
        self.assertIn(rc, (0, None), se)
        self.assertIn("recorded", so)
        self.assertFalse(self.k.latch()["paused"])

    def test_nothing_to_lift(self):
        rc, so, se = self.cli("lift", "show", "--state", self.rig.dir)
        self.assertNotIn(rc, (0, None))

    def test_no_build_machine_path_in_the_tests(self):
        here = os.path.dirname(os.path.abspath(__file__))
        mine = "/home/" + "claude/"
        for f in sorted(os.listdir(here)):
            if f.endswith((".py", ".json", ".js")):
                with open(os.path.join(here, f), encoding="utf-8") as fh:
                    self.assertNotIn(mine, fh.read(), f)


if __name__ == "__main__":
    unittest.main()
