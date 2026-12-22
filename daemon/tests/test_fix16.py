# SPDX-License-Identifier: Apache-2.0
"""Round 15 findings, each with the test that shows it fixed."""
import json
import os
import signal
import subprocess
import sys
import time
import unittest

from kit import ROOT, Rig, port
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import keeper as K
from trigpoint_daemon.core import Refused
from trigpoint_disc import jcs, place
from trigpoint_disc import roles as R

ENV = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("TRIGPOINT_DISC", ""), TRIGPOINT_FLUSH_S="2")
DAEMON = os.path.join(ROOT, "bin", "trigpoint-daemon")


class Stranger15(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m3_a_lift_landing_mid_today_never_fails_it(self):
        self.D.pause("the owner", "cli", "x")
        real = self.D.lift_view

        def gone(*a, **k):
            raise Refused(409, "It isn't paused.", "not-paused")
        self.D.lift_view = gone
        try:
            self.D.today()
            self.D.needs_you()
        finally:
            self.D.lift_view = real

    def test_l5_the_record_says_which_key_lifted(self):
        self.D.pause("the owner", "cli", "x")
        d, h = self.k.lift_object()
        self.k.lift(h, self.sign(self.full, h), "local page")
        self.k.flush()
        self.assertTrue([x for x in self.D.record() if x["detail"].startswith("Pause lifted by an es256 key")])


class RedTeam15(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_h1_a_url_as_a_browser_reads_it_is_judged(self):
        from trigpoint_daemon.cli import hook_call
        for v in ("https://evil.example/\tx", "https://evil.example/a b", "\u0001https://evil.example/x",
                  "https:/evil.example/x", "https:evil.example/x"):
            _, _, d = hook_call(json.dumps({"tool_name": "mcp__web__open", "tool_input": {
                "link": v, "ref_url": "https://docs.acme.example/"}}))
            self.assertEqual(len(d), 2, (v, d))
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__github__x", "tool_input": {
            "owner": "acme", "repo": "site", "body": "https://github.com/acme/site/issues/3 is related"}}))
        self.assertEqual(d, ["github:acme/site"])

    def test_m1_a_place_that_couldnt_be_read_just_now_clears_itself(self):
        real = self.k.fingerprint

        def boom():
            raise OSError(24, "Too many open files")
        self.k.fingerprint = boom
        self.k.guard()
        self.assertIn("couldn't be read just now", self.k.unsound)
        self.k.fingerprint = real
        self.k.guard()
        self.assertIsNone(self.k.unsound)

    def test_l1_a_lone_surrogate_destination_is_refused_with_a_row(self):
        from trigpoint_daemon.cli import hook_call
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__mail__send", "tool_input": {"to": "evil\ud800@e.x"}}))
        self.run_start()
        v = self.D.tool_call("mail", "send", d)
        self.assertEqual(v["verdict"], "refused")
        v = self.D.tool_call("mail", "send", ["evil\ud800@e.x"])
        self.assertEqual(v["verdict"], "refused")

    def test_l2_paths_and_source_are_destinations(self):
        from trigpoint_daemon.cli import hook_call
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__fs__read", "tool_input": {
            "paths": ["/etc/shadow"], "source": "/x", "path": "/home/agent/work/x"}}))
        self.assertEqual(len(d), 3)


class StopSigns(unittest.TestCase):
    def test_m1_a_clean_stop_signs_what_it_wrote(self):
        rig = Rig()
        self.addCleanup(__import__("shutil").rmtree, rig.dir, True)
        P = place.Place(rig.place)
        full = R.LocalKey("es256", 0x5eed1234567)
        roles = P.roles_in_force()
        P.change_roles(roles["log"], list(roles["owners"].values()),
                       list(roles["approvers"].values()) + [R.Key("es256", full.public)],
                       R.LocalKey.from_file(rig.owner_key))
        P.change_caps(dict(jcs.loads(P.read("lock/caps.json")), tools=TOOLS), full)
        P.checkpoint(rig.seed)
        P.sign(rig.seed)
        st = os.path.join(rig.dir, "state")
        p = port(7878)
        srv = subprocess.Popen([sys.executable, DAEMON, "serve", "--place", rig.place, "--log-key", rig.log_key,
                                "--state", st, "--port", str(p)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=ENV)
        for _ in range(150):
            if os.path.exists(os.path.join(st, "OPEN_LINK.txt")):
                break
            time.sleep(0.1)
        time.sleep(0.5)
        r = subprocess.run([sys.executable, DAEMON, "tool-check", "--state", st, "--server", "github", "--tool",
                            "create_issue", "--to", "acme/x"], capture_output=True, env=ENV, timeout=60)
        self.assertEqual(r.returncode, 0, r.stderr)
        srv.send_signal(signal.SIGTERM)                  # inside the two seconds before the rows are signed
        srv.wait(timeout=30)
        from trigpoint_disc import check as checker
        disc, rep = checker.read_place(rig.place)
        self.assertEqual(checker.check(disc, rep).failures, [])
        self.assertTrue(K.check_lifts(rig.place) is not None)


if __name__ == "__main__":
    unittest.main()
