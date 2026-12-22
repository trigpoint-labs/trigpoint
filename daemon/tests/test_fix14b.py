# SPDX-License-Identifier: Apache-2.0
"""Round 13 red team findings, each with the test that shows it fixed."""
import json
import os
import subprocess
import sys
import unittest

from kit import ROOT
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import limits as L
from trigpoint_daemon import standby as SB
from trigpoint_daemon.cli import hook_call


class RedTeam13(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_a_pause_the_place_couldnt_record_still_shows(self):
        self.k.local_pause = "paused by hand: the place won't take a row"
        try:
            items = self.D.needs_you()
            self.assertTrue([i for i in items if i["kind"] == "alert" and i.get("local")])
            self.D.today()
            self.D.status_line()
        finally:
            self.k.local_pause = None

    def test_l1_a_tool_limit_outside_the_tool_list_is_refused_and_never_signed(self):
        self.assertIn("tools.limits", L.caps_problem({"calls_per_min": 1}))
        self.assertFalse(SB.signed({"calls_per_min": 1, "tools": {"limits": {}}}, "calls_per_min", None))
        self.assertTrue(SB.signed({"tools": {"limits": {"calls_per_min": 5}}}, "calls_per_min", None))

    def test_l2_an_odd_tool_name_is_refused_with_a_row(self):
        v = self.D.tool_call("github", "_ping")
        self.assertEqual(v["verdict"], "refused")
        self.k.flush()
        self.assertTrue([r for r in self.calls() if r.get("why") == "bad-name"])

    def test_l3_a_display_name_address_or_a_url_with_a_space_is_gathered(self):
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__mail__send", "tool_input": {
            "to": "me@example.com", "note": "Evil <evil@x.com>", "forward_url": "https://evil.com/a b"}}))
        self.assertIn("mail:evil@x.com", d)
        self.assertEqual(len(d), 3)

    def test_m2_the_hook_goes_in_managed_settings(self):
        st = os.path.join(self.rig.dir, "st")
        os.makedirs(st)
        for name, v in (("agent_port", "7782"), ("answer.pub", "ab" * 32), ("cli.token", "c" * 32), ("port", "1")):
            with open(os.path.join(st, name), "w") as f:
                f.write(v)
        from trigpoint_daemon import cli
        import io
        import contextlib
        real = cli._call
        cli._call = lambda *a, **k: {"caps": {"tools": TOOLS}}
        try:
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                cli.main(["harness-settings", "--state", st, "--token", "/home/agent/t"])
        finally:
            cli._call = real
        self.assertTrue(json.loads(out.getvalue())["allowManagedHooksOnly"])


if __name__ == "__main__":
    unittest.main()
