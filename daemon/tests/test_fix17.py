# SPDX-License-Identifier: Apache-2.0
"""Round 16 findings, each with the test that shows it fixed."""
import json
import unittest

from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import keeper as K
from trigpoint_daemon import tools as T
from trigpoint_daemon.cli import _web, hook_call


class RedTeam16(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_h1_every_spelling_of_a_marked_host_asks(self):
        tl = {"servers": {"web": {"fetch": {"class": "read", "any": 1, "ask": ["web:intranet.acme.example"]}}}}
        for v in ("https:/intranet.acme.example/secret", "https:intranet.acme.example/secret",
                  "http:intranet.acme.example", "intranet.acme.example/secret", "intranet.acme.example.",
                  "intranet.acme.example:8443", "https://x@intranet.acme.example/"):
            self.assertEqual(T.judge(tl, "web", "fetch", [_web(v)])[0], "ask", v)
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__web__fetch", "tool_input": {"host": "intranet.acme.example."}}))
        self.assertEqual(T.judge(tl, "web", "fetch", d)[0], "ask")
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__web__fetch", "tool_input": {
            "request": {"target_url": "https:/intranet.acme.example/x"}}}))
        self.assertEqual(T.judge(tl, "web", "fetch", d)[0], "ask")

    def test_h2_calls_stop_before_the_disc_is_full(self):
        self.run_start()
        self.k._members_n, self.k._members_at = 95000, 10 ** 12
        v = self.D.tool_call("github", "create_issue", "github:acme/x")
        self.assertEqual(v["verdict"], "refused")
        self.assertIn("nearly full", v["line"])
        self.assertTrue(self.D.today()["disc_full"])
        # the owner can still pause and lift
        self.D.pause("the owner", "cli", "x")
        d, h = self.k.lift_object()
        self.k.lift(h, self.sign(self.full, h), "local page")

    def test_m1_a_path_that_isnt_text_is_walked(self):
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__github__send", "tool_input": {
            "owner": "acme", "repo": "site", "path": ["https://evil.example/hook"]}}))
        self.assertIn("web:evil.example", d)

    def test_l1_a_hand_pause_holds_the_latch_while_it_reads_it(self):
        import inspect
        from trigpoint_daemon import core
        self.assertIn("with self.k.lock:", inspect.getsource(core.Daemon.pause))

    def test_l2_paths_and_branches_inside_a_repo_are_that_repo(self):
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__github__x", "tool_input": {
            "owner": "acme", "repo": "site", "paths": ["README.md"], "source": "feature-1", "target": "main"}}))
        self.assertTrue(all(x.startswith("github:acme/site") for x in d), d)



class Reader16(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_h1_a_lift_landing_during_calls_never_deadlocks(self):
        import threading
        import time as _t
        self.burst_pause()
        stop = [False]

        def calls():
            while not stop[0]:
                self.D.tool_call("github", "get_issue", "github:x/1")
        ts = [threading.Thread(target=calls, daemon=True) for _ in range(3)]
        for t in ts:
            t.start()
        d, h = self.k.lift_object()
        done = []
        lt = threading.Thread(target=lambda: done.append(self.k.lift(h, self.sign(self.full, h), "cli")), daemon=True)
        lt.start()
        lt.join(15)
        stop[0] = True
        for t in ts:
            t.join(15)
        self.assertTrue(done, "the lift never returned")
        self.assertFalse(any(t.is_alive() for t in ts), "a call thread is stuck")

    def test_l1_a_pattern_deeper_in_the_owners_space_is_allowed(self):
        self.assertIsNone(T.pattern_problem("github:acme/site/*", ["github:acme"]))
        self.assertIsNone(T.pattern_problem("github:acme/*", ["github:Acme"]))
        self.assertTrue(T.pattern_problem("github:acmex/*", ["github:acme"]))
        self.assertTrue(T.pattern_problem("github:acme/../*", ["github:acme"]))
        self.assertTrue(T.pattern_problem("web:acme.com.*", ["web:acme.com"]))


if __name__ == "__main__":
    unittest.main()
