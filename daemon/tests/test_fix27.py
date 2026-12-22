# SPDX-License-Identifier: Apache-2.0
"""Round 25 fix reviewer's findings, each with the test that shows it fixed."""
import json
import os
import tempfile
import unittest

import kit  # noqa: F401 (puts the package on the path)
from trigpoint_disc import jcs
from test_approvals import TOOLS, Base, Tools
from test_fix26 import Routes, js

from trigpoint_daemon import cli
from trigpoint_daemon import limits as L


class Rest(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def tools_props(self):
        return [p for p in self.D.proposals() if p["id"].startswith("tools-")]

    def propose_slack(self, place="slack:general"):
        self.run_start()
        v = self.D.tool_call("slack", "post_message", place)
        self.g.end_job_run("trip")
        return v

    def test_M1_a_proposal_accepted_then_closed_rests_like_a_declined_one(self):
        self.propose_slack()
        pid = self.tools_props()[0]["id"]
        d, h, _ = self.k.propose("accept", {"id": pid})
        self.k.record(h, self.sign(self.full, h), "cli")
        self.D.close_unput(pid, "cli")
        v = self.propose_slack()
        self.assertIn("The owner said no to adding it this week", v["line"])
        self.assertEqual(len(self.tools_props()), 1)

    def test_L4_an_unlisted_tool_said_no_to_rests_at_any_place(self):
        self.propose_slack()
        pid = self.tools_props()[0]["id"]
        d, h, _ = self.k.propose("decline", {"id": pid, "reason": "not-now"})
        self.k.record(h, self.sign(self.full, h), "cli")
        v = self.propose_slack("slack:random")
        self.assertIn("said no to adding it this week", v["line"])
        self.assertEqual(len(self.tools_props()), 1)

    def test_L4_a_listed_tool_rests_only_at_the_place_said_no_to(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:other/a")
        self.g.end_job_run("trip")
        pid = self.tools_props()[0]["id"]
        d, h, _ = self.k.propose("decline", {"id": pid, "reason": "not-now"})
        self.k.record(h, self.sign(self.full, h), "cli")
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:other/a", "github:other/b"])
        self.assertIn("Not github:other/a: the owner said no to it this week", v["line"])

    def test_L8_rests_past_their_week_are_dropped(self):
        self.g.s["tools_declined"] = {"x/y>": self.clock.t - L.DECLINED_S - 1, "x/z>": self.clock.t}
        self.g._note_declines()
        self.assertEqual(list(self.g.s["tools_declined"]), ["x/z>"])


class OutsideLift(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_G_M1_lifting_the_outside_send_limit_leaves_the_runs_own_holding(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500, "sends_per_run": 4,
                                                "sends_per_run_outside": 1}))
        self.run_start()
        self.D.tool_call("github", "get_issue", "github:acme/a")             # outside content
        self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "ran")
        v = self.D.tool_call("github", "post", "slack:acme/general")
        self.assertIn("sends_per_run_outside", v["line"])
        d, h = self.k.lift_object()
        self.k.lift(h, self.sign(self.full, h), "cli")
        # the send that paused wasn't sent (round 26 generalist L1): three more run, the 5th send pauses
        for _ in range(3):
            self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "ran")
        v = self.D.tool_call("github", "post", "slack:acme/general")
        self.assertEqual(v["verdict"], "paused")
        self.assertIn("would make 5 in one run", v["line"])
        self.assertIn("over the 4 sends_per_run limit", v["line"])

    def test_G_L2_an_unreadable_tool_list_refuses_plainly_and_the_limits_page_answers(self):
        from trigpoint_daemon import tools as T
        p = self.k.P()
        caps = dict(jcs.loads(p.read("lock/caps.json")), tools={"servers": {"github": "oops"}})
        d, h, _ = self.k.propose("caps", {"caps": caps})
        self.k.record(h, self.sign(self.full, h), "cli")
        self.run_start()
        v = self.D.tool_call("github", "get_issue", "github:acme/a")
        self.assertIn("the signed tool list can't be read", v["line"])
        self.assertEqual(T.suggest_ask(self.g.tools()), [])
        self.g.end_job_run("trip")
        self.assertFalse([x for x in self.D.proposals() if x["id"].startswith("tools-")])


class Small(unittest.TestCase):
    def test_L1_runners_and_relative_paths_are_warned_of(self):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        self.addCleanup(os.unlink, f.name)
        json.dump({"mcpServers": {
            "a": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-github"]},
            "b": {"command": "/usr/local/bin/mcp-server-github"},
            "c": {"command": "/usr/bin/node", "args": ["server/index.js"]},
            "d": {"command": "/usr/bin/python3", "args": ["-m", "mcp_server"]},
            "e": {"command": "/usr/bin/python3", "args": ["-I", "-m", "mcp_server"]},
            "f": {"url": "https://example.invalid/mcp"}}}, f)
        f.close()
        said = cli._mcp_commands_unsafe(f.name)
        # b names a program that isn't there, so root can't be shown to own it: warned too (round 26 L1)
        self.assertEqual([w.split()[3] for w in said], ["a", "b", "c", "d"])
        self.assertEqual(cli._mcp_commands_unsafe("/nonexistent/managed-mcp.json"), [])

    def test_L7_lists_on_the_page(self):
        self.assertIn("a job's models: [] lets no model run",
                      js("web/console/console.js", "changeLine", "changeLine({what:'tools.servers.s.t.ask',now:[],after:null})"))

    def test_L5_a_bare_tool_with_an_ask_list_asks_for_a_no_place_call(self):
        from trigpoint_daemon import tools as T
        t = {"servers": {"s": {"search": {"class": "read", "ask": ["s:secret"]}}}}
        self.assertEqual(T.judge(t, "s", "search", [])[0], "ask")


class Fragment(Routes):
    def test_L6_a_redirect_carrying_a_fragment_or_query_is_refused(self):
        import http.server
        import threading
        import shutil
        import subprocess
        import sys
        from kit import ROOT
        dist = os.path.join(tempfile.mkdtemp(), "pages")
        self.addCleanup(shutil.rmtree, os.path.dirname(dist), True)
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), dist], check=True,
                       capture_output=True)

        class Pages(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "/phone/#m=evil&n=1")
                    self.end_headers()
                    return
                return super().do_GET()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", kit.free_port()), lambda *a, **k: Pages(*a, directory=dist, **k))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        out = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), "--check",
                              "http://127.0.0.1:%d" % srv.server_address[1], "0" * 64], capture_output=True,
                             text=True, env=dict(os.environ, TP_BUILD_DIR=dist)).stdout
        self.assertIn("ROUTE / redirects to", out)


if __name__ == "__main__":
    unittest.main()
