# SPDX-License-Identifier: Apache-2.0
"""Round 26 fix reviewer's findings, each with the test that shows it fixed."""
import json
import os
import sys
import tempfile
import unittest

import kit  # noqa: F401 (puts the package on the path)
from trigpoint_disc import jcs
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import cli
from trigpoint_daemon import limits as L
from trigpoint_daemon import tools as T

PY = os.path.realpath("/usr/bin/python3") if os.path.exists("/usr/bin/python3") else os.path.realpath(sys.executable)
SCRIPT = os.__file__


class McpWarning(unittest.TestCase):
    def said(self, servers):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        self.addCleanup(os.unlink, f.name)
        json.dump({"mcpServers": servers}, f)
        f.close()
        return [w.split()[3] for w in cli._mcp_commands_unsafe(f.name)]

    @unittest.skipUnless(cli._root_owned(PY) and cli._root_owned(SCRIPT), "needs a root-owned python")
    def test_L1_what_loads_code_from_the_work_folder_is_warned_of(self):
        self.assertEqual(self.said({
            "ok_script": {"command": PY, "args": ["-I", SCRIPT]},
            "ok_module": {"command": PY, "args": ["-Im", "mcp_server"]},
            "dash_c": {"command": PY, "args": ["-c", "import mcp_server"]},
            "rel": {"command": PY, "args": ["server.py"]},
            "env_path": {"command": PY, "args": ["-I", SCRIPT], "env": {"PYTHONPATH": "."}},
            "wrapper": {"command": "/usr/bin/env", "args": ["npx", "x"]},
            "uv": {"command": "/usr/local/bin/uv", "args": ["run", "x"]},
            "not_root": {"command": tempfile.gettempdir() + "/x", "args": []},
            "remote": {"url": "https://example.invalid/mcp"}}),
            ["dash_c", "env_path", "not_root", "rel", "uv", "wrapper"])

    def test_L1_a_list_of_servers_is_said_not_crashed_on(self):
        f = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        self.addCleanup(os.unlink, f.name)
        json.dump({"mcpServers": [{"command": "npx"}]}, f)
        f.close()
        self.assertIn("isn't a block", cli._mcp_commands_unsafe(f.name)[0])


class RestTiming(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def props(self):
        return [p for p in self.D.proposals() if p["id"].startswith("tools-")]

    def test_L2_the_week_runs_from_the_owners_no(self):
        self.run_start()
        self.D.tool_call("slack", "post_message", "slack:general")
        self.g.end_job_run("trip")
        pid = self.props()[0]["id"]
        d, h, _ = self.k.propose("decline", {"id": pid, "reason": "not-now"})
        self.k.record(h, self.sign(self.full, h), "cli")
        self.clock.t += 6 * 86400                        # a weekly job next looks six days on
        self.run_start()
        v = self.D.tool_call("slack", "post_message", "slack:general")
        self.assertIn("said no to adding it this week", v["line"])
        self.g.end_job_run("trip")
        self.clock.t += 86400 + 60                       # a week and a minute after the no
        self.run_start()
        v = self.D.tool_call("slack", "post_message", "slack:general")
        self.assertNotIn("said no", v["line"])

    def test_L3_a_tool_put_on_the_list_by_hand_no_longer_rests_whole(self):
        self.run_start()
        self.D.tool_call("slack", "post_message", "slack:general")
        self.g.end_job_run("trip")
        pid = self.props()[0]["id"]
        d, h, _ = self.k.propose("decline", {"id": pid, "reason": "not-now"})
        self.k.record(h, self.sign(self.full, h), "cli")
        self.run_start()
        self.D.tool_call("slack", "post_message", "slack:general")      # notes the no
        self.g.end_job_run("trip")
        t = json.loads(json.dumps(TOOLS))
        t["servers"]["slack"] = {"post_message": {"class": "send", "to": ["slack:team"]}}
        self.set_caps(tools=t)
        self.run_start()
        v = self.D.tool_call("slack", "post_message", "slack:ops")
        self.assertNotIn("said no", v["line"])
        v = self.D.tool_call("slack", "post_message", "slack:general")
        self.assertIn("said no to adding it this week", v["line"])


class Unreadable(Base):
    caps_extra = {"tools": TOOLS}

    def test_L5_every_route_answers_under_an_unreadable_list(self):
        for bad in ({"limits": 7}, {"servers": ["x"]}, {"servers": {"github": "oops"}},
                    {"servers": {"github": {"get_issue": "oops"}}}, {"servers": {"g": {"t": {"class": "read",
                                                                                        "to": "g:x"}}}}):
            caps = dict(jcs.loads(self.k.P().read("lock/caps.json")), tools=bad)
            d, h, _ = self.k.propose("caps", {"caps": caps})
            self.k.record(h, self.sign(self.full, h), "cli")
            self.assertIsNone(T.readable(self.g.caps().get("tools")))
            self.g.unsigned()
            self.D.today()
            self.assertIn("can't be read", self.D.tool_call("github", "get_issue", "github:acme/a")["line"])


class Label(unittest.TestCase):
    def test_L4_the_check_fails_before_it_says_holds(self):
        src = open(cli.__file__).read()
        i = src.index("FAILS: what the file says it adds or removes")
        self.assertLess(i, src.index('print("checks out: the decision signs exactly this roles statement'))
        self.assertIn('.strip().lower().startswith("a standby approver")', src)


if __name__ == "__main__":
    unittest.main()
