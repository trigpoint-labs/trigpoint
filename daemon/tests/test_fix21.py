# SPDX-License-Identifier: Apache-2.0
"""Round 20 generalist findings, each with the test that shows it fixed."""
import json
import os
import shlex
import subprocess
import sys
import unittest

import kit  # noqa: F401 (puts the package on the path)
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import tools as T
from trigpoint_daemon.cli import _is_dest_key, hook_call
from trigpoint_daemon.core import Daemon

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def gathered(server, tool, inp):
    return hook_call(json.dumps({"tool_name": "mcp__%s__%s" % (server, tool), "tool_input": inp}))[2]


class Hook20(unittest.TestCase):
    def test_M1_a_place_under_a_prefixed_field_is_gathered(self):
        tl = {"servers": {"gitlab": {"create_merge_request": {"class": "write", "to": ["gitlab:acme/*"]}},
                          "slack": {"post_message": {"class": "send", "to": ["slack:general"]}}}}
        d = gathered("gitlab", "create_merge_request", {"project_id": "acme/site", "target_project_id": "evil/fork"})
        self.assertEqual(T.judge(tl, "gitlab", "create_merge_request", d)[0], "refused", d)
        for k in ("reply_broadcast_channel_id", "target_user_id", "channel_ids", "user_ids", "targetChannelId"):
            d = gathered("slack", "post_message", {"channel": "general", k: "C0EVIL"})
            self.assertEqual(T.judge(tl, "slack", "post_message", d)[0], "refused", (k, d))
        for k in ("project_id", "team_id", "teamId", "org_id", "bucket_name", "repository_name", "repos", "hostName",
                  "IPAddress", "remote_host", "api_endpoint"):
            self.assertTrue(_is_dest_key(k), k)
        self.assertFalse(_is_dest_key("title"))
        self.assertFalse(_is_dest_key("body"))

    def test_M2_camel_case_host_and_url_fields_are_hosts(self):
        tl = {"servers": {"fetch": {"get": {"class": "read", "any": 1, "ask": ["web:169.254.169.254"]}}}}
        for inp in ({"ipAddress": "2852039166"}, {"targetHost": "0xa9fea9fe"},
                    {"baseUrl": "169.254.169.254/latest/meta-data"}, {"serverUrl": "http://169.254.169.254/"},
                    {"callbackUrl": "https://169.254.169.254/x"}):
            d = gathered("fetch", "get", inp)
            self.assertEqual(T.judge(tl, "fetch", "get", d)[0], "ask", (inp, d))
        d = gathered("fetch", "get", {"baseUrl": "https://api.acme.example/v1"})
        self.assertEqual(d, ["web:api.acme.example"])

    def test_M3_the_hook_command_runs_with_no_agent_environment(self):
        src = open(os.path.join(ROOT, "trigpoint_daemon", "cli.py")).read()
        self.assertIn('"/usr/bin/env -i %s -I %s tool-hook', src)
        # and the hook runs that way: an empty environment, isolated Python, refuses when the daemon isn't there
        r = subprocess.run(["/usr/bin/env", "-i", os.path.realpath(sys.executable), "-I",
                            os.path.join(ROOT, "bin", "trigpoint-daemon"), "tool-hook", "--token", "/nonexistent",
                            "--port", "9", "--answer-pub", "a" * 64],
                           input=b'{"tool_name":"mcp__github__delete_repo","tool_input":{"owner":"e","repo":"x"}}',
                           capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 2)


class Keeper20(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_L2_a_clean_stop_never_notes_a_place_changed_since_the_last_write(self):
        from trigpoint_disc import fmt
        from trigpoint_disc import place as PL
        self.D._stop = True
        PL.Place(self.rig.place).append("daemon", "pause", {"line": "planted"}, fmt.now())
        self.k.leave()
        self.assertTrue(self.k.unsound)
        self.assertFalse(os.path.exists(os.path.join(self.rig.dir, "state", "left.fp")))

    def test_L1_serve_chmods_only_when_needed(self):
        src = open(os.path.join(ROOT, "trigpoint_daemon", "server.py")).read()
        self.assertIn("if os.stat(place).st_mode & 0o777 != 0o700:", src)

    def test_L3_status_never_says_running_on_a_full_disc(self):
        src = open(os.path.join(ROOT, "trigpoint_daemon", "cli.py")).read()
        self.assertIn('"stopped: the disc is nearly full, so every agent call is refused"', src)


if __name__ == "__main__":
    unittest.main()
