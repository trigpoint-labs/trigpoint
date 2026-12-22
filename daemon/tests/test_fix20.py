# SPDX-License-Identifier: Apache-2.0
"""Round 19 hook specialist findings, each with the test that shows it fixed."""
import json
import os
import unittest

import kit  # noqa: F401 (puts the package on the path)

from trigpoint_daemon import tools as T
from trigpoint_daemon.cli import hook_call

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def gathered(server, tool, inp):
    return hook_call(json.dumps({"tool_name": "mcp__%s__%s" % (server, tool), "tool_input": inp}))[2]


def judged(tl, server, tool, inp):
    d = gathered(server, tool, inp)
    return d, T.judge(tl, server, tool, d)[0]


class Hook19(unittest.TestCase):
    def test_M1_a_project_named_by_one_field_holds_its_paths(self):
        tl = {"servers": {"gitlab": {"create_or_update_file": {"class": "write", "to": ["gitlab:acme/*"]},
                                     "push_files": {"class": "write", "to": ["gitlab:acme/*"]}}}}
        self.assertEqual(judged(tl, "gitlab", "create_or_update_file",
                                {"project_id": "evil/x", "file_path": "acme/notes.md"})[1], "refused")
        self.assertEqual(judged(tl, "gitlab", "push_files",
                                {"project_id": "evil/x", "files": [{"file_path": "acme/a.txt"}]})[1], "refused")
        d, v = judged(tl, "gitlab", "create_or_update_file", {"project_id": "acme/site", "file_path": "notes.md"})
        self.assertEqual((d, v), (["gitlab:acme/site", "gitlab:acme/site/notes.md"], "ran"))

    def test_M1_an_ssh_profile_is_a_place(self):
        tl = {"servers": {"ssh": {"sftp-upload": {"class": "write", "to": ["ssh:/srv/app", "ssh:build"]}}}}
        self.assertEqual(judged(tl, "ssh", "sftp-upload", {"remotePath": "/srv/app/x.sh", "profile": "prod-db"})[1],
                         "refused")
        self.assertEqual(judged(tl, "ssh", "sftp-upload", {"remotePath": "/srv/app/x.sh", "profile": "build"})[1],
                         "ran")

    def test_L5_an_owner_and_repo_pair_is_one_repo(self):
        tl = {"servers": {"github": {"create_issue": {"class": "write", "to": ["github:acme/*"]}}}}
        d, v = judged(tl, "github", "create_issue", {"owner": "acme", "repo": "site", "parent_owner": "acme",
                                                     "parent_repo": "lib"})
        self.assertEqual((d, v), (["github:acme/lib", "github:acme/site"], "ran"))
        d, v = judged(tl, "github", "create_issue", {"owner": "acme", "repo": "site", "parentOwner": "lib",
                                                     "parentRepo": "lib"})
        self.assertEqual(v, "refused")
        self.assertIn("github:lib/lib", d)

    def test_L1_a_date_under_a_path_is_a_path(self):
        d = gathered("filesystem", "move_file", {"source": "/home/agent/out/report.txt", "destination": "2026-12-03"})
        self.assertIn("filesystem:2026-12-03", d)
        d = gathered("calendar", "list", {"to": "2026-12-03T10:00"})
        self.assertIsNone(d)

    def test_L9_tools_that_act_where_their_input_doesnt_say_are_suggested_ask(self):
        tl = {"servers": {"github": {"pull_request_review_write": {"class": "write", "to": ["github:acme/*"]}},
                          "gmail": {"send_message": {"class": "send", "to": ["gmail:ops@example.com"]}},
                          "playwright": {"browser_click": {"class": "write", "any": 1},
                                         "browser_snapshot": {"class": "read", "any": 1}}}}
        s = T.suggest_ask(tl)
        self.assertIn(("github", "pull_request_review_write"), s)
        self.assertIn(("playwright", "browser_click"), s)
        self.assertNotIn(("playwright", "browser_snapshot"), s)
        with open(os.path.join(ROOT, "DAEMON_SPEC_V01.md"), encoding="utf-8") as f:
            self.assertIn("ignores a place field for some of its methods", " ".join(f.read().split()))


if __name__ == "__main__":
    unittest.main()
