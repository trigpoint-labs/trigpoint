# SPDX-License-Identifier: Apache-2.0
"""Joint review J9, the daemon's side: the agent's log in a folder root owns (item 1), the agent's unit never started
by itself and a task never run twice (item 2), the hook names push_files at its paths (item 4), harness-settings runs
without the disc's library and DEPLOY writes it with care (item 7), the door from pinned source (item 8), the refusal
line for an unreadable list (item 9), door.env made 0600 first (item 14), and DEPLOY's steps."""
import json
import os
import subprocess
import sys
import unittest

import test_approvals as TA
from kit import ROOT

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def hook(tool, **inp):
    return cli.hook_call(json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": inp}))


class Hook(unittest.TestCase):
    # item 4
    def test_push_files_is_named_at_its_paths_through_the_hook_too(self):
        base = dict(owner="acme", repo="site", branch="main", message="m")
        _, _, d = hook("push_files", files=[{"path": "docs/a.md", "content": "x"},
                                            {"path": "docs/b/c.md", "content": "y"}], **base)
        self.assertEqual(d, ["github:acme/site/docs/a.md", "github:acme/site/docs/b/c.md"])
        tl = {"servers": {"github": {"push_files": {"class": "write", "to": ["github:acme/site/docs/*"]}}}}
        self.assertEqual(T.judge(tl, "github", "push_files", d)[0], "ran")
        # files it can't read whole: refused, as at the broker (J10 item 1 replaced the repo's own place with the mark)
        for files in ([], [{"content": "x"}], "docs/a.md", [{"path": "docs/a.md"}, "x"]):
            _, _, d = hook("push_files", files=files, **base)
            self.assertIn(cli.PATH_REFUSED, d, files)
        # create_or_update_file and delete_file name their one path, as before
        self.assertEqual(hook("delete_file", path="docs/a.md", **base)[2], ["github:acme/site/docs/a.md"])
        # the proposal is at the folder
        self.assertEqual(T.proposed_place("github", "push_files", "github:acme/site/.github/workflows/x.yml"),
                         "github:acme/site/.github/workflows")


BAD_TOOLS = {"own": ["email:owner@example.com"], "servers": {
    "gmail": {"send_email": {"class": "write", "to": ["email:someone@example.org*"]}},
    "github": {"issue_read": {"class": "read", "to": ["github:acme/*"]}}}}


class Unreadable(TA.Base):
    caps_extra = {"tools": BAD_TOOLS}

    # item 9
    def test_a_refused_call_is_never_told_the_signed_entries(self):
        self.g.start_job_run("trip")
        for caller in ("tools", "broker"):
            v = self.D.tool_call("github", "issue_read", ["github:acme/site"], inp={"c": caller}, caller=caller)
            self.assertEqual(v["verdict"], "refused")
            self.assertIn("can't be read", v["line"])
            for word in ("example.org", "example.com", "someone", "owner@", "isn't inside"):
                self.assertNotIn(word, v["line"])


class HarnessSettings(unittest.TestCase):
    # item 7
    def test_it_runs_without_the_discs_library(self):
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "trigpoint-daemon"), "harness-settings",
                            "--state", "/nonexistent-state", "--token", "/nonexistent-token"],
                           capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"}, cwd="/")
        self.assertNotIn("needs the disc's library", r.stderr)
        self.assertNotEqual(r.returncode, 0)                 # no daemon here: it says so, and writes nothing
        self.assertEqual(r.stdout, "")
        dep = read("DEPLOY.md")
        mcp = dep.index("managed-mcp.json.new")
        hs = dep.index("managed-settings.json.new")
        self.assertLess(mcp, hs)                             # the MCP file first: harness-settings reads it
        self.assertIn("> /etc/claude-code/managed-settings.json.new \\\n      && mv -f "
                      "/etc/claude-code/managed-settings.json.new /etc/claude-code/managed-settings.json", dep)


class Units(unittest.TestCase):
    # items 1, 2
    def test_the_agents_unit_logs_where_it_cant_write_and_never_starts_by_itself(self):
        a = read("deploy", "agent.service")
        self.assertNotIn("\n[Install]", a)
        self.assertNotIn("WantedBy", a)
        # the task taken once (J10 item 2 moved the move into agent-run take, and dropped StandardInput=file:)
        self.assertIn("ExecStartPre=+/bin/sh /opt/trigpoint-daemon/deploy/agent-run take", a)
        self.assertLess(a.index("trigpoint-wall-check table"), a.index("agent-run take"))
        self.assertIn("StandardOutput=append:/srv/agent/log/agent.log", a)
        self.assertIn("ReadWritePaths=/srv/agent/work\n", a)
        dep = read("DEPLOY.md")
        self.assertIn("install -d -m 0755 -o root -g root /srv/agent/log", dep)
        self.assertIn("install -m 0600 -o root -g root /dev/null /srv/agent/log/agent.log", dep)
        self.assertNotIn("install -d -m 0750 -o agent -g agent /srv/agent/work /srv/agent/log", dep)
        self.assertNotIn("systemctl enable agent", dep)
        self.assertIn("never enable it: it has no [Install]", dep)
        # every other unit's output goes to the journal: no file opened by name
        for u in ("trigpoint-daemon.service", "trigpoint-door.service"):
            self.assertNotIn("Standard", read("deploy", u))

    # item 8, low BX-L13
    def test_the_door_comes_from_its_pinned_source_and_runs_hardened(self):
        # the door is the release's door/ folder, pinned by its tree id (no commit: 19 Dec, test_door_pin.py)
        pin = json.loads(read("deploy", "trigpoint-door.pin.json"))
        self.assertNotIn("commit", pin)
        self.assertEqual(len(pin["archive_sha256"]), 64)
        self.assertEqual(len(pin["tree"]), 40)
        self.assertTrue(pin["archive"].endswith(" --prefix=trigpoint-door/ " + pin["tree"]))
        launcher = read("deploy", "trigpoint-door")
        self.assertIn("/usr/bin/python3 -I", launcher)
        self.assertTrue(os.access(os.path.join(ROOT, "deploy", "trigpoint-door"), os.X_OK))
        u = read("deploy", "trigpoint-door.service")
        for want in ("-/run/dbus", "RestrictNamespaces=yes", "LimitCORE=0", "NoNewPrivileges=yes"):
            self.assertIn(want, u)
        dep = read("DEPLOY.md")
        self.assertNotIn("pip install", dep)
        self.assertNotIn("trigpoint-door archive", dep)          # no second route: the door's own repository is gone
        self.assertEqual(pin["archive"], "git -c tar.umask=0002 archive --format=tar --mtime=1970-01-01T00:00:00Z "
                                         "--prefix=trigpoint-door/ %s" % pin["tree"])
        self.assertIn("install -m 0755 /opt/trigpoint-daemon/deploy/trigpoint-door /opt/trigpoint-door/bin/", dep)

    # item 14, lows FR-L3, BX-L8, BX-L9
    def test_deploy_makes_door_env_private_first_and_points_to_one_order(self):
        dep = read("DEPLOY.md")
        # door.env is the door's README's (made 0640 before the pass goes in, then the pass): here it is never written
        # again, only made root's 0600 (the delta round's box-install docs, 16 Dec)
        self.assertNotIn("> /etc/trigpoint/agent/door.env", dep)
        self.assertIn("chown root:root /etc/trigpoint/agent/door.env; chmod 0600 /etc/trigpoint/agent/door.env", dep)
        self.assertIn('"Install, in order"', dep)
        self.assertIn("## The place and its keys", dep)
        self.assertIn("/etc/trigpoint/runner.token", dep)
        self.assertIn("`/srv/trigpoint-daemon` itself: root's, 0755", dep)


if __name__ == "__main__":
    unittest.main()
