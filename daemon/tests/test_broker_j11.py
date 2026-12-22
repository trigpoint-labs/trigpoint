# SPDX-License-Identifier: Apache-2.0
"""Joint review J11, the daemon's side: new files count at their repo (item 1), the daemon's own root (item 3), the
door installed over an older one (item 4), no shared world-writable folder (item 6), the door's archive checked before
it is taken apart (item 7), and the lows (agent-run, the trigpoint__ name, the hook's GitHub rules, ..git)."""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

from kit import ROOT
from test_approvals import Base

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def hook(tool, **inp):
    return cli.hook_call(json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": inp}))[2]


PUSH_TOOLS = {"own": ["github:acme"],
              "servers": {"github": {"push_files": {"class": "write", "to": ["github:acme/site/docs/*"]},
                                     "create_or_update_file": {"class": "write", "to": ["github:acme/*"]}}},
              "limits": {"calls_per_min": 200}}


class NewFiles(Base):
    # item 1
    caps_extra = {"tools": PUSH_TOOLS}

    def test_new_files_count_at_their_repo(self):
        self.assertEqual(T.counted_place("github:acme/site/docs/a.md"), "github:acme/site")
        self.assertEqual(T.counted_place("github:Acme/Site.git/docs/A.md"), "github:acme/site")
        self.assertEqual(T.counted_place("github:acme/site"), "github:acme/site")
        self.assertEqual(T.counted_place("slack:acme/general"), "slack:acme/general")
        self.g.start_job_run("trip")
        d = ["github:acme/site/docs/f%d.md" % i for i in range(6)]
        v = self.D.tool_call("github", "push_files", d)
        self.assertEqual(v["verdict"], "ran", v)
        for i in range(8):                                # one by one, too
            v = self.D.tool_call("github", "create_or_update_file", ["github:acme/site/docs/g%d.md" % i])
            self.assertEqual(v["verdict"], "ran", v)
        # six new repos are still six new places: over the limit of 5
        verdicts = [self.D.tool_call("github", "create_or_update_file", ["github:acme/r%d/a.md" % i])["verdict"]
                    for i in range(6)]
        self.assertIn("paused", verdicts)


class Root(unittest.TestCase):
    # item 3
    def test_the_daemons_root_is_its_own(self):
        u = read("deploy", "trigpoint-daemon.service")
        self.assertIn("ReadWritePaths=/srv/trigpoint-daemon\n", u)
        self.assertIn("--place /srv/trigpoint-daemon/place", u)
        self.assertIsNone(re.search(r"/srv/trigpoint(?![-\w])", u))
        # in DEPLOY, only as another stack's folder (kept out of the agent's sight since J12)
        for line in read("DEPLOY.md").splitlines():
            if re.search(r"/srv/trigpoint(?![-\w])", line):
                self.assertIn("another stack", line)


class Door(unittest.TestCase):
    # items 4, 7
    def test_the_door_is_restarted_and_its_source_checked_first(self):
        dep = read("DEPLOY.md")
        self.assertIn("systemctl restart trigpoint-door", dep)
        self.assertNotIn("enable --now trigpoint-door", dep)
        self.assertIn("systemctl restart trigpoint-daemon", dep)
        # one route since 19 Dec: door/ checked against the pin's tree before the link is made
        self.assertLess(dep.index("isn't the pinned door"), dep.index("ln -sfn /opt/trigpoint/door /opt/trigpoint-door/src"))
        self.assertIn("systemctl cat trigpoint-door | grep '^# /'", dep)


class Lockdown(unittest.TestCase):
    # item 6, rig low
    def test_the_agents_unit_shares_no_world_writable_folder(self):
        a = read("deploy", "agent.service")
        self.assertIn("TemporaryFileSystem=/run/lock:mode=1777,nosuid,nodev,noexec\n", a)
        for p in ("-/var/crash", "-/run/ssh-unix-local", "-/run/polkit", "-/run/uuidd", "-/run/multipathd.socket",
                  "-/run/acpid.socket"):
            self.assertIn(p, a)


class AgentRun(unittest.TestCase):
    # J11 fix reviewer L4, box BX-L7
    def test_programs_by_path_and_an_unreadable_task_is_left(self):
        src = read("deploy", "agent-run")
        self.assertIn("/bin/mv -T", src)
        self.assertNotRegex(src, r"(?m)^\s*(mv|systemd-cat|find) ")
        if os.geteuid() != 0:
            # take runs as root (the unit's ExecStartPre=+) and reads the task as the agent's user with setpriv, which
            # only root may do: as any other user every task reads as unreadable and is left (fails closed)
            self.skipTest("agent-run take is root's (setpriv to the agent's user): run the suite as root to test it")
        d = tempfile.mkdtemp(prefix="tpd-j11-")
        self.addCleanup(shutil.rmtree, d, True)
        os.chmod(d, 0o755)
        script = os.path.join(d, "agent-run")
        with open(script, "w") as f:
            f.write(src.replace("/srv/agent/", d + "/").replace("AGENT_USER=agent", "AGENT_USER=nobody").replace(
            "AGENT_GROUP=agent", "AGENT_GROUP=nogroup").replace("/usr/bin/systemd-cat", "/nonexistent/systemd-cat"))

        def take():
            return subprocess.run(["/bin/sh", script, "take"], capture_output=True, text=True, env={"PATH": "/x"})
        t = os.path.join(d, "task.md")
        with open(t, "w") as f:
            f.write("task\n")
        os.chmod(t, 0o600)
        r = take()
        self.assertEqual(r.returncode, 1)
        self.assertIn("isn't readable by the agent's user", r.stderr)
        self.assertTrue(os.path.exists(t))              # left where it is, never used up
        os.chmod(t, 0o644)
        self.assertEqual(take().returncode, 0)          # PATH empty of mv: by its full path
        os.mkdir(t)
        r = take()
        self.assertEqual(r.returncode, 1)
        self.assertIn("isn't a plain file", r.stderr)


class Names(unittest.TestCase):
    # generalist L4
    def test_another_server_named_trigpoint__x_stops_the_pass_through(self):
        d = tempfile.mkdtemp(prefix="tpd-j11-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "managed-mcp.json")
        entry = cli.broker_mcp_entry(783, "/etc/trigpoint/agent/broker.pass")
        old = cli._managed_servers
        self.addCleanup(setattr, cli, "_managed_servers", old)
        cli._managed_servers = lambda path: dict(entry["mcpServers"]) if "mcpServers" in entry else dict(entry)
        base = cli._managed_servers(p)
        self.assertTrue(cli.broker_is_managed(p, 783), base)
        cli._managed_servers = lambda path: dict(base, **{"trigpoint__x": {"type": "stdio", "command": "/bin/x"}})
        self.assertFalse(cli.broker_is_managed(p, 783))
        self.assertTrue(any("makes its tools read as the broker's" in w for w in cli._broker_mcp_problems(p, 783)))

    # fix reviewer L5
    def test_dot_git_owners_and_the_github_rules(self):
        self.assertFalse(T.plain("github:..git/site"))
        self.assertFalse(T.plain("github:acme/...git"))
        self.assertTrue(T.plain("github:acme/site.git"))
        self.assertIn(cli.GH_UNNAMED, hook("create_or_update_file", owner="acme", repo="site", path="a", content="x",
                                           message="m", branch="b", allow_symlink_write=True))
        self.assertIn(cli.GH_UNNAMED, hook("update_pull_request_branch", owner="acme", repo="site", pullNumber=1))
        self.assertIn(cli.GH_UNNAMED, hook("pull_request_review_write", owner="acme", repo="site", pullNumber=1,
                                           method="resolve_thread"))
        self.assertNotIn(cli.GH_UNNAMED, hook("pull_request_review_write", owner="acme", repo="site", pullNumber=1,
                                              method="create"))
        self.assertIn(cli.GH_PAYS, hook("add_issue_comment", owner="acme", repo="site", issue_number=1,
                                        body="hi @copilot"))
        self.assertIn(cli.GH_PAYS, hook("request_copilot_review", owner="acme", repo="site", pullNumber=1))
        self.assertIn(cli.GH_ACCOUNT, hook("fork_repository", owner="acme", repo="site"))
        self.assertIn("github:evil/site", hook("fork_repository", owner="acme", repo="site", organization="evil"))
        self.assertIn("github:evil/new", hook("create_repository", name="new", organization="evil"))
        self.assertIn("github:acme", hook("ui_get", method="issue_types", owner="acme", repo="site"))
        self.assertIn(cli.GH_UNNAMED, hook("issue_write", method="create", owner="acme", repo="site",
                                           parent_owner="evil"))


if __name__ == "__main__":
    unittest.main()
