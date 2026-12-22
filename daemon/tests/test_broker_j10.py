# SPDX-License-Identifier: Apache-2.0
"""Joint review J10, the daemon's side: the hook names every path of a GitHub write inside the call's own repo, as the
broker's map does (item 1; the cross-check with the broker is the broker's tests/test_review_j10.py), the agent's
first start on a new box runs its task and a task still runs once (item 2), and DEPLOY's lows."""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from kit import ROOT

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def hook(tool, **inp):
    return cli.hook_call(json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": inp}))[2]


class Hook(unittest.TestCase):
    # item 1
    def test_a_path_is_named_inside_the_calls_repo_whatever_it_holds(self):
        base = dict(branch="main", message="m")
        allow = ["github:acme/public/*", "github:acme/site/docs/*"]
        for p in ("acme/public/x@y", "acme/site/docs/a:1.txt", "a@b.com", "x:y", "github:acme/public/x",
                  "evil@example.com", "acme/public/a@b"):
            for owner, repo in (("evil", "exfil"), ("acme", "other")):
                d = hook("push_files", owner=owner, repo=repo, files=[{"path": p, "content": "x"}], **base)
                self.assertEqual(d, ["github:%s/%s/%s" % (owner, repo, p)], p)
                self.assertFalse(any(T.matches(x, allow) for x in d), (p, d))
                for tool in ("create_or_update_file", "delete_file"):
                    d = hook(tool, owner=owner, repo=repo, path=p, content="x", **base)
                    self.assertEqual(d, ["github:%s/%s/%s" % (owner, repo, p)], (tool, p))
        # a path the broker's map refuses is refused (a mark no list names)
        for p in ("https://evil.example/x", "../x", "docs/../x", "a%2Fb", "/", "", "a b", "a\\b", "a*b", None, True,
                  ["a"], {"p": 1}):
            d = hook("push_files", owner="acme", repo="site", files=[{"path": p, "content": "x"}], **base)
            self.assertEqual(d, [cli.PATH_REFUSED], p)
        # a leading / is the repo's root, as the map reads it
        self.assertEqual(hook("push_files", owner="acme", repo="site", files=[{"path": "//docs/a", "content": "x"}],
                              **base), ["github:acme/site/docs/a"])
        # a file giving its own owner or repo, or a key its schema doesn't name: refused (GEN-L6)
        for f in ({"path": "docs/a", "content": "x", "owner": "acme", "repo": "public"},
                  {"path": "docs/a", "content": "x", "repository": "acme/public"},
                  {"Path": "docs/a", "path": "docs/b", "content": "x"}):
            d = hook("push_files", owner="evil", repo="exfil", files=[f], **base)
            self.assertIn(cli.PATH_REFUSED, d, f)
            self.assertFalse(any(T.matches(x, allow) for x in d))


class AgentUnit(unittest.TestCase):
    # item 2, FR-L1
    def test_the_unit_names_no_input_file_and_takes_the_task_once(self):
        a = read("deploy", "agent.service")
        self.assertFalse([x for x in a.splitlines() if not x.startswith("#") and "StandardInput" in x])
        self.assertIn("ExecStartPre=+/bin/sh /opt/trigpoint-daemon/deploy/agent-run take\n", a)
        self.assertIn("ExecStart=/bin/sh /opt/trigpoint-daemon/deploy/agent-run run /usr/local/bin/claude -p "
                      "--output-format json\n", a)
        self.assertLess(a.index("trigpoint-wall-check table"), a.index("agent-run take"))

    def test_agent_run_takes_a_task_once_and_says_why_it_refuses(self):
        if os.geteuid() != 0:
            # take runs as root (the unit's ExecStartPre=+) and reads the task as the agent's user with setpriv, which
            # only root may do: as any other user it can't tell, and leaves the task untaken (fails closed)
            self.skipTest("agent-run take is root's (setpriv to the agent's user): run the suite as root to test it")
        d = tempfile.mkdtemp(prefix="tpd-j10-")
        self.addCleanup(shutil.rmtree, d, True)
        os.chmod(d, 0o755)                               # the agent's user (here nobody) reads the task in it
        # its paths in a folder of the test's, and no journal line from a test (systemd-cat named so it isn't found)
        src = read("deploy", "agent-run").replace("/srv/agent/", d + "/").replace("AGENT_USER=agent", "AGENT_USER=nobody").replace(
            "AGENT_GROUP=agent", "AGENT_GROUP=nogroup").replace("systemd-cat", "no-systemd-cat")
        script = os.path.join(d, "agent-run")
        with open(script, "w") as f:
            f.write(src)
        # J14 item 1: agent-run hands the run to agent-watch, beside it
        shutil.copy(os.path.join(ROOT, "deploy", "agent-watch"), os.path.join(d, "agent-watch"))
        env = {"PATH": "/usr/bin:/bin"}

        def run(*a):
            return subprocess.run(["/bin/sh", script] + list(a), capture_output=True, text=True, env=env, cwd=d)
        # a new box: no task.run yet, task.md there: taken, then run with it on its input
        with open(os.path.join(d, "task.md"), "w") as f:
            f.write("task one\n")
        self.assertEqual(run("take").returncode, 0)
        self.assertFalse(os.path.exists(os.path.join(d, "task.md")))
        r = run("run", "/bin/cat")
        # the task on its input, its output to the log; 3 since J14 item 1: "task one" isn't the result line Claude
        # Code writes, so the run isn't taken as done
        self.assertEqual((r.returncode, r.stdout), (3, "task one\n"))
        # a restart: no new task, refused, and why
        r = run("take")
        self.assertEqual(r.returncode, 1)
        self.assertIn("agent.service refused to start: no new task at %s/task.md" % d, r.stderr)
        # a link at task.md is never taken
        os.symlink(os.path.join(d, "task.run"), os.path.join(d, "task.md"))
        self.assertEqual(run("take").returncode, 1)
        os.unlink(os.path.join(d, "task.md"))
        # the next task replaces the last
        with open(os.path.join(d, "task.md"), "w") as f:
            f.write("task two\n")
        self.assertEqual(run("take").returncode, 0)
        self.assertEqual(run("run", "/bin/cat").stdout, "task two\n")
        self.assertNotEqual(run("bogus").returncode, 0)
        self.assertNotEqual(run("run").returncode, 0)


class Deploy(unittest.TestCase):
    # item 2, FR-L1, BX-L2
    def test_deploy(self):
        dep = read("DEPLOY.md")
        self.assertIn("/opt/trigpoint-daemon/deploy/agent-run take", dep)
        self.assertIn("journalctl -t\nagent.service", dep)
        self.assertIn("names no `StandardInput=file:`", dep)
        self.assertIn("`ProtectSystem=strict` with only its work folder writable", dep)
        self.assertNotIn("with its work and log folders writable", dep)
        self.assertIn("its first start, on a new box, runs the runner's task", dep)


if __name__ == "__main__":
    unittest.main()
