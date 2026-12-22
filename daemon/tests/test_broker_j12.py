# SPDX-License-Identifier: Apache-2.0
"""Joint review J12, the daemon's side: other users' folders and processes out of the agent's sight (items 1, 2), the
hook's trigpoint__ guard as Claude Code names servers (item 3), the door block that stops (item 4), and the lows."""
import json
import os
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


class AgentUnit(unittest.TestCase):
    # items 1, 2
    def test_other_users_folders_and_processes_are_out_of_sight(self):
        a = read("deploy", "agent.service")
        hidden = " ".join(x for x in a.splitlines() if x.startswith("InaccessiblePaths="))
        for p in ("/srv/trigpoint-tools", "/var/lib/trigpoint-tools-github", "/var/lib/trigpoint-tools-slack",
                  "/srv/trigpoint-daemon", "/var/lib/trigpoint-door", "/etc/trigpoint-door", "/run/screen",
                  "/srv/trigpoint", "/srv/standby"):
            self.assertIn("-" + p + " ", hidden + " ", p)
        self.assertIn("\nProtectProc=invisible\n", a)
        self.assertIn("\nProcSubset=pid\n", a)                     # since J13 (box BX-L2)


class Names(unittest.TestCase):
    # item 3
    def test_claude_codes_normalisation(self):
        self.assertEqual(cli.cc_server_name("trigpoint._github"), "trigpoint__github")
        for n in ("trigpoint_", "trigpoint.", "trigpoint ", "trigpoint._github", "trigpoint__x", "Trigpoint",
                  "TRIGPOINT._x", "trigpoint\t"):
            self.assertEqual(cli._name_clashes({"trigpoint": {}, n: {}}), [n], n)
        for n in ("trigpointx", "tp", "github", "trigpoin", "my-trigpoint"):
            self.assertEqual(cli._name_clashes({"trigpoint": {}, n: {}}), [], n)

    def test_the_pass_through_stops_and_the_warning_says_why(self):
        entry = cli.broker_mcp_entry(783, "/etc/trigpoint/agent/broker.pass")["mcpServers"]
        old = cli._managed_servers
        self.addCleanup(setattr, cli, "_managed_servers", old)
        for n in ("trigpoint.", "trigpoint._github"):
            cli._managed_servers = lambda path, n=n: dict(entry, **{n: {"type": "stdio", "command": "/bin/x"}})
            self.assertFalse(cli.broker_is_managed("/x", 783), n)
            self.assertTrue(any("as Claude Code writes it" in w for w in cli._broker_mcp_problems("/x", 783)))


class AgentRun(unittest.TestCase):
    # fix reviewer L4: read as the agent's user would, its groups included
    def test_a_task_its_group_can_read_is_taken(self):
        if os.geteuid() != 0:
            self.skipTest("run as root")
        d = tempfile.mkdtemp(prefix="tpd-j12-")
        self.addCleanup(shutil.rmtree, d, True)
        os.chmod(d, 0o755)
        src = read("deploy", "agent-run").replace("/srv/agent/", d + "/").replace(
            "AGENT_USER=agent", "AGENT_USER=nobody").replace("AGENT_GROUP=agent", "AGENT_GROUP=nogroup").replace(
            "/usr/bin/systemd-cat", "/nonexistent/systemd-cat")
        script = os.path.join(d, "agent-run")
        with open(script, "w") as f:
            f.write(src)
        t = os.path.join(d, "task.md")
        import grp
        for mode, gid, taken in ((0o640, grp.getgrnam("nogroup").gr_gid, True), (0o640, 0, False),
                                 (0o600, 0, False), (0o644, 0, True)):
            with open(t, "w") as f:
                f.write("task\n")
            os.chown(t, 0, gid)
            os.chmod(t, mode)
            r = subprocess.run(["/bin/sh", script, "take"], capture_output=True, text=True, env={"PATH": "/x"})
            self.assertEqual(r.returncode == 0, taken, (oct(mode), gid, r.stderr))
            self.assertEqual(os.path.exists(t), not taken)
            if os.path.exists(t):
                os.unlink(t)


class DoorBlock(unittest.TestCase):
    # item 4, BX-L6: the archive route went with the door's own repository (19 Dec); an older door unpacked from
    # an archive is still moved aside under a name no other run takes
    def test_an_older_unpacked_door_is_moved_aside(self):
        dep = read("DEPLOY.md")
        self.assertIn("mktemp -d /opt/trigpoint-door/src.old-$(date +%Y%m%d%H%M%S)-XXXX", dep)
        self.assertNotIn("archive_sha256", dep)

    def test_the_release_route_takes_only_the_pinned_door(self):
        # the door from the release's door/ folder (12 Dec): its files hashed as git would, against the pin's tree
        if not shutil.which("git"):
            self.skipTest("no git here")
        dep = read("DEPLOY.md")
        lines = dep.splitlines()
        i = next(n for n, x in enumerate(lines) if x.strip() == "(" and '["tree"]' in lines[n + 1])
        j = next(n for n, x in enumerate(lines) if n > i and "the block above stopped" in x)
        b = "\n".join(x[4:] for x in lines[i:j + 1]) + "\n"
        d = tempfile.mkdtemp(prefix="tpd-j12r-")
        self.addCleanup(shutil.rmtree, d, True)
        door = os.path.join(d, "trigpoint", "door")
        os.makedirs(os.path.join(door, "trigpoint_door"))
        with open(os.path.join(door, "trigpoint_door", "core.py"), "w") as f:
            f.write("# the door\n")
        os.makedirs(os.path.join(d, "daemon", "deploy"))
        with open(os.path.join(d, "daemon", "deploy", "trigpoint-door"), "w") as f:
            f.write("#!/bin/sh\n")
        g = os.path.join(d, "g")
        env = dict(os.environ, GIT_DIR=g, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
        subprocess.run(["git", "init", "-q"], env=env, check=True)
        subprocess.run(["git", "add", "-A"], env=dict(env, GIT_WORK_TREE=door), check=True)
        tree = subprocess.run(["git", "write-tree"], env=env, capture_output=True, text=True, check=True).stdout.strip()
        shutil.rmtree(g)
        pin = os.path.join(d, "daemon", "deploy", "trigpoint-door.pin.json")
        with open(pin, "w") as f:
            json.dump({"tree": tree}, f)
        opt = os.path.join(d, "opt")
        b = b.replace("/opt/trigpoint-daemon/", os.path.join(d, "daemon") + "/").replace(
            "/opt/trigpoint/door", door).replace("/opt/trigpoint-door", opt).replace(" -o root -g root", "")
        with open(os.path.join(door, "trigpoint_door", "core.py"), "a") as f:
            f.write("# and a line more\n")                     # not the pinned door: stopped, nothing made
        r = subprocess.run(["bash", "-c", b], capture_output=True, text=True, cwd=d, timeout=60)
        self.assertIn("isn't the pinned door", r.stdout)
        self.assertIn("the block above stopped", r.stdout)
        self.assertFalse(os.path.exists(opt))
        with open(os.path.join(door, "trigpoint_door", "core.py"), "w") as f:
            f.write("# the door\n")                            # the pinned door: linked, the launcher installed
        r = subprocess.run(["bash", "-c", b], capture_output=True, text=True, cwd=d, timeout=60)
        self.assertIn("door/ is the pinned door (%s)" % tree, r.stdout, r.stderr)
        self.assertEqual(os.path.realpath(os.path.join(opt, "src")), os.path.realpath(door))
        self.assertTrue(os.path.isfile(os.path.join(opt, "bin", "trigpoint-door")))


class Lows(Base):
    caps_extra = {"tools": {"own": ["github:acme"], "servers": {"github": {
        "issue_read": {"class": "read", "to": ["github:acme/*"], "any": 1}}}, "limits": {"calls_per_min": 200}}}

    # generalist L4: the map's class where it is stricter than the owner's signed one
    def test_a_write_signed_as_a_read_is_judged_as_a_write(self):
        t = self.caps_extra["tools"]
        self.assertIs(T.stricter_class(t, "github", "issue_read", "read"), t)
        s = T.stricter_class(t, "github", "issue_read", "write")
        self.assertEqual(s["servers"]["github"]["issue_read"], {"class": "write", "to": ["github:acme/*"]})
        self.assertEqual(t["servers"]["github"]["issue_read"]["class"], "read")      # the signed list untouched
        self.assertEqual(T.judge(t, "github", "issue_read", ["github:evil/x"])[0], "ran")    # any: a read anywhere
        self.assertEqual(T.judge(s, "github", "issue_read", ["github:evil/x"])[0], "refused")
        self.g.start_job_run("trip")
        v = self.D.tool_call("github", "issue_read", ["github:evil/x"], "write", caller="broker")
        self.assertEqual(v["verdict"], "refused", v)
        v = self.D.tool_call("github", "issue_read", ["github:evil/x"], "read", caller="broker")
        self.assertEqual(v["verdict"], "ran", v)

    # generalist L3: Today's ask says which route made it
    def test_todays_ask_says_its_route(self):
        self.assertIn('a.via === \'broker\' ? \' · THROUGH THE BROKER\'', read("web", "console", "console.js"))
        src = read("trigpoint_daemon", "core.py")
        # the egress proxy's asks (D24) are a route of their own; every other caller is the hook
        self.assertIn('"via": {"broker": "broker", "egress": "egress"}.get(a.get("caller"), "hook")', src)

    # fix reviewer L5
    def test_a_github_server_under_another_name_is_warned_of(self):
        d = tempfile.mkdtemp(prefix="tpd-j12-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "m.json")
        with open(p, "w") as f:
            json.dump({"mcpServers": {"gh": {"command": "/opt/github-mcp-server/github-mcp-server", "args": ["stdio"]}}},
                      f)
        self.assertTrue(any("name it github" in w for w in cli._github_name_problems(p)))
        self.assertIn("named `github` in the managed MCP file", read("DEPLOY.md"))


if __name__ == "__main__":
    unittest.main()
