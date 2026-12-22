# SPDX-License-Identifier: Apache-2.0
"""Joint review J8, the daemon's side: a trailing . on a GitHub owner or repo is never plain (item 8), a refused write
at a path is proposed at its folder, never the bare repo (item 7), the start line names no destination (item 10), the
units and DEPLOY (items 1, 2, 3, 11, 16; lows BX-L9, BX-L11), and the lows: an allow given up on is marked stopped
(GEN-L2), notes for entries whose meaning changed with canon (FR-L3), open's text under a unit (FR-L2), the hook and
the broker agree on an owner's trailing / (FR-L6)."""
import json
import os
import shutil
import subprocess
import sys
import time
import unittest

import test_approvals as TA
from kit import port, DOOR_SRC, ROOT, Rig

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T

PORT = port(7883)

TOOLS = {"own": ["github:acme"], "servers": {"github": {
    "issue_write": {"class": "write", "to": ["github:acme/*"], "ask": ["github:acme/prod"]},
    "push_files": {"class": "write", "to": ["github:acme/site/docs/*"]},
    "create_or_update_file": {"class": "write", "to": ["github:acme/site/docs/*"]},
    "get_file_contents": {"class": "read", "to": ["github:acme/*"], "outside": 1, "ask": ["github:acme/prod/secret"]}}},
    "limits": {"calls_per_min": 200, "new_dests_per_run": 100, "asks_per_run": 100}}


def hook(tool, **inp):
    return cli.hook_call(json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": inp}))


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


class Places(unittest.TestCase):
    # item 8
    def test_a_trailing_dot_on_a_github_owner_or_repo_is_never_plain(self):
        for d in ("github:acme/prod.", "github:acme/prod..", "github:acme/prod.git.", "github:acme./prod",
                  "github:acme/prod./x", "github:Acme/PROD.GIT."):
            self.assertFalse(T.plain(d), d)
            self.assertFalse(T.plain(T.canon(d)), d)
        for d in ("github:acme/prod", "github:acme/.github", "github:acme/prod/docs/a.", "gh2:acme/prod."):
            self.assertTrue(T.plain(d), d)
        # a to list's pattern never admits it: refused, whoever names it
        for repo in ("prod.", "prod..", "prod.git.", "prod. "):
            s, t, d = hook("issue_write", owner="acme", repo=repo, method="create", title="x")
            self.assertEqual(T.judge(TOOLS, s, t, d)[0], "refused", repo)
            self.assertEqual(T.judge(TOOLS, "github", "issue_write", [T.canon("github:acme/" + repo.strip())])[0],
                             "refused", repo)
        tl = {"own": ["github:acme"], "servers": {"github": {"issue_write": {"class": "write",
                                                                            "to": ["github:acme/*"]}}}}
        self.assertEqual(T.judge(tl, "github", "issue_write", ["github:acme/prod."])[0], "refused")
        # it can't be signed into a list either
        self.assertIsNotNone(T.tools_problem({"servers": {"github": {"x": {"class": "read",
                                                                           "to": ["github:acme/prod."]}}}}))

    # FR-L6
    def test_the_hook_reads_an_owners_trailing_slash_as_the_broker_does(self):
        for owner in ("acme", "acme/", "Acme/"):
            self.assertEqual(hook("issue_write", owner=owner, repo="prod", method="create", title="x")[2],
                             ["github:acme/prod"], owner)
        _, _, d = hook("issue_write", owner="acme/x", repo="prod", method="create", title="x")
        self.assertFalse(T.plain(d[0]))

    # item 7
    def test_a_path_judged_write_is_proposed_at_its_folder(self):
        P = T.proposed_place
        self.assertEqual(P("github", "push_files", "github:acme/site/.github/workflows/x.yml"),
                         "github:acme/site/.github/workflows")
        self.assertEqual(P("github", "create_or_update_file", "github:Acme/Site/Docs/a.md"), "github:acme/site/Docs")
        self.assertEqual(P("github", "delete_file", "github:acme/site/README.md"), "github:acme/site/README.md")
        self.assertEqual(P("github", "issue_write", "github:acme/site"), "github:acme/site")
        self.assertEqual(P("github", "get_file_contents", "github:acme/site"), "github:acme/site")
        self.assertEqual(P("gh2", "push_files", "gh2:acme/site/a/b"), "gh2:acme/site/a/b")
        self.assertIsNone(P("github", "get_me", None))
        # a folder admits its own files, and nothing outside it
        tl = T.add_wanted(TOOLS, [("github", "push_files", "github:acme/site/.github/workflows", "write")],
                          from_owner=True)
        self.assertEqual(T.judge(tl, "github", "push_files", ["github:acme/site/.github/workflows/x.yml"])[0], "ran")
        self.assertEqual(T.judge(tl, "github", "push_files", ["github:acme/site/src/x.py"])[0], "refused")

    # FR-L3
    def test_entries_whose_meaning_changed_with_canon_are_noted(self):
        tl = {"own": ["github:acme"], "servers": {"github": {
            "issue_write": {"class": "write", "to": ["github:acme/prod.git", "github:acme/site/", "github:acme/*"],
                            "ask": ["github:Acme/Ops.GIT"]}}}}
        notes = T.canon_notes(tl)
        self.assertEqual(notes, [("github", "issue_write", "to", "github:acme/prod.git", "github:acme/prod"),
                                 ("github", "issue_write", "to", "github:acme/site/", "github:acme/site"),
                                 ("github", "issue_write", "ask", "github:Acme/Ops.GIT", "github:acme/ops")])
        lines = cli.canon_lines([list(n) for n in notes])
        self.assertEqual(len(lines), 2)
        self.assertIn("github/issue_write to github:acme/prod.git -> github:acme/prod", lines[0])
        page = read("web", "console", "console.js").replace("\\'", "'")
        self.assertTrue(lines[0].split(": github/")[0][1:] in page)
        self.assertTrue("'canon_notes': T.canon_notes(D.gate.tools())" in read("trigpoint_daemon", "server.py"))
        self.assertTrue('canon_lines(lim.get("canon_notes") or [])' in read("trigpoint_daemon", "cli.py"))

    # FR-L2
    def test_open_says_how_to_start_the_daemon_under_a_unit(self):
        self.assertTrue("Start it (systemctl start trigpoint-daemon, or " in read("trigpoint_daemon", "cli.py"))


class Proposals(TA.Base):
    caps_extra = {"tools": TOOLS}

    # item 7
    def test_the_daemon_never_proposes_the_bare_repo_for_a_write_at_a_path(self):
        self.g.start_job_run("trip")
        for tool, dests in (("push_files", ["github:acme/site/docs/a.md", "github:acme/site/.github/workflows/x.yml"]),
                            ("create_or_update_file", ["github:acme/site/src/app.py"])):
            v = self.D.tool_call("github", tool, dests, inp={"t": tool}, caller="broker")
            self.assertEqual(v["verdict"], "refused")
        self.g.end_job_run("trip")
        props = [p for p in self.D.proposals() if p["id"].startswith("tools-")]
        self.assertEqual(len(props), 1)
        got = sorted(tuple(x[:3]) for x in self.g.s["proposed_tools"][props[0]["id"]])
        self.assertEqual(got, [("github", "create_or_update_file", "github:acme/site/src"),
                               ("github", "push_files", "github:acme/site/.github/workflows")])
        self.assertNotIn("github:acme/site", [x[2] for x in got])

    # GEN-L2
    def test_an_allow_whose_answer_was_lost_and_then_given_up_is_marked_stopped(self):
        self.g.start_job_run("trip")
        rid = "ab" * 8
        v = self.D.tool_call("github", "get_file_contents", ["github:acme/prod"], inp={"p": 1}, caller="broker",
                             who="ab", rid=rid)
        self.assertEqual(v["verdict"], "ask")
        self.D.S["asks"][v["ask"]]["status"] = "approved"
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid=rid), {"status": "approved"})
        # the answer was lost; the broker gave up and closed it, with its request id
        self.assertEqual(self.D.ask_status(v["ask"], gone=True, caller="broker", rid=rid), {"status": "gone"})
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row.get("ask"), row["broker"]), ("stopped", v["ask"], "unconfirmed"))
        self.assertEqual(self.D.S["asks"][v["ask"]]["status"], "stopped")
        # another call's close (another rid) changes nothing
        v2 = self.D.tool_call("github", "get_file_contents", ["github:acme/prod"], inp={"p": 2}, caller="broker",
                              who="ab", rid="cd" * 8)
        self.D.S["asks"][v2["ask"]]["status"] = "approved"
        self.D.ask_status(v2["ask"], caller="broker", rid="cd" * 8)
        n = len(self.calls())
        self.D.ask_status(v2["ask"], gone=True, caller="broker", rid="ef" * 8)
        self.k.flush()
        self.assertEqual(len(self.calls()), n)
        self.assertEqual(self.D.S["asks"][v2["ask"]]["status"], "used")


BAD_TOOLS = {"own": ["email:owner@example.com"], "servers": {"gmail": {"send_email": {
    "class": "write", "to": ["email:someone@example.org*"]}}}}


class Start(unittest.TestCase):
    # item 10, item 11
    def test_the_start_line_names_no_destination_and_serve_is_not_dumpable(self):
        from trigpoint_disc import place
        import trigpoint_disc.roles as R
        from trigpoint_disc import jcs
        rig = Rig()
        self.addCleanup(shutil.rmtree, rig.dir, True)
        P = place.Place(rig.place)
        P.change_caps(dict(jcs.loads(P.read("lock/caps.json")), tools=BAD_TOOLS), R.LocalKey.from_file(rig.owner_key))
        P.checkpoint(rig.seed)
        P.sign(rig.seed)
        self.assertIn("someone@example.org", T.signed_problem(BAD_TOOLS))    # the page says why, in full
        state = os.path.join(rig.dir, "state")
        out_path, err_path = os.path.join(rig.dir, "out.txt"), os.path.join(rig.dir, "err.txt")
        with open(out_path, "w") as out, open(err_path, "w") as err:
            p = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "serve", "--place",
                                  rig.place, "--log-key", rig.log_key, "--state", state, "--port", str(PORT), "--dev"],
                                 stdout=out, stderr=err, env=dict(os.environ, PYTHONPATH=ROOT))
        try:
            for _ in range(150):
                if os.path.exists(os.path.join(state, "OPEN_LINK.txt")) and os.path.getsize(err_path):
                    break
                time.sleep(0.1)
            time.sleep(0.3)
            with open("/proc/%d/status" % p.pid) as f:
                st = f.read()
            self.assertIn("\nUid:", st)
            # not dumpable: its /proc files are root's, and the kernel writes no core for it
            self.assertEqual(os.stat("/proc/%d/environ" % p.pid).st_uid, 0)
        finally:
            p.kill()
            p.wait()
        err = open(err_path).read()
        self.assertIn("The signed tool list can't be read", err)
        self.assertIn("Limits says why", err)
        for secret in ("example.org", "example.com", "someone", "owner@"):
            self.assertNotIn(secret, err + open(out_path).read())


class Deploy(unittest.TestCase):
    # items 1, 2, 3, 11, 16; lows BX-L9, BX-L11, BX-L15
    def test_the_units_hold_the_wall_and_the_lockdown(self):
        d = read("deploy", "trigpoint-daemon.service")
        a = read("deploy", "agent.service")
        door = read("deploy", "trigpoint-door.service")
        for u in (d, a, door):
            for want in ("Requires=trigpoint-wall.service", "After=trigpoint-wall.service",
                         "ExecStartPre=+/usr/bin/python3 -I /opt/trigpoint-broker/bin/trigpoint-wall-check table",
                         "LimitCORE=0", "NoNewPrivileges=yes"):
                self.assertIn(want, u, want)
            # every unit but the agent's starts at boot; the agent's only for a run (J9 item 2)
            self.assertEqual("WantedBy=multi-user.target" in u, u is not a)
            for line in u.splitlines():
                if line.startswith("InaccessiblePaths="):
                    self.assertTrue(all(p.startswith("-") for p in line.split("=", 1)[1].split()), line)
        self.assertIn("ExecStart=/usr/bin/python3 -I /opt/trigpoint-daemon/bin/trigpoint-daemon serve", d)
        self.assertIn("CapabilityBoundingSet=CAP_NET_BIND_SERVICE", d)
        self.assertIn("ProtectSystem=strict", d)
        self.assertNotIn("Requires=trigpoint-daemon", a)          # a daemon restart doesn't restart the run
        for want in ("NFTSet=cgroup:inet:trigpoint:walled", "trigpoint-wall-check member agent.service",
                     "ANTHROPIC_BASE_URL=http://127.0.0.1:784/", "EnvironmentFile=/etc/trigpoint/agent/door.env",
                     "-/run/dbus", "-/run/systemd", "-/dev/log", "-/var/spool/postfix",
                     "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX", "PrivateIPC=yes",
                     "TemporaryFileSystem=/dev/shm", "PrivateTmp=yes", "RestrictSUIDSGID=yes", "ProtectSystem=strict",
                     "UnsetEnvironment=LD_PRELOAD NODE_OPTIONS", "CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT=660000"):
            self.assertIn(want, a, want)
        # the door's own config example, the one DEPLOY.md installs (the daemon keeps no copy: 12 Dec)
        self.assertNotIn("door-config.example.json", read("DEPLOY.md"))
        p = os.path.join(DOOR_SRC, "deploy", "config.example.json")
        if os.path.isfile(p):
            with open(p) as f:
                cfg = json.load(f)
            self.assertEqual((cfg["host"], cfg["port"]), ("127.0.0.1", 784))
            self.assertEqual(cfg["daemon"]["url"], "http://127.0.0.1:781")
        dep = read("DEPLOY.md")
        for want in ("/opt/trigpoint-broker/DEPLOY.md", "deploy/agent.service", "The door.", "784",
                     "broker_mcp_entry(783, \"/etc/trigpoint/agent/broker.pass\")", "--broker 783",
                     "ss -xlp | grep ' @'", "journalctl -u trigpoint-daemon | grep -c 'open?t='",
                     "the broker's `deploy/wall.nft`"):
            self.assertIn(want, dep, want)
        self.assertNotIn("meta skuid \"agent\" tcp dport 781 reject", dep)   # the old table: the broker's replaces it


if __name__ == "__main__":
    unittest.main()
