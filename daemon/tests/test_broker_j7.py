# SPDX-License-Identifier: Apache-2.0
"""Joint review J7, the daemon's side: a GitHub repo named with .git or a trailing / is the same repo, whoever names
it (item 1); a request id replayed after a pause, a list change or its fifteen minutes is confirmed first (item 2);
an entry of every path in a repo is noted for the repo-wide reads (item 3); a request id is 16 to 32 hex digits
(item 6); the broker's restart is a reason a held call was stopped (item 9). And the box test: the one-use link never
in the journal (B1), a tool list that can't be read said at start and on Today (B3)."""
import json
import os
import shutil
import subprocess
import sys
import time
import unittest

import test_approvals as TA
from kit import port, ROOT, Rig

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T

PORT = port(7883)

TOOLS = {"own": ["github:acme"], "servers": {"github": {
    "get_file_contents": {"class": "read", "to": ["github:acme/*"], "outside": 1, "ask": ["github:acme/prod/secret"]},
    "issue_write": {"class": "write", "to": ["github:acme/*"], "ask": ["github:acme/prod"]},
    "create_issue": {"class": "write", "to": ["github:acme/*"]},
    "list_commits": {"class": "read", "to": ["github:acme/site/*"], "ask": ["github:acme/docs/*"]}}},
    "limits": {"calls_per_min": 200}}


def hook(tool, **inp):
    return cli.hook_call(json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": inp}))


class Spellings(unittest.TestCase):
    # item 1
    def test_a_repo_is_named_without_git_or_a_trailing_slash_by_every_route(self):
        for raw, want in (("github:acme/prod.git", "github:acme/prod"), ("github:Acme/Prod.GIT", "github:acme/prod"),
                          ("github:acme/prod.git.git", "github:acme/prod"), ("github:acme/site/", "github:acme/site"),
                          ("github:acme/site.git/", "github:acme/site"),
                          ("github:acme/site.git/Docs/x", "github:acme/site/Docs/x"),
                          ("github:acme/.git", "github:acme/.git"), ("github:acme", "github:acme"),
                          ("slack:C0123.git", "slack:c0123.git"), ("gh2:acme/prod.git", "gh2:acme/prod.git")):
            self.assertEqual(T.canon(raw), want, raw)
            self.assertEqual(cli._canon(raw), want, raw)
        # the broker's destinations, as k5 sent them: an ask entry on the repo meets every spelling
        for d in ("github:acme/prod.git", "github:acme/PROD.GIT", "github:acme/prod/"):
            self.assertEqual(T.judge(TOOLS, "github", "issue_write", [d])[0], "ask", d)
            self.assertEqual(T.judge(TOOLS, "github", "get_file_contents", [d])[0], "ask", d)
        self.assertEqual(T.judge(TOOLS, "github", "issue_write", ["github:acme/other.git"])[0], "ran")
        # an entry the owner signed with .git means the repo too
        tl = {"own": ["github:acme"], "servers": {"github": {"x": {"class": "read", "to": ["github:acme/a.git"]}}}}
        self.assertEqual(T.judge(tl, "github", "x", ["github:acme/a"])[0], "ran")

    def test_the_hook_names_a_trailing_slash_as_the_repo_and_a_slash_inside_as_never_plain(self):
        for repo in ("site", "site/", "site.git", "SITE.GIT/"):
            self.assertEqual(hook("get_file_contents", owner="acme", repo=repo, path="x")[2], ["github:acme/site"],
                             repo)
        _, _, d = hook("issue_write", owner="acme", repo="prod/issues/1", method="update", title="t")
        self.assertEqual(len(d), 1)
        self.assertFalse(T.plain(d[0]), d)
        self.assertEqual(T.judge(TOOLS, "github", "issue_write", d)[0], "refused")   # matches no pattern
        tl = {"own": ["github:acme"], "servers": {"github": {"issue_write": {"class": "write", "to": ["github:acme/*"],
                                                                            "ask": ["github:acme/x"]}}}}
        self.assertEqual(T.judge(tl, "github", "issue_write", d)[0], "refused")
        # another server keeps its value as written
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__gitlab__x", "tool_input": {"owner": "a", "repo": "b/c"}}))
        self.assertEqual(d, ["gitlab:a/b/c"])

    # item 3
    def test_every_path_in_a_repo_is_noted_for_the_repo_wide_reads(self):
        from test_broker_j6 import pin_shipped_map
        pin_shipped_map(self)
        notes = T.repo_read_notes(TOOLS)
        self.assertIn(("github", "list_commits", "to", "github:acme/site/*"), notes)
        asks = T.ask_notes(TOOLS)                                # J19 item 1: what each ask entry catches
        self.assertIn(("github", "list_commits", "github:acme/docs/*", "reaching"), asks)
        self.assertIn(("github", "get_file_contents", "github:acme/prod/secret", "reaching"), asks)
        self.assertNotIn(("github", "get_file_contents", "to", "github:acme/*"), notes)
        self.assertEqual(T.repo_read_notes({"servers": {"github": {"list_commits": {
            "class": "read", "to": ["github:acme/site/"]}}}}), [])
        # what it does: the to entry admits no call, the ask entry asks for every call to the repo
        self.assertEqual(T.judge(TOOLS, "github", "list_commits", ["github:acme/site"])[0], "refused")
        self.assertEqual(T.judge(dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"], list_commits={
            "class": "read", "to": ["github:acme/*"], "ask": ["github:acme/docs/*"]})}), "github", "list_commits",
            ["github:acme/docs"])[0], "ask")
        lines = cli.repo_read_lines(notes)
        self.assertIn("or every path in it, with /*", lines[0])
        page = open(os.path.join(ROOT, "web", "console", "console.js")).read().replace("\\'", "'")
        for line in lines[:1]:
            self.assertIn(line.rsplit(": github/", 1)[0][1:], page)


class Replay(TA.Base):
    caps_extra = {"tools": TOOLS}

    def setUp(self):
        TA.Base.setUp(self)
        self.g.start_job_run("trip")

    def call(self, rid, **kw):
        return self.D.tool_call("github", "create_issue", ["github:acme/site"], inp={"t": 1}, caller="broker", rid=rid,
                                **kw)

    def last(self):
        self.k.flush()
        return self.calls()[-1]

    # item 2
    def test_a_ran_replayed_after_a_pause_is_stopped(self):
        rid = "1234567890abcdef"
        self.assertEqual(self.call(rid)["verdict"], "ran")
        self.assertEqual(self.call(rid), {"verdict": "ran", "call": rid})      # nothing changed: as it was
        self.D.pause("owner", "cli")
        v = self.call(rid)
        self.assertEqual((v["verdict"], v["call"], v["marked"]), ("stopped", rid, True))
        row = self.last()
        self.assertEqual((row["verdict"], row["call"], row["broker"]), ("stopped", rid, "paused"))
        # asked again, it stays stopped, and no row more
        n = len(self.calls())
        self.assertEqual(self.call(rid)["verdict"], "stopped")
        self.k.flush()
        self.assertEqual(len(self.calls()), n)

    def test_a_ran_replayed_after_the_list_changed_or_its_fifteen_minutes_is_stopped(self):
        rid = "abcdef0123456789"
        self.assertEqual(self.call(rid)["verdict"], "ran")
        tl = json.loads(json.dumps(TOOLS))
        del tl["servers"]["github"]["create_issue"]
        self.set_caps(tools=tl)
        v = self.call(rid)
        self.assertEqual(v["verdict"], "stopped")
        self.assertEqual(self.last()["broker"], "list")
        self.set_caps(tools=TOOLS)
        rid = "0123abcdef456789"
        self.assertEqual(self.call(rid)["verdict"], "ran")
        self.clock.t += 901
        v = self.call(rid)
        self.assertEqual(v["verdict"], "stopped")
        self.assertIn("no longer holds", v["line"])

    def test_the_poll_that_took_an_allow_replayed_too_late_or_after_a_pause_is_stopped(self):
        for later in (True, False):
            rid = ("aa" if later else "bb") * 8
            v = self.D.tool_call("github", "get_file_contents", ["github:acme/prod"], inp={"p": later},
                                 caller="broker", who="ab", rid=rid)
            self.assertEqual(v["verdict"], "ask")
            self.D.S["asks"][v["ask"]]["status"] = "approved"     # as the owner's signed allow leaves it
            self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid=rid), {"status": "approved"})
            self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid=rid), {"status": "approved"})
            if later:
                self.clock.t += 901
            else:
                self.D.pause("owner", "cli")
            self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid=rid), {"status": "stopped"})
            if not later:
                row = self.last()
                self.assertEqual((row["verdict"], row["ask"], row["broker"]), ("stopped", v["ask"], "paused"))
                self.assertEqual(self.D.S["asks"][v["ask"]]["status"], "stopped")

    # item 6
    def test_a_request_id_is_16_to_32_hex_digits_and_each_one_taken_can_be_stopped(self):
        rid = "ab" * 16
        v = self.call(rid)
        self.assertEqual(v["call"], rid)
        self.assertEqual(self.D.broker_confirm(call=rid), {"ok": True})
        self.assertEqual(self.D.broker_stopped(call=rid, refuse="unconfirmed"), {"ok": True})
        v = self.D.tool_call("github", "create_issue", ["github:acme/site"], inp={"t": 2}, caller="broker",
                             rid="cd" * 17)
        self.assertNotEqual(v["call"], "cd" * 17)                    # 34: not taken as a request id
        self.assertEqual(len(v["call"]), 16)

    # item 9
    def test_restart_marks_a_held_call_stopped_and_is_other_on_the_check(self):
        self.assertIn("restart", T.BROKER_STOP_ONLY)
        self.assertIn("restart", T.BROKER_REFUSALS)
        v = self.call("feedfacefeedface")
        self.assertEqual(self.D.broker_stopped(call=v["call"], refuse="restart"), {"ok": True})
        row = self.last()
        self.assertEqual((row["verdict"], row["broker"]), ("stopped", "restart"))
        self.D.tool_call("github", "create_issue", ["github:acme/r"], refuse="restart", caller="broker")
        self.assertEqual(self.last()["broker"], "other")


BAD_TOOLS = {"own": ["github:acme"], "servers": {"github": {"x": {"class": "read", "to": ["github:other/*"]}}}}


class Unreadable(TA.Base):
    caps_extra = {"tools": BAD_TOOLS}

    # B3
    def test_today_says_the_signed_list_cant_be_read_and_every_call_is_refused(self):
        why = self.D.today()["tools_problem"]
        self.assertIn("isn't inside the owner's own space", why)
        self.g.start_job_run("trip")
        self.assertEqual(self.D.tool_call("github", "x", ["github:other/a"], inp={})["verdict"], "refused")
        page = open(os.path.join(ROOT, "web", "console", "console.js")).read()
        self.assertIn("t.tools_problem ? el('div'", page)


class Start(unittest.TestCase):
    # B1, B3
    def test_serve_prints_no_link_off_a_terminal_and_says_the_list_cant_be_read(self):
        from trigpoint_disc import place
        import trigpoint_disc.roles as R
        from trigpoint_disc import jcs
        rig = Rig()
        self.addCleanup(shutil.rmtree, rig.dir, True)
        P = place.Place(rig.place)
        caps = dict(jcs.loads(P.read("lock/caps.json")), tools=BAD_TOOLS)
        P.change_caps(caps, R.LocalKey.from_file(rig.owner_key))
        P.checkpoint(rig.seed)
        P.sign(rig.seed)
        state = os.path.join(rig.dir, "state")
        out_path, err_path = os.path.join(rig.dir, "out.txt"), os.path.join(rig.dir, "err.txt")
        with open(out_path, "w") as out, open(err_path, "w") as err:
            p = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "serve", "--place",
                                  rig.place, "--log-key", rig.log_key, "--state", state, "--port", str(PORT), "--dev"],
                                 stdout=out, stderr=err, env=dict(os.environ, PYTHONPATH=ROOT))
        try:
            for _ in range(150):
                if os.path.exists(os.path.join(state, "OPEN_LINK.txt")) and os.path.getsize(out_path):
                    break
                time.sleep(0.1)
            time.sleep(0.5)
        finally:
            p.kill()
            p.wait()
        out, err = open(out_path).read(), open(err_path).read()
        self.assertNotIn("open?t=", out + err)
        self.assertIn("trigpoint-daemon open --state %s" % state, out)
        self.assertIn("The signed tool list can't be read", err)
        self.assertIn("open?t=", open(os.path.join(state, "OPEN_LINK.txt")).read())
        self.assertEqual(os.stat(os.path.join(state, "OPEN_LINK.txt")).st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
