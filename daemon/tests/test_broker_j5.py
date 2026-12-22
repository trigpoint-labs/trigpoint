# SPDX-License-Identifier: Apache-2.0
"""Joint review J5, the daemon's side: tool-check names a GitHub path as the hook does, its case kept (item 2); the
signed entries whose GitHub path is now compared in its letter case are said on the Limits page and in status (item
6); the hook judges GitHub's repo-wide reads at the repo (item 7); a refusal that passes says so past the run's 50
too (item 8); a held call the daemon can't mark stopped says so, and the broker's later report is taken (item 9);
paused, list and unconfirmed are "other" on the check (item 10)."""
import json
import unittest

import test_approvals as TA

from trigpoint_daemon import cli
from trigpoint_daemon import limits as L
from trigpoint_daemon import tools as T
from trigpoint_daemon.core import Refused

TOOLS = json.loads(json.dumps(TA.TOOLS))
TOOLS["servers"]["github"]["create_or_update_file"] = {"class": "write", "to": ["github:acme/*"],
                                                       "ask": ["github:acme/site/docs/*"]}
TOOLS["servers"]["github"]["delete_file"] = {"class": "delete", "to": ["github:acme/site/Docs/*"]}
TOOLS["servers"]["github"]["get_file_contents"] = {"class": "read", "to": ["github:acme/site"], "outside": 1}


class Daemon(TA.Base):
    caps_extra = {"tools": TOOLS}
    run_start = TA.Tools.run_start

    def r(self):
        return self.g.s["runs"][self.g.open_run()]

    # item 2
    def test_tool_check_names_a_github_path_as_the_hook_does(self):
        hook = json.dumps({"tool_name": "mcp__github__create_or_update_file",
                           "tool_input": {"owner": "acme", "repo": "site", "path": "Docs/x.md", "content": "c"}})
        s, t, to = cli.hook_call(hook)
        tc = cli._dest("github", "acme/site/Docs/x.md")
        self.assertEqual(to, [tc])
        self.assertEqual(tc, "github:acme/site/Docs/x.md")
        self.assertEqual(T.judge(TOOLS, "github", "create_or_update_file", [tc])[0],
                         T.judge(TOOLS, s, t, to)[0])
        self.assertEqual(T.judge(TOOLS, "github", "delete_file", [tc])[0], "ran")
        # owner and repo still without letter case, a server whose paths aren't compared so still lower case, and
        # anything but printable ASCII still escaped
        self.assertEqual(cli._dest("github", "Acme/Site"), "github:acme/site")
        self.assertEqual(cli._dest("github", "Acme/Site/Docs/X"), "github:acme/site/Docs/X")
        self.assertEqual(cli._dest("gitlab", "Acme/Site/Docs/X"), "gitlab:acme/site/docs/x")
        self.assertEqual(cli._dest("github", "acme/site/a\tb"), "github:acme/site/a%09b")
        self.assertEqual(cli.T_CASE_PATH, T.CASE_PATH)
        self.assertEqual(cli._canon("GitHub:A/B/C/D"), T.canon("GitHub:A/B/C/D"))

    # item 6
    def test_entries_whose_path_case_now_matters_are_said(self):
        # J20 item 1: said of a tool the pinned map judges at its path, so the map is the shipped one, pinned
        from test_broker_j6 import pin_shipped_map
        pin_shipped_map(self)
        notes = T.case_notes(TOOLS)
        # an ask entry's letter case is said with what it catches (J19 item 1: ask_notes, "path": as written)
        self.assertIn(("github", "create_or_update_file", "github:acme/site/docs/*", "path"), T.ask_notes(TOOLS))
        self.assertIn("in its letter case", cli.ASK_KINDS["path"])
        self.assertIn(("github", "delete_file", "to", "github:acme/site/Docs/*"), notes)
        self.assertNotIn(("github", "get_file_contents", "to", "github:acme/site"), notes)
        self.assertEqual(T.case_notes({"servers": {"slack": {"post": {"class": "send", "to": ["slack:c1/x/Y"]}}}}),
                         [])
        self.assertEqual(T.case_notes({"servers": {"github": {"t": {"class": "read", "to": ["github:a/b/123/*"]}}}}),
                         [])
        self.assertEqual(T.case_notes(None), [])
        lines = cli.case_lines(notes)
        self.assertEqual(len(lines), 2)                           # the ask entry's line is ask_lines' (J19 item 1)
        self.assertIn("github/delete_file to github:acme/site/Docs/*", lines[0])
        self.assertTrue(any("github/create_or_update_file ask github:acme/site/docs/*" in x and "letter case" in x
                            for x in cli.ask_lines(T.ask_notes(TOOLS))))
        self.assertEqual(cli.case_lines([]), [])
        # the list is unchanged by saying so
        self.assertEqual(self.g.tools(), TOOLS)

    def test_the_limits_answer_carries_them(self):
        import trigpoint_daemon.server as S
        src = open(S.__file__).read()
        self.assertIn("'case_notes': T.case_notes(D.gate.tools())", src)
        page = open(cli.__file__.replace("trigpoint_daemon/cli.py", "web/console/console.js")).read()
        self.assertIn("caseLines(caseNotes)", page)

    # item 7
    def test_the_hook_judges_githubs_repo_wide_reads_at_the_repo(self):
        for tool in cli.GITHUB_REPO_READS:
            _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": {
                "owner": "Acme", "repo": "Site", "path": "/docs/link"}}))
            self.assertEqual(d, ["github:acme/site"], tool)
        # a list naming only a folder doesn't let it read there; the repo does
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__github__get_file_contents", "tool_input": {
            "owner": "acme", "repo": "site", "path": "docs/x"}}))
        self.assertEqual(T.judge({"servers": {"github": {"get_file_contents": {
            "class": "read", "to": ["github:acme/site/docs/*"]}}}}, "github", "get_file_contents", d)[0], "refused")
        self.assertEqual(T.judge(TOOLS, "github", "get_file_contents", d)[0], "ran")
        # a path that isn't plain is still judged as written, and matches nothing
        for bad in ("docs/../../evil/x", "a//b", "%2e%2e/x", "x\ty", "./x"):
            _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__github__get_file_contents", "tool_input": {
                "owner": "acme", "repo": "site", "path": bad}}))
            self.assertFalse(T.matches(d[0], ["github:acme/*"]), bad)
        # writes stay at their path; another server's name keeps the old rule; a nested owner/repo isn't the call's
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__github__create_or_update_file", "tool_input": {
            "owner": "acme", "repo": "site", "path": "Docs/x", "content": "c"}}))
        self.assertEqual(d, ["github:acme/site/Docs/x"])
        _, _, d = cli.hook_call(json.dumps({"tool_name": "mcp__gh2__get_file_contents", "tool_input": {
            "owner": "acme", "repo": "site", "path": "docs/x"}}))
        self.assertEqual(d, ["gh2:acme/site/docs/x"])

    # item 8
    def test_a_refusal_that_passes_says_so_past_the_runs_50(self):
        self.run_start()
        for i in range(L.REFUSED_ROWS + 2):
            self.D.tool_call("github", "create_issue", ["github:acme/r%d" % i], refuse="dest", caller="broker")
        for code in ("busy", "checking"):
            v = self.D.tool_call("github", "create_issue", ["github:acme/site"], refuse=code, caller="broker",
                                 same="c" * 64)
            self.assertIn("That passes: make the call again in a moment.", v["line"], code)
            self.assertNotIn("ends here", v["line"], code)
        v = self.D.tool_call("github", "create_issue", ["github:acme/other"], refuse="dest", caller="broker")
        self.assertIn("ends here", v["line"])                # a reason that doesn't pass, as before

    # item 9
    def test_a_confirm_while_the_place_isnt_sound_says_it_wasnt_marked_and_a_later_stop_is_taken(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/a1"], inp={"x": 1}, caller="broker")
        self.k.unsound = "a test made it so"
        out = self.D.broker_confirm(call=v["call"])
        self.assertEqual((out["ok"], out["stopped"]), (False, False))
        self.assertEqual(self.D.broker_stopped(call=v["call"], refuse="unconfirmed")["ok"], False)   # still unsound
        self.k.unsound = None
        self.assertEqual(self.D.broker_stopped(call=v["call"], refuse="unconfirmed"), {"ok": True})
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row["broker"], row["call"]), ("stopped", "unconfirmed", v["call"]))
        with self.assertRaises(Refused):
            self.D.broker_stopped(call=v["call"], refuse="unconfirmed")      # once
        # a no the daemon marked says so
        w = self.D.tool_call("github", "create_issue", ["github:acme/a2"], inp={"x": 2}, caller="broker")
        self.D.pause("cli", "owner", "stop")
        out = self.D.broker_confirm(call=w["call"])
        self.assertEqual((out["ok"], out["stopped"]), (False, True))

    # item 10
    def test_stop_only_reasons_are_other_on_the_check(self):
        self.run_start()
        for code in ("paused", "list", "unconfirmed"):
            self.D.tool_call("github", "create_issue", ["github:acme/x-%s" % code], refuse=code, caller="broker")
            self.k.flush()
            self.assertEqual(self.calls()[-1]["broker"], "other", code)
        self.D.tool_call("github", "create_issue", ["github:acme/y"], refuse="pin", caller="broker")
        self.k.flush()
        self.assertEqual(self.calls()[-1]["broker"], "pin")
        self.assertEqual(set(T.BROKER_STOP_ONLY) <= set(T.BROKER_REFUSALS), True)


if __name__ == "__main__":
    unittest.main()
