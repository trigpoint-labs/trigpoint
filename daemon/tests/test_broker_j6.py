# SPDX-License-Identifier: Apache-2.0
"""Joint review J6, the daemon's side: an ask entry inside a repo asks for GitHub's reads judged at the repo, and a to
entry with a path is said not to admit them (item 1); tool-check names those reads at the repo, as the hook does (item
2)."""
import json
import os
import unittest

import test_approvals as TA

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T

TOOLS = json.loads(json.dumps(TA.TOOLS))
TOOLS["servers"]["github"]["get_file_contents"] = {"class": "read", "to": ["github:acme/site"], "outside": 1,
                                                   "ask": ["github:acme/site/secret"]}
TOOLS["servers"]["github"]["list_commits"] = {"class": "read", "to": ["github:acme/site/docs"], "outside": 1}
TOOLS["servers"]["github"]["get_file_blame"] = {"class": "read", "to": ["github:acme/*"],
                                                "ask": ["github:acme/site/Private/*"]}
TOOLS["servers"]["github"]["delete_file"] = {"class": "delete", "to": ["github:acme/site/Docs/*"]}


def hook(tool, **inp):
    return cli.hook_call(json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": inp}))


def pin_shipped_map(case):
    """The daemon reads the broker's shipped GitHub map, pinned at its own hash, as on the box (J19 item 1: which
    tools reach paths their call doesn't name is the map's, not a list here)."""
    from test_broker_j19 import BROKER_MAPS, sha
    case.addCleanup(setattr, T, "MAPS_DIR", T.MAPS_DIR)
    case.addCleanup(T.PINNED_MAPS.clear)
    T.MAPS_DIR = BROKER_MAPS
    T.PINNED_MAPS.clear()
    T.pinned_map("github", sha(os.path.join(BROKER_MAPS, "github.json")))


class RepoReads(unittest.TestCase):
    def setUp(self):
        pin_shipped_map(self)

    # item 1
    def test_an_ask_entry_inside_the_repo_asks_for_every_call_to_it(self):
        self.assertFalse(hasattr(T, "REPO_READS"))                  # J19: the map's reaches_paths says it
        for tool in cli.GITHUB_REPO_READS:
            self.assertTrue(T.reaches("github", tool), tool)       # the reads the hook names at the repo reach
        for path in ("secret/key.txt", "README.md", "", "secret"):
            s, t, d = hook("get_file_contents", owner="acme", repo="site", path=path)
            self.assertEqual(d, ["github:acme/site"], path)
            self.assertEqual(T.judge(TOOLS, s, t, d)[0], "ask", path)
        # the same through the broker's destinations, letter case of owner and repo aside
        self.assertEqual(T.judge(TOOLS, "github", "get_file_contents", ["github:Acme/Site"])[0], "ask")
        # a pattern inside the repo asks too; another repo doesn't
        self.assertEqual(T.judge(TOOLS, "github", "get_file_blame", ["github:acme/site"])[0], "ask")
        self.assertEqual(T.judge(TOOLS, "github", "get_file_blame", ["github:acme/other"])[0], "ran")
        self.assertEqual(T.judge(TOOLS, "github", "get_file_contents", ["github:acme/sitex"])[0], "refused")
        # a tool that isn't a repo-wide read keeps the old rule: a path entry asks for that path only
        tl = {"servers": {"github": {"create_or_update_file": {"class": "write", "to": ["github:acme/*"],
                                                               "ask": ["github:acme/site/secret"]}}}}
        self.assertEqual(T.judge(tl, "github", "create_or_update_file", ["github:acme/site/README.md"])[0], "ran")
        # another server's name keeps the old rule too
        tl = {"servers": {"gh2": {"get_file_contents": {"class": "read", "to": ["gh2:acme/site"],
                                                        "ask": ["gh2:acme/site/secret"]}}}}
        self.assertEqual(T.judge(tl, "gh2", "get_file_contents", ["gh2:acme/site"])[0], "ran")

    def test_a_to_entry_with_a_path_admits_none_and_says_so(self):
        s, t, d = hook("list_commits", owner="acme", repo="site", path="docs/a.md")
        self.assertEqual(T.judge(TOOLS, s, t, d)[0], "refused")
        notes = T.repo_read_notes(TOOLS)
        self.assertIn(("github", "list_commits", "to", "github:acme/site/docs"), notes)
        self.assertNotIn(("github", "get_file_contents", "to", "github:acme/site"), notes)
        self.assertNotIn(("github", "get_file_blame", "to", "github:acme/*"), notes)
        self.assertNotIn("delete_file", [n[1] for n in notes])
        # what each ask entry inside a repo catches is ask_notes' (J19 item 1)
        asks = T.ask_notes(TOOLS)
        self.assertIn(("github", "get_file_contents", "github:acme/site/secret", "reaching"), asks)
        self.assertIn(("github", "get_file_blame", "github:acme/site/Private/*", "reaching"), asks)
        # the letter-case notes no longer tell the owner the opposite for these tools
        case = T.case_notes(TOOLS)
        self.assertNotIn("get_file_blame", [n[1] for n in case])
        self.assertIn(("github", "delete_file", "to", "github:acme/site/Docs/*"), case)
        lines = cli.repo_read_lines(notes)
        self.assertEqual(len(lines), 2)
        self.assertIn("admit none of their calls", lines[0])
        self.assertIn("github/list_commits to github:acme/site/docs", lines[0])
        lines = cli.ask_lines(asks)
        self.assertTrue(any("github/get_file_contents ask github:acme/site/secret: asks for every call" in x
                            for x in lines), lines)
        self.assertEqual(cli.repo_read_lines([]), [])
        self.assertEqual(T.repo_read_notes(None), [])

    def test_the_limits_answer_and_the_page_carry_them(self):
        import trigpoint_daemon.server as S
        src = open(S.__file__).read()
        self.assertIn("'repo_read_notes': T.repo_read_notes(D.gate.tools())", src)
        page = open(os.path.join(os.path.dirname(cli.__file__), "..", "web", "console", "console.js")).read()
        self.assertIn("repoReadLines(repoReadNotes)", page)
        # the page's words are status's
        page = page.replace("\\'", "'")
        for line in cli.repo_read_lines(T.repo_read_notes(TOOLS)):
            words = line.rsplit(": github/", 1)[0][1:]   # the fixed words, without the entries named
            self.assertTrue(words in page, words)
        status = open(cli.__file__).read()
        self.assertIn('repo_read_lines(lim.get("repo_read_notes") or [])', status)

    # item 2
    def test_tool_check_names_repo_wide_reads_at_the_repo_as_the_hook_does(self):
        for tool in cli.GITHUB_REPO_READS:                # the hook's naming of them (J19: REPO_READS gone)
            for path in ("secret/key.txt", "docs/a.md", "/docs/x"):
                _, _, d = hook(tool, owner="Acme", repo="Site", path=path)
                self.assertEqual([cli.check_dest("github", tool, "Acme/Site/" + path.lstrip("/"))], d, (tool, path))
                self.assertEqual(cli.check_dest("github", tool, "Acme/Site/" + path.lstrip("/")), "github:acme/site")
        self.assertEqual(cli.check_dest("github", "get_file_contents", "acme/site.git/x"), "github:acme/site")
        # the verdicts agree
        _, _, d = hook("get_file_contents", owner="acme", repo="site", path="secret/key.txt")
        self.assertEqual(T.judge(TOOLS, "github", "get_file_contents",
                                 [cli.check_dest("github", "get_file_contents", "acme/site/secret/key.txt")])[0],
                         T.judge(TOOLS, "github", "get_file_contents", d)[0])
        # a path that isn't plain is kept as written, as the hook keeps it: it matches nothing
        bad = cli.check_dest("github", "get_file_contents", "acme/site/docs/../../evil/x")
        self.assertFalse(T.matches(bad, ["github:acme/*"]))
        # writes stay at their path; other servers and URLs as before
        self.assertEqual(cli.check_dest("github", "create_or_update_file", "Acme/Site/Docs/x"),
                         "github:acme/site/Docs/x")
        self.assertEqual(cli.check_dest("gh2", "get_file_contents", "acme/site/x"), "gh2:acme/site/x")
        self.assertEqual(cli.check_dest("web", "fetch", "https://Example.com/x"), cli._web("https://Example.com/x"))
        self.assertEqual(cli.check_dest("slack", "post", "#general"), "slack:general")
        # the command uses it
        src = open(cli.__file__).read()
        self.assertIn("to = check_dest(server, tool, to)", src)


class Daemon(TA.Base):
    caps_extra = {"tools": TOOLS}
    run_start = TA.Tools.run_start

    # items 10 and 16
    def test_pass_and_gone_mark_a_held_call_stopped_and_are_other_on_the_check(self):
        self.run_start()
        for code in ("pass", "gone"):
            self.assertIn(code, T.BROKER_STOP_ONLY)
            v = self.D.tool_call("github", "create_issue", ["github:acme/s-%s" % code], inp={"x": code},
                                 caller="broker")
            self.assertEqual(self.D.broker_stopped(call=v["call"], refuse=code), {"ok": True})
            self.k.flush()
            row = self.calls()[-1]
            self.assertEqual((row["verdict"], row["broker"]), ("stopped", code))
            self.D.tool_call("github", "create_issue", ["github:acme/r-%s" % code], refuse=code, caller="broker")
            self.k.flush()
            self.assertEqual(self.calls()[-1]["broker"], "other")

    def test_an_ask_closed_for_a_revoked_pass_says_so(self):
        self.run_start()
        v = self.D.tool_call("github", "get_file_contents", ["github:acme/site"], inp={"p": 1}, caller="broker",
                             who="ab")
        self.assertEqual(v["verdict"], "ask")
        self.assertEqual(self.D.ask_status(v["ask"], gone=True, caller="broker", refuse="pass"), {"status": "gone"})
        self.k.flush()
        rows = [r for r in self.calls() if r.get("ask") == v["ask"] and "answer" in r]
        self.assertIn("pass to the broker was revoked", rows[-1]["answer"])

    # item 17
    def test_a_check_asked_again_with_its_request_id_is_judged_once_and_stopped_by_it(self):
        self.run_start()
        self.k.flush()
        n = len(self.calls())
        rid = "0123456789abcdef"
        v1 = self.D.tool_call("github", "create_issue", ["github:acme/site"], inp={"t": 1}, caller="broker", rid=rid)
        v2 = self.D.tool_call("github", "create_issue", ["github:acme/site"], inp={"t": 1}, caller="broker", rid=rid)
        self.assertEqual(v1, v2)
        self.assertEqual((v1["verdict"], v1["call"]), ("ran", rid))
        self.k.flush()
        self.assertEqual(len([r for r in self.calls()[n:] if r.get("tool") == "create_issue"]), 1)
        # the broker never got the answer: it marks the call stopped by its request id
        self.assertEqual(self.D.broker_stopped(call=rid, refuse="unconfirmed"), {"ok": True})
        self.k.flush()
        row = self.calls()[-1]
        self.assertEqual((row["verdict"], row["call"], row["broker"]), ("stopped", rid, "unconfirmed"))
        # an id that isn't one is ignored (a fresh id), and the hook's route never takes one
        v3 = self.D.tool_call("github", "create_issue", ["github:acme/site"], inp={"t": 2}, caller="broker",
                              rid="not-hex")
        self.assertNotEqual(v3["call"], "not-hex")
        v4 = self.D.tool_call("github", "create_issue", ["github:acme/site"], inp={"t": 3}, rid=rid)
        self.assertNotIn("call", v4)
        import trigpoint_daemon.server as S
        # check and ask; and since J15 item 2, stopped and confirm too (an ask by the call that took it)
        self.assertEqual(open(S.__file__).read().count("rid=j.get('rid')"), 4)

    def test_the_poll_that_took_an_allow_is_answered_again_and_another_call_is_told_used(self):
        self.run_start()
        v = self.D.tool_call("github", "get_file_contents", ["github:acme/site"], inp={"p": 9}, caller="broker",
                             who="ab", rid="aa" * 8)
        self.assertEqual(v["verdict"], "ask")
        self.D.S["asks"][v["ask"]]["status"] = "approved"     # as the owner's signed allow leaves it
        mine = "bb" * 8
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid=mine), {"status": "approved"})
        # its answer was lost: the same call asks again and is told again; another (an identical call sharing the
        # ask) is told it was used, and the hook's route takes no rid
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid=mine), {"status": "approved"})
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker", rid="cc" * 8), {"status": "used"})
        self.assertEqual(self.D.ask_status(v["ask"], caller="broker"), {"status": "used"})


if __name__ == "__main__":
    unittest.main()
