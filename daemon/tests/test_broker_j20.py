# SPDX-License-Identifier: Apache-2.0
"""Joint review J20, the daemon's side: what status and the Limits page say before the broker's first check (item 1),
the page carrying the ask notes, a broker call leaving a shared ask (generalist L1), a tool the pinned map doesn't
name (generalist L4), and the words in DEPLOY and agent.service (item 2, lows)."""
import os
import unittest

from kit import ROOT
from test_approvals import Base
from test_broker_j19 import BROKER_MAPS, sha

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T

ASK = ["github:acme/site/.github/*"]
TL = {"servers": {"github": {
    "push_files": {"class": "write", "to": ["github:acme/site"], "ask": list(ASK)},
    "create_or_update_file": {"class": "write", "to": ["github:acme/site"], "ask": list(ASK)},
    "get_commit": {"class": "read", "to": ["github:acme/site"], "ask": list(ASK)},
    "issue_read": {"class": "read", "to": ["github:acme/site"], "ask": list(ASK)},
    "get_file_contents": {"class": "read", "to": ["github:acme/site/docs"]},
    "made_up_tool": {"class": "read", "to": ["github:acme/site/docs"], "ask": list(ASK)}}}}


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def page():
    return read("web", "console", "console.js").replace("\\'", "'")


class Fresh(unittest.TestCase):
    """Item 1: before the broker's first check no pinned map is known; what status says of each entry is what judge
    does, for every tool."""

    def setUp(self):
        self.addCleanup(setattr, T, "MAPS_DIR", T.MAPS_DIR)
        self.addCleanup(T.PINNED_MAPS.clear)
        T.MAPS_DIR = BROKER_MAPS
        T.PINNED_MAPS.clear()

    def pin(self):
        T.pinned_map("github", sha(os.path.join(BROKER_MAPS, "github.json")))

    def test_ask_notes_say_what_judge_does(self):
        lines = cli.ask_lines(T.ask_notes(TL))
        for tool in ("push_files", "create_or_update_file", "get_commit", "issue_read"):
            mine = [x for x in lines if x.startswith("github/%s ask" % tool)]
            self.assertEqual(len(mine), 1, lines)
            # never one effect as if it were the tool's: a push outside .github isn't asked for
            self.assertNotIn("asks for every call of the tool to that repo", mine[0])
            self.assertIn("no call judged at another path", mine[0])
            self.assertIn("once the broker starts", mine[0])         # J22 BX-M1: it says its maps when it starts
        # and judge does that: at another path it runs; at the repo it asks; at the entry's folder it asks
        self.assertEqual(T.judge(TL, "github", "push_files", ["github:acme/site/src/a.py"])[0], "ran")
        self.assertEqual(T.judge(TL, "github", "push_files", ["github:acme/site/.github"])[0], "ask")
        self.assertEqual(T.judge(TL, "github", "get_commit", ["github:acme/site"])[0], "ask")
        self.assertEqual(T.judge(TL, "github", "issue_read", ["github:acme/site"])[0], "ask")
        # after the first check: the tool's own kind
        self.pin()
        kinds = {t: k for _, t, _, k in T.ask_notes(TL)}
        self.assertEqual(kinds, {"push_files": "path", "create_or_update_file": "path", "get_commit": "reaching",
                                 "issue_read": "none", "made_up_tool": "unlisted"})
        self.assertEqual(T.judge(TL, "github", "issue_read", ["github:acme/site"])[0], "ran")

    def test_to_notes_say_what_judge_does(self):
        # a to entry with a path, of a tool judged at the repo: never said to admit its path as written
        self.assertEqual([n for n in T.case_notes(TL) if n[1] == "get_file_contents"], [])
        shapes = T.shape_notes(TL)
        self.assertIn(("github", "get_file_contents", "to", "github:acme/site/docs", "unknown"), shapes)
        lines = cli.shape_lines(shapes)
        self.assertTrue(any("github/get_file_contents to github:acme/site/docs" in x and "none judged at the repo" in x
                            for x in lines), lines)
        self.assertEqual(T.judge(TL, "github", "get_file_contents", ["github:acme/site"])[0], "refused")
        self.pin()
        self.assertEqual([n for n in T.shape_notes(TL) if n[1] == "get_file_contents"], [])
        self.assertIn(("github", "get_file_contents", "to", "github:acme/site/docs"), T.repo_read_notes(TL))

    def test_a_tool_the_pinned_map_doesnt_name(self):
        # generalist L4: the map was read and lacks the tool: said so, not "can't be read"
        self.pin()
        notes = [n for n in T.ask_notes(TL) if n[1] == "made_up_tool"]
        self.assertEqual(notes, [("github", "made_up_tool", ASK[0], "unlisted")])
        line = cli.ask_lines(notes)[0]
        self.assertIn("doesn't name this tool", line)
        self.assertNotIn("can't be read", line)
        self.assertIn(("github", "made_up_tool", "to", "github:acme/site/docs", "unlisted"), T.shape_notes(TL))
        self.assertTrue(T.reaches("github", "made_up_tool"))

    def test_status_and_the_page_carry_them(self):
        src = read("trigpoint_daemon", "server.py")
        self.assertIn("'shape_notes': T.shape_notes(D.gate.tools())", src)
        self.assertIn('shape_lines(lim.get("shape_notes") or [])', read("trigpoint_daemon", "cli.py"))
        p = page()
        for v in cli.ASK_KINDS.values():
            self.assertIn(v, p)
        for line in cli.shape_lines([("github", "a", "to", "github:x/y/z", "unknown"),
                                     ("github", "b", "to", "github:x/y/z", "unlisted")]):
            self.assertIn(line.rsplit(": github/", 1)[0], p)
        # the J19 page read askNotes from another function's scope: the tools section is given them
        sig = p[p.index("function toolsSection("):]
        sig = sig[:sig.index(") {")]
        self.assertIn("askNotes", sig)
        self.assertIn("shapeNotes", sig)
        self.assertIn("canonNotes, askNotes, shapeNotes)", p)


class LeavingASharedAsk(Base):
    """Generalist L1: a broker call leaving an ask its identical calls still wait on (mine): only an allow its own poll
    took is stopped; an ask it didn't take is left as it is."""
    caps_extra = {"tools": {"own": ["github:acme"], "servers": {"github": {
        "delete_repository": {"class": "delete", "to": ["github:acme/*"], "ask": 1}}},
        "limits": {"calls_per_min": 200}}}

    def ask(self):
        v = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                             inp={"owner": "acme", "repo": "scratch"}, rid="a" * 16)
        self.assertEqual(v["verdict"], "ask", v)
        return v["ask"]

    def test_mine(self):
        self.g.start_job_run("trip")
        aid = self.ask()
        # waiting, and a leaver says mine: left open for the others
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", rid="b" * 16, mine=True)["status"],
                         "waiting")
        self.assertEqual(self.D.S["asks"][aid]["status"], "waiting")
        # allowed, and a's poll took it (its answer lost); b leaving with mine changes nothing
        self.D.S["asks"][aid]["status"] = "approved"
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid="a" * 16)["status"], "approved")
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", rid="b" * 16, mine=True)["status"],
                         "used")
        self.assertEqual(self.D.S["asks"][aid]["status"], "used")
        # a leaving with mine: its allow is marked stopped, never left counted as run
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", rid="a" * 16, mine=True)["status"],
                         "gone")
        self.assertEqual(self.D.S["asks"][aid]["status"], "stopped")
        # and an identical call still polling is told so, never "used"
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid="b" * 16)["status"], "stopped")

    def test_the_route_passes_it(self):
        self.assertIn("mine=j.get('mine') is True", read("trigpoint_daemon", "server.py"))


class Words(unittest.TestCase):
    def test_in_flight_and_clock(self):
        unit = read("deploy", "agent.service")
        self.assertNotIn("at most 4 calls in flight", unit)
        self.assertIn("at most 5 calls in flight", unit)
        dep = " ".join(read("DEPLOY.md").split())
        self.assertNotIn("at most 4 calls in flight", dep)
        self.assertIn("reach 5 at most", dep)
        self.assertIn("Between runs too", dep)
        self.assertIn("NTPSynchronized", dep)
        self.assertIn("raises each agent's `max_inflight` to 8", dep)


if __name__ == "__main__":
    unittest.main()
