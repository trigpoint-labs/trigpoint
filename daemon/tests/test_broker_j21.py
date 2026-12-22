# SPDX-License-Identifier: Apache-2.0
"""Joint review J21, the daemon's side: status when the map here isn't the pinned one (fix L2), and a stop asked for by
the request id of a check that was judged an ask (fix L3)."""
import os
import shutil
import tempfile
import unittest

from kit import ROOT
from test_approvals import Base
from test_broker_j19 import BROKER_MAPS, sha
from test_broker_j20 import TL, page

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T


class Unmatched(unittest.TestCase):
    """Fix L2: the broker's hash came, and the map here isn't that map: never said to be known from the first check."""

    def setUp(self):
        d = tempfile.mkdtemp(prefix="tpd-j21-")
        self.addCleanup(shutil.rmtree, d, True)
        shutil.copy(os.path.join(BROKER_MAPS, "github.json"), os.path.join(d, "github.json"))
        self.addCleanup(setattr, T, "MAPS_DIR", T.MAPS_DIR)
        self.addCleanup(T.PINNED_MAPS.clear)
        T.MAPS_DIR = d
        T.PINNED_MAPS.clear()
        self.map = os.path.join(d, "github.json")

    def test_states(self):
        self.assertEqual({k for *_, k in T.ask_notes(TL)}, {"unknown"})        # no hash yet
        T.pinned_map("github", sha(self.map))
        self.assertNotIn("unmatched", {k for *_, k in T.ask_notes(TL)})
        with open(self.map, "ab") as f:
            f.write(b"\n")                               # an upgrade the broker hasn't restarted on
        kinds = {t: k for _, t, _, k in T.ask_notes(TL)}
        self.assertEqual(set(kinds.values()), {"unmatched"})
        lines = cli.ask_lines(T.ask_notes(TL)) + cli.shape_lines(T.shape_notes(TL))
        self.assertTrue(lines)
        for x in lines:
            self.assertNotIn("first check", x)
            self.assertIn("isn't known until the broker's map", x)
        # what judge does is as said: at the repo asks, at another path doesn't
        self.assertEqual(T.judge(TL, "github", "issue_read", ["github:acme/site"])[0], "ask")
        self.assertEqual(T.judge(TL, "github", "push_files", ["github:acme/site/src/a.py"])[0], "ran")
        p = page()
        self.assertIn(cli.ASK_KINDS["unmatched"], p)
        for x in cli.shape_lines([("github", "a", "to", "github:x/y/z", "unmatched")]):
            self.assertIn(x.rsplit(": github/", 1)[0], p)


class StopOfAnAsk(Base):
    """Fix L3: a stop asked for by the request id of a check judged an ask (its answer lost): nothing is marked, and
    the broker is told which ask, so it can close it rather than write a second row."""
    caps_extra = {"tools": {"own": ["github:acme"], "servers": {"github": {
        "delete_repository": {"class": "delete", "to": ["github:acme/*"], "ask": 1}}},
        "limits": {"calls_per_min": 200}}}

    def test_told_the_ask(self):
        self.g.start_job_run("trip")
        v = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                             inp={"owner": "acme", "repo": "scratch"}, rid="c" * 16)
        self.assertEqual(v["verdict"], "ask", v)
        self.assertEqual(self.D.broker_stopped(call="c" * 16, refuse="unconfirmed"), {"ok": True, "ask": v["ask"]})
        self.assertEqual(self.D.S["asks"][v["ask"]]["status"], "waiting")
        from trigpoint_daemon.core import Refused
        with self.assertRaises(Refused):
            self.D.broker_stopped(call="d" * 16, refuse="unconfirmed")


if __name__ == "__main__":
    unittest.main()
