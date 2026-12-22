# SPDX-License-Identifier: Apache-2.0
"""Joint review J20: the broker's part of item 2 (the wall's checks say when the door's max_inflight leaves no margin;
the upgrade block raises it) and the broker's lows, each with the test that failed before it."""
import contextlib
import io
import json
import os
import shutil
import threading
import time
import unittest

import bkit
from test_core import Served
from test_review_j15 import BrokerCase

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


class SiblingLeaves(BrokerCase):
    """Generalist L1: two identical calls share one ask; A's poll takes the owner's allow and its answer is lost, then
    A stops waiting while B still waits. The daemon is told with A's rid (mine), so the allow is marked stopped, and B
    isn't told it "went to the same call"."""

    def test_the_leaver_tells_the_daemon(self):
        br = self.broker(lambda b: {"verdict": "ask", "ask": "a1", "line": "waiting for the owner"})
        args = {"owner": "acme", "repo": "site", "issue_number": 2, "method": "get"}
        who = {"pass": "p1", "session": "s"}
        out = {}
        cA, cB = threading.Event(), threading.Event()

        def run(k, c):
            out[k] = br.call("github__issue_read", dict(args), cancel=c, who=who)["content"][0]["text"]
        with contextlib.redirect_stderr(io.StringIO()):
            tA = threading.Thread(target=run, args=("A", cA))
            tA.start()
            self.assertTrue(bkit.wait_for(lambda: any("rid" in b for b in self.stub.bodies), 10))
            ridA = [b["rid"] for b in self.stub.bodies if "rid" in b][0]
            tB = threading.Thread(target=run, args=("B", cB))
            tB.start()
            self.assertTrue(bkit.wait_for(lambda: len([b for b in self.stub.bodies if "rid" in b]) >= 2, 10))
            real = br.link.ask
            hold = threading.Event()

            def ask(ask_id, gone=False, refuse=None, rid=None, mine=False):
                if rid != ridA and not gone:
                    hold.wait(30)                        # B's polls wait, so A's takes the allow
                return real(ask_id, gone=gone, refuse=refuse, rid=rid, mine=mine)
            br.link.ask = ask
            self.stub.lose_asks = 1
            self.stub.asks["a1"] = "approved"
            self.assertTrue(bkit.wait_for(lambda: self.stub.used_by.get("a1") == ridA, 10))
            cA.set()
            tA.join(15)
            hold.set()
            tB.join(30)
        self.assertEqual([m.get("rid") for m in self.stub.mine], [ridA])
        self.assertEqual(self.stub.asks.get("a1"), "stopped")
        self.assertNotIn("went to the same call", out.get("B", ""))
        self.assertIn("stopped before it was sent", out.get("B", ""))
        self.assertEqual(self.bench.fake_calls(), [])


class PinsUnreadable(Served):
    """Generalist L2: a pins file that isn't JSON is a pin that doesn't match: a refused row (pin), never a fault with
    no row; tools/list lists nothing; pin starts the file afresh."""

    def test_refused_as_pin(self):
        args = {"owner": "acme", "repo": "site", "issue_number": 2, "method": "get"}
        j, _ = self.agent.call("github__issue_read", args)
        self.assertNotIn("error", j)
        p = os.path.join(self.bench.config["state"], "pins.json")
        with open(p, "w") as f:
            f.write("{not json")
        os.chmod(p, 0o600)
        n0 = len(self.stub.bodies)
        with contextlib.redirect_stderr(io.StringIO()) as err:
            j, _ = self.agent.call("github__issue_read", args)
            st, j2, _ = self.agent.rpc("tools/list")
        self.assertNotIn("error", j, j)
        self.assertIn("can't read its pins file", self.text(j))
        new = self.stub.bodies[n0:]
        self.assertEqual([b.get("refuse") for b in new], ["pin"])
        self.assertEqual(new[0]["server"], "github")
        self.assertTrue(new[0]["tool"].startswith("unserved-"))
        self.assertEqual(j2["result"]["tools"], [])
        self.assertIn("can't be read", err.getvalue())
        self.assertEqual(self.bench.fake_calls()[1:], [])
        # pin starts it afresh
        with contextlib.redirect_stderr(io.StringIO()):
            self.bench.pin(["github"])
        with open(p) as f:
            self.assertIn("github", json.load(f))


class LostThenBusy(BrokerCase):
    """Generalist L3: a large call whose first answer was lost and the daemon then busy: one call, one count. A call
    the daemon judged is marked stopped and gets no busy row; one it never judged gets the busy row only."""

    def run_case(self, stop_answer):
        br = self.broker()
        br.busy_wait = 1
        self.stub.lose = 1                               # the first check is judged, and its answer lost
        self.stub.stop_answer = stop_answer
        real = br.link.check

        def check(*a, **k):
            try:
                return real(*a, **k)
            finally:
                self.stub.busy = 10 ** 6                 # then the daemon is busy with other large calls
        br.link.check = check
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 2,
                                                 "method": "get"})
        return res["content"][0]["text"]

    def test_judged_then_busy(self):
        text = self.run_case(lambda body: {"ok": True})
        self.assertIn("busy", text)
        self.assertEqual(len(self.stub.stopped), 1)
        self.assertEqual([b.get("refuse") for b in self.stub.bodies if b.get("refuse")], [])
        self.assertEqual(self.bench.fake_calls(), [])

    def test_never_judged_then_busy(self):
        text = self.run_case(lambda body: 404)
        self.assertIn("busy", text)
        self.assertEqual([b.get("refuse") for b in self.stub.bodies if b.get("refuse")], ["busy"])
        self.assertEqual(self.bench.fake_calls(), [])


class Inflight(unittest.TestCase):
    """Item 2: the wall's start check, its minute check and status say plainly when the door's max_inflight is below
    what agent.service's subagent cap needs (cap + 1, and the margin)."""

    def setUp(self):
        from trigpoint_broker import wall
        self.W = wall
        self.d = os.path.join(bkit.SCRATCH, "wall20-%d" % time.monotonic_ns())
        os.makedirs(self.d)
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ("STATE_DIR", "run", "apparmor_state", "ptrace_scope", "DOOR_CONFIG"):
            self.addCleanup(setattr, wall, name, getattr(wall, name))
        wall.STATE_DIR = self.d
        wall.DOOR_CONFIG = os.path.join(self.d, "door.json")
        from test_review_j8 import FakeSystem
        self.fake = FakeSystem()
        wall.apparmor_state = lambda: "enforce"
        wall.ptrace_scope = lambda: 1
        self.env = ["ANTHROPIC_BASE_URL=http://127.0.0.1:784/a/agent1/main CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS=4 "
                    "CLAUDE_CODE_MAX_SUBAGENT_SPAWN_DEPTH=1"]

        def run(argv, timeout=20):
            if argv[1:2] == ["--version"]:
                return 0, "systemd 255 (255.4)\n+PAM +BPF_FRAMEWORK +APPARMOR\n"
            if argv[1:3] == ["show", "agent.service"]:
                return (0, self.env[0] + "\n") if self.env[0] else (1, "")
            return self.fake.run(argv, timeout)
        wall.run = run

    def door(self, entry):
        with open(self.W.DOOR_CONFIG, "w") as f:
            json.dump({"agents": {"agent1": entry}}, f)

    def state(self):
        with open(os.path.join(self.d, "state.json")) as f:
            return json.load(f)

    def test_lines(self):
        self.door({"pass_sha256": "x"})                  # an upgraded box: no max_inflight, the door's 4
        self.assertEqual(self.W.inflight_now(), (4, 4))
        line = self.W.inflight_lines(self.W.inflight_now())[0]
        self.assertIn("max_inflight 4", line)
        self.assertIn("reach 5", line)
        self.assertIn("read 3", line)
        self.door({"max_inflight": 8})
        self.assertEqual(self.W.inflight_lines(self.W.inflight_now()), [])
        self.door({"max_inflight": 7})
        self.assertTrue(self.W.inflight_lines(self.W.inflight_now()))
        self.env[0] = "ANTHROPIC_BASE_URL=http://127.0.0.1:784/a/agent1/main"       # no cap: Claude Code's 20
        self.door({"max_inflight": 8})
        self.assertIn("runs 20 subagents", self.W.inflight_lines(self.W.inflight_now())[0])
        self.env[0] = ""                                 # no agent's unit here: nothing to say
        self.assertIsNone(self.W.inflight_now())
        self.env[0] = "ANTHROPIC_BASE_URL=http://127.0.0.1:784/a/other/main CLAUDE_CODE_MAX_CONCURRENT_SUBAGENTS=4"
        self.assertIn("names no agent other", self.W.inflight_lines(self.W.inflight_now())[0])

    def test_start_watch_and_status(self):
        self.door({"pass_sha256": "x"})
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["systemd"])
        self.assertIn("max_inflight 4", err.getvalue())
        self.assertEqual(self.state()["inflight"], [4, 4])
        self.assertIn("fewer of the agent's calls at once", self.W.in_force_tail(self.state()))
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["watch"])
        self.assertNotIn("max_inflight", err.getvalue())                 # said once while it stays so
        self.door({"max_inflight": 8})
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["watch"])
        self.assertEqual(self.state()["inflight"], [8, 4])
        self.assertNotIn("fewer", self.W.in_force_tail(self.state()))
        self.door({"pass_sha256": "x"})
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["watch"])
        self.assertIn("max_inflight 4", err.getvalue())


class Words(unittest.TestCase):
    def test_deploy(self):
        d = read("DEPLOY.md")
        block = d[d.index("An upgrade, as root"):]
        block = block[:block.index("systemctl daemon-reload")]
        self.assertIn('a["max_inflight"] = max(n(a.get("max_inflight", 0)), 8)', block)
        flat = " ".join(d.split())
        self.assertNotIn("asks for every call at that repo)", flat)
        # J22 BX-M1: the broker tells the daemon its pinned maps when it starts and after each pin, not with its first
        # check only
        self.assertNotIn("comes with the agent's first call through the broker", flat)
        self.assertIn("The broker tells the daemon its pinned maps' hashes, and whether each pin matches", flat)

    def test_readme(self):
        r = " ".join(read("README.md").split())
        self.assertIn("scratch/go/out/github-mcp-server-static", r)
        self.assertIn("TPB_PORTS=LO-HI", r)


if __name__ == "__main__":
    unittest.main()
