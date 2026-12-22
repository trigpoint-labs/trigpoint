# SPDX-License-Identifier: Apache-2.0
"""BL10 on the bench for the harnesses after Claude Code: the OpenAI Agents SDK, LangGraph (langchain-mcp-adapters),
Strands and Hermes. Each one's own MCP client connects to the broker (the live bench: the real daemon, a signed tool
list), lists the tools, and makes three calls with no model: one that runs, one off the list (refused), and one the
owner marked "ask every time", approved once by the owner while the harness waits. The calls log's rows must be the
same for every harness.

Each harness runs in its own Python environment (its libraries pull in clashing versions): TPB_HARNESS_VENVS
(default scratch/venvs) holds one per harness (agents, langgraph, strands, hermes), each with its library installed.
A harness whose environment isn't there is skipped, and says so.

The harness's idle limit is set to 4 s and the owner answers after about 6 s, so a call lasts only because the
broker's keep-alives (each second on this bench) reach the harness while it waits."""
import json
import os
import subprocess
import threading
import time
import unittest

import bkit
from livekit import LiveBase, cli_main

VENVS = os.path.abspath(os.environ.get("TPB_HARNESS_VENVS") or os.path.join(bkit.ROOT, "scratch", "venvs"))
DRIVERS = os.path.join(bkit.HERE, "harness_drivers")
HARNESSES = {"openai-agents": ("agents", "drive_openai_agents.py", "agents"),
             "langgraph": ("langgraph", "drive_langgraph.py", "langchain_mcp_adapters"),
             "strands": ("strands", "drive_strands.py", "strands"),
             "hermes": ("hermes", "drive_hermes.py", "tools.mcp_tool")}
CALLS = [["github__get_me", {}],
         ["github__merge_pull_request", {"owner": "acme", "repo": "site", "pullNumber": 1}],
         ["github__delete_repository", {"owner": "acme", "repo": "scratch"}]]
OWNER_AFTER_S = 6
IDLE_S = 4


def python_of(h):
    venv, _, mod = HARNESSES[h]
    py = os.path.join(VENVS, venv, "bin", "python")
    if not os.path.exists(py):
        return None, "no environment at %s" % os.path.dirname(os.path.dirname(py))
    p = subprocess.run([py, "-c", "import %s" % mod], capture_output=True, timeout=120)
    if p.returncode:
        return None, "%s doesn't import there" % mod
    return py, None


class Harnesses(LiveBase):
    def run_harness(self, h):
        py, why = python_of(h)
        if py is None:
            self.skipTest("%s: %s" % (h, why))
        from trigpoint_broker import cli
        pf = os.path.join(self.bench.dir, "%s-%d.pass" % (h, time.time_ns()))
        rc, _, err = cli_main(cli, ["pass", "grant", "--agent", "agent1", "--harness", h, "--out", pf,
                                    "--config", self.bench.config_path])
        self.assertEqual(rc, 0, err)
        home = os.path.join(self.bench.dir, "home-" + h)
        os.makedirs(home, exist_ok=True)
        env = {"PATH": os.path.dirname(py) + ":/usr/bin:/bin", "HOME": home, "HERMES_HOME": os.path.join(home, ".hermes"),
               "OPENAI_AGENTS_DISABLE_TRACING": "1", "NO_PROXY": "127.0.0.1,localhost", "TMPDIR": bkit.SCRATCH}
        plan = {"calls": CALLS, "idle": IDLE_S, "wait": 700}
        url = "http://127.0.0.1:%d/mcp" % self.bench.port
        n_rows, n_up, n_dl = len(self.rows()), len(self.bench.fake_calls()), len(self.daemon_rows())
        approved = {}

        def owner():
            asks = bkit.wait_for(lambda: self.owner("GET", "today")[1].get("asks_waiting"), 60)
            if not asks:
                return
            approved["at"] = time.time()
            time.sleep(OWNER_AFTER_S)
            a = asks[0]
            approved["input"] = a["input"]
            approved["st"] = self.owner("POST", "approve", {"hash": a["decision_hash"],
                                                            "approval": self.rig.assert_on(a["decision_hash"])})[0]
        t = threading.Thread(target=owner)
        with self.in_run(h):
            t.start()
            p = subprocess.run([py, os.path.join(DRIVERS, HARNESSES[h][1]), url, pf, json.dumps(plan)],
                               capture_output=True, text=True, timeout=300, env=env, cwd=home)
            t.join(60)
        self.assertEqual(p.returncode, 0, p.stderr[-3000:])
        out = json.loads(p.stdout.strip().splitlines()[-1])
        rows = self.rows()[n_rows:] + [r for r in self.daemon_rows()[n_dl:] if r["type"] == "call"]
        up = self.bench.fake_calls()[n_up:]
        report = {"harness": h, "tools": len(out["tools"]), "calls": out["calls"],
                  "rows": [(r["type"], r["data"].get("tool") or r["data"].get("answer"), r["data"].get("verdict"))
                           for r in rows if r["type"] in ("tool", "call", "ask-answered")],
                  "upstream": [c["tool"] for c in up], "approved": approved.get("st")}
        with open(os.path.join(bkit.SCRATCH, "bl10-%s.json" % h), "w") as f:
            json.dump(report, f, indent=1)
        # its own client listed the broker's tools: the pinned tools, the hidden one never
        self.assertIn("github__get_me", out["tools"])
        self.assertIn("slack__post_message", out["tools"])
        self.assertNotIn("github__x_debug_env", out["tools"])
        self.assertEqual(len(out["tools"]), len(self.broker.tools_for_agent()))
        got, refused, asked = out["calls"]
        self.assertFalse(got["isError"], got)
        self.assertIn("acme-bot", got["text"])
        self.assertTrue(refused["isError"], refused)
        self.assertIn("isn't on the agent's tool list", refused["text"])
        self.assertFalse(asked["isError"], asked)
        self.assertIn("delete_repository", asked["text"])
        self.assertEqual(approved.get("st"), 200)
        self.assertEqual(approved["input"], json.dumps(CALLS[2][1], sort_keys=True, separators=(",", ":")))
        # the upstream saw the call that ran and the asked call, once each; the refused one never
        self.assertEqual([c["tool"] for c in up], ["get_me", "delete_repository"])
        return report

    def daemon_rows(self):
        """The daemon log's rows (an asked call's approval is a `call` row there)."""
        path = os.path.join(self.rig.place, "logs", "daemon.jsonl")
        try:
            with open(path, "rb") as f:
                return [json.loads(x) for x in f.read().splitlines() if x.strip()]
        except FileNotFoundError:
            return []

    def check(self, h):
        report = self.run_harness(h)
        tool_rows = [r for r in report["rows"] if r[0] == "tool"]
        self.assertEqual([(r[1], r[2]) for r in tool_rows],
                         [("get_me", "ran"), ("merge_pull_request", "refused"), ("delete_repository", "ask")])
        self.assertEqual([r[0] for r in report["rows"] if r[0] != "tool"], ["call"])   # the owner's approval, once

    def test_openai_agents_sdk(self):
        self.check("openai-agents")

    def test_langgraph(self):
        self.check("langgraph")

    def test_strands(self):
        self.check("strands")

    def test_hermes(self):
        self.check("hermes")


if __name__ == "__main__":
    unittest.main()
