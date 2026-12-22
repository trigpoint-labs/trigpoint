# SPDX-License-Identifier: Apache-2.0
"""Claude Code's own MCP client against the broker, with the managed MCP entry the daemon's harness-settings --broker
prints (its pass read by the header helper): it connects; and a session of Claude Code's own loop that calls tools
through the broker on the live bench, with a stand-in for the model's API on the loopback (fake_model_api.py: no
model is called, nothing leaves the machine; J7 item 12): a listed read runs, a call off the list is refused, and an
"ask every time" call runs once after the owner allows it while Claude Code waits. Skipped where Claude Code isn't
installed."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

import bkit
from trigpoint_broker.broker import Broker
from trigpoint_broker.passes import PassBook
from trigpoint_broker.server import serve

CLAUDE = shutil.which("claude")


@unittest.skipUnless(CLAUDE, "Claude Code isn't installed here")
class ClaudeCode(unittest.TestCase):
    def test_claude_codes_client_connects_with_the_pass_from_the_header_helper(self):
        sys.path.insert(0, bkit.DAEMON)
        from trigpoint_daemon import cli as dcli
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        b = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(b.close)
        b.pin()
        br = Broker(b.loaded())
        ready = threading.Event()
        t = threading.Thread(target=serve, args=(br, ready.set), daemon=True)
        t.start()
        self.assertTrue(bkit.wait_ready(ready, t))
        self.addCleanup(br.http.shutdown)
        secret, _ = PassBook(b.config["state"]).grant("a", "claude-code", b.config["address"])
        pf = os.path.join(b.dir, "broker.pass")
        with open(pf, "w") as f:
            f.write(secret + "\n")
        entry = dcli.broker_mcp_entry(b.port, pf)["mcpServers"]["trigpoint"]
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home, True)
        env = {"HOME": home, "CLAUDE_CONFIG_DIR": os.path.join(home, ".claude"),
               "PATH": os.path.dirname(CLAUDE) + ":/usr/bin:/bin"}

        def claude(*a):
            p = subprocess.run([CLAUDE, "mcp"] + list(a), env=env, capture_output=True, text=True, timeout=120,
                               cwd=home)
            return p.returncode, p.stdout + p.stderr
        self.assertEqual(claude("add-json", "-s", "user", "trigpoint", json.dumps(entry))[0], 0)
        rc, out = claude("list")
        self.assertEqual(rc, 0, out)
        self.assertIn("trigpoint: http://127.0.0.1:%d/mcp (HTTP) - ✔ Connected" % b.port, out)
        self.assertNotIn(secret, out)
        # without the pass it doesn't connect
        bad = dict(entry, headersHelper=entry["headersHelper"].replace(pf, os.path.join(b.dir, "none")))
        claude("remove", "trigpoint", "-s", "user")
        claude("add-json", "-s", "user", "trigpoint", json.dumps(bad))
        rc, out = claude("list")
        self.assertNotIn("✔ Connected", out)


import livekit  # noqa: E402

CALLS = [["mcp__trigpoint__github__get_me", {}],
         ["mcp__trigpoint__github__merge_pull_request", {"owner": "acme", "repo": "site", "pullNumber": 1}],
         ["mcp__trigpoint__github__delete_repository", {"owner": "acme", "repo": "scratch"}]]


@unittest.skipUnless(CLAUDE, "Claude Code isn't installed here")
class ClaudeCodeCalls(livekit.LiveBase):
    def test_a_read_runs_an_unlisted_call_is_refused_and_an_ask_runs_once_when_allowed(self):
        import time
        sys.path.insert(0, bkit.DAEMON)
        from trigpoint_daemon import cli as dcli
        from trigpoint_broker import cli
        d = os.path.join(self.bench.dir, "cc")
        os.makedirs(d)
        pf = os.path.join(d, "broker.pass")
        rc, _, err = livekit.cli_main(cli, ["pass", "grant", "--agent", "agent1", "--harness", "claude-code", "--out",
                                            pf, "--config", self.bench.config_path])
        self.assertEqual(rc, 0, err)
        mcp = os.path.join(d, "mcp.json")
        with open(mcp, "w") as f:
            json.dump(dcli.broker_mcp_entry(self.bench.port, pf), f)
        settings = os.path.join(d, "settings.json")
        with open(settings, "w") as f:
            json.dump({"permissions": {"allow": ["mcp__trigpoint", "mcp__trigpoint__*"]}}, f)
        mport, closed = bkit.free_port(), bkit.free_port()
        mlog = os.path.join(d, "model.jsonl")
        mp = subprocess.Popen([bkit.PYTHON, "-I", os.path.join(bkit.HERE, "fake_model_api.py"), str(mport)],
                              env=dict(os.environ, FAKE_MODEL_LOG=mlog, FAKE_TOOL_CALLS=json.dumps(CALLS)))
        self.addCleanup(lambda: (mp.terminate(), mp.wait(5)))
        self.assertTrue(bkit.wait_for(lambda: _listening(mport), 10))
        home = os.path.join(d, "home")
        os.makedirs(home)
        # the model on the loopback, every proxy a closed port on the loopback, tool search off (so the broker's tools
        # are offered whole), a canary for the model's key
        env = {"HOME": home, "PATH": os.path.dirname(CLAUDE) + ":/usr/bin:/bin",
               "ANTHROPIC_BASE_URL": "http://127.0.0.1:%d" % mport, "ANTHROPIC_API_KEY": "sk-ant-canary-not-real",
               "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "DISABLE_TELEMETRY": "1", "DISABLE_AUTOUPDATER": "1",
               "HTTPS_PROXY": "http://127.0.0.1:%d" % closed, "HTTP_PROXY": "http://127.0.0.1:%d" % closed,
               "NO_PROXY": "127.0.0.1,localhost", "CLAUDE_CODE_MCP_TOOL_IDLE_TIMEOUT": "660000",
               "ENABLE_TOOL_SEARCH": "false"}
        n0 = len(self.tool_rows())
        out = {}
        with self.in_run("cc"):
            def run():
                p = subprocess.run([CLAUDE, "-p", "go", "--mcp-config", mcp, "--strict-mcp-config", "--settings",
                                    settings, "--output-format", "json", "--max-turns", "8"], env=env, cwd=home,
                                   capture_output=True, text=True, timeout=300, stdin=subprocess.DEVNULL)
                out["rc"], out["err"] = p.returncode, p.stderr
            t = threading.Thread(target=run)
            t.start()
            asks = bkit.wait_for(lambda: self.owner("GET", "today")[1].get("asks_waiting"), 120)
            self.assertTrue(asks, "no ask came")
            a = asks[0]
            self.assertEqual(json.loads(a["input"]), CALLS[2][1])
            time.sleep(3)                                # Claude Code waits on the broker's keep-alives meanwhile
            st, res = self.owner("POST", "approve", {"hash": a["decision_hash"],
                                                     "approval": self.rig.assert_on(a["decision_hash"])})
            self.assertEqual(st, 200, res)
            t.join(320)
        self.assertEqual(out.get("rc"), 0, out.get("err", "")[-2000:])
        results = {}
        with open(mlog) as f:
            for line in f:
                for m in json.loads(line)["body"].get("messages") or []:
                    for c in m.get("content") if isinstance(m.get("content"), list) else []:
                        if c.get("type") == "tool_result":
                            results[c["tool_use_id"]] = (c.get("is_error"), json.dumps(c.get("content")))
        self.assertEqual(sorted(results), ["toolu_01", "toolu_02", "toolu_03"])
        self.assertFalse(results["toolu_01"][0], results["toolu_01"])
        self.assertTrue(results["toolu_02"][0], results["toolu_02"])
        self.assertIn("isn't on the agent's tool list", results["toolu_02"][1])
        self.assertFalse(results["toolu_03"][0], results["toolu_03"])
        self.assertEqual([c["tool"] for c in self.bench.fake_calls()][-2:], ["get_me", "delete_repository"])
        self.assertEqual(sum(1 for c in self.bench.fake_calls() if c["tool"] == "delete_repository"), 1)
        rows = [(r["tool"], r["verdict"]) for r in self.tool_rows()[n0:]]
        self.assertIn(("get_me", "ran"), rows)
        self.assertIn(("merge_pull_request", "refused"), rows)
        self.assertIn(("delete_repository", "ask"), rows)


def _listening(port):
    import socket
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


if __name__ == "__main__":
    unittest.main()
