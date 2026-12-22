# SPDX-License-Identifier: Apache-2.0
"""The live bench: the daemon (its broker1 branch) as its own process with a signed tool list, and the broker in front
of the fake GitHub server and the Slack connector (with the fake Slack Web API), the agent's pass granted. The bench
tests (test_bench.py) and the harness runs (test_harnesses.py) both use it. Ports 18800-18899."""
import contextlib
import http.client
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest

import bkit  # noqa: F401  (sets the paths and the scratch folder first)

sys.path.insert(0, os.path.join(bkit.DAEMON, "tests"))
from kit import Rig  # noqa: E402

from trigpoint_broker.broker import Broker  # noqa: E402
from trigpoint_broker.server import serve  # noqa: E402
from trigpoint_disc import jcs, place  # noqa: E402
from trigpoint_disc import roles as R  # noqa: E402

TOOLS = {"own": ["github:acme"],
         "servers": {"github": {
             "issue_read": {"class": "read", "to": ["github:acme/*"], "outside": 1},
             "get_file_contents": {"class": "read", "to": ["github:acme/*"], "outside": 1},
             "search_issues": {"class": "read", "any": 1, "outside": 1},
             "get_me": {"class": "read"},
             "issue_write": {"class": "write", "to": ["github:acme/*"]},
             "add_issue_comment": {"class": "write", "to": ["github:acme/site"]},
             "delete_repository": {"class": "delete", "to": ["github:acme/scratch"], "ask": 1}}},
         "limits": {"calls_per_min": 100000, "repeats_per_run": 100000, "new_dests_per_run": 1000,
                    "asks_per_run": 50, "sends_per_run": 1000, "sends_per_run_outside": 1000}}
TOOLS["servers"]["slack"] = {
    "list_channels": {"class": "read", "any": 1, "outside": 1},
    "read_channel": {"class": "read", "to": ["slack:c0general01", "slack:c0leaky0001"], "outside": 1},
    "add_reaction": {"class": "write", "to": ["slack:c0general01"]},
    "post_message": {"class": "send", "to": ["slack:c0general01"]}}
ENV = dict(os.environ, PYTHONPATH=bkit.DAEMON + os.pathsep + bkit.DISC, TRIGPOINT_FLUSH_S="2")


def cli_main(mod, argv, stdin=None):
    real = sys.stdin
    if stdin is not None:
        sys.stdin = io.StringIO(stdin)
    try:
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            rc = mod.main_safe(argv)
    finally:
        sys.stdin = real
    return rc, out.getvalue(), err.getvalue()


class LiveBase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rig = Rig()
        P = place.Place(cls.rig.place)
        owner = R.LocalKey.from_file(cls.rig.owner_key)
        full = R.LocalKey("es256", 0x5eed1234567)
        roles = P.roles_in_force()
        P.change_roles(roles["log"], list(roles["owners"].values()),
                       list(roles["approvers"].values()) + [R.Key("es256", full.public)], owner)
        P.change_caps(dict(jcs.loads(P.read("lock/caps.json")), tools=TOOLS), full)
        P.checkpoint(cls.rig.seed)
        P.sign(cls.rig.seed)
        cls.state = os.path.join(cls.rig.dir, "state")
        cls.port = bkit.free_port()
        cls.aport = bkit.free_port()
        cls.p = subprocess.Popen([sys.executable, os.path.join(bkit.DAEMON, "bin", "trigpoint-daemon"), "serve",
                                  "--place", cls.rig.place, "--log-key", cls.rig.log_key, "--state", cls.state,
                                  "--port", str(cls.port), "--agent-port", str(cls.aport)],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, env=ENV)
        if not bkit.wait_for(lambda: os.path.exists(os.path.join(cls.state, "OPEN_LINK.txt")), 30):
            raise RuntimeError(cls.p.stderr.read(4000).decode())
        time.sleep(0.5)
        with open(os.path.join(cls.state, "cli.token")) as f:
            cls.cli_token = f.read().strip()
        with open(os.path.join(cls.state, "broker.token")) as f:
            broker_token = f.read().strip()
        with open(os.path.join(cls.state, "tools.token")) as f:
            cls.tools_token = f.read().strip()
        with open(os.path.join(cls.state, "answer.pub")) as f:
            cls.answer_pub = f.read().strip()
        cls.bench = bkit.Bench(cls.aport, broker_token, cls.answer_pub, slack=True)
        cls.slack_canary = cls.bench.slack_secret
        cls.bench.config["keepalive_s"] = 1          # the harness runs wait on asks: keep-alives each second
        cls.bench.write_config()
        cls.bench.pin()
        cls.start_broker()

    @classmethod
    def start_broker(cls):
        cls.broker = Broker(cls.bench.loaded())
        cls.broker.ASK_POLL_S = 0.5
        ready = threading.Event()
        cls.t = threading.Thread(target=serve, args=(cls.broker, ready.set), daemon=True)
        cls.t.start()
        assert bkit.wait_ready(ready, cls.t)
        out = os.path.join(cls.bench.dir, "agent-%d.pass" % time.time_ns())
        from trigpoint_broker import cli
        rc, so, se = cli_main(cli, ["pass", "grant", "--agent", "agent1", "--harness", "claude-code", "--out", out,
                                    "--config", cls.bench.config_path])
        assert rc == 0, se
        with open(out) as f:
            cls.agent = bkit.Agent(cls.bench.port, f.read().strip())

    @classmethod
    def stop_broker(cls):
        cls.broker.http.shutdown()
        cls.t.join(10)

    @classmethod
    def tearDownClass(cls):
        cls.stop_broker()
        cls.p.terminate()
        try:
            cls.p.wait(20)
        except subprocess.TimeoutExpired:
            cls.p.kill()
            cls.p.wait()
        cls.bench.close()
        shutil.rmtree(cls.rig.dir, True)

    # ------------------------------------------------------------------ helpers
    def owner(self, method, path, body=None):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        c.request(method, "/api/" + path, body=json.dumps(body).encode() if body is not None else None,
                  headers={"Host": "localhost:%d" % self.port, "X-TP-CLI": self.cli_token,
                           "Content-Type": "application/json"})
        r = c.getresponse()
        out = json.loads(r.read() or b"{}")
        c.close()
        return r.status, out

    def rows(self):
        path = os.path.join(self.rig.place, "logs", "calls.jsonl")
        try:
            with open(path, "rb") as f:
                return [json.loads(x) for x in f.read().splitlines() if x.strip()]
        except FileNotFoundError:
            return []

    def tool_rows(self):
        return [r["data"] for r in self.rows() if r["type"] == "tool"]

    def text(self, j):
        return j["result"]["content"][0]["text"]

    @contextlib.contextmanager
    def in_run(self, job):
        """A run of its own: the daemon writes a refused call once a run, and the same refused call again (or past 50
        refused in a run) only as a count on the run's row (D17), so a test that counts rows runs in a run."""
        st, out = self.owner("POST", "runs/start", {"job": job})
        self.assertEqual(st, 200, out)
        try:
            yield
        finally:
            self.owner("POST", "runs/end", {"job": job})

    def call(self, name, args):
        j, raw = self.agent.call(name, args)
        return j, raw
