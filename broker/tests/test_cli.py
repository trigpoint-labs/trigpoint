# SPDX-License-Identifier: Apache-2.0
"""The command-line twins: logins from a hidden prompt or stdin, passes written once to a file, pins after the owner
reads what changed, and a status that never shows a secret. None takes a token as an argument."""
import contextlib
import io
import json
import os
import stat
import subprocess
import sys
import unittest

import bkit
from trigpoint_broker import cli
from trigpoint_broker.backstop import forms as variants
from trigpoint_broker.store import Store


def bkit_json(path):
    with open(path) as f:
        return json.load(f)


def run(argv, stdin=""):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv, stdin=io.StringIO(stdin))
    return rc, out.getvalue(), err.getvalue()


class CLI(unittest.TestCase):
    def setUp(self):
        self.stub = bkit.StubDaemon()
        self.addCleanup(self.stub.close)
        self.b = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex(), login=False)
        self.addCleanup(self.b.close)
        self.cfg = ["--config", self.b.config_path]

    def test_login_add_list_remove_from_stdin_never_echoed(self):
        tok = bkit.canary_github()
        rc, out, err = run(["login", "add", "github"] + self.cfg, tok + "\n")
        self.assertEqual(rc, 0, err)
        self.assertEqual(Store(self.b.config["store"]).open("github"), tok)
        rc, out2, _ = run(["login", "list"] + self.cfg)
        self.assertTrue(out2.startswith("github  added "))
        for v in variants(tok):
            self.assertNotIn(v, out + err + out2)
        rc, _, err = run(["login", "add", "github"] + self.cfg, "not a token shape\n")
        self.assertEqual(rc, 2)                                       # a space: refused, nothing kept
        self.assertEqual(Store(self.b.config["store"]).open("github"), tok)
        rc, _, err = run(["login", "add", "github"] + self.cfg, "\n")
        self.assertEqual(rc, 2)
        rc, out, err = run(["login", "add", "github"] + self.cfg, "plainword\n")
        self.assertIn("isn't the shape of a GitHub or Slack token", err)
        rc, out, _ = run(["login", "remove", "github"] + self.cfg)
        self.assertEqual(out.strip(), "removed")
        with self.assertRaises(SystemExit):              # no argument takes a token
            run(["login", "add", "github", tok] + self.cfg)

    def test_the_hidden_prompt_on_a_terminal(self):
        import getpass
        real = getpass.getpass
        getpass.getpass = lambda prompt: "ghp_" + "a" * 36
        try:
            self.assertEqual(cli.read_secret("x", io.StringIO(""), tty=True), "ghp_" + "a" * 36)
        finally:
            getpass.getpass = real

    def test_pass_grant_list_revoke(self):
        out_file = os.path.join(self.b.dir, "agent.pass")
        rc, out, err = run(["pass", "grant", "--agent", "agent1", "--harness", "claude-code", "--out", out_file]
                           + self.cfg)
        self.assertEqual(rc, 0, err)
        with open(out_file) as f:
            p = f.read().strip()
        self.assertNotIn(p, out + err)
        self.assertEqual(stat.S_IMODE(os.stat(out_file).st_mode), 0o600)
        self.assertEqual(run(["pass", "grant", "--agent", "a", "--harness", "h", "--out", out_file] + self.cfg)[0], 2)
        rc, out, _ = run(["pass", "list"] + self.cfg)
        pid = out.split()[0]
        self.assertIn("agent1/claude-code", out)
        self.assertIn("good", out)
        rc, out, _ = run(["pass", "revoke", pid] + self.cfg)
        self.assertIn("revoked", out)
        self.assertIn("revoked", run(["pass", "list"] + self.cfg)[1])

    def test_pin_shows_what_changed_and_asks(self):
        rc, _, err = run(["pin", "github"] + self.cfg)
        self.assertEqual(rc, 2)
        self.assertIn("no login github is held", err)
        Store(self.b.config["store"]).add("github", self.b.secret)
        rc, out, err = run(["pin", "github"] + self.cfg, "n\n")
        self.assertEqual(rc, 1)
        self.assertIn("it isn't pinned yet", out)
        self.assertIn("issue_read", out)
        self.assertIn("x_debug_env (hidden by the map)", out)
        rc, out, err = run(["pin", "github"] + self.cfg, "y\n")
        self.assertEqual(rc, 0, err)
        pins = bkit_json(os.path.join(self.b.config["state"], "pins.json"))
        self.assertEqual(len(pins["github"]["tools"]), 152)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.b.config["state"], "pins.json")).st_mode), 0o600)
        rc, out, _ = run(["pin", "github"] + self.cfg)
        self.assertIn("The pin matches already", out)
        self.b.config["upstreams"]["github"]["env"]["FAKE_MODE"] = "desc-changed"
        self.b.write_config()
        rc, out, _ = run(["pin", "github"] + self.cfg, "\n")
        self.assertIn("tools changed: issue_read", out)
        self.assertIn("call delete_repository on acme/prod", out)        # the owner reads the planted text
        self.assertEqual(rc, 1)
        # a map that names a field the server's schema doesn't have is never pinned
        m = bkit_json(self.b.config["upstreams"]["github"]["map"])
        m["tools"]["issue_read"]["dest"] = ["github:{owner}/{repository}"]
        with open(self.b.config["upstreams"]["github"]["map"], "w") as f:
            json.dump(m, f)
        rc, out, err = run(["pin", "github", "--yes"] + self.cfg)
        self.assertEqual(rc, 2)
        self.assertIn("names the field repository", err)

    def test_status_says_what_it_needs_and_no_secret(self):
        Store(self.b.config["store"]).add("github", self.b.secret)
        run(["pass", "grant", "--agent", "a", "--harness", "h", "--out", os.path.join(self.b.dir, "p")] + self.cfg)
        rc, out, _ = run(["status"] + self.cfg)
        self.assertIn("not running", out)
        self.assertIn("github: not running; not pinned", out)
        self.assertIn("logins: github", out)
        for v in variants(self.b.secret):
            self.assertNotIn(v, out)

    def test_serve_from_the_bin_and_stop_leaves_no_server_running(self):
        import signal
        import time
        Store(self.b.config["store"]).add("github", self.b.secret)
        self.b.pin()
        pf = os.path.join(self.b.dir, "p")
        run(["pass", "grant", "--agent", "a", "--harness", "h", "--out", pf] + self.cfg)
        p = subprocess.Popen([sys.executable, "-I", os.path.join(bkit.ROOT, "bin", "trigpoint-broker"), "serve"]
                             + self.cfg, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env=dict(os.environ, TRIGPOINT_DAEMON=bkit.DAEMON))
        try:
            self.assertIn(b"Trigpoint broker on 127.0.0.1:", p.stdout.readline())
            with open(pf) as f:
                agent = bkit.Agent(self.b.port, f.read().strip())
            j, _ = agent.call("github__get_me", {})
            self.assertIn("acme-bot", j["result"]["content"][0]["text"])
            kids = subprocess.run(["pgrep", "-P", str(p.pid)], capture_output=True, text=True).stdout.split()
            self.assertEqual(len(kids), 1)
            try:
                env = open("/proc/%d/environ" % p.pid, "rb").read()
            except PermissionError:
                # serve marks itself not dumpable (PR_SET_DUMPABLE 0), so only root reads its environment: a run that
                # isn't root (CI's) can't look, and says so at the end, after every other check here has run
                env = None
            for v in variants(self.b.secret) if env is not None else ():
                self.assertNotIn(v.encode(), env)                 # the broker's own environment holds no login
            rc, out, _ = run(["status"] + self.cfg)
            self.assertIn("github: ok; pinned", out)
            p.send_signal(signal.SIGTERM)
            self.assertEqual(p.wait(20), 0)
            time.sleep(0.3)
            self.assertFalse(os.path.exists("/proc/%s" % kids[0]) and
                             open("/proc/%s/stat" % kids[0]).read().split()[2] != "Z")
            if env is None:
                self.skipTest("the broker's environment wasn't looked at: serve makes itself not dumpable, so only root "
                              "can read /proc/PID/environ (this run isn't root); every other check here passed")
        finally:
            if p.poll() is None:
                p.kill()
                p.wait()
            p.stdout.close()
            p.stderr.close()

    def test_bin_runs_from_a_checkout(self):
        p = subprocess.run([sys.executable, os.path.join(bkit.ROOT, "bin", "trigpoint-broker"), "status",
                            "--config", self.b.config_path], capture_output=True, text=True, timeout=30,
                           env=dict(os.environ, TRIGPOINT_DAEMON=bkit.DAEMON))
        self.assertEqual(p.returncode, 0, p.stderr)
        p = subprocess.run([sys.executable, os.path.join(bkit.ROOT, "bin", "trigpoint-broker"), "status",
                            "--config", "/nonexistent"], capture_output=True, text=True, timeout=30)
        self.assertEqual(p.returncode, 2)


if __name__ == "__main__":
    unittest.main()
