# SPDX-License-Identifier: Apache-2.0
"""Round 21 deployment reviewer's findings, each with the test that shows it fixed."""
import http.server
import io
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stderr, redirect_stdout

import kit  # noqa: F401 (puts the package on the path)

from trigpoint_daemon import cli

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class Squatter(http.server.BaseHTTPRequestHandler):
    """What the agent's user would serve on the page's port while the daemon is down."""
    def do_GET(self):
        body = json.dumps({"paused": {"paused": True, "reason": "looks fine"}, "spend": 0, "cap": 1, "calls": 0,
                           "waiting": 0, "pending": 0}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(body)
    do_POST = do_GET

    def log_message(self, *a):
        pass


class Deploy21(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.port = kit.port(7860)
        self.srv = http.server.HTTPServer(("127.0.0.1", self.port), Squatter)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        with open(os.path.join(self.dir, "port"), "w") as f:
            f.write(str(self.port))
        with open(os.path.join(self.dir, "cli.token"), "w") as f:
            f.write("a" * 32)

    def run_cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli.main(list(argv))
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def test_M1_an_owner_command_never_believes_whatever_holds_the_port(self):
        for argv in (("status", "--state", self.dir), ("pause", "--state", self.dir)):
            code, out, err = self.run_cli(*argv)
            self.assertEqual(code, 3, (argv, out, err))
            self.assertIn("isn't the daemon", err)
            self.assertNotIn("paused.", out)

    def test_L1_a_token_that_isnt_a_plain_file_is_refused_at_once(self):
        fifo = os.path.join(self.dir, "tools.token")
        os.mkfifo(fifo)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "tool-hook", "--token", fifo,
                            "--port", str(self.port), "--answer-pub", "a" * 64],
                           input=b'{"tool_name":"mcp__github__delete_repo","tool_input":{}}', capture_output=True,
                           timeout=30)
        self.assertEqual(r.returncode, 2)

    def test_M3_L1_managed_settings_deny_the_shell_and_require_the_version(self):
        src = read("trigpoint_daemon", "cli.py")
        for k in ('out["requiredMinimumVersion"] = "2.1.295"', 'out["allowManagedPermissionRulesOnly"] = True',
                  '["Bash", "PowerShell"]',
                  '"disableBypassPermissionsMode"] = "disable"'):
            self.assertIn(k, src)

    def test_H2_the_docs_copy_tokens_into_a_folder_root_owns(self):
        rd = read("README.md")
        self.assertNotIn("cp STATE/tools.token /home/agent", rd)
        self.assertIn("install -m 0440 -o root -g AGENTGROUP STATE/tools.token /etc/trigpoint/agent/tools.token", rd)

    def test_H1_the_docs_give_a_box_low_ports_and_the_daemon_holds_ipv6_loopback(self):
        dp = read("DEPLOY.md")
        self.assertIn("--port 781 --agent-port 782", dp)
        self.assertIn("CAP_NET_BIND_SERVICE", dp)
        self.assertIn("_loopback6(port", read("trigpoint_daemon", "server.py"))

    def test_L4_L5_the_check_fetches_every_file_and_wrangler_is_pinned(self):
        self.assertIn("build_pages.py --check https://app.trigpoint.xyz BUILDHASH", read("DEPLOY.md"))
        self.assertIn("wrangler@4.170.0", read("DEPLOY.md"))
        self.assertIn('"wrangler":"4.170.0"', read("relay", "package.json"))
        self.assertIn('if rel in ("_headers", "_redirects"):', read("tools", "build_pages.py"))


if __name__ == "__main__":
    unittest.main()
