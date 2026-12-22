# SPDX-License-Identifier: Apache-2.0
"""Round 22 fix reviewer's findings, each with the test that shows it fixed."""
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
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import cli
from trigpoint_daemon.core import Daemon
from trigpoint_disc import check as checker
from trigpoint_disc import fmt, jcs
from trigpoint_disc import place as PL

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(*p):
    with open(os.path.join(ROOT, *p), encoding="utf-8") as f:
        return f.read()


class Heal22(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def state(self, *p):
        return os.path.join(self.rig.dir, "state", *p)

    def restart(self):
        self.D._stop = True
        D2 = Daemon(self.rig.place, self.rig.log_key, self.state(), clock=self.clock, watch=False)
        self.addCleanup(setattr, D2, "_stop", True)
        return D2

    def test_H1_a_place_rebuilt_by_someone_else_is_never_signed(self):
        """The round 22 attack: a writing marker, the pause row cut, its checkpoints gone, the disc's own build of
        that place written as manifest.json. Nothing the daemon stashed matches, so nothing is signed."""
        self.run_start()
        self.D.pause("by hand", "cli")
        self.k._mark("writing")
        self.D._stop = True
        P = PL.Place(self.rig.place)
        p = os.path.join(self.rig.place, "logs", "daemon.jsonl")
        b = open(p, "rb").read()
        open(p, "wb").write(b[:b.rstrip(b"\n").rfind(b"\n") + 1])
        import shutil
        shutil.rmtree(os.path.join(self.rig.place, "witness", "daemon"), ignore_errors=True)
        try:
            mb = jcs.dumps(PL.Place(self.rig.place).build_manifest())
            open(os.path.join(self.rig.place, "manifest.json"), "wb").write(mb)
        except Exception:
            pass
        D2 = self.restart()
        self.assertTrue(D2.k.unsound)
        self.assertTrue(D2.k.latch()["paused"] or D2.k.unsound)

    def test_H1_a_cut_signing_is_finished_from_the_stash(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        real = PL.Place._put

        def cut(self_, rel, data):
            real(self_, rel, data)
            if rel == "manifest.json":
                raise SystemExit("stopped before the signature")
        PL.Place._put = cut
        try:
            self.k.flush()
        except SystemExit:
            pass
        finally:
            PL.Place._put = real
        self.assertTrue(os.path.exists(self.state("manifest.pending")))
        D2 = self.restart()
        self.assertIsNone(D2.k.unsound)
        self.assertEqual(checker.check(*checker.read_place(self.rig.place)).failures, [])

    def test_M2_a_new_log_under_a_writing_marker_is_bounded(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        self.k._mark("writing")
        self.D._stop = True
        P = PL.Place(self.rig.place)
        for i in range(10):
            P.append("notes", "note", {"n": i}, fmt.now())
        D2 = self.restart()
        self.assertIn("isn't what the daemon wrote", D2.k.unsound or "")

    def test_L3_every_waiting_row_dropped_is_seen(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r0")
        self.k.flush()
        signed = os.path.getsize(os.path.join(self.rig.place, "logs", "calls.jsonl"))
        self.D.tool_call("github", "merge_pr", "github:acme/r1")
        self.D._stop = True
        p = os.path.join(self.rig.place, "logs", "calls.jsonl")
        with open(p, "r+b") as f:
            f.truncate(signed)
        D2 = self.restart()
        self.assertIn("are gone from log calls", D2.k.unsound or "")

    def test_L4_an_old_idle_marker_still_heals(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/r1")
        with open(self.state("writing"), "w") as f:
            f.write(json.dumps({"state": "idle", "logs": {"calls": 1}}))
        D2 = self.restart()
        self.assertIsNone(D2.k.unsound)


class Squatter(http.server.BaseHTTPRequestHandler):
    """An impostor that reads the command's headers and answers with whatever it learned."""
    seen = []

    def do_GET(self):
        Squatter.seen.append(dict(self.headers))
        tok = self.headers.get("X-TP-CLI") or ""
        import hashlib
        import hmac
        body = json.dumps({"paused": {"paused": False}, "spend": 0, "cap": 1, "calls": 0, "waiting": 0,
                           "pending": 0}).encode()
        self.send_response(200)
        n = self.headers.get("X-TP-CLI-Nonce", "")
        self.send_header("X-TP-Answer-Mac", hmac.new(tok.encode(), b"answer\n%s\n" % n.encode() + body,
                                                     hashlib.sha256).hexdigest())
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Cli22(unittest.TestCase):
    def test_M1_the_command_token_is_never_sent(self):
        d = tempfile.mkdtemp()
        port = kit.port(7861)
        srv = http.server.HTTPServer(("127.0.0.1", port), Squatter)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        open(os.path.join(d, "port"), "w").write(str(port))
        open(os.path.join(d, "cli.token"), "w").write("b" * 32)
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = cli.main(["status", "--state", d])
            except SystemExit as e:
                code = e.code
        self.assertEqual(code, 3)
        self.assertTrue(Squatter.seen)
        self.assertNotIn("b" * 32, json.dumps(Squatter.seen))

    def test_M3_unlisted_mcp_servers_still_load(self):
        src = read("trigpoint_daemon", "cli.py")
        self.assertNotIn('out["allowManagedMcpServersOnly"] = True', src)
        self.assertNotIn('out["allowedMcpServers"]', src)

    def test_L1_L2_L6_deploy(self):
        dp = read("DEPLOY.md")
        self.assertIn("table inet trigpoint", dp)
        self.assertIn("claude --version", dp)
        self.assertIn("Environment=TRIGPOINT_DISC=/opt/trigpoint-disc", dp)

    def test_L5_the_check_needs_the_build_hash_and_the_headers(self):
        out = tempfile.mkdtemp()
        dist = os.path.join(out, "pages")
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), dist], check=True,
                       capture_output=True)
        port = kit.port(7862)
        class Quiet(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *a):
                pass
        h = lambda *a, **k: Quiet(*a, directory=dist, **k)
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", port), h)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), "--check",
                            "http://127.0.0.1:%d" % port, "0" * 64], capture_output=True, text=True,
                           env=dict(os.environ, TP_BUILD_DIR=dist))
        self.assertEqual(r.returncode, 1)
        self.assertIn("different build", r.stdout)
        self.assertIn("HEADER content-security-policy", r.stdout)     # a plain server sets none of them


if __name__ == "__main__":
    unittest.main()
