# SPDX-License-Identifier: Apache-2.0
"""Round 24 fix reviewer's findings, each with the test that shows it fixed."""
import contextlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest

import kit  # noqa: F401 (puts the package on the path)
from kit import ROOT
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import cli
from trigpoint_daemon import tools as T


def js(path, fn, expr, *args):
    src = ("const src=require('fs').readFileSync(%r,'utf8');eval(src.match(/function %s[\\s\\S]*?\\n}\\n/)[0]);"
           "process.stdout.write(String(%s));" % (os.path.join(ROOT, path), fn, expr))
    return subprocess.run(["node", "-e", src] + list(args), capture_output=True, text=True, check=True).stdout


class Lists(unittest.TestCase):
    def test_M1_an_empty_list_is_named_as_a_list(self):
        out = js("web/console/console.js", "changeLine",
                 "changeLine({what:'jobs.trip.models',now:[],after:null})")
        self.assertIn("[] (an empty list", out)
        self.assertNotIn("empty block", out)
        self.assertIn("empty block", js("web/console/console.js", "changeLine",
                                        "changeLine({what:'standby',now:null,after:{}})"))


class NoPlaceSaid(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_L2_the_signed_proposal_says_what_no_place_means(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", None)
        self.g.end_job_run("trip")
        pid = [p for p in self.D.proposals() if p["id"].startswith("tools-")][0]["id"]
        self.assertIn("github/create_issue with no place named (it may then run naming none, asking first where the tool has an ask list)",
                      self.D.k.proposal_text(pid).decode())
        self.assertIn("with no place named: putting it in lets it run naming none",
                      open(os.path.join(ROOT, "web", "console", "console.js")).read())


class Routes(unittest.TestCase):
    def check(self, bad):
        dist = os.path.join(tempfile.mkdtemp(), "pages")
        self.addCleanup(shutil.rmtree, os.path.dirname(dist), True)
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), dist], check=True,
                       capture_output=True)

        class Pages(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "http://127.0.0.2:1/phone/" if bad == "away" else "/phone/")
                    self.end_headers()
                    return
                if self.path == "/phone/pair":
                    self.path = "/phone/index.html"
                return super().do_GET()

            def end_headers(self):
                if bad == "refresh" and self.path.startswith("/phone/"):
                    self.send_header("Refresh", "0; url=https://phish.invalid/")
                super().end_headers()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", kit.free_port()), lambda *a, **k: Pages(*a, directory=dist, **k))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), "--check",
                               "http://127.0.0.1:%d" % srv.server_address[1], "0" * 64], capture_output=True,
                              text=True, env=dict(os.environ, TP_BUILD_DIR=dist)).stdout

    def test_L1_a_redirect_off_the_origin_is_refused(self):
        self.assertIn("ROUTE / redirects to http://127.0.0.2:1/phone/", self.check("away"))
        self.assertNotIn("ROUTE", self.check(None))

    def test_L1_a_refresh_header_on_a_route_is_refused(self):
        self.assertIn("carries a Refresh header", self.check("refresh"))

    def test_L1_the_routes_headers_are_checked(self):
        self.assertIn("HEADER content-security-policy on /phone/pair", self.check(None))


class Depth(unittest.TestCase):
    def test_L4_the_layout_indents_32_deep_at_most(self):
        t = "[" * 200 + "]" * 200
        for p in ("web/phone/phone.js", "web/console/console.js"):
            out = js(p, "layOut", "layOut(process.argv[1])", t)
            self.assertLessEqual(max(len(ln) - len(ln.lstrip(" ")) for ln in out.split("\n")), 32)
            self.assertEqual(out.replace(" ", "").replace("\n", ""), t)


class Settings(unittest.TestCase):
    def test_L3_no_file_tool_writes_the_agents_home_or_settings(self):
        st = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, st, True)
        for name, v in (("agent_port", "7782"), ("answer.pub", "ab" * 32), ("cli.token", "c" * 32), ("port", "1")):
            with open(os.path.join(st, name), "w") as f:
                f.write(v)
        real = cli._call
        cli._call = lambda *a, **k: {"caps": {"tools": TOOLS}}
        try:
            for extra, shell in (([], True), (["--allow-shell"], False)):
                out = io.StringIO()
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                    cli.main(["harness-settings", "--state", st, "--token", "/home/agent/t"] + extra)
                got = json.loads(out.getvalue())
                self.assertIs(got["autoMemoryEnabled"], False)              # round 25 fix reviewer L9
                deny = got["permissions"]["deny"]
                for r in ("Edit(~/**)", "Edit(.claude/**)", "Edit(**/.mcp.json)"):
                    self.assertIn(r, deny)
                self.assertEqual("Bash" in deny, shell)
        finally:
            cli._call = real


class Declined(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def tools_props(self):
        return [p for p in self.D.proposals() if p["id"].startswith("tools-")]

    def test_G_M1_a_declined_tool_rests_a_week(self):
        self.run_start()
        self.D.tool_call("slack", "post_message", "slack:general")
        self.g.end_job_run("trip")
        pid = self.tools_props()[0]["id"]
        d, h, _ = self.k.propose("decline", {"id": pid, "reason": "not-now"})
        self.k.record(h, self.sign(self.full, h), "cli")
        self.run_start()
        v = self.D.tool_call("slack", "post_message", "slack:general")
        self.assertIn("The owner said no to adding it this week", v["line"])
        self.g.end_job_run("trip")
        self.assertEqual(len(self.tools_props()), 1)
        self.clock.t += 7 * 86400 + 60                   # a week on, it may be asked again
        self.run_start()
        self.D.tool_call("slack", "post_message", "slack:general")
        self.g.end_job_run("trip")
        self.assertEqual(len(self.tools_props()), 2)

    def test_G_L3_a_cut_reason_with_a_keys_mark_still_pauses(self):
        self.run_start()
        h = self.g.check("m", 100)
        from trigpoint_daemon.limits import Paused
        with self.assertRaises(Paused) as cm:
            self.g.settle(h, 0.01, None, cut="-----BEGIN PRIVATE KEY----- x")
        self.assertIn("a reason that can't be written in the record", str(cm.exception))
        self.assertTrue(self.k.latch()["paused"])


class StandbyLabel(Base):
    def test_G_L1_a_standby_label_over_a_full_approver_fails(self):
        from trigpoint_disc import fmt, jcs
        from trigpoint_disc import roles as R
        from test_fix5 import cli as run
        new = R.LocalKey("es256", 0x777124)
        out = self.D.add_standby(R.Key("es256", new.public).entry())
        rc, so, se = run("check-decision", out["decision_file"])
        self.assertEqual(rc, 0, se)
        self.assertIn("may sign only: lift_once, keep_paused", so)
        with open(out["decision_file"]) as f:
            df = json.load(f)
        for e in df["statement"]["approvers"]:
            if e["fingerprint"] == out["fingerprint"]:
                e.pop("scope")
        df["decision"]["after_sha256"] = fmt.digest(jcs.dumps(df["statement"]))
        bad = os.path.join(self.rig.dir, "bad.json")
        with open(bad, "w") as f:
            json.dump(df, f)
        rc, so, se = run("check-decision", bad)
        self.assertEqual(rc, 1)
        self.assertIn("its label calls it a standby", se)


class NoneAsks(unittest.TestCase):
    def test_G_L2_a_no_place_call_to_a_tool_with_an_ask_list_asks(self):
        t = {"servers": {"github": {"merge_pr": {"class": "write", "to": ["github:acme/*"], "none": 1,
                                                 "ask": ["github:acme/prod"]}}}}
        self.assertEqual(T.judge(t, "github", "merge_pr", [])[0], "ask")
        self.assertEqual(T.judge(t, "github", "merge_pr", ["github:acme/site"])[0], "ran")


if __name__ == "__main__":
    unittest.main()
