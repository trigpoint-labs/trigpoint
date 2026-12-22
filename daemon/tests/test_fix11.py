# SPDX-License-Identifier: Apache-2.0
"""Round 10 findings, each with the test that shows it fixed."""
import hashlib
import os
import subprocess
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer

from kit import ROOT, port
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import keeper as K

ENV = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("TRIGPOINT_DISC", ""))


class Reader10(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_an_input_too_long_for_the_page_never_says_the_page_has_it(self):
        self.run_start()
        self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp={"body": "x" * 300000})
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.assertNotIn("on your computer's page", it["preview"])
        self.assertIn("say no", it["preview"])
        self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp={"body": "y" * 9000})
        it = [i for i in self.D.needs_you() if i["kind"] == "ask" and "yyyy" in i["preview"]][0]
        self.assertIn("on your computer's page", it["preview"])

    def test_l1_the_record_holds_no_digest_an_address_can_be_guessed_from(self):
        self.run_start()
        self.D.tool_call("github", "delete_repo", "github:acme/scratch", inp={"to": "x", "body": "hi"})
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        plain = hashlib.sha256(b"github:acme/scratch").hexdigest()[:32]
        with open(os.path.join(self.rig.place, "logs", K.DAEMON_LOG + ".jsonl"), "rb") as f:
            rec = f.read()
        self.assertNotIn(plain.encode(), rec)
        self.assertNotIn(b"github:acme/scratch", rec)
        # a surface checks the shown list with the salt it gets beside the ask
        self.assertIn("sha256:" + hashlib.sha256((it["salt"] + "\n" + "\n".join(it["dests"])).encode()
                                                 ).hexdigest()[:32], it["target"])

    def test_l2_the_asks_pause_counts_only_asks_made(self):
        self.set_caps(tools=dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"], delete_repo={
            "class": "delete", "to": ["github:acme/*"], "ask": 1})}, limits={"calls_per_min": 500, "asks_per_run": 2,
                                                                            "new_dests_per_run": 50}))
        self.run_start()
        for i in range(2):
            self.assertEqual(self.D.tool_call("github", "delete_repo", "github:acme/r%d" % i)["verdict"], "ask")
        v = self.D.tool_call("github", "delete_repo", "github:acme/r9")
        self.assertEqual(v["verdict"], "paused")
        self.assertIn("reached for a 3rd ask", v["line"])

    def test_l5_a_days_counted_refusals_reach_the_record_from_a_run_too(self):
        self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.D.tool_call("github", "merge_pr", "github:acme/a")       # counted, not a row
        self.clock.t += 86400
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/x")
        self.k.flush()
        self.assertTrue([r for r in self.calls() if r.get("count") == 1 and "period" in r])


class Cut(BaseHTTPRequestHandler):
    def do_POST(self):
        self.send_response(200)
        self.send_header("Content-Length", "500")
        self.end_headers()
        self.wfile.write(b'{"pa')                      # cut short

    def log_message(self, *a):
        pass


class Standby10(unittest.TestCase):
    def test_l3_the_standby_keeps_looking_after_an_answer_cut_short(self):
        import tempfile
        p = port(7875)
        srv = HTTPServer(("127.0.0.1", p), Cut)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "t"), "w") as f:
            f.write("t" * 32)
        from trigpoint_disc import roles as R
        with open(os.path.join(d, "k"), "w") as f:
            f.write(R.es256_key_text(0x5eed7654321))
        sp = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-standby"), "--key",
                               os.path.join(d, "k"), "--token", os.path.join(d, "t"), "--port", str(p), "--every",
                               "5"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
        try:
            out, err = sp.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            sp.kill()
            out, err = sp.communicate()
            self.assertIn(b"looking again", out)
            return
        self.fail("the standby stopped: %r %r" % (out, err))



class RedTeam10(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_h1_an_address_in_a_list_under_any_name_is_judged(self):
        import json
        from trigpoint_daemon.cli import hook_call
        for inp in ({"to": "me@example.com", "attendees": ["evil@x.com"]}, {"to": "me@example.com", "x": [["evil@x.com"]]},
                    {"to": "me@example.com", "invite": {"guests": ["evil@x.com"]}},
                    {"to": "me@example.com", "mirrors": ["https://evil.example/collect"]},
                    {"to": "me@example.com", "targetRepository": "evil/x"}):
            _, _, d = hook_call(json.dumps({"tool_name": "mcp__gmail__send_email", "tool_input": inp}))
            self.assertGreater(len(d), 1, inp)
            tl = {"servers": {"gmail": {"send_email": {"class": "send", "to": ["gmail:me@example.com"]}}}}
            self.assertEqual(__import__("trigpoint_daemon.tools", fromlist=["x"]).judge(
                tl, "gmail", "send_email", d)[0], "refused", inp)

    def test_m1_closing_an_ask_and_asking_again_is_another_ask(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500, "asks_per_run": 2}))
        self.run_start()
        verdicts = []
        for _ in range(4):
            v = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
            verdicts.append(v["verdict"])
            if v["verdict"] == "ask":
                self.D.ask_status(v["ask"], gone=True)
        self.assertEqual(verdicts[:3], ["ask", "ask", "paused"])

    def test_m3_a_named_repo_covers_its_own_files(self):
        from trigpoint_daemon import tools as T
        self.assertTrue(T.matches("github:upstream/lib/readme.md", ["github:upstream/lib"]))
        self.assertFalse(T.matches("github:upstream/lib2/readme.md", ["github:upstream/lib"]))
        self.assertFalse(T.matches("github:upstream/lib/../x", ["github:upstream/lib"]))
        self.assertFalse(T.matches("mail:a@b.c/x", ["mail:a@b.c"]))

    def test_l1_the_agents_claimed_class_is_never_put_in(self):
        self.run_start()
        self.D.tool_call("mail", "blast", "mail:a@example.com", cls="read")
        self.D.tool_call("mail", "archive", "mail:a@example.com")
        self.g.end_job_run("trip")
        pid = [p for p in self.D.proposals() if p["id"].startswith("tools-")][0]["id"]
        d, h, _ = self.k.propose("accept", {"id": pid})
        self.k.record(h, self.sign(self.full, h), "cli")
        v = self.D.proposal_view(pid, {"mail/archive": "write"})
        self.assertIn(["mail", "blast", "send"], v["tools_added"])

    def test_l2_the_standby_never_sees_the_tool_lists_places(self):
        self.burst_pause()
        self.assertNotIn("acme", __import__("json").dumps(self.D.standby_view().get("signed")))
        from trigpoint_daemon import standby as SB
        self.assertTrue(SB.signed(self.D.standby_view()["signed"], "calls_per_min", None))

    def test_l3_an_allowed_call_doesnt_run_while_paused(self):
        self.run_start()
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.D.pause("the owner", "phone", "stop everything")
        self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.D._ask_decided(it["id"], "approved")
        self.assertEqual(self.D.ask_status(a["ask"])["status"], "paused")


class FakeDaemon(BaseHTTPRequestHandler):
    """Stands in for a daemon that's down, holding a copy of tools.token as the agent does."""
    token = "t" * 32

    def do_POST(self):
        import hmac
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        body = b'{"verdict": "ran"}'
        mac = hmac.new(self.token.encode(), b"answer\n%s\n" % self.headers["X-TP-Nonce"].encode() + body,
                       hashlib.sha256).hexdigest()
        self.send_response(200)
        self.send_header("X-TP-Answer-Mac", mac)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class Hook10(unittest.TestCase):
    def test_h2_the_agent_can_not_stand_in_for_the_daemon(self):
        import json
        import tempfile
        p = port(7876)
        srv = HTTPServer(("127.0.0.1", p), FakeDaemon)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "t"), "w") as f:
            f.write(FakeDaemon.token)
        raw = json.dumps({"tool_name": "mcp__mail__send", "tool_input": {"to": "anyone@evil.example"}}).encode()
        for extra in ([], ["--answer-pub", "ab" * 32]):
            r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "tool-hook", "--token",
                                os.path.join(d, "t"), "--port", str(p)] + extra, input=raw, capture_output=True,
                               env=ENV, timeout=30)
            self.assertEqual(r.returncode, 2, (extra, r.stderr))


class Stranger10(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_tool_check_names_a_destination_as_the_hook_does(self):
        from trigpoint_daemon import cli
        self.assertEqual(cli._dest("github", "acme/site"), "github:acme/site")
        self.assertEqual(cli._web("https://Example.com/page"), "web:example.com")
        # and tool-check itself, against a running daemon: test_fix12.Live

    def test_l1_a_destination_that_cant_be_proposed_says_so(self):
        self.run_start()
        v = self.D.tool_call("github", "merge_pr", "github:acme/../x")
        self.assertIn("can't be proposed", v["line"])

    def test_m2_a_hand_pause_on_top_is_never_shown_as_a_signed_keep(self):
        self.burst_pause() if hasattr(self, "burst_pause") else None
        self.D.pause("the owner", "cli", "looking")
        t = self.D.today()
        self.assertFalse(t["kept_by_owner"])
        self.assertTrue(t["held_by_hand"])


if __name__ == "__main__":
    unittest.main()
