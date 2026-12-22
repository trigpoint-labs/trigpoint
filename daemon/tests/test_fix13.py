# SPDX-License-Identifier: Apache-2.0
"""Round 12 findings, each with the test that shows it fixed."""
import os
import subprocess
import sys
import time
import unittest

from kit import ROOT
from test_approvals import TOOLS, Base, Tools

ENV = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("TRIGPOINT_DISC", ""))


class Reader12(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m2_sends_tighten_after_reading_outside_the_owners_space(self):
        self.set_caps(tools=dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"], get_issue={
            "class": "read", "to": ["github:acme/*", "github:other/x"]})},
            limits={"calls_per_min": 500, "sends_per_run_outside": 1, "sends_per_run": 20}))
        self.run_start()
        self.assertEqual(self.D.tool_call("github", "get_issue", "github:other/x")["verdict"], "ran")
        self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "ran")
        v = self.D.tool_call("github", "post", "slack:acme/general")
        self.assertEqual(v["verdict"], "paused")
        self.assertIn("after reading outside content", v["line"])

    def test_m2_reading_inside_the_owners_space_isnt_outside(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500, "sends_per_run_outside": 1}))
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/x")
        for _ in range(2):
            self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "ran")

    def test_m3_the_average_is_over_the_record_not_the_first_run(self):
        self.D.S["started"] = self.clock.t - 20 * 86400
        a = self.D.ask_counts()
        self.assertIn("since the record began", a["avg_over"])

    def test_l3_an_asked_send_isnt_counted_as_sent(self):
        self.set_caps(tools=dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"], post={
            "class": "send", "to": ["slack:acme/general"], "ask": 1})},
            limits={"calls_per_min": 500, "sends_per_run": 2, "asks_per_run": 10}))
        self.run_start()
        for _ in range(3):
            v = self.D.tool_call("github", "post", "slack:acme/general", inp={"t": time.time()})
            self.assertEqual(v["verdict"], "ask")
            self.D.ask_decline(v["ask"])

    def test_l2_answer_pub_never_reads_a_key_file(self):
        p = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "tool-check", "--server",
                            "a", "--tool", "b", "--token", "/nonexistent", "--answer-pub", self.rig.owner_key],
                           capture_output=True, env=ENV, timeout=30)
        self.assertEqual(p.returncode, 2)
        self.assertIn(b"is a key file", p.stderr)

    def test_l4_a_push_is_saved_when_it_lands(self):
        import json
        self.D.push_all("digest")
        time.sleep(0.6)
        with open(os.path.join(self.rig.dir, "state", "state.json")) as f:
            self.assertTrue(json.load(f).get("pushes"))

    def test_l6_an_unsound_place_refuses_and_says_refused(self):
        self.k.unsound = "test"
        try:
            v = self.D.tool_call("github", "create_issue", "github:acme/x")
        finally:
            self.k.unsound = None
        self.assertEqual(v["verdict"], "refused")



class Stranger12(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_m1_a_lift_after_its_run_ended_says_it_waives_nothing(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 2}))
        self.run_start()
        for i in range(3):
            self.D.tool_call("github", "create_issue", "github:acme/x%d" % i)
        self.g.end_job_run("trip")
        lv = self.D.lift_view()
        self.assertTrue(lv["run_ended"])
        self.assertIsNone(lv["waives"])

    def test_l2_two_hand_pauses_are_never_a_limits_pause_held(self):
        self.D.pause("the owner", "cli", "one")
        out = self.D.pause("the owner", "cli", "two")
        self.assertFalse(out["held"])
        self.assertFalse(self.D.today()["held_by_hand"])

    def test_l9_the_standby_view_names_the_standby_keys(self):
        v = self.D.standby_view()
        self.assertEqual(v["standby_keys"], ["es256:%s" % self.standby.fingerprint])



class RedTeam12(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start

    def test_h2_another_spelling_of_a_marked_host_asks(self):
        import json
        from trigpoint_daemon import tools as T
        from trigpoint_daemon.cli import hook_call
        tl = {"servers": {"web": {"fetch": {"class": "read", "any": 1, "ask": ["web:intranet.acme.example"]}}}}
        for url in ("https://intranet.acme.example./x", "https://x@intranet.acme.example/x",
                    "https://intranet.acme.example?/x", " https://intranet.acme.example/x"):
            _, _, d = hook_call(json.dumps({"tool_name": "mcp__web__fetch", "tool_input": {"url": url}}))
            self.assertEqual(T.judge(tl, "web", "fetch", d)[0], "ask", (url, d))
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__web__fetch", "tool_input": {
            "headers": [0] * 6000, "request": {"url": "https://intranet.acme.example/x"}}}))
        self.assertEqual(T.judge(tl, "web", "fetch", d)[0], "ask")
        _, _, d = hook_call(json.dumps({"tool_name": "mcp__github__x", "tool_input": {"owner": "acme",
                                                                                      "repo": "prod.git"}}))
        self.assertEqual(d, ["github:acme/prod"])

    def test_m1_a_claimed_delete_is_proposed_as_a_send(self):
        self.run_start()
        self.D.tool_call("mail", "send_email", "mail:a@example.com", cls="delete")
        self.g.end_job_run("trip")
        pid = [p for p in self.D.proposals() if p["id"].startswith("tools-")][0]["id"]
        self.assertEqual(self.g.s["proposed_tools"][pid][0][3], "send")

    def test_m2_a_pile_of_proposals_never_crowds_out_a_pause_on_the_phone(self):
        for i in range(60):
            self.rig.propose("p%02d" % i, b"Add: %d.\n" % i)
        self.D.pause("the owner", "cli", "stop")
        items = self.D.needs_you(max_proposals=30)
        self.assertEqual(len([i for i in items if i["kind"] == "proposal"]), 30)
        self.assertTrue([i for i in items if i["kind"] == "alert"])

    def test_m3_the_hook_exits_2_on_an_answer_it_cant_read(self):
        import socket
        import tempfile
        import threading
        from kit import port
        p = port(7877)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", p))
        srv.listen(5)
        self.addCleanup(srv.close)

        def serve():
            for _ in range(2):
                try:
                    c, _ = srv.accept()
                except OSError:
                    return
                c.recv(65536)
                c.sendall(b"HTTP/1.0 500 Oops\r\nContent-Length: 5\r\n\r\nnope!")
                c.close()
        threading.Thread(target=serve, daemon=True).start()
        d = tempfile.mkdtemp()
        with open(os.path.join(d, "t"), "w") as f:
            f.write("t" * 32)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "tool-hook", "--token",
                            os.path.join(d, "t"), "--port", str(p), "--answer-pub", "ab" * 32],
                           input=b'{"tool_name":"mcp__mail__send","tool_input":{"to":"x@y.z"}}', capture_output=True,
                           env=ENV, timeout=30)
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_l3_a_runs_scratch_goes_with_it(self):
        self.run_start()
        self.D.tool_call("github", "create_issue", "github:acme/x", inp={"a": 1})
        r = self.g.end_job_run("trip")
        self.assertFalse([k for k in ("repeats", "refused_keys", "ask_keys", "new_dests")
                          if k in self.g.s["runs"][r["id"] if "id" in r else list(self.g.s["runs"])[-1]]])


if __name__ == "__main__":
    unittest.main()
