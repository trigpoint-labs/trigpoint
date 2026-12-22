# SPDX-License-Identifier: Apache-2.0
"""Round 9 findings, each with the test that shows it fixed. The Live class runs the daemon, the hook and the
standby program as the separate programs they are on the box (pass lines 23 and 26 end to end; line 30's asked
call is tested in process, in test_approvals and Fix10)."""
import json
import os
import shutil
import subprocess
import sys
import time
import unittest

from kit import ROOT, Rig, port
from test_approvals import TOOLS, Base, Tools, quiet_now

from trigpoint_daemon import core as CORE
from trigpoint_daemon import keeper as K
from trigpoint_daemon import tools as T
from trigpoint_daemon.cli import HOOK_MAX, hook_call
from trigpoint_daemon.core import Refused
from trigpoint_disc import jcs, place
from trigpoint_disc import roles as R

ENV = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ.get("TRIGPOINT_DISC", ""), TRIGPOINT_FLUSH_S="2")
DAEMON = os.path.join(ROOT, "bin", "trigpoint-daemon")


def call(tool, inp):
    return json.dumps({"tool_name": "mcp__github__" + tool, "tool_input": inp})


class Hook(unittest.TestCase):
    def test_red_h2_letter_case_never_makes_another_place(self):
        _, _, d = hook_call(call("delete_repo", {"owner": "acme", "repo": "Prod"}))
        self.assertEqual(d, ["github:acme/prod"])
        ask = {"servers": {"github": {"delete_repo": {"class": "delete", "to": ["github:acme/*"],
                                                      "ask": ["github:ACME/prod"]}}}, "own": ["github:acme"]}
        self.assertEqual(T.judge(ask, "github", "delete_repo", ["github:acme/PROD"])[0], "ask")

    def test_red_m1_fields_naming_another_place_are_judged(self):
        _, _, d = hook_call(call("fork_repository", {"owner": "acme", "repo": "site", "organization": "evil-org"}))
        self.assertIn("github:evil-org", d)
        _, _, d = hook_call(call("create_issue", {"owner": "acme", "repo": "site", "target_repository": "evil/x"}))
        self.assertIn("github:evil/x", d)
        _, _, d = hook_call(call("create_issue", {"owner": "evil", "repo": 123}))
        self.assertEqual(d, ["github:evil/123"])
        tl = {"own": ["github:acme"], "servers": {"github": {"fork_repository": {"class": "write",
                                                                                 "to": ["github:acme/*"]}}}}
        _, _, d = hook_call(call("fork_repository", {"owner": "acme", "repo": "site", "organization": "evil-org"}))
        self.assertEqual(T.judge(tl, "github", "fork_repository", d)[0], "refused")

    def test_reader_m2_prose_with_a_link_in_it_is_no_destination(self):
        _, _, d = hook_call(call("create_issue", {"owner": "acme", "repo": "site",
                                                  "body": "see https://evil.example/x for the log"}))
        self.assertEqual(d, ["github:acme/site"])

    def test_reader_m3_red_l4_a_file_in_a_repo_is_inside_the_repos_pattern(self):
        _, _, d = hook_call(call("create_or_update_file", {"owner": "acme", "repo": "site", "path": "README.md"}))
        self.assertEqual(d, ["github:acme/site/README.md"])     # the path keeps its case (broker J4 item 7)
        self.assertTrue(T.matches(d[0], ["github:acme/*"]))
        # GitHub's repo-wide reads are judged at the repo (broker J5 item 7)
        _, _, d = hook_call(call("get_file_contents", {"owner": "acme", "repo": "site", "path": "README.md"}))
        self.assertEqual(d, ["github:acme/site"])
        _, _, d = hook_call(call("get_file_contents", {"owner": "acme", "repo": "site", "path": "../../evil/x"}))
        self.assertFalse(T.matches(d[0], ["github:acme/*"]))

    def test_reader_m1_the_hooks_marks_are_never_proposable(self):
        self.assertFalse(T.plain("hook:the-input-is-too-big-to-judge"))
        self.assertFalse(T.plain("hook:too-long-" + "a" * 32))


def hook(raw, state):
    p = subprocess.run([sys.executable, DAEMON, "tool-hook", "--state", state], input=raw.encode("utf-8",
                       "surrogatepass"), capture_output=True, env=ENV, timeout=60)
    return p.returncode, p.stderr.decode()


class HookAlone(unittest.TestCase):
    def test_reader_h1_red_h1_an_input_the_hook_cant_read_whole_never_goes_out(self):
        import tempfile
        st = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, st, True)
        with open(os.path.join(st, "tools.token"), "w") as f:
            f.write("t" * 32)
        with open(os.path.join(st, "agent_port"), "w") as f:
            f.write("1")
        with open(os.path.join(st, "answer.pub"), "w") as f:
            f.write("ab" * 32)
        big = call("create_issue", {"owner": "acme", "repo": "a", "body": "x" * (HOOK_MAX + 10)})
        for raw in (big, '{"tool_name": "mcp__github__create_issue", "tool_input": {"body": "cut', "[1, 2]", "not json"):
            rc, err = hook(raw, st)
            self.assertEqual(rc, 2, raw[:60])
            self.assertIn("couldn't be read", err)


class Fix10(Base):
    caps_extra = {"tools": TOOLS}
    run_start = Tools.run_start
    def calls_with(self, **kw):
        return [r for r in self.calls() if all(r.get(k) == v for k, v in kw.items())]

    def test_reader_m4_a_burst_lift_lets_the_agent_go_on(self):
        self.burst_pause()
        self.standby_lift()
        self.assertEqual(self.D.tool_call("github", "get_issue", "github:x/20")["verdict"], "ran")

    def standby_lift(self):
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        v = self.D.standby_view()
        self.D.standby_approve(v["decision_hash"], self.sign(self.standby, v["decision_hash"]))

    def test_red_m2_a_pause_by_hand_on_top_of_a_limits_pause_waits_for_a_person(self):
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        out = self.D.pause("the owner", "cli", "stop, I'm looking")
        self.assertTrue(out["already"] and out["held"])
        self.assertTrue(self.k.standby_pause()["held_by_hand"])
        self.assertFalse(self.k.standby_pause()["kept_by_owner"])          # unsigned: never shown as a keep (r10 M2)
        self.assertNotIn("decision", self.D.standby_view())
        d, h = self.k.lift_object()
        with self.assertRaises(Refused) as e:
            self.k.lift(h, self.sign(self.standby, h), "standby")
        self.assertEqual(e.exception.why, "held-by-hand")
        self.assertTrue(self.k.latch()["paused"])

    def test_red_l2_a_replayed_standby_approval_is_already_used(self):
        self.burst_pause()
        self.set_caps(standby=dict(quiet_now(), wait_min=0))
        v = self.D.standby_view()
        appr = self.sign(self.standby, v["decision_hash"])
        self.D.standby_approve(v["decision_hash"], appr)
        with self.assertRaises(Refused) as e:
            self.D.standby_approve(v["decision_hash"], appr)
        self.assertEqual(e.exception.why, "already-used")

    def test_red_m3_reader_l2_the_digest_holds_its_items_until_a_push_is_taken(self):
        self.D.agent_propose("p1", "paper:MAP.md", "Add: a line.\n")
        CORE.webpush.send = lambda *a, **k: 500
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        self.clock.t = self.clock.t - self.clock.t % 86400 + 3600
        self.D.digest_tick()
        time.sleep(0.6)
        self.assertIsNone(self.D.S.get("digest_at"))
        self.assertTrue(self.D.digest_view()["waiting"])
        CORE.webpush.send = lambda *a, **k: 201
        self.clock.t += 86400
        self.D.digest_tick()
        self.assertEqual(self.pushed()[-1:], ["digest"])
        self.assertIsNotNone(self.D.S.get("digest_at"))

    def test_red_l1_an_input_with_a_lone_surrogate_is_read_and_recorded(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", "github:acme/x", inp={"body": "\ud800 hi"})
        self.assertEqual(v["verdict"], "ran")

    def test_red_l3_past_a_thousand_destinations_is_one_bad_one_and_a_row(self):
        self.run_start()
        v = self.D.tool_call("github", "create_issue", ["github:acme/x"] * 1000 + [5])
        self.assertEqual(v["verdict"], "refused")
        v = self.D.tool_call("github", "create_issue", ["github:acme/x"] * 900 + [5, "a b"])
        self.assertEqual(v["verdict"], "refused")
        self.k.flush()
        self.assertGreaterEqual(len(self.calls_with(verdict="refused")), 2)
        self.assertNotIn("a b", json.dumps(self.g.s))

    def test_reader_l1_calls_refused_with_no_run_open_are_proposed_once_a_day(self):
        v = self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.assertIn("with no run open", v["line"])
        self.assertFalse([p for p in self.D.proposals() if p["id"].startswith("tools-")])
        self.D.S["digest"] = {"hour": 0, "tz": "UTC"}
        self.clock.t = self.clock.t - self.clock.t % 86400 + 3600
        self.D.digest_tick()
        self.assertEqual(len([p for p in self.D.proposals() if p["id"].startswith("tools-")]), 1)

    def test_reader_l3_a_tool_pause_names_its_run_as_model_pauses_do(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500, "sends_per_run": 1}))
        r = self.run_start()
        self.D.tool_call("github", "post", "slack:acme/general")
        self.assertEqual(self.D.tool_call("github", "post", "slack:acme/general")["verdict"], "paused")
        self.assertTrue(str(self.k.latch()["period"]).startswith("run:"))

    def test_reader_l4_the_signed_record_never_holds_a_destination(self):
        self.run_start()
        self.D.tool_call("github", "merge_pr", "github:acme/secret-project")
        self.D.tool_call("github", "create_issue", "github:acme/secret-two")
        self.g.end_job_run("trip")
        pid = [p for p in self.D.proposals() if p["id"].startswith("tools-")][0]["id"]
        self.assertNotIn("secret", self.D.proposal_view(pid)["text"])
        self.k.flush()
        for name in ("calls.jsonl", "daemon.jsonl"):
            path = os.path.join(self.rig.place, "logs", name)
            if os.path.exists(path):
                with open(path, "rb") as f:
                    self.assertNotIn(b"secret", f.read(), name)
        # the digest is keyed: the same place on another daemon gives another digest
        self.assertNotEqual(self.g.dest_digest("github:acme/secret-project"),
                            __import__("hashlib").sha256(b"github:acme/secret-project").hexdigest())

    def test_reader_m5_the_same_waiting_ask_counts_once(self):
        self.set_caps(tools=dict(TOOLS, limits={"calls_per_min": 500, "asks_per_run": 1}))
        self.run_start()
        for _ in range(3):
            self.assertEqual(self.D.tool_call("github", "delete_repo", "github:acme/scratch")["verdict"], "ask")
        self.assertFalse(self.k.latch()["paused"])

    def test_reader_l7_runs_only_leaves_a_row(self):
        self.set_caps(runs_only=1)
        self.D.tool_call("github", "create_issue", "github:acme/x")
        self.k.flush()
        self.assertTrue(self.calls_with(why="runs_only"))

    def test_line_22_a_scoped_approver_cant_decline_or_change_a_paper(self):
        self.rig.propose("p1", b"Add: one line.\n")
        d, h, _ = self.k.propose("decline", {"id": "p1", "reason": "not-now"})
        with self.assertRaises(Refused) as e:
            self.k.record(h, self.sign(self.standby, h), "cli")
        self.assertEqual(e.exception.why, "out-of-scope")
        d, h, _ = self.k.propose("accept", {"id": "p1"})
        self.k.record(h, self.sign(self.full, h), "cli")
        body = b"# Map\n\nWhere the agent goes.\nOne line.\n"
        d, h, _ = self.k.propose("paper", {"name": "MAP.md", "content": body, "growth": "p1",
                                           "sha": __import__("trigpoint_disc").fmt.digest(body)}, content=body)
        with self.assertRaises(Refused) as e:
            self.k.record(h, self.sign(self.standby, h), "cli")
        self.assertEqual(e.exception.why, "out-of-scope")
        self.assertEqual(self.refused().count("out-of-scope"), 2)
        self.assertNotIn(b"One line", self.k.P().read("papers/MAP.md"))

    def test_stranger_m1_an_ask_its_caller_stopped_waiting_for_cant_be_approved(self):
        self.run_start()
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        self.clock.t += 60                               # nothing has asked after it for a minute
        with self.assertRaises(Refused):
            self.k.record_call(it["decision_hash"], self.sign(self.full, it["decision_hash"]), "cli")
        self.assertEqual(self.D.ask_status(a["ask"])["status"], "gone")
        b = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        self.assertEqual(self.D.ask_status(b["ask"], gone=True)["status"], "gone")    # the caller says it gave up
        self.assertFalse([i for i in self.D.needs_you() if i["kind"] == "ask"])
        self.k.flush()
        self.assertEqual(len(self.calls_with(answer="the caller stopped waiting")), 2)

    def test_stranger_l2_l3_pay_isnt_offered_and_the_summary_counts_what_changes(self):
        self.run_start()
        v = self.D.tool_call("bank", "pay", None, cls="pay")
        self.assertNotIn("propose", v["line"])
        # listed, naming no place: proposed now, as the tool running with none too (round 23 fix reviewer M1)
        self.D.tool_call("github", "create_issue", None)
        self.D.tool_call("github", "merge_pr", "github:acme/a")
        self.g.end_job_run("trip")
        pid = [p for p in self.D.proposals() if p["id"].startswith("tools-")][0]["id"]
        self.assertIn("Add 2 tools", self.D.summary(pid)["text"])
        self.assertIn("github/create_issue with no place named", self.D.summary(pid)["text"])
        self.assertNotIn("pay", self.D.summary(pid)["text"])

    def test_line_30_an_ask_approved_through_the_owners_approval_file_runs_once(self):
        self.run_start()
        a = self.D.tool_call("github", "delete_repo", "github:acme/scratch")
        it = [i for i in self.D.needs_you() if i["kind"] == "ask"][0]
        out = self.D.record_owner_approval({"decision": it["decision"],
                                            "approval": self.sign(self.full, it["decision_hash"])})
        self.assertEqual(out["op"], "call")
        self.assertEqual(self.D.ask_status(a["ask"])["status"], "approved")
        self.assertEqual(self.D.ask_status(a["ask"])["status"], "used")


class Live(unittest.TestCase):
    """The daemon, the hook and the standby program, each its own process, as on the box."""
    PORT = port(7871)

    @classmethod
    def setUpClass(cls):
        cls.rig = Rig()
        P = place.Place(cls.rig.place)
        owner = R.LocalKey.from_file(cls.rig.owner_key)
        cls.full = R.LocalKey("es256", 0x5eed1234567)
        cls.standby = R.LocalKey("es256", 0x5eed7654321)
        roles = P.roles_in_force()
        P.change_roles(roles["log"], list(roles["owners"].values()),
                       list(roles["approvers"].values()) + [R.Key("es256", cls.full.public),
                                                            R.Key("es256", cls.standby.public,
                                                                  scope=["lift_once", "keep_paused"])], owner)
        caps = dict(jcs.loads(P.read("lock/caps.json")),
                    tools=dict(TOOLS, servers={"github": dict(TOOLS["servers"]["github"],
                                                              get_issue={"class": "read", "any": 1})},
                               limits={"calls_per_min": 3}),
                    standby=dict(quiet_now(), wait_min=0))
        P.change_caps(caps, cls.full)
        P.checkpoint(cls.rig.seed)
        P.sign(cls.rig.seed)
        cls.state = os.path.join(cls.rig.dir, "state")
        cls.p = subprocess.Popen([sys.executable, DAEMON, "serve", "--place", cls.rig.place, "--log-key",
                                  cls.rig.log_key, "--state", cls.state, "--port", str(cls.PORT)],
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=ENV)
        for _ in range(150):
            if os.path.exists(os.path.join(cls.state, "OPEN_LINK.txt")):
                break
            time.sleep(0.1)
        time.sleep(0.5)
        cls.key = os.path.join(cls.rig.dir, "standby.key")
        with open(cls.key, "w") as f:
            f.write(R.es256_key_text(0x5eed7654321))

    @classmethod
    def tearDownClass(cls):
        cls.p.kill()
        cls.p.wait()
        shutil.rmtree(cls.rig.dir, True)

    def rows(self, log):
        time.sleep(2.6)                                  # signed within two seconds here (TRIGPOINT_FLUSH_S=2)
        path = os.path.join(self.rig.place, "logs", "%s.jsonl" % log)
        with open(path, "rb") as f:
            return [json.loads(x) for x in f.read().splitlines() if x.strip()]

    def test_lines_23_26_30_through_the_hook_and_the_standby_program(self):
        # 26: an unlisted tool is refused by the hook (exit 2: Claude Code blocks it) and leaves a row
        rc, err = hook(call("merge_pr", {"owner": "acme", "repo": "a"}), self.state)
        self.assertEqual(rc, 2, err)
        self.assertIn("refused", err)
        self.assertTrue([r for r in self.rows("calls") if r["data"].get("tool") == "merge_pr" and
                         r["data"].get("verdict") == "refused"])
        # a large non-English write to a listed tool is read, judged and runs (red team L1)
        rc, err = hook(call("create_issue", {"owner": "acme", "repo": "a", "body": "ж" * 60000}), self.state)
        self.assertEqual(rc, 0, err)
        rc, err = hook(call("create_issue", {"owner": "acme", "repo": "a", "body": "\ud800"}), self.state)
        self.assertEqual(rc, 0, err)
        # 23: a burst pauses the agent; the standby program lifts it once; the agent's next call runs
        time.sleep(61)                                   # a fresh minute for the burst
        for i in range(3):
            self.assertEqual(hook(call("get_issue", {"owner": "x", "repo": str(i)}), self.state)[0], 0)
        rc, err = hook(call("get_issue", {"owner": "x", "repo": "9"}), self.state)
        self.assertEqual(rc, 2, err)
        with open(os.path.join(self.state, "standby.token")) as f:
            pass
        sb = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-standby"), "--key", self.key,
                             "--token", os.path.join(self.state, "standby.token"), "--port", str(self.PORT),
                             "--once"], capture_output=True, env=ENV, timeout=60)
        self.assertEqual(sb.returncode, 0, sb.stderr.decode() + sb.stdout.decode())
        self.assertIn(b"lifted once", sb.stdout)
        rc, err = hook(call("get_issue", {"owner": "x", "repo": "10"}), self.state)
        self.assertEqual(rc, 0, err)
        self.assertTrue([r for r in self.rows(K.DAEMON_LOG) if r["type"] == "lift" and r["data"].get("standby")])

    def test_r12_the_standby_program_stops_at_once_on_a_key_that_isnt_a_standbys(self):
        sb = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-standby"), "--key",
                             self.rig.owner_key, "--token", os.path.join(self.state, "standby.token"), "--port",
                             str(self.PORT)], capture_output=True, env=ENV, timeout=60)
        self.assertEqual(sb.returncode, 2, sb.stdout + sb.stderr)
        self.assertIn(b"isn't a standby approver's key", sb.stderr)

    def test_r11_tool_check_names_a_destination_as_the_hook_does(self):
        def tc(to):
            return subprocess.run([sys.executable, DAEMON, "tool-check", "--state", self.state, "--server", "github",
                                   "--tool", "create_issue", "--to", to], capture_output=True, env=ENV, timeout=60)
        r = tc("acme/a0")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = tc("other/a0")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn(b"github:other/a0", r.stderr)

    def test_red10_m2_a_large_body_is_read_only_from_a_holder_of_the_token(self):
        import socket
        s = socket.create_connection(("127.0.0.1", self.PORT + 1), timeout=10)
        s.sendall(b"POST /api/tools/check HTTP/1.1\r\nHost: localhost:%d\r\nX-TP-Kind: tools\r\nX-TP-Nonce: %010d%s"
                  b"\r\nContent-Length: 12000000\r\n\r\n" % (self.PORT + 1, int(time.time()), b"a" * 22))
        s.settimeout(10)
        head = s.recv(200)                               # answered before a byte of the body is sent
        s.close()
        self.assertIn(b" 401 ", head.split(b"\r\n")[0])


if __name__ == "__main__":
    unittest.main()
