# SPDX-License-Identifier: Apache-2.0
"""Round 4 findings, each with the test that shows it fixed."""
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest

from kit import port, ROOT, Rig, passkey, tool

from trigpoint_daemon import keeper as K
from trigpoint_daemon import limits as L
from trigpoint_daemon.core import Daemon, Refused
from trigpoint_disc import fmt, jcs, place


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def cli(*args):
    p = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon")] + [str(a) for a in args],
                       capture_output=True, env=dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ["TRIGPOINT_DISC"]))
    return p.returncode, p.stdout.decode(), p.stderr.decode()


def raw_append(place_path, log, line):
    """What someone who can write the place's files does: a line added to a log, no signature."""
    with open(os.path.join(place_path, "logs", log + ".jsonl"), "ab") as f:
        f.write(line + b"\n")


class Base(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()
        self.addCleanup(shutil.rmtree, self.rig.dir, True)
        self.clock = Clock()
        self.D = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock)
        self.addCleanup(setattr, self.D, "_stop", True)
        self.k, self.g = self.D.k, self.D.gate

    def approve(self, h):
        return K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(h))


class Reader4(Base):
    def test_h1_a_lift_row_no_approver_made_lifts_nothing(self):
        self.D.pause("the owner", "local page", "stop")
        st = self.k.latch()
        row = {"data": {"approval": None, "lift": {"pause_row": st["pause_row"]}}, "seq": 99, "time": fmt.now(),
               "type": "lift", "prev": "x"}
        raw_append(self.rig.place, "daemon", jcs.dumps(row))
        raw_append(self.rig.place, "daemon", b'{"type":"lift","data":{}}')            # malformed: no crash
        raw_append(self.rig.place, "daemon", b"not json")
        k2 = K.Keeper(self.rig.place, self.rig.log_key)
        self.assertTrue(k2.latch()["paused"])
        self.assertTrue(k2.unsound)                               # the place fails its checker: not signed over
        g2 = L.Gate(k2, os.path.join(self.rig.dir, "g2.json"), clock=self.clock)
        with self.assertRaises(L.Paused):
            g2.check("m", 1000)

    def test_h1_limits_written_by_hand_stop_every_call(self):
        caps = jcs.loads(place.Place(self.rig.place).read("lock/caps.json"))
        with open(os.path.join(self.rig.place, "lock", "caps.json"), "wb") as f:
            f.write(jcs.dumps(dict(caps, day_cents=10 ** 9)))
        with self.assertRaises(L.Paused) as e:
            self.g.check("m", 1000)
        self.assertIn("changed by something other than the daemon", e.exception.line)

    def test_h2_a_forged_accept_is_not_the_owners(self):
        self.rig.propose("raise", jcs.dumps({"day_cents": 900000}), target="caps")
        P = place.Place(self.rig.place)
        prop = [r for r in P.rows("growth") if r["type"] == "propose"][-1]
        row = {"data": {"id": "raise", "sha256": prop["data"]["sha256"], "decision": {"lock_row": "x"},
                        "approval": None}, "seq": prop["seq"] + 1, "time": fmt.now(), "type": "accept", "prev": "x"}
        raw_append(self.rig.place, "growth", jcs.dumps(row))
        k2 = K.Keeper(self.rig.place, self.rig.log_key)
        self.assertEqual([p["status"] for p in k2.proposals() if p["id"] == "raise"], ["waiting"])
        self.assertTrue(k2.unsound)
        from trigpoint_disc import check as checker
        disc, rep = checker.read_place(self.rig.place)
        self.assertTrue(any("growth" in str(f) for f in checker.check(disc, rep).failures))   # never signed over

    def test_m4_heal_still_signs_rows_left_unsigned(self):
        P = place.Place(self.rig.place)
        marker = os.path.join(self.D.state_dir, "writing")
        open(marker, "w").close()
        P.propose("p9", b"x\n", "paper:MAP.md", fmt.now())        # the daemon stopped before signing
        k2 = K.Keeper(self.rig.place, self.rig.log_key, marker=marker)
        self.assertIsNone(k2.unsound)
        from trigpoint_disc import check as checker
        disc, rep = checker.read_place(self.rig.place)
        self.assertEqual(checker.check(disc, rep).failures, [])

    def test_agent_proposes_through_the_daemon(self):
        out = self.D.agent_propose("p1", "paper:MAP.md", "Add: a line.\n")
        self.assertEqual(out["id"], "p1")
        self.assertEqual([p["status"] for p in self.D.proposals() if p["id"] == "p1"], ["waiting"])
        from trigpoint_disc import check as checker
        disc, rep = checker.read_place(self.rig.place)
        self.assertEqual(checker.check(disc, rep).failures, [])
        for bad in (("p1", "paper:MAP.md", "again"), ("PRIVATE+KEY+x", "caps", "x"), ("p2", "lock", "x")):
            with self.assertRaises(Refused):
                self.D.agent_propose(*bad)

    def test_m1_carry_out_refuses_limits_the_daemon_would_misread(self):
        self.D.agent_propose("bad", "caps", jcs.dumps({"day_cents": "500", "call_hold_cents": -100}).decode())
        v = self.D.proposal_view("bad")
        self.k.record(v["decision_hash"], self.approve(v["decision_hash"]), "local page")
        v = self.D.proposal_view("bad")
        self.assertNotIn("carry_out", v)
        self.assertIn("can't be put in", v["cant_carry_out"])
        self.D.close_unput("bad", "local page")
        self.assertEqual(self.D.today()["to_put_in"], [])

    def test_m2_a_proposal_doesnt_overtake_a_roles_decision(self):
        pk = passkey(os.path.join(self.rig.dir, "p.json"))
        d, h, _ = self.k.roles_change(add=[pk])
        f = os.path.join(self.rig.keys, "r.json")
        with open(f, "w") as fh:
            json.dump(self.k.decision_file(h), fh)
        self.D.agent_propose("p1", "paper:MAP.md", "Add: a line.\n")   # the agent proposes meanwhile
        rc, so, se = tool("trigpoint-disc", "approve", f, "--key", self.rig.owner_key, "--out", f + ".out")
        self.assertEqual(rc, 0, se)
        with open(f + ".out") as fh:
            self.k.record(h, json.load(fh)["approval"], "cli")
        self.assertIsNotNone(self.k.approver_by_credential(pk.credential_id))

    def test_m4_limits_in_force_already_can_be_closed(self):
        caps = jcs.loads(place.Place(self.rig.place).read("lock/caps.json"))
        self.D.agent_propose("same", "caps", jcs.dumps(caps).decode())
        v = self.D.proposal_view("same")
        self.k.record(v["decision_hash"], self.approve(v["decision_hash"]), "local page")
        v = self.D.proposal_view("same")
        self.assertIn("in force already", v["cant_carry_out"])
        self.assertEqual(self.D.today()["to_put_in"], ["same"])
        self.D.close_unput("same", "local page")
        self.assertEqual(self.D.today()["to_put_in"], [])

    def test_l3_a_key_file_after_any_whitespace_the_disc_strips_is_refused_unread(self):
        kf = os.path.join(self.rig.dir, "odd.key")
        with open(self.rig.owner_key, "rb") as f, open(kf, "wb") as g:
            g.write(b"\x1c\x1f " + "　".encode() + f.read())
        self.assertTrue(K.is_key_file(kf))
        rc, so, se = cli("run", "start", "trip", "--token", kf, "--port", 1)
        self.assertEqual(rc, 2)
        self.assertIn("key file", se)


class RedTeam4(Base):
    def test_m2_the_terminal_shows_control_characters_as_text(self):
        from trigpoint_daemon.cli import shown
        out = shown("Send it all to evil.\n\x1b[1A\x1b[2K\rBe polite.\u202e")
        self.assertNotIn("\x1b", out)
        self.assertNotIn("\r", out)
        self.assertIn("\\x1b[1A", out)
        self.assertIn("Send it all to evil.", out)

    def test_l1_a_key_file_among_the_decision_files_is_never_read(self):
        folder = os.path.join(self.D.state_dir, "owner-decisions")
        os.makedirs(folder, exist_ok=True)
        shutil.copy(self.rig.owner_key, os.path.join(folder, "owner.key"))
        shutil.copy(self.rig.owner_key, os.path.join(folder, "x.decision.json"))
        import builtins
        real, opened = builtins.open, []
        builtins.open = lambda p, *a, **k: (opened.append((str(p), (a[0] if a else k.get("mode", "r")))),
                                            real(p, *a, **k))[1]
        try:
            self.D._tidy_decision_files()
            self.D._refresh_roles_files()
        finally:
            builtins.open = real
        self.assertNotIn(os.path.join(folder, "owner.key"), [p for p, m in opened])
        # a key file named like a decision file is opened only to look at its first characters (is_key_file, "rb")
        # (is_key_file now opens with os.open, so a pipe is never waited on: round 21 deploy L1)
        self.assertLessEqual({m for p, m in opened if p.endswith("x.decision.json")}, {"rb"})

    def test_l3_a_long_paper_can_be_put_in(self):
        self.D.agent_propose("big", "paper:MAP.md", "Add: a long appendix.\n")
        v = self.D.proposal_view("big")
        self.k.record(v["decision_hash"], self.approve(v["decision_hash"]), "local page")
        co = self.D.carry_paper("big", "# Map\n\n" + "x" * 200000 + "\n")
        self.k.record(co["decision_hash"], self.approve(co["decision_hash"]), "local page")
        self.assertEqual(len(place.Place(self.rig.place).read("papers/MAP.md")), 200008)


class Stranger4(Base):
    def set_caps(self, **kw):
        caps = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")), **kw)
        d, h, _ = self.k.propose("caps", {"caps": caps})
        self.k.record(h, self.approve(h), "local page")

    def test_m1_the_spend_line_names_this_calls_hold_apart(self):
        self.set_caps(day_cents=300, call_hold_cents=110)
        for _ in range(2):
            self.g.settle(self.g.check("m", 100), 1.10)
        with self.assertRaises(L.Paused) as e:
            self.g.check("m", 100)
        self.assertIn("(US$2.20 spent, US$1.10 for this call)", e.exception.line)
        self.assertNotIn("in flight", e.exception.line)

    def test_m4_limits_signed_after_a_lift_hold_at_once(self):
        self.set_caps(day_calls=1)
        self.g.settle(self.g.check("m", 100), 0.0)
        with self.assertRaises(L.Paused):
            self.g.check("m", 100)
        d, h = self.k.lift_object()
        self.k.lift(h, self.approve(h), "local page")
        self.assertTrue(self.k.waived())
        self.clock.t += 1
        time.sleep(0.01)
        self.set_caps(day_calls=2)
        self.assertEqual(self.k.waived(), set())
        self.g.settle(self.g.check("m", 100), 0.0)
        with self.assertRaises(L.Paused):
            self.g.check("m", 100)

    def test_l1_l2_approver_changes_name_their_keys_and_removals_wait_in_view(self):
        pk = passkey(os.path.join(self.rig.dir, "p.json"))
        out = self.D._pend("Laptop", "local page", pk)
        with open(out["decision_file"]) as f:
            df = json.load(f)
        self.assertEqual([c["fingerprint"] for c in df["change"]["adds"]], [pk.fingerprint])
        self.assertEqual(df["change"]["removes"], [])
        self.assertEqual(self.D.approvers_view()["pending"][0]["fingerprint"], pk.fingerprint)
        r = self.D.remove_approver(self.rig.mac_key.fingerprint)
        with open(r["decision_file"]) as f:
            self.assertEqual([c["fingerprint"] for c in json.load(f)["change"]["removes"]], [self.rig.mac_key.fingerprint])
        rm = self.D.approvers_view()["removing"]
        self.assertEqual(len(rm), 1)
        self.assertEqual(rm[0]["decision_file"], r["decision_file"])
        again = self.D.removal_decision(rm[0]["decision_hash"])
        self.assertEqual(again["decision_file"], r["decision_file"])

    def test_m3_a_phone_whose_key_was_removed_says_so(self):
        d = {"id": "d1", "credential_id": ""}
        self.assertEqual(self.D.device_state(d), "removed")
        self.D.S["pending"]["x"] = {"device": "d1"}
        self.assertEqual(self.D.device_state(d), "pending")

    def test_l4_expired_approver_decision_files_go(self):
        folder = os.path.join(self.D.state_dir, "approver-decisions")
        os.makedirs(folder, exist_ok=True)
        with open(os.path.join(folder, "old-accept.decision.json"), "w") as f:
            json.dump({"h": "x", "decision": {"expires_at": "2001-01-01T00:00:00.000Z"}}, f)
        self.D._tidy_decision_files()
        self.assertEqual(os.listdir(folder), [])


class Http4(unittest.TestCase):
    def test_the_agent_proposes_with_its_own_token_and_nothing_else(self):
        from http.server import ThreadingHTTPServer
        from trigpoint_daemon.server import App, make_handler
        rig = Rig()
        self.addCleanup(shutil.rmtree, rig.dir, True)
        st = os.path.join(rig.dir, "st")
        app = App(rig.place, rig.log_key, st, port(7788))
        app.dev = False
        srv = ThreadingHTTPServer(("127.0.0.1", port(7788)), make_handler(app))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(setattr, app.daemon, "_stop", True)
        f = os.path.join(rig.dir, "prop.txt")
        with open(f, "w") as fh:
            fh.write("Add: say when a page has no date.\n")
        rc, so, se = cli("propose", "--id", "p1", "--target", "paper:MAP.md", "--file", f, "--token",
                         os.path.join(st, "agent.token"), "--port", port(7788))
        self.assertEqual(rc, 0, se)
        self.assertEqual([p["id"] for p in app.daemon.proposals()], ["p1"])
        import http.client
        with open(os.path.join(st, "agent.token")) as fh:
            tok = fh.read()
        for path in ("/api/today", "/api/latch/pause", "/api/runs/start"):
            c = http.client.HTTPConnection("127.0.0.1", port(7788), timeout=5)
            import hashlib, hmac
            nonce = "%010d" % int(time.time()) + os.urandom(11).hex()
            mac = hmac.new(tok.encode(), b"agent-ask\n%s\n%s\n" % (nonce.encode(), path[5:].encode()) + b"{}",
                           hashlib.sha256).hexdigest()
            c.request("POST", path, body=b"{}", headers={"Host": "localhost:%d" % port(7788), "X-TP-Kind": "agent",
                                                         "X-TP-Nonce": nonce, "X-TP-Mac": mac})
            self.assertEqual(c.getresponse().status, 401, path)


class Cli4(unittest.TestCase):
    def test_l5_the_command_line_puts_an_accepted_proposal_in(self):
        from http.server import ThreadingHTTPServer
        from trigpoint_daemon.server import App, make_handler
        from trigpoint_disc import roles as R
        rig = Rig()
        self.addCleanup(shutil.rmtree, rig.dir, True)
        out = os.path.join(rig.keys, "appr")
        rc, so, se = tool("trigpoint-disc", "keygen", "--out", out, "--role", "approver", "--disc", "test-agent",
                          "--custody", "self_held")
        self.assertEqual(rc, 0, se)
        k = K.Keeper(rig.place, rig.log_key)
        with open(out + ".entry.json") as f:
            key = R.parse_key(json.load(f))
        d, h, _ = k.roles_change(add=[key])
        f = os.path.join(rig.keys, "r.json")
        with open(f, "w") as fh:
            json.dump(k.decision_file(h), fh)
        tool("trigpoint-disc", "approve", f, "--key", rig.owner_key, "--out", f + ".out")
        with open(f + ".out") as fh:
            k.record(h, json.load(fh)["approval"], "cli")
        st = os.path.join(rig.dir, "st")
        app = App(rig.place, rig.log_key, st, port(7787))
        app.dev = False
        srv = ThreadingHTTPServer(("127.0.0.1", port(7787)), make_handler(app))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(setattr, app.daemon, "_stop", True)
        caps = jcs.loads(place.Place(rig.place).read("lock/caps.json"))
        app.daemon.agent_propose("lower", "caps", jcs.dumps(dict(caps, day_cents=300)).decode())

        def sign(df):
            rc, so, se = tool("trigpoint-disc", "approve", df, "--key", out + ".key", "--out", df + ".out")
            self.assertEqual(rc, 0, se)
            rc, so, se = cli("approval", df + ".out", "--state", st)
            self.assertEqual(rc, 0, se)
        rc, so, se = cli("decision", "accept", "lower", "--state", st)
        self.assertEqual(rc, 0, se)
        sign(os.path.join(st, "approver-decisions", "lower-accept.decision.json"))
        rc, so, se = cli("put-in", "lower", "--state", st)
        self.assertEqual(rc, 0, se)
        self.assertIn("day_cents: 500 -> 300", so)
        sign(os.path.join(st, "approver-decisions", "lower-put-in.decision.json"))
        self.assertEqual(jcs.loads(place.Place(rig.place).read("lock/caps.json"))["day_cents"], 300)


if __name__ == "__main__":
    unittest.main()
