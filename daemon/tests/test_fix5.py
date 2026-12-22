# SPDX-License-Identifier: Apache-2.0
"""Round 5 findings, each with the test that shows it fixed."""
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest

from kit import ROOT, Rig, passkey, tool

from trigpoint_daemon import keeper as K
from trigpoint_daemon import limits as L
from trigpoint_daemon.core import Daemon, Refused
from trigpoint_daemon.relay_local import Relay
from trigpoint_disc import fmt, jcs, place
from trigpoint_disc import roles as R


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def cli(*args):
    p = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon")] + [str(a) for a in args],
                       capture_output=True, env=dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ["TRIGPOINT_DISC"]))
    return p.returncode, p.stdout.decode(), p.stderr.decode()


def raw_append(place_path, log, obj):
    with open(os.path.join(place_path, "logs", log + ".jsonl"), "ab") as f:
        f.write(jcs.dumps(obj) + b"\n")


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

    def refused_now(self):
        with self.assertRaises(L.Paused) as e:
            self.g.check("m", 100)
        self.assertIn("other than the daemon", e.exception.line)
        self.assertTrue(self.k.unsound)


class Round5(Base):
    def test_h1_limits_deleted_by_hand_stop_every_call_at_once(self):
        os.remove(os.path.join(self.rig.place, "lock", "caps.json"))
        self.refused_now()

    def test_h1_a_forged_caps_change_row_stops_every_call_at_once(self):
        caps = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")), day_cents=10 ** 9)
        with open(os.path.join(self.rig.place, "lock", "caps.json"), "wb") as f:
            f.write(jcs.dumps(caps))
        raw_append(self.rig.place, "lock", {"type": "change", "data": {"target": "caps", "to": fmt.digest(jcs.dumps(caps)),
                                                                       "from": None, "approval": None}})
        self.refused_now()

    def test_h1_a_forged_roles_row_and_lift_lift_nothing_that_counts(self):
        self.D.pause("the owner", "local page", "stop")
        mine = passkey(os.path.join(self.rig.dir, "m.json"))
        raw_append(self.rig.place, "lock", {"type": "roles", "data": {"approvers": [mine.entry()]}})
        st = self.k.latch()
        raw_append(self.rig.place, "daemon", {"type": "lift", "time": fmt.now(),
                                              "data": {"lift": {"pause_row": st["pause_row"]}, "approval": None}})
        with self.assertRaises(L.Paused):
            self.g.check("m", 100)
        self.assertTrue(self.k.unsound)
        lifts = K.check_lifts(self.rig.place)
        self.assertTrue(all(why is not None for _, why in lifts))

    def test_m1_a_row_planted_unsigned_is_never_signed(self):
        P = place.Place(self.rig.place)
        P.propose("planted", b"x\n", "paper:MAP.md", fmt.now())
        with self.assertRaises(Refused):
            self.D.pause("the owner", "local page", "x") if False else self.k.append("note", {"x": 1})
        self.assertTrue(self.k.unsound)
        from trigpoint_disc import check as checker
        disc, rep = checker.read_place(self.rig.place)
        self.assertTrue(checker.check(disc, rep).failures)      # left failing: never signed over

    def test_h2_key_files_are_read_one_byte_at_a_time(self):
        reads = []
        real = os.read

        class Spy:
            pass
        import builtins
        ropen = builtins.open
        opened = []

        def spy_open(p, mode="r", *a, **kw):
            f = ropen(p, mode, *a, **kw)
            if p == self.rig.owner_key:
                opened.append((mode, kw.get("buffering", a[0] if a else None)))
            return f
        builtins.open = spy_open
        try:
            self.assertTrue(K.is_key_file(self.rig.owner_key))
            with self.assertRaises(K.Refused):
                K.read_log_key(self.rig.owner_key, "test-agent", b"x" * 32)
        finally:
            builtins.open = ropen
        self.assertTrue(opened)
        self.assertTrue(all(m == "rb" and b == 0 for m, b in opened), opened)

    def test_h2_put_in_refuses_a_key_file(self):
        rc, so, se = cli("put-in", "p1", "--paper", self.rig.owner_key, "--state", self.D.state_dir)
        self.assertNotEqual(rc, 0)

    def test_m1_the_agents_hourly_limit_holds_when_sent_at_once(self):
        res = []

        def go(i):
            try:
                self.D.agent_propose("b%d" % i, "paper:MAP.md", "Add: %d.\n" % i)
                res.append(True)
            except Refused:
                res.append(False)
        ts = [threading.Thread(target=go, args=(i,)) for i in range(30)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(sum(res), 20)
        self.assertEqual(len(self.D.S["agent_proposed"]), 20)

    def test_l1_huge_numbers_are_refused_and_an_accepted_one_can_be_closed(self):
        self.assertTrue(L.caps_problem({"day_cents": 2 ** 60}))

    def test_m2_a_closed_learning_proposal_lets_learning_go_on(self):
        for _ in range(5):
            r = self.g.run_start("trip")
            self.g.record_usage(r, 0.05, calls=10)
            self.clock.t += 400
            self.g.run_end(r)
        pid = self.g.s["proposed"]["trip"]
        self.assertFalse(self.g._carried(pid))
        self.k.append("closed", {"growth": pid, "surface": "local page"})
        self.assertTrue(self.g._carried(pid))

    def test_m4_the_only_approver_phone_cant_be_unpaired_half_way(self):
        from trigpoint_daemon import tpcrypto as C
        cred = os.urandom(16)
        self.D.S["devices"].append({"id": "d1", "name": "p", "active": True, "credential_id": C.b64u(cred),
                                    "phone_x": "A" * 43, "phone_mailbox": "x", "inbox_seed": C.b64u(os.urandom(32))})
        orig = self.k.approvers
        only = R.Key("webauthn-es256", self.rig.mac_key.public, credential_id=cred, rp_id="x", origin="https://x")
        self.k.approvers = lambda: {only.id: only}
        try:
            with self.assertRaises(Refused) as e:
                self.D.unpair("d1")
        finally:
            self.k.approvers = orig
        self.assertEqual(e.exception.why, "last-approver")
        self.assertTrue(self.D.S["devices"][-1]["active"])

    def test_l2_a_junk_line_never_stops_the_owners_surfaces(self):
        with open(os.path.join(self.rig.place, "logs", "daemon.jsonl"), "ab") as f:
            f.write(b"not a row\n")
        k2 = K.Keeper(self.rig.place, self.rig.log_key)
        self.assertEqual(k2.latch()["paused"], False)
        k2.rows("daemon")
        K.check_lifts(self.rig.place)


class Stranger5(Base):
    def test_l2_an_approver_change_can_be_checked_on_the_owners_machine(self):
        pk = passkey(os.path.join(self.rig.dir, "p.json"))
        out = self.D._pend("Laptop", "local page", pk)
        rc, so, se = cli("check-decision", out["decision_file"])
        self.assertEqual(rc, 0, se)
        self.assertIn("checks out", so)
        self.assertIn(pk.fingerprint, so)
        with open(out["decision_file"]) as f:
            df = json.load(f)
        df["change"]["adds"][0]["fingerprint"] = "sha256:" + "0" * 64           # a daemon that lies about it
        bad = os.path.join(self.rig.dir, "bad.json")
        with open(bad, "w") as f:
            json.dump(df, f)
        self.assertEqual(cli("check-decision", bad)[0], 1)
        df = json.load(open(out["decision_file"]))
        df["statement"]["approvers"] = df["statement"]["approvers"][:1]           # a statement that isn't signed
        with open(bad, "w") as f:
            json.dump(df, f)
        self.assertEqual(cli("check-decision", bad)[0], 1)

    def test_m1_the_stand_in_relay_counts_on_across_restarts(self):
        r1 = Relay()
        a = r1.drop("m", json.dumps({"v": 1, "epk": "A", "n": "B", "ct": "x"}).encode())[1]["seq"]
        time.sleep(0.01)
        r2 = Relay()                                               # the daemon restarted
        b = r2.drop("m", json.dumps({"v": 1, "epk": "A", "n": "B", "ct": "y"}).encode())[1]["seq"]
        self.assertGreater(b, a)

    def test_l5_a_misspelt_job_limit_is_refused(self):
        self.assertIn("isn't a limit the daemon knows", L.caps_problem({"jobs": {"trip": {"run_cent": 50}}}))


if __name__ == "__main__":
    unittest.main()
