# SPDX-License-Identifier: Apache-2.0
"""Round 2 findings, each with the test that shows it fixed."""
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
from trigpoint_daemon.core import Daemon, Refused, caps_changes
from trigpoint_disc import jcs, place
from trigpoint_disc import roles as R


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


def cli(*args):
    p = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon")] + list(args),
                       capture_output=True, env=dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ["TRIGPOINT_DISC"]))
    return p.returncode, p.stdout.decode(), p.stderr.decode()


class Fix2(unittest.TestCase):
    def setUp(self):
        self.rig = Rig()
        self.addCleanup(shutil.rmtree, self.rig.dir, True)
        self.clock = Clock()
        self.D = Daemon(self.rig.place, self.rig.log_key, os.path.join(self.rig.dir, "state"), clock=self.clock)
        self.addCleanup(setattr, self.D, "_stop", True)
        self.k, self.g = self.D.k, self.D.gate

    def approve(self, h):
        return K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(h))

    def caps(self):
        return jcs.loads(place.Place(self.rig.place).read("lock/caps.json"))

    def set_caps(self, **kw):
        d, h, _ = self.k.propose("caps", {"caps": dict(self.caps(), **kw)})
        self.k.record(h, self.approve(h), "local page")

    def es256_key(self):
        out = os.path.join(self.rig.dir, "es")
        os.makedirs(out, exist_ok=True)
        rc, so, se = tool("trigpoint-disc", "keygen", "--out", os.path.join(out, "own"), "--kind", "es256",
                          "--disc", "test-agent")
        self.assertEqual(rc, 0, se)
        return next(os.path.join(out, f) for f in os.listdir(out) if f.endswith(".key"))

    def learn(self, job):
        for _ in range(5):
            r = self.g.run_start(job)
            self.g.record_usage(r, 0.05, calls=10)
            self.clock.t += 400
            self.g.run_end(r)
        return self.g.s["proposed"][job]

    def accept(self, pid):
        v = self.D.proposal_view(pid)
        self.k.record(v["decision_hash"], self.approve(v["decision_hash"]), "local page")
        return self.D.proposal_view(pid)

    # --------------------------------------------------------------- keys (pass line 14)
    def test_rt_h1_an_es256_key_file_is_refused_before_it_is_read(self):
        kf = self.es256_key()
        self.assertTrue(K.is_key_file(kf))
        size = os.path.getsize(kf)
        read = []
        real_open = open

        class Spy:
            def __init__(self, f):
                self.f = f

            def read(self, n=-1):
                b = self.f.read(n)
                read.append(len(b))
                return b

            def __enter__(self):
                return self

            def __exit__(self, *a):
                self.f.close()

        import builtins
        builtins.open = lambda p, *a, **kw: Spy(real_open(p, *a, **kw)) if p == kf else real_open(p, *a, **kw)
        try:
            with self.assertRaises(K.Refused) as e:
                K.read_log_key(kf, "test-agent", b"x" * 32)
        finally:
            builtins.open = real_open
        self.assertEqual(e.exception.why, "owner-key-refused")
        self.assertLess(sum(read), 24)                       # a few characters of its first line, of size bytes
        self.assertLess(sum(read), size)

    def test_reader_l1_commands_refuse_key_files_by_their_first_characters(self):
        kf = self.es256_key()
        rc, so, se = cli("check-lifts", self.rig.owner_key)
        self.assertEqual(rc, 2)
        self.assertIn("key file", se)
        self.assertNotIn("Traceback", se)
        rc, so, se = cli("owner-approval", kf, "--state", self.D.state_dir)
        self.assertEqual(rc, 2)
        self.assertIn("key file", se)
        rc, so, se = cli("serve", "--place", self.rig.place, "--log-key", kf, "--state",
                         os.path.join(self.rig.dir, "s2"), "--port", str(port(7795)))
        self.assertEqual(rc, 2)
        self.assertIn("another form", se)

    # --------------------------------------------------------------- decisions
    def test_rt_h2_an_overtaken_decision_is_refused_as_overtaken_not_unknown(self):
        self.rig.propose("p1", b"one\n")
        d1, h1, _ = self.k.propose("caps", {"caps": dict(self.caps(), day_cents=600)})
        a1 = self.approve(h1)
        self.set_caps(day_calls=999)                             # the place moves on
        d2, h2, _ = self.k.propose("caps", {"caps": dict(self.caps(), day_cents=600)})
        self.assertNotEqual(h1, h2)
        with self.assertRaises(K.Refused) as e:
            self.k.record(h1, a1, "phone")
        self.assertEqual(e.exception.why, "overtaken")

    def test_rt_l1_a_hash_not_in_form_is_refused_with_no_row(self):
        n = len(self.k.rows("daemon"))
        for bad in ("", "x" * 64, "A" * 64, "ab" * 40, None, 5):
            with self.assertRaises(K.Refused) as e:
                self.D.approve(bad, {}, "phone")
            self.assertEqual(e.exception.why, "bad-form")
        self.assertEqual(len(self.k.rows("daemon")), n)

    def test_reader_l13_a_roles_decision_kept_over_a_restart_expires_when_it_did(self):
        pk = passkey(os.path.join(self.rig.dir, "p.json"))
        d, h, _ = self.k.roles_change(add=[pk])
        f = os.path.join(self.rig.keys, "r.json")
        with open(f, "w") as fh:
            json.dump(self.k.decision_file(h), fh)
        tool("trigpoint-disc", "approve", f, "--key", self.rig.owner_key, "--out", f + ".out")
        with open(f + ".out") as fh:
            given = json.load(fh)
        k2 = K.Keeper(self.rig.place, self.rig.log_key)          # a restart
        d = dict(d, expires_at="2001-01-01T00:00:00.000Z")       # as if it had expired long ago
        h2 = k2.adopt_roles(d, [pk], [])
        self.assertLess(k2.open[h2]["expires"], time.time())

    # --------------------------------------------------------------- approvers
    def test_reader_l6_unpairing_a_pending_phone_withdraws_its_approver_change(self):
        pk = passkey(os.path.join(self.rig.dir, "p.json"), origin=self.D.phone_origin, rp=self.D.phone_rp_id)
        self.D.S["devices"].append({"id": "dev1", "name": "Test phone", "active": True, "credential_id":
                                    __import__("trigpoint_daemon.tpcrypto", fromlist=["b64u"]).b64u(pk.credential_id),
                                    "phone_x": "AA", "phone_mailbox": "x", "inbox_seed":
                                    __import__("base64").urlsafe_b64encode(os.urandom(32)).decode().rstrip("=")})
        out = self.D._pend("Test phone", "phone", pk, device="dev1")
        f = out["decision_file"]
        with open(f) as fh:
            dec = json.load(fh)
        self.D.unpair("dev1")
        self.assertFalse(os.path.exists(f))
        self.assertEqual(self.D.S["pending"], {})
        # the owner signs the copy they had anyway: refused, and the phone's passkey is not an approver
        g = os.path.join(self.rig.keys, "old.json")
        with open(g, "w") as fh:
            json.dump(dec, fh)
        rc, so, se = tool("trigpoint-disc", "approve", g, "--key", self.rig.owner_key, "--out", g + ".out")
        self.assertEqual(rc, 0, se)
        with open(g + ".out") as fh:
            with self.assertRaises(Refused) as e:
                self.D.record_owner_approval(json.load(fh))
        self.assertEqual(e.exception.why, "not-open")
        self.assertIsNone(self.k.approver_by_credential(pk.credential_id))

    # --------------------------------------------------------------- limits
    def test_reader_m2_a_job_with_some_run_limits_set_uses_them(self):
        self.set_caps(jobs={"trip": {"run_cents": 20}})
        lim, learning, _ = self.g.job_caps("trip")
        self.assertFalse(learning)
        self.assertEqual(lim, dict(L.LEARNING, run_cents=20))

    def test_reader_m3_putting_in_one_jobs_limits_never_undoes_anothers(self):
        a, b = self.learn("alpha"), self.learn("beta")
        vb = self.accept(b)
        self.k.record(vb["carry_out"]["decision_hash"], self.approve(vb["carry_out"]["decision_hash"]), "local page")
        beta = dict(self.caps()["jobs"]["beta"])
        va = self.accept(a)
        self.assertEqual([c["what"] for c in va["changes"]],
                         ["jobs.alpha.run_calls", "jobs.alpha.run_cents", "jobs.alpha.run_s"])
        self.k.record(va["carry_out"]["decision_hash"], self.approve(va["carry_out"]["decision_hash"]), "local page")
        self.assertEqual(self.caps()["jobs"]["beta"], beta)
        self.assertFalse(self.g.job_caps("alpha")[1])
        self.assertFalse(self.g.job_caps("beta")[1])

    def test_rt_m5_an_agents_limits_proposal_shows_every_change_even_undoing_ones(self):
        mine = dict(self.caps(), day_cents=700)
        self.rig.propose("caps1", jcs.dumps(mine), target="caps")
        self.set_caps(day_calls=50)                              # the owner changes something after
        v = self.accept("caps1")
        self.assertNotIn("stale", v)
        whats = {c["what"]: (c["now"], c["after"]) for c in v["changes"]}
        self.assertEqual(whats, {"day_cents": (500, 700), "day_calls": (50, 1000)})

    def test_st_m5_an_accepted_paper_proposal_can_be_carried_out(self):
        self.rig.propose("map2", b"Add: say when a page has no date.\n")
        v = self.accept("map2")
        self.assertNotIn("carry_out", v)                         # the proposal's text need not be the paper
        self.assertEqual(v["paper_now"], "# Map\n\nWhere the agent goes.\n")
        new = v["paper_now"] + "Say when a page has no date.\n"
        co = self.D.carry_paper("map2", new)
        self.assertEqual(co["changes"], [{"what": "paper MAP.md: replaced (3 lines now, 4 after)"}])
        self.assertEqual(co["content"], new)
        self.k.record(co["decision_hash"], self.approve(co["decision_hash"]), "local page")
        self.assertEqual(place.Place(self.rig.place).read("papers/MAP.md"), new.encode())
        self.assertNotIn("paper_now", self.D.proposal_view("map2"))
        self.assertEqual(tool("trigpoint-verify", "--quiet", self.rig.place)[0], 0)
        self.rig.propose("map3", b"x\n")
        with self.assertRaises(Refused):                         # waiting, not accepted: nothing to carry out
            self.D.carry_paper("map3", "y\n")

    def test_reader_m4_a_job_learning_again_gets_a_new_proposal(self):
        pid = self.learn("trip")
        v = self.accept(pid)
        self.k.record(v["carry_out"]["decision_hash"], self.approve(v["carry_out"]["decision_hash"]), "local page")
        jobs = dict(self.caps()["jobs"])
        jobs.pop("trip")
        self.set_caps(jobs=jobs)                                 # the owner takes its limits off again
        self.clock.t += 10
        self.assertTrue(self.g.job_caps("trip")[1])
        self.learn("trip")
        self.assertNotEqual(self.g.s["proposed"]["trip"], pid)

    def test_rt_m2_a_late_reply_adds_what_it_cost_past_its_hold(self):
        h = self.g.check("m", 1000)
        self.clock.t += L.HOLD_S + 1
        self.g.check("m", 1000)                                  # expires the first hold, counted at 5 cents
        self.assertAlmostEqual(self.g._spent(0)[0], 0.05 + 0.0)
        self.g.settle(h, 0.40)
        self.assertAlmostEqual(self.g._spent(0)[0], 0.40)
        self.assertEqual(self.g._spent(0)[1], 1)

    def test_rt_m3_an_error_reply_still_counts_as_a_call(self):
        self.g.settle(self.g.check("m", 1000), 0.0)
        self.assertEqual(self.g._spent(0)[1], 1)

    def test_reader_l5_lines_name_the_job_and_an_over_reply_while_paused_is_a_row(self):
        self.set_caps(runs_only=1)
        self.g.start_job_run("trip")
        self.g.end_job_run("trip")
        with self.assertRaises(L.Paused) as e:
            self.g.check("m", 1000)
        self.assertIn("default job", e.exception.line)
        self.assertIn("runs_only", e.exception.line)
        self.D.pause("the owner", "local page")
        # already paused; a reply over the limit still comes back and is recorded
        self.g.s["holds"]["h1"] = {"t": self.clock(), "usd": 0.05, "rid": None, "job": "default"}
        with self.assertRaises(L.Paused):
            self.g.settle("h1", 0.01, out_tokens=99999)
        over = [r for r in self.k.rows("daemon") if r["type"] == "over"]
        self.assertEqual(len(over), 1)
        self.assertIn("99999", over[0]["data"]["line"])

    def test_st_m4_defaults_are_marked_unsigned(self):
        self.assertEqual(self.g.unsigned(), [])                  # the rig's disc names every one
        caps = self.caps()
        caps.pop("day_calls")
        self.set_caps_exact(caps)
        self.assertEqual(self.g.unsigned(), ["day_calls"])

    def set_caps_exact(self, caps):
        d, h, _ = self.k.propose("caps", {"caps": caps})
        self.k.record(h, self.approve(h), "local page")

    # --------------------------------------------------------------- the daemon
    def test_rt_m6_saves_from_many_threads_never_clash(self):
        errs = []

        def go():
            try:
                for _ in range(30):
                    self.D.save()
            except Exception as e:
                errs.append(e)
        ts = [threading.Thread(target=go) for _ in range(6)]
        [t.start() for t in ts]
        [t.join() for t in ts]
        self.assertEqual(errs, [])
        with open(os.path.join(self.D.state_dir, "state.json")) as f:
            json.load(f)
        self.assertEqual([x for x in os.listdir(self.D.state_dir) if x.endswith(".tmp")], [])

    def test_reader_m7_a_hung_relay_never_holds_up_a_pause_line(self):
        class Hung:
            def drop(self, *a):
                time.sleep(5)
                return 200, {}
        self.D.relay = Hung()
        self.D.S["devices"].append({"id": "d", "name": "p", "active": True, "phone_x": "A" * 43,
                                    "phone_mailbox": "x", "inbox_seed": "A" * 43, "credential_id": ""})
        t = time.time()
        self.D.pause("the owner", "local page")
        self.D.broadcast_state(only_if_paused_moved=True)
        self.assertLess(time.time() - t, 1.0)


class Port(unittest.TestCase):
    def test_st_m3_a_new_port_with_local_passkeys_is_refused_with_the_old_one_named(self):
        rig = Rig()
        self.addCleanup(shutil.rmtree, rig.dir, True)
        st = os.path.join(rig.dir, "state")
        from trigpoint_daemon.server import App
        # the rig's approver passkey was made on http://localhost:port(7799): the daemon's first port
        a = App(rig.place, rig.log_key, st, port(7799))
        a.daemon._stop = True
        with open(os.path.join(st, "port")) as f:
            self.assertEqual(f.read(), str(port(7799)))
        with open(os.path.join(st, "cli.token")) as f:
            token = f.read()
        with self.assertRaises(K.Refused) as e:                  # round 3 stranger M1: refused, and nothing touched
            App(rig.place, rig.log_key, st, port(7790))
        self.assertIn("--port %d" % port(7799), e.exception.msg)
        with open(os.path.join(st, "cli.token")) as f:
            self.assertEqual(f.read(), token)
        a = App(rig.place, rig.log_key, st, port(7799))                 # the right port still starts
        a.daemon._stop = True


class Changes(unittest.TestCase):
    def test_caps_changes_lists_nested_numbers(self):
        self.assertEqual(caps_changes({"a": 1, "jobs": {"t": {"x": 1}}}, {"a": 2, "jobs": {"t": {"x": 1, "y": 2}}}),
                         [{"what": "a", "now": 1, "after": 2}, {"what": "jobs.t.y", "now": None, "after": 2}])


if __name__ == "__main__":
    unittest.main()
