# SPDX-License-Identifier: Apache-2.0
"""Round 3 findings, each with the test that shows it fixed."""
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest

import kit  # noqa: E402
from kit import port, ROOT, Rig, tool

from trigpoint_daemon import keeper as K
from trigpoint_daemon import limits as L
from trigpoint_daemon.core import Daemon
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

    def set_caps(self, **kw):
        caps = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")), **kw)
        d, h, _ = self.k.propose("caps", {"caps": caps})
        self.k.record(h, self.approve(h), "local page")



class Fix3(Base):
    # --------------------------------------------------------------- keys (pass line 14)
    def test_h1_run_token_refuses_a_key_file_and_sends_nothing(self):
        got = []
        srv = socket.socket()
        srv.bind(("127.0.0.1", kit.free_port()))          # one of the tests' own ports, not one the system picks
        srv.listen(1)
        srv.settimeout(3)
        port = srv.getsockname()[1]

        def listen():
            try:
                c, _ = srv.accept()
                got.append(c.recv(65536))
                c.close()
            except OSError:
                pass
        t = threading.Thread(target=listen)
        t.start()
        rc, so, se = cli("run", "start", "trip", "--token", self.rig.owner_key, "--port", port)
        t.join()
        srv.close()
        self.assertEqual(rc, 2)
        self.assertIn("key file", se)
        self.assertEqual(got, [])

    def test_l1_a_key_file_with_leading_blank_lines_is_still_a_key_file(self):
        kf = os.path.join(self.rig.dir, "blank.key")
        with open(self.rig.owner_key, "rb") as f, open(kf, "wb") as g:
            g.write(b"\n\n  " + f.read())
        self.assertTrue(K.is_key_file(kf))
        rc, so, se = cli("owner-approval", kf, "--state", self.D.state_dir)
        self.assertEqual(rc, 2)
        self.assertIn("key file", se)
        rc, so, se = cli("check-lifts", kf)
        self.assertEqual(rc, 2)
        self.assertNotIn("Traceback", se)
        rc, so, se = cli("check-lifts", os.path.join(self.rig.dir, "nowhere"))
        self.assertEqual(rc, 2)
        self.assertNotIn("Traceback", se)

    # --------------------------------------------------------------- the relay
    def test_m1_one_big_drop_never_wedges_a_mailbox(self):
        r = Relay()
        env = lambda n: json.dumps({"v": 1, "epk": "A", "n": "B", "ct": "x" * n}).encode()
        for _ in range(6):
            self.assertEqual(r.drop("m", env(60000))[0], 200)
        r._auth = lambda *a: True
        code, out = r.collect("m", 0, {})
        self.assertEqual(code, 200)
        self.assertTrue(1 <= len(out["items"]) <= 4)              # 256 KB an answer
        seen = len(out["items"])
        while seen < 6:
            code, out = r.collect("m", out["items"][-1]["seq"], {})
            self.assertTrue(out["items"])
            seen += len(out["items"])

    # --------------------------------------------------------------- limits
    def test_m2_the_hold_grows_to_what_the_jobs_calls_cost(self):
        for _ in range(5):                                        # the rig's day limit is US$5.00
            self.g.settle(self.g.check("m", 1000), 0.50)
        self.assertEqual(self.g.hold_for("default"), 0.5)
        self.g.s["usage"].append({"t": self.clock(), "usd": 1.5, "calls": 0, "job": "default"})   # US$4.00 spent
        passed = 0
        for _ in range(20):                                       # sent together, none settled
            try:
                self.g.check("m", 1000)
                passed += 1
            except L.Paused:
                break
        self.assertEqual(passed, 2)                               # 4.00 + 0.50 + 0.50 reaches 5.00, never past it
        self.assertLessEqual(round(self.g._spent(0)[0] + self.g._held()[0], 6), 5.0)

    def test_m3_runs_only_holds_whatever_the_hold(self):
        self.set_caps(runs_only=1, call_hold_cents=0)
        with self.assertRaises(L.Paused) as e:
            self.g.check("m", 1000)
        self.assertIn("runs_only", e.exception.line)
        self.set_caps(runs_only=0, call_hold_cents=0, day_calls=2)
        self.g.check("m", 1000)
        self.g.check("m", 1000)
        with self.assertRaises(L.Paused):                         # calls in flight count, at no hold
            self.g.check("m", 1000)

    def test_l13_an_expired_hold_counts_when_its_call_went_out(self):
        h = self.g.check("m", 1000)
        t0 = self.clock.t
        self.clock.t += L.HOLD_S + 86400
        self.g.expire()
        self.assertEqual(self.g.s["usage"][-1]["t"], t0)
        self.g.settle(h, 0.30)
        self.assertAlmostEqual(sum(u["usd"] for u in self.g.s["usage"]), 0.30)

    # --------------------------------------------------------------- pauses and lifts
    def test_l4_l11_l14_a_hand_pause_is_one_line_both_ways_and_never_fails(self):
        self.D.pause("the owner", "local page", "lunch")
        st = self.k.latch()
        self.assertEqual(st["reason"], "paused by hand: lunch")
        with self.assertRaises(L.Paused) as e:
            self.g.check("m", 1000)
        self.assertEqual(e.exception.line, "paused by hand: lunch")            # one line, both ways
        self.lift()
        self.D.pause("the owner", "cli", "PRIVATE+KEY+x and \ud800")
        self.assertTrue(self.k.latch()["paused"])
        self.lift()
        self.D.pause("the owner", "cli", "paused for lunch")
        self.assertEqual(self.k.latch()["reason"], "paused by hand: paused for lunch")

    def lift(self):
        d, h = self.k.lift_object()
        self.k.lift(h, self.approve(h), "local page")

    def test_l6_the_lift_view_carries_the_pause_row_it_names(self):
        self.set_caps(day_calls=1)
        self.g.settle(self.g.check("m", 1000), 0.0)
        with self.assertRaises(L.Paused):
            self.g.check("m", 1000)
        v = self.D.lift_view()
        self.assertEqual(fmt.digest(v["pause_line"].encode()), v["decision"]["pause_row"])
        row = json.loads(v["pause_line"])
        self.assertEqual(row["data"]["reason"], v["reason"])
        self.assertEqual(row["data"]["limit"], "day_calls")

    def test_l8_the_phone_is_told_which_limits_are_unsigned(self):
        self.assertIn("unsigned", self.D.status_line())

    # --------------------------------------------------------------- the command line approves (pass line 10)
    def test_l5_an_approver_key_elsewhere_approves_through_the_command_line(self):
        from trigpoint_daemon.server import App, make_handler
        from http.server import ThreadingHTTPServer
        self.rig.propose("p1", b"Add: one.\n")
        out = os.path.join(self.rig.keys, "appr")
        rc, so, se = tool("trigpoint-disc", "keygen", "--out", out, "--role", "approver", "--disc", "test-agent",
                          "--custody", "self_held")
        self.assertEqual(rc, 0, se)
        with open(out + ".entry.json") as f:
            key = R.parse_key(json.load(f))
        d, h, _ = self.k.roles_change(add=[key])
        f = os.path.join(self.rig.keys, "r.json")
        with open(f, "w") as fh:
            json.dump(self.k.decision_file(h), fh)
        tool("trigpoint-disc", "approve", f, "--key", self.rig.owner_key, "--out", f + ".out")
        with open(f + ".out") as fh:
            self.k.record(h, json.load(fh)["approval"], "cli")
        self.D._stop = True
        st = os.path.join(self.rig.dir, "st2")
        dport = port(7792)
        app = App(self.rig.place, self.rig.log_key, st, dport)
        app.dev = False
        srv = ThreadingHTTPServer(("127.0.0.1", dport), make_handler(app))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        self.addCleanup(setattr, app.daemon, "_stop", True)
        app.daemon.relay.down = True                              # the relay is down: the command line still works
        rc, so, se = cli("decision", "accept", "p1", "--state", st)
        self.assertEqual(rc, 0, se)
        self.assertIn("Add: one.", so)
        df = os.path.join(st, "approver-decisions", "p1-accept.decision.json")
        self.assertEqual(os.stat(df).st_mode & 0o777, 0o600)
        rc, so, se = tool("trigpoint-disc", "approve", df, "--key", out + ".key", "--out", df + ".out")
        self.assertEqual(rc, 0, se)
        rc, so, se = cli("approval", df + ".out", "--state", st)
        self.assertEqual(rc, 0, se)
        self.assertIn("recorded: growth row", so)
        self.assertEqual([p["status"] for p in app.daemon.proposals() if p["id"] == "p1"], ["accepted"])


class RedTeam3(Base):
    def test_m1_a_sync_fits_the_relay_once_sealed(self):
        from trigpoint_daemon import core as CORE
        for i in range(5):
            self.rig.propose("q%d" % i, ('"' * 5800 + "\n").encode(), target="paper:MAP.md")
        d = {"id": "d", "name": "p", "active": True, "phone_x": C_b64(os.urandom(32)), "phone_mailbox": "x",
             "inbox_seed": C_b64(os.urandom(32)), "credential_id": ""}
        sent = []
        self.D.relay = type("R", (), {"drop": lambda _s, m, b: (sent.append(len(b)), (200, {}))[1]})()
        self.D.sync_device(d)
        self.assertLessEqual(sent[0], 64 * 1024)
        self.assertGreater(sent[0], 20000)                        # some proposals went, not none

    def test_m3_a_changed_paper_text_is_a_new_decision(self):
        self.rig.propose("map2", b"Add: x.\n")
        v = self.D.proposal_view("map2")
        self.k.record(v["decision_hash"], self.approve(v["decision_hash"]), "local page")
        a = self.D.carry_paper("map2", "# Map\n\nOne.\n")
        b = self.D.carry_paper("map2", "# Map\n\nTwo.\n")
        self.assertNotEqual(a["decision_hash"], b["decision_hash"])
        self.assertEqual(b["decision"]["after_sha256"], fmt.digest(b"# Map\n\nTwo.\n"))

    def test_m4_a_row_left_unsigned_is_signed_at_start(self):
        from trigpoint_disc import check as checker
        P = place.Place(self.rig.place)
        marker = os.path.join(self.D.state_dir, "writing")
        open(marker, "w").close()                                 # the daemon was writing when it stopped
        P.append("daemon", "note", {"x": 1}, fmt.now())         # as if the daemon stopped before signing
        disc, rep = checker.read_place(self.rig.place)
        self.assertTrue(checker.check(disc, rep).failures)
        K.Keeper(self.rig.place, self.rig.log_key, marker=marker)
        self.assertFalse(os.path.exists(marker))
        disc, rep = checker.read_place(self.rig.place)
        self.assertEqual(checker.check(disc, rep).failures, [])
        self.assertEqual(self.D.check_record()["failures"], [])

    def test_l3_a_push_service_redirect_is_not_followed(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from trigpoint_daemon import webpush
        seen = []

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:%d/next" % srv.server_port)
                self.end_headers()

            def do_GET(self):
                seen.append(self.headers.get("Authorization"))
                self.send_response(200)
                self.end_headers()
        srv = HTTPServer(("127.0.0.1", kit.free_port()), H)
        threading.Thread(target=srv.handle_request, daemon=True).start()
        import urllib.request
        req = urllib.request.Request("http://127.0.0.1:%d/push" % srv.server_port, data=b"x", method="POST",
                                     headers={"Authorization": "vapid t=secret"})
        try:
            with webpush._NO_REDIRECT.open(req, timeout=5) as r:
                code = r.status
        except urllib.error.HTTPError as e:
            code = e.code
        srv.server_close()
        self.assertEqual(code, 302)
        self.assertEqual(seen, [])

    def test_l5_wait_that_isnt_a_number_never_waits_forever(self):
        r = Relay()
        r._auth = lambda *a: True
        t = time.time()
        self.assertEqual(r.collect("m", 0, {}, float("nan"))[0], 200)
        self.assertLess(time.time() - t, 1)

    def test_l7_a_second_event_inside_the_minute_is_pushed_after_it(self):
        from trigpoint_daemon import core as CORE
        from trigpoint_daemon import webpush
        sent = []
        real_send, real_gap = webpush.send, CORE.PUSH_GAP_S
        webpush.send = lambda *a, **k: sent.append(time.time()) or 201
        CORE.PUSH_GAP_S = 1
        try:
            self.D.S["devices"].append({"id": "d", "active": True, "push": {"endpoint": "x"}})
            self.D.push_all()
            time.sleep(0.2)
            self.D.push_all()                                     # inside the gap: deferred, not dropped
            time.sleep(2)
        finally:
            webpush.send, CORE.PUSH_GAP_S = real_send, real_gap
        self.assertEqual(len(sent), 2)

    def test_l8_push_endpoints_are_read_one_way(self):
        good = {"endpoint": "https://web.push.apple.com/QWx", "keys": {"p256dh": "", "auth": ""}}
        from trigpoint_daemon import webpush
        sk, pk = webpush.p256_keypair()
        keys = {"p256dh": C_b64(pk), "auth": C_b64(os.urandom(16))}
        self.assertTrue(Daemon.push_ok({"endpoint": "https://web.push.apple.com/QWx", "keys": keys}))
        self.assertTrue(Daemon.push_ok({"endpoint": "https://fcm.googleapis.com/fcm/send/x", "keys": keys}))
        for bad in ("https://evil.example\\.push.apple.com/x", "https://evil.example%2f.push.apple.com/x",
                    "https://xfcm.googleapis.com/x", "https://u@web.push.apple.com/x", "https://web.push.apple.com:8443/x",
                    "http://web.push.apple.com/x", "https://push.apple.com/x"):
            self.assertFalse(Daemon.push_ok({"endpoint": bad, "keys": keys}), bad)

    def test_l9_a_lift_approved_elsewhere_is_recorded_from_the_command_line_route(self):
        self.D.pause("the owner", "cli")
        d, h = self.k.lift_object()
        out = self.D.record_owner_approval({"decision": d, "approval": self.approve(h)})
        self.assertEqual(out["op"], "lift")
        self.assertFalse(self.k.latch()["paused"])

    def test_l10_l11_l12_limits_edges(self):
        self.assertFalse(L._over(0.10, 0.05, 15))
        r = self.g.start_job_run("trip")
        h = self.g.check("m", 1000)
        self.g.end_job_run("trip")
        row = [x for x in self.k.rows("daemon") if x["type"] == "run"][-1]["data"]
        self.assertEqual(row["in_flight"], 1)
        self.g.settle(h, 0.01)
        self.g.s["usage"].insert(0, {"t": self.clock() - 200 * 86400, "usd": 1.0, "calls": 1, "job": "x"})
        self.g.settle(self.g.check("m", 1000), 0.01)
        self.assertGreater(min(u["t"] for u in self.g.s["usage"]), self.clock() - 100 * 86400)

    def test_l13_caps_in_a_form_the_daemon_wont_misread_are_refused(self):
        from trigpoint_daemon.core import Refused as Ref
        base = jcs.loads(place.Place(self.rig.place).read("lock/caps.json"))
        for bad in ({"jobs": {"trip": {"models": "haiku"}}}, {"call_hold_cents": -1}, {"day_cents": 1.5},
                    {"jobs": {"trip": {"run_s": 0}}}, {"runs_only": 5}):
            with self.assertRaises(Ref):
                self.D.caps_view(dict(base, **bad))
        self.assertEqual(L.caps_problem(dict(base, jobs={"trip": {"models": ["haiku"]}})), None)

    def test_l14_check_lifts_on_a_disc_file_leaves_nothing_behind(self):
        import glob
        import tempfile
        before = set(glob.glob(os.path.join(tempfile.gettempdir(), "tpd-check-*")))
        exp = os.path.join(self.rig.dir, "x.disc")
        self.D.export_disc(self.rig.dir)
        exp = [os.path.join(self.rig.dir, f) for f in os.listdir(self.rig.dir) if f.endswith(".disc")][0]
        K.check_lifts(exp)
        self.assertEqual(set(glob.glob(os.path.join(tempfile.gettempdir(), "tpd-check-*"))), before)


class Stranger3(Base):
    def test_m2_a_second_serve_changes_nothing(self):
        st = os.path.join(self.rig.dir, "st9")
        env = dict(os.environ, PYTHONPATH=ROOT + os.pathsep + os.environ["TRIGPOINT_DISC"])
        p = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "serve", "--place",
                              self.rig.place, "--log-key", self.rig.log_key, "--state", st, "--port", str(port(7793))],
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.addCleanup(p.wait)
        self.addCleanup(p.kill)
        for _ in range(100):
            if os.path.exists(os.path.join(st, "OPEN_LINK.txt")):
                break
            time.sleep(0.1)
        time.sleep(0.3)
        with open(os.path.join(st, "cli.token")) as f:
            token = f.read()
        with open(os.path.join(st, "OPEN_LINK.txt")) as f:
            link = f.read()
        rc, so, se = cli("serve", "--place", self.rig.place, "--log-key", self.rig.log_key, "--state", st, "--port",
                         str(port(7794)))
        self.assertEqual(rc, 2)
        self.assertIn("already running", se)
        with open(os.path.join(st, "cli.token")) as f:
            self.assertEqual(f.read(), token)
        with open(os.path.join(st, "OPEN_LINK.txt")) as f:
            self.assertEqual(f.read(), link)
        rc, so, se = cli("pause", "--state", st)
        self.assertEqual(rc, 0, se)

    def test_m3_an_accepted_proposal_still_to_put_in_needs_the_owner(self):
        self.rig.propose("p1", b"Add: x.\n")
        v = self.D.proposal_view("p1")
        self.k.record(v["decision_hash"], self.approve(v["decision_hash"]), "phone")
        self.assertEqual(self.D.today()["to_put_in"], ["p1"])
        self.assertFalse([p for p in self.D.proposals() if p["id"] == "p1"][0]["put_in"])
        co = self.D.carry_paper("p1", "# Map\n\nWhere the agent goes.\nx\n")
        self.k.record(co["decision_hash"], self.approve(co["decision_hash"]), "local page")
        self.assertEqual(self.D.today()["to_put_in"], [])

    def test_l1_an_export_is_the_owners_alone(self):
        out = self.D.export_disc(os.path.join(self.D.state_dir, "exports"))
        self.assertEqual(os.stat(out["path"]).st_mode & 0o777, 0o600)

    def test_l4_a_second_approver_change_in_one_trip_is_made_again(self):
        from kit import passkey
        n0 = len(self.k.approvers())
        a = self.D._pend("one", "local page", passkey(os.path.join(self.rig.dir, "a.json")))
        b = self.D._pend("two", "local page", passkey(os.path.join(self.rig.dir, "b.json")))

        def owner_signs(path):
            out = path + ".out"
            rc, so, se = tool("trigpoint-disc", "approve", path, "--key", self.rig.owner_key, "--out", out)
            self.assertEqual(rc, 0, se)
            with open(out) as f:
                return self.D.record_owner_approval(json.load(f))
        owner_signs(a["decision_file"])
        self.assertTrue(os.path.exists(b["decision_file"]))      # rewritten, for the roles now in force
        owner_signs(b["decision_file"])
        self.assertEqual(self.D.S["pending"], {})
        self.assertEqual(len(self.k.approvers()), n0 + 2)

    def test_l7_l8_record_labels(self):
        r = self.g.start_job_run("trip")
        self.g.end_job_run("trip")
        self.D.pause("the owner", "local page", "lunch")
        labels = [x["detail"] for x in self.D.record()]
        self.assertIn("paused by hand: lunch", labels)
        self.assertTrue(any(l.startswith("Run of trip: US$0.00, 0 model calls, 0 tool calls") for l in labels))
        self.assertFalse(any("Paused: paused" in l for l in labels))

    def test_l8_runs_with_no_calls_dont_teach(self):
        for _ in range(6):
            r = self.g.run_start("trip")
            self.g.run_end(r)
        self.assertNotIn("trip", self.g.s["proposed"])

    def test_l9_today_says_a_lifted_limit_is_waived(self):
        caps = jcs.loads(place.Place(self.rig.place).read("lock/caps.json"))
        d, h, _ = self.k.propose("caps", {"caps": dict(caps, day_calls=1)})
        self.k.record(h, self.approve(h), "local page")
        self.g.settle(self.g.check("m", 1000), 0.0)
        with self.assertRaises(L.Paused):
            self.g.check("m", 1000)
        d, h = self.k.lift_object()
        self.k.lift(h, self.approve(h), "local page")
        self.assertEqual([w.split(":")[0] for w in self.D.today()["waived"]], ["day_calls"])


def C_b64(b):
    import base64
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


if __name__ == "__main__":
    unittest.main()
