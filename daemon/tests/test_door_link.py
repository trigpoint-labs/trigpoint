# SPDX-License-Identifier: Apache-2.0
"""The door and the daemon together (pass lines 16, 17, 19, 20 through the door): the door asks the daemon before
every call and tells it the cost after; the owner's limits pause; the daemon down means no call goes out.
Needs the door's source: TPD_DOOR_SRC (or TRIGPOINT_DOOR; default a trigpoint-door checkout beside this one)."""
import base64
import hashlib
import http.client
import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
import unittest

from kit import DOOR_SRC as DOOR, ROOT, Rig  # noqa: F401

# appended, never first: a door test module never stands in for a daemon one of the same name
for _p in (DOOR, os.path.join(DOOR, "tests")):
    if _p not in sys.path:
        sys.path.append(_p)
try:
    import scripted_upstream  # noqa: E402
    from trigpoint_door import server as dserver  # noqa: E402
except ImportError:                              # the door's source isn't here: these tests say so and skip (ST-L5)
    dserver = None

from trigpoint_daemon import keeper as K  # noqa: E402
from trigpoint_disc import approval as A, jcs, place  # noqa: E402

PASS = "pass-" + "y" * 24


def free_port():
    from kit import free_port as kit_free_port
    return kit_free_port()


class DoorLink(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if dserver is None:
            raise unittest.SkipTest("the door's source isn't at %s (set TPD_DOOR_SRC)" % DOOR)
        cls.rig = Rig()
        # the owner's limits, signed: the trip job may use scripted-1 only
        k = K.Keeper(cls.rig.place, cls.rig.log_key)
        caps = dict(jcs.loads(place.Place(cls.rig.place).read("lock/caps.json")), day_cents=3, call_hold_cents=1,
                    reply_tokens=2000,
                    jobs={"trip": {"models": ["scripted-1"], "run_cents": 100, "run_calls": 50, "run_s": 3600}})
        d, h, _ = k.propose("caps", {"caps": caps})
        k.record(h, K.webauthn_approval(cls.rig.mac_key, cls.rig.assert_on(h)), "local page")
        cls.state = os.path.join(cls.rig.dir, "state")
        cls.dport = free_port()
        # rows the daemon writes in batches (a call tried while paused, the door's refusals) signed at once, so this
        # test's own writes to the place (a lift, new limits) find it whole
        env = dict(os.environ, PYTHONPATH=ROOT, TRIGPOINT_FLUSH_S="0")
        cls.daemon = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "serve",
                                       "--place", cls.rig.place, "--log-key", cls.rig.log_key, "--state", cls.state,
                                       "--port", str(cls.dport)], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                      env=env)
        for _ in range(100):
            if os.path.exists(os.path.join(cls.state, "door.token")):
                break
            time.sleep(0.1)
        time.sleep(0.3)
        up = free_port()
        scripted_upstream.start(up)
        dd = os.path.join(cls.rig.dir, "door")
        os.makedirs(dd)
        kf = os.path.join(dd, "upstream.key")
        with open(kf, "w") as f:
            f.write("made-up-upstream-key-0000")
        os.chmod(kf, 0o600)
        cls.cfg = {"dir": dd, "port": free_port(), "mode": "pause",
                   "upstream": {"base": "http://127.0.0.1:%d/v1" % up, "key_file": kf},
                   "agents": {"twin": {"pass_sha256": hashlib.sha256(PASS.encode()).hexdigest(),
                                       "models": ["scripted-1", "scripted-2"]}},
                   "alert_sink": os.path.join(dd, "alerts.jsonl"), "alert_tick_s": 3600,
                   "daemon": {"url": "http://127.0.0.1:%d" % cls.dport,
                              "token_file": os.path.join(cls.state, "door.token")}}
        cls.door, cls.httpd, cls.admin, _ = dserver.build(cls.cfg)
        threading.Thread(target=cls.httpd.serve_forever, daemon=True).start()
        threading.Thread(target=cls.admin.serve_forever, daemon=True).start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.admin.shutdown()
        if cls.daemon.poll() is None:
            cls.daemon.kill()
        shutil.rmtree(cls.rig.dir, True)

    def cli(self, *a):
        return subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon")] + list(a) +
                              ["--state", self.state], capture_output=True, text=True,
                              env=dict(os.environ, PYTHONPATH=ROOT))

    def call(self, lane, model="scripted-1", cost=0.004, max_tokens=1000, out_tokens=5, status=200):
        spec = {"text": "ok", "status": status, "usage": {"prompt_tokens": 10, "completion_tokens": out_tokens,
                                                           "total_tokens": 10 + out_tokens, "cost": cost}}
        body = {"model": model, "messages": [{"role": "user", "content": "go"}]}
        if max_tokens is not None:
            body["max_tokens"] = max_tokens
        c = http.client.HTTPConnection("127.0.0.1", self.cfg["port"], timeout=20)
        c.request("POST", "/a/twin/%s/v1/chat/completions" % lane, body=json.dumps(body).encode(),
                  headers={"Content-Type": "application/json", "Authorization": "Bearer " + PASS,
                           "x-test-reply": base64.b64encode(json.dumps(spec).encode()).decode()})
        r = c.getresponse()
        data = r.read().decode("utf-8", "replace")
        c.close()
        # the door answers a refused call with a reply of its own, saying it did not send it
        return (r.status if "did not send this call" not in data else 409), data

    def latch(self):
        return K.Keeper(self.rig.place, self.rig.log_key).latch()

    def quiet(self):
        """A keeper of the place once the daemon's batched rows are signed (within a watch tick, FLUSH_S 0)."""
        for _ in range(150):
            k = K.Keeper(self.rig.place, self.rig.log_key)
            if not k.unsound:
                return k
            time.sleep(0.1)
        return k

    def lift(self):
        # the daemon records it: another writer of the place races the rows the daemon holds to sign (12 Dec)
        self.lift_through_the_daemon()

    def settled(self, wait=15):
        """The gate's state once every hold has settled (the door tells the daemon after its reply): polled, never a
        fixed sleep, which a slow machine outruns."""
        end = time.time() + wait
        while True:
            g = self.gate_state()
            if not g.get("holds") or time.time() > end:
                return g
            time.sleep(0.1)

    def gate_state(self):
        with open(os.path.join(self.state, "limits.json")) as f:
            return json.load(f)

    def test_a_calls_count_to_the_open_run_whatever_the_lane(self):
        r = self.cli("run", "start", "trip")
        self.assertEqual(r.returncode, 0, r.stderr)
        for lane in ("cron_trip", "main", "cron_anything"):      # the agent's lane names no job (H2)
            st, body = self.call(lane)
            self.assertEqual(st, 200, body)
        g = self.settled()
        run = g["runs"][g["open"]["trip"]]
        self.assertEqual((run["calls"], round(run["usd"], 4)), (3, 0.012))
        self.assertEqual(g["holds"], {})                         # every hold settled
        r = self.cli("run", "start", "plan")                     # one run at a time
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("trip job's run is open", r.stderr)
        r = self.cli("run", "end", "trip")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("3 model calls", r.stdout)

    def test_b_a_model_the_job_does_not_name_pauses_on_any_lane(self):
        self.cli("run", "start", "trip")
        st, body = self.call("main", model="scripted-2")
        self.assertNotEqual(st, 200)
        line = "paused: the trip job asked for the model scripted-2, which its limits don't name (scripted-1)."
        self.assertIn(line, body)                                 # the agent gets the line
        self.assertEqual(self.latch()["reason"], line)            # and so does the owner
        st, body = self.call("cron_trip")                         # paused: everything after it is refused
        self.assertNotEqual(st, 200)
        self.assertIn(line, body)
        self.lift()
        st, body = self.call("cron_trip")
        self.assertEqual(st, 200, body)
        self.cli("run", "end", "trip")

    def test_b2_a_reply_over_the_reply_limit_pauses_when_the_call_named_none(self):
        spec_out = 2500
        st, body = self.call("main", max_tokens=None, out_tokens=spec_out)
        self.assertEqual(st, 200, body)
        self.settled()
        self.assertIn("got a reply of 2500 output tokens, over the 2000 reply limit", self.latch()["reason"])
        self.lift()

    def lift_through_the_daemon(self):
        """A lift the running daemon records itself, as the owner's approval made elsewhere: the daemon holds rows not
        yet signed (append_later), so another writer of the place would be refused."""
        out = os.path.join(self.rig.dir, "lift.decision.json")
        r = self.cli("lift", "show", "--out", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(out) as f:
            v = json.load(f)
        h = A.decision_hash(v["decision"]).hex()
        appr = os.path.join(self.rig.dir, "lift.approval.json")
        with open(appr, "w") as f:
            json.dump({"decision": v["decision"],
                       "approval": K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(h))}, f)
        r = self.cli("owner-approval", appr)
        self.assertEqual(r.returncode, 0, r.stderr)
        os.remove(out)
        os.remove(appr)

    def calls_rows(self):
        return [r["data"] for r in K.Keeper(self.rig.place, self.rig.log_key).rows("calls")]

    def test_b3_calls_tried_while_paused_and_the_doors_own_refusals_reach_the_record(self):
        # inside H1: a model call while paused is a row, its repeat counted onto the lift
        r = self.cli("pause", "--reason", "a test pause")
        self.assertEqual(r.returncode, 0, r.stderr)
        for _ in range(2):
            st, body = self.call("main", model="scripted-2")
            self.assertNotEqual(st, 200)
        self.lift_through_the_daemon()                  # the daemon records it, and the count of repeats with it
        rows = self.calls_rows()
        self.assertEqual([x["model"] for x in rows if x.get("why") == "paused" and "count" not in x], ["scripted-2"])
        self.assertEqual([x["count"] for x in rows if x.get("why") == "paused" and "count" in x], [1])
        # every model call the door made is a row too, with its cost (the earlier tests' calls)
        ran = [x for x in rows if x.get("verdict") == "ran" and x.get("model") == "scripted-1"]
        self.assertTrue(ran and all(isinstance(x["usd_micros"], int) for x in ran))
        # inside H2: the door's own refusals (a pass it doesn't know, another agent's path), told to the daemon
        for path, auth in (("/a/twin/main/v1/chat/completions", "Bearer not-the-pass"),
                           ("/a/someone-else/main/v1/chat/completions", "Bearer " + PASS),
                           ("/a/twin/main/v1/chat/completions", "Bearer not-the-pass")):
            c = http.client.HTTPConnection("127.0.0.1", self.cfg["port"], timeout=20)
            c.request("POST", path, body=b'{"model": "scripted-1", "messages": []}',
                      headers={"Content-Type": "application/json", "Authorization": auth})
            c.getresponse().read()
            c.close()
        for _ in range(50):
            door = [x for x in self.calls_rows() if x.get("door") == "auth_refused"]
            if len(door) >= 2:
                break
            time.sleep(0.2)
        self.assertEqual(len(door), 2)                  # the made-up pass twice: one row, the repeat counted
        self.assertEqual(sorted(x["agent"] for x in door), ["-", "twin"])
        self.assertTrue(all(x["verdict"] == "refused" and len(x["digest"]) == 32 for x in door))

    def test_c_the_day_limit_pauses_through_the_door(self):
        for _ in range(10):
            st, body = self.call("main", cost=0.01)
            if st != 200:
                break
        self.assertIn("day limit", body)
        self.assertIn("US$0.03 day limit", body)
        g = self.gate_state()
        spent = sum(u["usd"] for u in g["usage"]) + sum(h["usd"] for h in g["holds"].values())
        self.assertLessEqual(round(spent, 6), 0.03)                   # the holds stop it at the limit (H1)
        self.lift()
        caps = dict(jcs.loads(place.Place(self.rig.place).read("lock/caps.json")), day_cents=500)
        for i in range(50):                                      # a row of the daemon's may land meanwhile: again
            k = self.quiet()
            try:
                d, h, _ = k.propose("caps", {"caps": caps})
                k.record(h, K.webauthn_approval(self.rig.mac_key, self.rig.assert_on(h)), "local page")
                break
            except K.Refused:
                if i == 49:
                    raise
                time.sleep(0.2)
        st, body = self.call("main")
        self.assertEqual(st, 200, body)

    def test_c2_a_call_refused_after_the_check_holds_nothing_and_an_error_reply_is_a_call(self):
        g0 = self.gate_state()
        calls0 = sum(u["calls"] for u in g0["usage"])
        base = self.cfg["upstream"]["base"]
        self.door.cfg["upstream"]["base"] = "http://127.0.0.1:%d/v1" % free_port()     # nothing listens there
        try:
            for _ in range(3):
                st, body = self.call("main")
                self.assertEqual(st, 502, body)
        finally:
            self.door.cfg["upstream"]["base"] = base
        g = self.settled()
        self.assertEqual(g["holds"], {})                         # released: the calls never left (round 2 RT-M1)
        self.assertEqual(sum(u["calls"] for u in g["usage"]), calls0)
        st, body = self.call("main", status=500)                 # the upstream answers with an error
        g = self.settled()
        self.assertEqual(g["holds"], {})
        self.assertEqual(sum(u["calls"] for u in g["usage"]), calls0 + 1)     # a call, at no cost (RT-M3)
        self.assertEqual(g["usage"][-1]["usd"], 0.0)

    def test_cz_a_reply_the_door_cuts_is_told_to_the_daemon_and_pauses(self):
        g0 = self.gate_state()
        calls0 = sum(u["calls"] for u in g0["usage"])
        real, mode = dserver.REPLY_MAX, self.door.mode
        dserver.REPLY_MAX, self.door.mode = 4096, "watch"       # the door's own pause aside: the daemon's is tested
        try:
            spec_text = "x" * 20000
            body = {"model": "scripted-1", "messages": [{"role": "user", "content": "go"}]}
            spec = {"text": spec_text, "usage": {"prompt_tokens": 10, "completion_tokens": 5000, "total_tokens": 5010,
                                                 "cost": 30.0}}
            c = http.client.HTTPConnection("127.0.0.1", self.cfg["port"], timeout=20)
            c.request("POST", "/a/twin/main/v1/chat/completions", body=json.dumps(body).encode(),
                      headers={"Content-Type": "application/json", "Authorization": "Bearer " + PASS,
                               "x-test-reply": base64.b64encode(json.dumps(spec).encode()).decode()})
            try:
                c.getresponse().read()
            except Exception:
                pass
            c.close()
        finally:
            dserver.REPLY_MAX, self.door.mode = real, mode
        g = self.settled()
        self.assertEqual(g["holds"], {})                         # settled, not left to expire (round 3 H1)
        self.assertEqual(sum(u["calls"] for u in g["usage"]), calls0 + 1)
        self.assertGreaterEqual(g["usage"][-1]["usd"], 0.5)      # at least what the door charges a cut reply
        st = self.latch()
        self.assertTrue(st["paused"])
        self.assertIn("door cut", st["reason"])
        self.assertIn("reply limit; it counts as US$", st["reason"])     # names the limit (prereg amendment 4)
        self.assertEqual(self.door._daemon_holds, {})
        self.lift()

    def test_cz2_something_else_on_the_daemons_port_says_nothing_and_learns_nothing(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        from trigpoint_door.daemon_link import DaemonLink
        seen = []

        class Squat(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                seen.append(dict(self.headers))
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                body = b'{"ok": true, "hold": "x"}'
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        srv = HTTPServer(("127.0.0.1", free_port()), Squat)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        folder = os.path.join(self.rig.dir, "squat")
        os.makedirs(folder)
        link = DaemonLink({"url": "http://127.0.0.1:%d" % srv.server_port,
                           "token_file": os.path.join(self.state, "door.token")}, folder)
        hold, line = link.check("scripted-1", 100)
        self.assertIsNone(hold)
        self.assertIn("can't be reached", line)
        with open(os.path.join(self.state, "door.token")) as f:
            token = f.read().strip()
        self.assertTrue(seen)
        self.assertNotIn(token, json.dumps(seen))                 # the token never travels (round 4 M5)

    def count(self, model):
        c = http.client.HTTPConnection("127.0.0.1", self.cfg["port"], timeout=20)
        c.request("POST", "/a/twin/main/v1/messages/count_tokens",
                  body=json.dumps({"model": model, "messages": [{"role": "user", "content": "go"}]}).encode(),
                  headers={"Content-Type": "application/json", "x-api-key": PASS, "anthropic-version": "2023-06-01"})
        r = c.getresponse()
        data = r.read()
        c.close()
        return r.status, data

    def test_cy_counting_tokens_never_pauses_and_holds_nothing(self):
        self.cli("run", "start", "trip")
        try:
            st, _ = self.count("scripted-2")                     # a model the job doesn't name: only a count
            self.assertIn(st, (200, 502))                          # 502: this rig's door has no anthropic upstream
            self.assertFalse(self.latch()["paused"])               # round 6 L10: asking never pauses
            self.assertEqual(self.gate_state()["holds"], {})
            r = self.cli("pause", "--reason", "lunch")
            self.assertEqual(r.returncode, 0, r.stderr)
            st, _ = self.count("scripted-1")                     # paused: answered by the door, nothing goes out
            self.assertEqual(st, 200)
            self.assertTrue(self.latch()["paused"])
            self.lift()
        finally:
            self.cli("run", "end", "trip")

    def test_d_daemon_down_no_call_goes_out(self):
        type(self).daemon.kill()
        type(self).daemon.wait()
        st, body = self.call("main")
        self.assertNotEqual(st, 200)
        self.assertIn("can't be reached", body)


if __name__ == "__main__":
    unittest.main()
