# SPDX-License-Identifier: Apache-2.0
"""Pass lines 2 and 10 over HTTP, and the local page's approve route end to end."""
import http.client
import json
import os
import shutil
import subprocess
import sys
import time
import unittest

from kit import port, ROOT, Rig

PORT = port(7797)


class HTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rig = Rig()
        cls.rig.propose("p1", b"Add: watch the retirement pages weekly.\n")
        cls.rig.propose("p2", b"Add: never quote an undated page.\n")
        cls.state = os.path.join(cls.rig.dir, "state")
        env = dict(os.environ, PYTHONPATH=ROOT)
        cls.p = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "serve", "--place",
                                  cls.rig.place, "--log-key", cls.rig.log_key, "--state", cls.state, "--port",
                                  str(PORT), "--dev"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        for _ in range(100):
            if os.path.exists(os.path.join(cls.state, "OPEN_LINK.txt")):
                break
            time.sleep(0.1)
        time.sleep(0.3)
        with open(os.path.join(cls.state, "cli.token")) as f:
            cls.token = f.read()
        with open(os.path.join(cls.state, "OPEN_LINK.txt")) as f:
            cls.link = f.read().strip()

    @classmethod
    def tearDownClass(cls):
        cls.p.kill()
        cls.p.wait()
        shutil.rmtree(cls.rig.dir, True)

    def req(self, method, path, host="localhost:%d" % PORT, headers=None, body=None):
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        c.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                  headers=dict({"Host": host}, **(headers or {})))
        r = c.getresponse()
        data = r.read()
        return r.status, (json.loads(data) if data and r.getheader("Content-Type", "").startswith(
            "application/json") else data), r

    def session(self):
        st, _, r = self.req("GET", self.link.split(str(PORT))[1])
        self.assertEqual(st, 303)
        cookie = r.getheader("Set-Cookie").split(";")[0]
        # the second secret comes in the link's fragment, never from an API (round 22 M2)
        k = r.getheader("Location").split("#k=", 1)[1]
        st, s, _ = self.req("GET", "/api/session", headers={"Cookie": cookie, "X-CSRF": k})
        self.assertEqual(st, 200)
        self.assertNotIn("csrf", s)
        return cookie, k

    def test_2_host_token_and_csrf(self):
        self.assertEqual(self.req("GET", "/api/today", host="evil.example:%d" % PORT)[0], 421)
        self.assertEqual(self.req("GET", "/api/today")[0], 401)
        cookie, csrf = self.session()
        # the cookie alone (which goes to any localhost port) reads nothing (round 22 M2)
        self.assertEqual(self.req("GET", "/api/today", headers={"Cookie": cookie})[0], 403)
        self.assertEqual(self.req("GET", "/api/today", headers={"Cookie": cookie, "X-CSRF": csrf})[0], 200)
        self.assertEqual(self.req("POST", "/api/latch/pause", headers={"Cookie": cookie}, body={})[0], 403)
        self.assertEqual(self.req("GET", "/open?t=wrong")[0], 403)

    def test_10_relay_down_the_local_page_still_records(self):
        cli = {"X-TP-CLI": self.token}
        self.assertEqual(self.req("POST", "/api/dev/relay", headers=cli, body={"down": True})[0], 200)
        st, v, _ = self.req("GET", "/api/proposals/p1", headers=cli)
        self.assertEqual(st, 200, v)
        self.assertEqual(v["decision"]["item"], "proposal:p1")
        a = self.rig.assert_on(v["decision_hash"])
        st, out, _ = self.req("POST", "/api/approve", headers=cli, body={"hash": v["decision_hash"], "approval": a})
        self.assertEqual(st, 200, out)
        self.assertEqual(out["log"], "growth")
        st, rec, _ = self.req("GET", "/api/record?kind=accept", headers=cli)
        self.assertEqual([r["detail"] for r in rec], ["Accepted p1"])
        # a decline is approved too (pass line 11), over the same route
        st, dv, _ = self.req("POST", "/api/proposals/p2/decline", headers=cli,
                             body={"reason": "style", "line": "Say it plainly."})
        self.assertEqual(st, 200, dv)
        self.assertEqual(dv["decision"]["action"], "decline")
        st, out, _ = self.req("POST", "/api/approve", headers=cli,
                              body={"hash": dv["decision_hash"], "approval": self.rig.assert_on(dv["decision_hash"])})
        self.assertEqual(st, 200, out)
        st, chk, _ = self.req("POST", "/api/record/check", headers=cli, body={})
        self.assertEqual(chk["failures"], [])
        self.req("POST", "/api/dev/relay", headers=cli, body={"down": False})

    def test_h5_state_is_the_daemons_alone_and_the_link_opens_once(self):
        import stat
        self.assertEqual(stat.S_IMODE(os.stat(self.state).st_mode), 0o700)
        for name in ("OPEN_LINK.txt", "cli.token", "door.token", "runner.token"):
            self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self.state, name)).st_mode), 0o600, name)
        with open(os.path.join(self.state, "OPEN_LINK.txt")) as f:
            link = f.read().strip()
        path = link.split(str(PORT))[1]
        self.assertEqual(self.req("GET", path)[0], 303)
        self.assertEqual(self.req("GET", path)[0], 403)                  # used once
        with open(os.path.join(self.state, "OPEN_LINK.txt")) as f:
            self.assertNotEqual(f.read().strip(), link)                  # the next one is ready

    def proof(self, kind, path, body):
        import hashlib, hmac
        with open(os.path.join(self.state, "%s.token" % kind)) as f:
            token = f.read().strip()
        nonce = "%010d" % int(time.time()) + os.urandom(11).hex()
        mac = hmac.new(token.encode(), b"%s-ask\n%s\n%s\n" % (kind.encode(), nonce.encode(), path.encode()) +
                       json.dumps(body).encode(), hashlib.sha256).hexdigest()
        return {"X-TP-Kind": kind, "X-TP-Nonce": nonce, "X-TP-Mac": mac}

    def test_m5_the_runner_marks_runs_and_nothing_else(self):
        def run(what, job):
            b = {"job": job}
            return self.req("POST", "/api/runs/" + what, headers=self.proof("runner", "runs/" + what, b), body=b)
        st, out, _ = run("start", "trip")
        self.assertEqual(st, 200, out)
        st, out, _ = run("start", "plan")
        self.assertEqual(st, 400)                                         # one run at a time: a line, not a crash
        self.assertIn("trip job's run is open", out["error"])
        st, out, _ = run("end", "trip")
        self.assertEqual(st, 200, out)
        st, out, _ = run("end", "trip")
        self.assertEqual(st, 400)
        for path in ("/api/today", "/api/devices", "/api/pair/start", "/api/disc/export"):
            self.assertEqual(self.req("POST" if "start" in path or "export" in path else "GET", path,
                                      headers=self.proof("runner", path[5:], {}), body={})[0], 401, path)

    def door_headers(self, path, body, token=None):
        import hashlib, hmac
        if token is None:
            with open(os.path.join(self.state, "door.token")) as f:
                token = f.read().strip()
        nonce = "%010d" % int(time.time()) + os.urandom(11).hex()
        mac = hmac.new(token.encode(), b"door-ask\n%s\n%s\n" % (nonce.encode(), path.encode()) +
                       json.dumps(body).encode(), hashlib.sha256).hexdigest()
        return {"X-TP-Door-Nonce": nonce, "X-TP-Door-Mac": mac}, nonce, token

    def test_l2_the_doors_numbers_are_checked(self):
        for bad in ({"hold": "x", "usd": -1}, {"hold": "x", "usd": "1"}, {"hold": "x", "usd": True}):
            h, _, _ = self.door_headers("settle", bad)
            self.assertEqual(self.req("POST", "/api/door/settle", headers=h, body=bad)[0], 400)
        h, _, _ = self.door_headers("check", {}, token="wrong")
        self.assertEqual(self.req("POST", "/api/door/check", headers=h, body={})[0], 401)

    def test_m5_the_door_and_the_daemon_prove_themselves_and_the_token_never_travels(self):
        import hashlib, hmac
        body = {"model": "m", "max_tokens": 10}
        h, nonce, token = self.door_headers("check", body)
        st, out, r = self.req("POST", "/api/door/check", headers=h, body=body)
        self.assertEqual(st, 200)
        raw = json.dumps(out).encode()
        want = hmac.new(token.encode(), b"daemon-answer\n%s\n" % nonce.encode() + raw, hashlib.sha256).hexdigest()
        self.assertEqual(r.getheader("X-TP-Daemon-Mac"), want)
        self.assertNotIn(token, json.dumps(h))
        self.assertEqual(self.req("POST", "/api/door/check", headers=h, body=body)[0], 401)   # a nonce once
        if out.get("hold"):
            b2 = {"hold": out["hold"]}
            h2, _, _ = self.door_headers("release", b2)
            self.req("POST", "/api/door/release", headers=h2, body=b2)

    def test_r6_l3_a_nonce_from_before_the_start_or_too_old_is_refused(self):
        import hashlib, hmac
        with open(os.path.join(self.state, "door.token")) as f:
            token = f.read().strip()
        body = {"model": "m", "max_tokens": 10}
        for t in (int(time.time()) - 3600, int(time.time()) + 3600):
            nonce = "%010d" % t + os.urandom(11).hex()
            mac = hmac.new(token.encode(), b"door-ask\n%s\ncheck\n" % nonce.encode() + json.dumps(body).encode(),
                           hashlib.sha256).hexdigest()
            self.assertEqual(self.req("POST", "/api/door/check", headers={"X-TP-Door-Nonce": nonce, "X-TP-Door-Mac": mac},
                                      body=body)[0], 401)
        b = {"job": "x"}
        h = self.proof("runner", "runs/start", b)
        h["X-TP-Nonce"] = "%010d" % (int(time.time()) - 3600) + h["X-TP-Nonce"][10:]
        self.assertEqual(self.req("POST", "/api/runs/start", headers=h, body=b)[0], 401)

    def test_r6_l10_a_peek_holds_and_counts_nothing(self):
        before = self.req("GET", "/api/today", headers={"X-TP-CLI": self.token})[1]
        for _ in range(3):
            h, _, _ = self.door_headers("peek", {})
            st, out, _ = self.req("POST", "/api/door/peek", headers=h, body={})
            self.assertEqual(st, 200)
            self.assertEqual(out, {"ok": True})
        after = self.req("GET", "/api/today", headers={"X-TP-CLI": self.token})[1]
        self.assertEqual((before["calls"], before["spend"]), (after["calls"], after["spend"]))

    def test_r6_l1_the_agents_port_serves_its_routes_and_nothing_else(self):
        ap = PORT + 1
        with open(os.path.join(self.state, "agent_port")) as f:
            self.assertEqual(int(f.read()), ap)

        def areq(method, path, headers=None, body=None):
            c = http.client.HTTPConnection("127.0.0.1", ap, timeout=20)
            c.request(method, path, body=json.dumps(body).encode() if body is not None else None,
                      headers=dict({"Host": "localhost:%d" % ap}, **(headers or {})))
            r = c.getresponse()
            return r.status, r.read()
        for path in ("/api/today", "/", "/open?t=x", "/relay/m/x", "/api/latch/pause", "/phone/"):
            self.assertEqual(areq("GET", path, headers={"X-TP-CLI": self.token})[0], 404, path)
        b = {"id": "pa", "target": "paper:MAP.md", "text": "Add: a line.\n"}
        h = self.proof("agent", "propose", b)
        st, out = areq("POST", "/api/propose", headers=h, body=b)
        self.assertEqual(st, 200, out)
        b = {"server": "github", "tool": "get_issue"}
        h = self.proof("tools", "tools/check", b)
        st, out = areq("POST", "/api/tools/check", headers=h, body=b)
        self.assertEqual(st, 200, out)
        self.assertEqual(json.loads(out)["verdict"], "refused")              # no tool list yet
        # a proposal the disc refuses is a refusal of the daemon's too: counted onto the record (inside M1)
        b = {"id": "pr", "target": "roles", "text": "x"}
        h = self.proof("agent", "propose", b)
        st, out = areq("POST", "/api/propose", headers=h, body=b)
        self.assertEqual(st, 400, out)
        with open(os.path.join(self.state, "limits.json")) as f:
            probes = json.load(f).get("probes") or {}
        self.assertTrue(any("agent-refused" in v for v in probes.values()), probes)
        with open(os.path.join(self.rig.place, "logs", "calls.jsonl")) as f:
            rows = [json.loads(ln) for ln in f]
        self.assertIn("agent-refused", [r["data"].get("probe") for r in rows if r["type"] == "probe"])
        # the broker's forwarder report with a count (outside review M6): taken from 1 to 1,000,000, only with refuse
        # forwarder; anything else is a bad call, refused
        for body, want in (({"server": "trigpoint", "tool": "forwarder-github", "refuse": "forwarder", "count": 50}, 200),
                           ({"server": "trigpoint", "tool": "forwarder-github", "refuse": "forwarder", "count": 0}, 400),
                           ({"server": "trigpoint", "tool": "forwarder-github", "refuse": "forwarder", "count": 10 ** 6 + 1}, 400),
                           ({"server": "trigpoint", "tool": "forwarder-github", "refuse": "forwarder", "count": "50"}, 400),
                           ({"server": "trigpoint", "tool": "forwarder-github", "refuse": "forwarder", "count": True}, 400),
                           ({"server": "trigpoint", "tool": "forwarder-github", "refuse": "pin", "count": 5}, 400),
                           ({"server": "github", "tool": "get_issue", "count": 5}, 400)):
            h = self.proof("broker", "broker/check", body)
            st, out = areq("POST", "/api/broker/check", headers=h, body=body)
            self.assertEqual(st, want, (body, out))

    def test_st_m1_remove_takes_the_fingerprint_as_the_page_sends_it(self):
        import urllib.parse
        st, ap, _ = self.req("GET", "/api/approvers", headers={"X-TP-CLI": self.token})
        fp = ap["approvers"][0]["fingerprint"]
        st, out, _ = self.req("POST", "/api/approvers/%s/remove" % urllib.parse.quote(fp, safe=""),
                              headers={"X-TP-CLI": self.token}, body={})
        self.assertEqual(st, 200, out)
        self.assertTrue(os.path.exists(out["decision_file"]))

    def test_rt_l3_a_negative_length_is_refused(self):
        import socket
        s = socket.create_connection(("127.0.0.1", PORT), timeout=5)
        s.sendall(b"POST /api/limits HTTP/1.1\r\nHost: localhost:%d\r\nX-TP-CLI: %s\r\nContent-Length: -1\r\n\r\n"
                  % (PORT, self.token.encode()))
        s.settimeout(5)
        head = s.recv(200)
        s.close()
        self.assertIn(b" 400 ", head.split(b"\r\n")[0])        # answered at once, never left reading


if __name__ == "__main__":
    unittest.main()
