# SPDX-License-Identifier: Apache-2.0
"""Round 23 generalist fixes: an empty block added or removed is named (M1); an ask's input is laid out from its own
text, never reparsed (M2); DEPLOY covers the standby (L2)."""
import os
import re
import subprocess
import unittest

import hashlib
import hmac
import http.client
import json
import shutil
import sys
import time

import kit  # noqa: F401 (puts the package on the path)
from kit import ROOT, Rig, port
from test_approvals import TOOLS, Base, Tools

from trigpoint_daemon import tools as T
from trigpoint_daemon.core import caps_changes

PORT = port(7881)

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class EmptyBlocks(unittest.TestCase):
    def test_added_and_removed(self):
        self.assertEqual(caps_changes({"a": 1}, {"a": 1, "standby": {}}), [{"what": "standby", "now": None, "after": {}}])
        self.assertEqual(caps_changes({"standby": {}}, {}), [{"what": "standby", "now": {}, "after": None}])

    def test_number_for_block(self):
        out = caps_changes({"x": 5}, {"x": {"y": 1}})
        self.assertIn({"what": "x", "now": 5, "after": {"y": 1}}, out)

    def test_unchanged_and_filled(self):
        self.assertEqual(caps_changes({"s": {"y": 1}}, {"s": {"y": 1}}), [])
        self.assertEqual([c["what"] for c in caps_changes({"s": {}}, {"s": {"y": 1}})], ["s.y"])


class LaidOutAsSent(unittest.TestCase):
    def run_layout(self, path, text):
        js = ("const src=require('fs').readFileSync(%r,'utf8');eval(src.match(/function layOut[\\s\\S]*?\\n}\\n/)[0]);"
              "process.stdout.write(layOut(process.argv[1]));" % path)
        return subprocess.run(["node", "-e", js, text], capture_output=True, text=True, check=True).stdout

    def test_both_pages(self):
        t = '{"n":9007199254740993,"f":1.0,"k":1,"k":2,"s":"a, {b}: \\" x","e":[]}'
        for p in ("web/phone/phone.js", "web/console/console.js"):
            out = self.run_layout(os.path.join(HERE, p), t)
            for tok in ("9007199254740993", "1.0", '"k": 1', '"k": 2', '"a, {b}: \\" x"', '"e": []'):
                self.assertIn(tok, out, p)
            self.assertEqual(re.sub(r"\s", "", out), re.sub(r"\s", "", t.replace('"a, {b}: \\" x"', '"a,{b}:\\"x"')))
            self.assertEqual(self.run_layout(os.path.join(HERE, p), "not json, {x}"), "not json, {x}")
            self.assertNotIn("JSON.stringify(JSON.parse(", open(os.path.join(HERE, p)).read())


class DeployStandby(unittest.TestCase):
    def test_covered(self):
        d = open(os.path.join(HERE, "DEPLOY.md")).read()
        for s in ("User=standby", "install -o standby -m 600", "standby.key", "--port 781"):
            self.assertIn(s, d)


class NoPlaceProposed(Base):
    caps_extra = {"tools": dict(TOOLS, servers=dict(TOOLS["servers"], slack={"post": {"class": "send",
                                                                                      "to": ["slack:general"]}}))}
    run_start = Tools.run_start

    def test_M1_a_listed_tool_reached_with_no_place_is_proposed_and_runs_once_put_in(self):
        self.run_start()
        v = self.D.tool_call("slack", "post", None)
        self.assertEqual(v["verdict"], "refused")
        self.assertNotIn("adds nothing", v["line"])
        self.assertIn(["slack", "post", None, "send"], self.D.gate.s.get("tools_wanted") or [])
        t = T.add_wanted(self.D.gate.tools(), [("slack", "post", None, "send")])
        self.assertEqual(t["servers"]["slack"]["post"].get("none"), 1)
        self.assertEqual(T.judge(t, "slack", "post", [])[0], "ran")
        self.assertEqual(T.judge(t, "slack", "post", ["slack:random"])[0], "refused")
        self.assertIn("with no place named", T.summary_of([("slack", "post", None, "send")]))


class OwnerProof(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rig = Rig()
        cls.state = os.path.join(cls.rig.dir, "state")
        cls.p = subprocess.Popen([sys.executable, os.path.join(ROOT, "bin", "trigpoint-daemon"), "serve", "--place",
                                  cls.rig.place, "--log-key", cls.rig.log_key, "--state", cls.state, "--port",
                                  str(PORT), "--dev"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 env=dict(os.environ, PYTHONPATH=ROOT))
        for _ in range(100):
            if os.path.exists(os.path.join(cls.state, "OPEN_LINK.txt")):
                break
            time.sleep(0.1)
        time.sleep(0.3)
        with open(os.path.join(cls.state, "cli.token")) as f:
            cls.token = f.read()

    @classmethod
    def tearDownClass(cls):
        cls.p.kill()
        cls.p.wait()
        shutil.rmtree(cls.rig.dir, True)

    def send(self, method, path, body, nonce, mac_body=None):
        mac = hmac.new(self.token.encode(), b"cli\n%s\n%s\n%s\n%s" % (
            nonce.encode(), method.encode(), path.encode(),
            hashlib.sha256(body if mac_body is None else mac_body).hexdigest().encode()), hashlib.sha256).hexdigest()
        c = http.client.HTTPConnection("127.0.0.1", PORT, timeout=20)
        c.request(method, path, body=body or None, headers={"Host": "localhost:%d" % PORT, "X-TP-CLI-Nonce": nonce,
                                                             "X-TP-CLI-Mac": mac, "Content-Type": "application/json"})
        r = c.getresponse()
        r.read()
        return r.status

    def nonce(self, t=None):
        return "%010d" % int(t or time.time()) + os.urandom(11).hex()

    def test_L1_the_proof_covers_the_body(self):
        good = json.dumps({"hour": 7}).encode()
        self.assertEqual(self.send("POST", "/api/digest", json.dumps({"hour": 3}).encode(), self.nonce(),
                                   mac_body=good), 401)
        self.assertEqual(self.send("GET", "/api/today", b"", self.nonce()), 200)

    def test_L1_a_nonce_from_before_the_daemon_started_is_refused(self):
        started = os.path.getmtime(os.path.join(self.state, "cli.token"))
        self.assertEqual(self.send("GET", "/api/today", b"", self.nonce(started - 30)), 401)


class DeployCheckRoutes(unittest.TestCase):
    def check(self, routes_right):
        import http.server
        import tempfile
        import threading
        dist = os.path.join(tempfile.mkdtemp(), "pages")
        self.addCleanup(shutil.rmtree, os.path.dirname(dist), True)
        subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), dist], check=True,
                       capture_output=True)

        class Pages(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_GET(self):
                if routes_right and self.path == "/":
                    self.send_response(302)
                    self.send_header("Location", "/phone/")
                    self.end_headers()
                    return
                if routes_right and self.path == "/phone/pair":
                    self.path = "/phone/index.html"
                return super().do_GET()
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", kit.free_port()), lambda *a, **k: Pages(*a, directory=dist, **k))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.server_close)
        self.addCleanup(srv.shutdown)
        return subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), "--check",
                               "http://127.0.0.1:%d" % srv.server_address[1], "0" * 64], capture_output=True,
                              text=True, env=dict(os.environ, TP_BUILD_DIR=dist)).stdout

    def test_L5_the_phone_routes_are_checked_as_served(self):
        self.assertIn("ROUTE /phone/pair", self.check(False))
        self.assertNotIn("ROUTE", self.check(True))

    def test_L5_no_build_hash_is_a_usage_line(self):
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "build_pages.py"), "--check", "http://x"],
                           capture_output=True, text=True)
        self.assertNotIn("Traceback", r.stderr)
        self.assertIn("usage", r.stderr)


class AskCloseSavedAgain(Base):
    caps_extra = Asks22Caps = {"tools": dict(TOOLS, servers=dict(TOOLS["servers"], slack={
        "post": {"class": "send", "to": ["slack:general"], "ask": 1}}))}
    run_start = Tools.run_start

    def test_L4_a_failed_save_after_a_close_is_tried_again(self):
        self.run_start()
        v = self.D.tool_call("slack", "post", "slack:general", inp={"text": "SECRET-BODY-MARK"})
        a = self.D.S["asks"][v["ask"]]
        a["polled"] = a["at"] - 10000
        real = self.D.save
        self.D.save = lambda: (_ for _ in ()).throw(RuntimeError("busy"))
        self.D.needs_you()
        self.D.save = real
        self.D.needs_you()                                # nothing new changed: the failed save is still owed
        with open(os.path.join(self.D.state_dir, "state.json")) as f:
            self.assertNotIn("SECRET-BODY-MARK", f.read())


if __name__ == "__main__":
    unittest.main()
