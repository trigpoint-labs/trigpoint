# SPDX-License-Identifier: Apache-2.0
"""Joint review J12: the fixes, each with the test that failed before it."""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest

import bkit

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def block(text, start, end):
    """The lines of a DEPLOY code block from the line holding start to the line holding end, unindented."""
    lines = text.splitlines()
    i = next(n for n, x in enumerate(lines) if start in x)
    j = next(n for n, x in enumerate(lines) if n >= i and end in x)
    return "\n".join(x[4:] for x in lines[i:j + 1]) + "\n"


class Units(unittest.TestCase):
    # items 1, 2
    def test_the_brokers_unit_hides_other_users_folders_and_processes(self):
        u = read("deploy", "trigpoint-broker.service")
        for p in ("-/srv/agent", "-/srv/trigpoint-daemon", "-/var/lib/trigpoint-door", "-/run/screen",
                  "-/etc/trigpoint/agent"):
            self.assertIn(p, u)
        self.assertIn("\nProtectProc=invisible\n", u)
        self.assertIn("\nProcSubset=pid\n", u)
        hidden = " ".join(x for x in u.splitlines() if x.startswith("InaccessiblePaths="))
        self.assertNotIn("trigpoint-tools-github", hidden)  # its servers run in their own homes here


class StopBlocks(unittest.TestCase):
    """Item 4, BX-L4: DEPLOY's checks stop their block, changing nothing."""

    def setUp(self):
        self.d = tempfile.mkdtemp(dir=bkit.SCRATCH)
        self.addCleanup(shutil.rmtree, self.d, True)

    def run_block(self, text):
        return subprocess.run(["bash", "-c", text], capture_output=True, text=True, timeout=30)

    def test_the_daemon_root_check(self):
        if os.geteuid() != 0:
            self.skipTest("run as root")
        dep = read("DEPLOY.md")
        b = block(dep, "    (\n" if False else "r=/srv/trigpoint-daemon", "the block above stopped")
        b = "(\n" + b
        r = os.path.join(self.d, "root")
        b = b.replace("r=/srv/trigpoint-daemon", "r=" + r).replace("-o trigpoint -g trigpoint", "-o root -g root") \
            .replace('= trigpoint ]', '= root ]')
        # someone else's folder: stops, nothing made in it
        os.makedirs(r)
        with open(os.path.join(r, "another-stacks-file"), "w") as f:
            f.write("x")
        p = self.run_block(b)
        self.assertIn("STOP:", p.stdout)
        self.assertIn("the block above stopped", p.stdout)
        self.assertFalse(os.path.exists(os.path.join(r, "state")))
        # only the daemon's names, but not root's folder: stops too (ownership)
        os.unlink(os.path.join(r, "another-stacks-file"))
        os.chown(r, 65534, 65534)
        p = self.run_block(b)
        self.assertIn("STOP:", p.stdout)
        self.assertFalse(os.path.exists(os.path.join(r, "state")))
        # root's, empty: made
        os.chown(r, 0, 0)
        p = self.run_block(b)
        self.assertNotIn("STOP", p.stdout)
        self.assertTrue(os.path.isdir(os.path.join(r, "state")))

    def test_the_upgrades_move_comes_first_and_refuses_a_target_there(self):
        if os.geteuid() != 0:
            self.skipTest("run as root")
        dep = read("DEPLOY.md")
        up = dep[dep.index("## Starting"):]
        self.assertLess(up.index("mv -T /srv/trigpoint/$f"), up.index("systemctl restart trigpoint-daemon"))
        b = block(dep, 'if [ "$(stat -c %U /srv/trigpoint/state', "the move stopped")
        old, new = os.path.join(self.d, "old"), os.path.join(self.d, "new")
        b = b.replace("/srv/trigpoint-daemon", new).replace("/srv/trigpoint/", old + "/").replace(
            "= trigpoint ]", "= root ]").replace("usermod -d %s trigpoint" % new, "true")
        for f in ("state", "place"):
            os.makedirs(os.path.join(old, f))
        with open(os.path.join(old, "log.key"), "w") as f:
            f.write("k")
        os.makedirs(os.path.join(new, "state"))           # the Users block ran first
        p = self.run_block(b)
        self.assertIn("STOP: %s/state is there already: nothing moved" % new, p.stdout)
        self.assertTrue(os.path.isdir(os.path.join(old, "place")))
        os.rmdir(os.path.join(new, "state"))
        p = self.run_block(b)
        self.assertNotIn("STOP", p.stdout)
        self.assertEqual(sorted(os.listdir(new)), ["log.key", "place", "state"])
        self.assertFalse(os.path.exists(os.path.join(new, "state", "state")))

    def test_restarts_and_drop_ins(self):
        dep = read("DEPLOY.md")
        self.assertIn("systemctl restart trigpoint-wall.service       # restart", dep)
        self.assertIn("systemctl enable squid; systemctl restart squid", dep)
        self.assertIn("every Trigpoint unit's drop-ins", dep)
        self.assertIn("another stack", dep)


class Pins(unittest.TestCase):
    # fix reviewer L3
    def test_an_older_pin_says_upgrade(self):
        from trigpoint_broker.broker import pin_differences
        from trigpoint_broker.upstream import LAUNCH_KEYS
        obs = {"binary": "b", "files": {}, "map_sha256": "m", "tools_sha256": "t", "launch_sha256": "new",
               "launch_keys": list(LAUNCH_KEYS)}
        older = dict(obs, launch_sha256="old", launch_keys=["command", "args"])   # another broker's keys
        self.assertIn("made by an older broker", pin_differences(older, obs)[0])
        self.assertIn("its entry in the broker's config changed",
                      pin_differences(dict(obs, launch_sha256="old"), obs)[0])
        self.assertEqual(pin_differences(dict(obs), obs), [])


class WallState(unittest.TestCase):
    # rig low: the daemon's ExecStartPre=+ check runs under its unit's UMask=0077
    def test_the_state_file_is_readable_whatever_the_umask(self):
        from trigpoint_broker import wall
        self.addCleanup(setattr, wall, "STATE_DIR", wall.STATE_DIR)
        wall.STATE_DIR = os.path.join(bkit.SCRATCH, "j12wall-%d" % os.getpid())
        self.addCleanup(shutil.rmtree, wall.STATE_DIR, True)
        old = os.umask(0o077)
        try:
            wall.note(table=True, table_why=None, units={})
        finally:
            os.umask(old)
        self.assertEqual(os.stat(wall.STATE_DIR).st_mode & 0o777, 0o755)
        self.assertEqual(os.stat(os.path.join(wall.STATE_DIR, "state.json")).st_mode & 0o777, 0o644)


class SharedAsk(unittest.TestCase):
    # generalist L2
    def test_one_caller_leaving_doesnt_close_the_ask_for_the_other(self):
        stub = bkit.StubDaemon(lambda b: {"verdict": "ask", "ask": "g1", "line": "w"})
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        bench.pin()
        from trigpoint_broker.broker import Broker
        br = Broker(bench.loaded())
        self.addCleanup(br.stop)
        br.ASK_POLL_S = 0.1
        with contextlib.redirect_stderr(io.StringIO()):
            br.start_upstream("github")
        args = {"owner": "acme", "repo": "site", "issue_number": 1, "method": "get"}
        c1, c2 = threading.Event(), threading.Event()
        out = {}

        def go(k, ev):
            with contextlib.redirect_stderr(io.StringIO()):
                out[k] = json.dumps(br.call("github__issue_read", args, cancel=ev))
        t1 = threading.Thread(target=go, args=(1, c1))
        t2 = threading.Thread(target=go, args=(2, c2))
        t1.start()
        t2.start()
        time.sleep(0.6)
        c1.set()                                          # the first caller hangs up
        t1.join(10)
        self.assertIn("the agent stopped waiting", out[1])
        time.sleep(0.4)
        self.assertNotEqual(stub.asks.get("g1"), "gone")   # still open for the second
        stub.asks["g1"] = "approved"
        t2.join(20)
        self.assertNotIn("isError\": true", out[2])
        self.assertEqual(len([c for c in bench.fake_calls() if c.get("tool") == "issue_read"]), 1)
        # the last one leaving closes it
        stub.asks["g2"] = "waiting"
        stub.verdict = lambda b: {"verdict": "ask", "ask": "g2", "line": "w"}
        c3 = threading.Event()
        t3 = threading.Thread(target=go, args=(3, c3))
        t3.start()
        time.sleep(0.4)
        c3.set()
        t3.join(10)
        time.sleep(0.2)
        self.assertEqual(stub.asks.get("g2"), "gone")


if __name__ == "__main__":
    unittest.main()
