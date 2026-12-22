# SPDX-License-Identifier: Apache-2.0
"""Joint review J9, the broker's side: the wall's check compares the live table with the file's (item 11), takes only
real elements (low BX-L14), and doesn't count a unit waiting to restart as running (item 3); a server gets its login
only against its pin (item 5); the apt hook apt can read (item 6); status as root says the wall (item 10); and the
lows: list elements without the field refused, schemas that aren't objects, journal lines escaped, a stuck write
fails the calls behind it at once, the search tools' notes, pin's note on a classic token, DEPLOY's one order."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import threading
import time
import unittest

import bkit

from trigpoint_broker.maps import DestRefused, ToolMap

GH = ToolMap.load(bkit.MAP)


def read(*p):
    with open(os.path.join(bkit.ROOT, *p)) as f:
        return f.read()


class TableCheck(unittest.TestCase):
    """Item 11 in a private network namespace (root, unshare, nft)."""

    def setUp(self):
        if os.geteuid() != 0 or not shutil.which("unshare") or not os.path.exists("/usr/sbin/nft"):
            self.skipTest("needs root, unshare and nft")
        self.dir = os.path.join(bkit.SCRATCH, "j9wall-%d" % os.getpid())
        os.makedirs(self.dir)
        self.addCleanup(shutil.rmtree, self.dir, True)
        text = read("deploy", "wall.nft")
        for a, b in (('"agent"', '"daemon"'), ('"trigpoint-egress"', '"games"'), ('"trigpoint-tools-github"', '"sys"'),
                     ('"trigpoint-tools-slack"', '"sync"'), ('"trigpoint-tools"', '"bin"')):
            text = text.replace(a, b)
        self.file = os.path.join(self.dir, "wall.nft")
        with open(self.file, "w") as f:
            f.write(text)

    def test_a_flushed_or_changed_table_isnt_the_wall(self):
        wc = "%s -I %s" % (sys.executable, os.path.join(bkit.ROOT, "bin", "trigpoint-wall-check"))
        script = "\n".join([
            "nft -f %s || exit 10" % self.file,
            "%s table %s 2>/dev/null; echo loaded $?" % (wc, self.file),
            "nft flush chain inet trigpoint out",
            "%s table %s 2>/dev/null; echo flushed $?" % (wc, self.file),
            "nft -f %s" % self.file,
            "h=$(nft -a list chain inet trigpoint out | grep 'skuid 3 reject' | awk '{print $NF}')",
            "nft delete rule inet trigpoint out handle $h",
            "%s table %s 2>/dev/null; echo row-gone $?" % (wc, self.file),
            "nft -f %s" % self.file,
            "nft add rule inet trigpoint out meta skuid 1 tcp dport 781 accept",
            "%s table %s 2>/dev/null; echo row-added $?" % (wc, self.file),
            "nft -f %s" % self.file,
            "%s table %s 2>/dev/null; echo again $?" % (wc, self.file),
            "nft delete table inet trigpoint",
            "%s table %s 2>/dev/null; echo none $?" % (wc, self.file)])
        r = subprocess.run(["unshare", "-n", "sh", "-c", script], capture_output=True, text=True, timeout=120,
                           env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"})
        got = dict(line.split() for line in r.stdout.splitlines())
        self.assertEqual(got, {"loaded": "0", "flushed": "1", "row-gone": "1", "row-added": "1", "again": "0",
                               "none": "1"}, r.stderr[-500:])


class Checks(unittest.TestCase):
    def setUp(self):
        from trigpoint_broker import wall
        self.W = wall
        self.addCleanup(setattr, wall, "run", wall.run)
        self.addCleanup(setattr, wall, "STATE_DIR", wall.STATE_DIR)
        wall.STATE_DIR = os.path.join(bkit.SCRATCH, "j9wallstate-%d" % os.getpid())
        self.addCleanup(lambda: shutil.rmtree(wall.STATE_DIR, True))

    # low BX-L14
    def test_members_are_the_elements_only(self):
        listing = {"nftables": [{"metainfo": {"version": "1"}}, {"set": {"name": "walled", "elem": [
            "system.slice/a.service", 4242, {"elem": {"val": "system.slice/b.service",
                                                      "comment": "system.slice/forged.service"}}]}}]}
        self.W.run = lambda argv, timeout=20: (0, json.dumps(listing))
        self.assertEqual(self.W.members(), {"system.slice/a.service", "4242", "system.slice/b.service"})

    # item 3
    def test_a_unit_waiting_to_restart_isnt_running_for_the_check(self):
        calls = []
        table = json.dumps({"nftables": [{"set": {"name": "walled"}}, {"chain": {"name": "in"}},
                                         {"chain": {"name": "out"}}]})

        def run(argv, timeout=20):
            calls.append(argv)
            if argv[0] in (self.W.NFT, self.W.UNSHARE) and "set" not in argv:
                return 0, table
            if argv[0] == self.W.NFT:
                return 0, json.dumps({"nftables": [{"set": {"name": "walled", "elem": []}}]})
            if argv[1] == "is-active":
                return (3, "activating\n")
            if argv[1] == "show":
                return 0, "\n"
            return 0, ""
        self.W.run = run
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.W.main(["watch"]), 0)
        self.assertFalse([c for c in calls if c[1:2] == ["restart"]])
        self.assertFalse(self.W.active("trigpoint-broker.service"))          # activating isn't running
        self.W.run = lambda argv, timeout=20: (0, "active\n")
        self.assertTrue(self.W.active("trigpoint-broker.service"))

    def test_status_as_root_says_the_wall(self):
        from trigpoint_broker import cli
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        b = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(b.close)
        self.W.run = lambda argv, timeout=20: (1, "")       # no table on the bench
        if os.geteuid() != 0:
            self.skipTest("run as root")
        state = b.loaded()["state"]
        os.makedirs(state, 0o700, exist_ok=True)
        # the broker's state its own user's, as on the box: root is told where the rest is, never refused
        os.chown(state, 65534, -1)
        self.addCleanup(os.chown, state, 0, -1)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            rc = cli.main(["status", "--config", b.config_path])
        self.assertEqual(rc, 0, err.getvalue())
        lines = out.getvalue().splitlines()
        self.assertEqual(lines[0], "the wall: the table inet trigpoint isn't loaded")
        self.assertIn("sudo -u trigpoint-tools ", lines[1])
        self.assertIn("bin/trigpoint-broker status", lines[1])
        self.assertNotIn("refused", out.getvalue() + err.getvalue())
        # root's own state (a bench, a box run as root): the whole status, the wall's line first
        os.chown(state, 0, -1)
        with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            rc = cli.main(["status", "--config", b.config_path])
        self.assertEqual(rc, 0, err.getvalue())
        self.assertTrue(out.getvalue().startswith("the wall: "))
        self.assertIn("broker at ", out.getvalue())


class Login(unittest.TestCase):
    """Item 5: the login goes only to the pinned program, files and map."""

    def start(self, bench):
        from trigpoint_broker.broker import Broker
        b = Broker(bench.loaded())
        with contextlib.redirect_stderr(io.StringIO()) as err:
            b.start_upstream("github")
        self.addCleanup(b.stop)
        return b, err.getvalue()

    def environ_has(self, b, secret):
        up = b.ups["github"]["up"]
        with open("/proc/%d/environ" % up.proc.pid, "rb") as f:
            return secret.encode() in f.read()

    def test_a_server_is_given_its_login_only_against_its_pin(self):
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        bench = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(bench.close)
        # never pinned: a stand-in
        b, err = self.start(bench)
        self.assertTrue(b.ups["github"]["up"].withheld)
        self.assertFalse(self.environ_has(b, bench.secret))
        self.assertIsNone(b.forwarders["github"]._armed)
        self.assertIn("github was started with a stand-in in place of its login", err)
        self.assertEqual(b.ups["github"]["state"], "pin")
        b.stop()
        # pinned: its login
        bench.pin()
        b, err = self.start(bench)
        self.assertFalse(b.ups["github"]["up"].withheld)
        self.assertFalse(self.environ_has(b, bench.secret))     # Amendment 6: never the login itself
        self.assertIsNotNone(b.forwarders["github"]._armed)    # its forwarder adds it instead
        self.assertEqual(b.ups["github"]["state"], "ok")
        b.stop()
        # a file it runs changed since the pin: a stand-in again, and its calls refused
        extra = os.path.join(bench.dir, "extra.txt")
        with open(extra, "w") as f:
            f.write("one\n")
        bench.config["upstreams"]["github"]["pin_files"] = [extra]
        bench.write_config()
        bench.pin()
        with open(extra, "a") as f:
            f.write("two\n")
        b, err = self.start(bench)
        self.assertTrue(b.ups["github"]["up"].withheld)
        self.assertFalse(self.environ_has(b, bench.secret))
        self.assertIsNone(b.forwarders["github"]._armed)
        self.assertEqual(b.ups["github"]["state"], "pin")
        b.write_status()
        st = json.load(open(os.path.join(bench.config["state"], "status.json")))
        self.assertTrue(st["upstreams"]["github"]["withheld"])
        b.stop()
        # its map changed since the pin: a stand-in
        with open(extra, "w") as f:
            f.write("one\n")
        m = json.load(open(bench.config["upstreams"]["github"]["map"]))
        m["note"] = "changed"
        with open(bench.config["upstreams"]["github"]["map"], "w") as f:
            json.dump(m, f)
        b, err = self.start(bench)
        self.assertTrue(b.ups["github"]["up"].withheld)
        self.assertFalse(self.environ_has(b, bench.secret))
        self.assertIsNone(b.forwarders["github"]._armed)


class AptHook(unittest.TestCase):
    # item 6
    def test_apt_reads_the_hook(self):
        if not shutil.which("apt-config"):
            self.skipTest("no apt-config here")
        p = os.path.join(bkit.ROOT, "deploy", "80trigpoint-python")
        r = subprocess.run(["apt-config", "-c", p, "dump"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn('DPkg::Post-Invoke:: "/opt/trigpoint-broker/deploy/trigpoint-python-note || true";', r.stdout)
        note = os.path.join(bkit.ROOT, "deploy", "trigpoint-python-note")
        self.assertTrue(os.access(note, os.X_OK))
        self.assertEqual(subprocess.run(["sh", "-n", note]).returncode, 0)
        # the J8 file, as apt read it: a syntax error that stopped every apt command
        old = subprocess.run(["git", "-C", bkit.ROOT, "show", "128ccd9:deploy/80trigpoint-python"], capture_output=True,
                             text=True)
        if old.returncode == 0:
            q = os.path.join(bkit.SCRATCH, "old-apt-hook-%d" % os.getpid())
            with open(q, "w") as f:
                f.write(old.stdout)
            self.addCleanup(os.remove, q)
            self.assertNotEqual(subprocess.run(["apt-config", "-c", q, "dump"], capture_output=True).returncode, 0)


class Lows(unittest.TestCase):
    # GEN-L6
    def test_a_list_element_without_the_field_is_refused(self):
        base = {"owner": "acme", "repo": "site", "branch": "main", "message": "m"}
        for files in ([{"path": "docs/a.md", "content": "x"}, {"content": "y"}],
                      [{"path": "docs/a.md", "content": "x"}, "docs/b.md"],
                      [{"path": "docs/a.md", "content": "x"}, None]):
            with self.assertRaises(DestRefused, msg=files):
                GH.dests("push_files", dict(base, files=files))
        self.assertEqual(GH.dests("push_files", dict(base, files=[{"path": "docs/a.md", "content": "x"}])),
                         ["github:acme/site/docs/a.md"])

    # GEN-L4
    def test_a_schema_that_isnt_an_object_is_refused_cleanly(self):
        m = ToolMap({"server": "github", "tools": {"t": {"class": "write", "dest": ["github:{owner}"]}}})
        for schema in ("x", None, {"type": "object", "properties": {"owner": "x", "a": 5}}, {"properties": [1]}):
            tools = [{"name": "t", "inputSchema": schema}]
            m.fit(tools)
            self.assertTrue(m.unjudged(tools), schema)

    # GEN-L5
    def test_a_servers_words_never_make_a_second_journal_line(self):
        from trigpoint_broker.broker import Broker
        b = Broker.__new__(Broker)
        from trigpoint_broker.backstop import Backstop as Redactor
        b.redactor = Redactor()
        with contextlib.redirect_stderr(io.StringIO()) as err:
            b.say("k", "tool x\ntrigpoint-broker: forged line")
        self.assertEqual(len(err.getvalue().splitlines()), 1)

    # FR-L4, GEN-L3
    def test_calls_behind_a_stuck_write_are_not_sent_and_dont_wait(self):
        from trigpoint_broker.upstream import NotSent, Upstream, UpstreamError
        u = Upstream("x", {"command": "/bin/true"}, None, None, None)
        u.WRITE_TIMEOUT_S = 1
        p = subprocess.Popen(["sleep", "30"], stdin=subprocess.PIPE)
        self.addCleanup(p.kill)
        u.proc, u.alive = p, True
        out = {}

        def second():
            t0 = time.monotonic()
            try:
                u._send({"jsonrpc": "2.0", "method": "y"})
            except UpstreamError as e:
                out["e"] = e
            out["took"] = time.monotonic() - t0
        t = threading.Thread(target=lambda: self.assertRaises(UpstreamError, u._send,
                                                              {"jsonrpc": "2.0", "method": "x",
                                                               "params": {"big": "z" * (1 << 20)}}))
        t.start()
        time.sleep(0.2)
        s = threading.Thread(target=second)
        s.start()
        t.join(10)
        s.join(10)
        self.assertIsInstance(out["e"], NotSent)
        self.assertLess(out["took"], 3)
        self.assertIn("fd = os.dup(fd)", read("trigpoint_broker", "upstream.py"))

    # GEN-L7, FR-L2, GEN-L9
    def test_notes_and_words(self):
        notes = dict(GH.notes())
        for t in ("search_issues", "search_pull_requests"):
            self.assertIn("any repo the login can read", notes[t])
        self.assertIn("which v0 doesn't support", read("trigpoint_broker", "cli.py"))
        self.assertIn("-/var/lib/trigpoint-tools-slack", read("deploy", "trigpoint-broker.service"))


class Docs(unittest.TestCase):
    def test_deploy_has_one_install_order_and_the_j9_steps(self):
        dep = read("DEPLOY.md")
        self.assertTrue(dep.index("## Install, in order") < dep.index("## Users"))
        for n in range(1, 15):
            self.assertIn("\n%d. " % n, dep)
        for want in ("printf '#!/bin/sh\\nexit 101\\n' > /usr/sbin/policy-rc.d", "rm -f /usr/sbin/policy-rc.d",
                     "crontab -r -u agent", "atrm", "grep -qx agent /etc/cron.deny 2>/dev/null ||",
                     "ln -sfn /opt/trigpoint/broker /opt/trigpoint-broker", "cp -aT ./trigpoint-broker\n    # /opt/trigpoint-broker",
                     "never agent: it has no [Install]", "install -d -m 0755 -o root -g root /srv/trigpoint-daemon",
                     "apt-config dump", "net_bind_service", "trigpoint-door.service agent.service",
                     "starts the wall's unit first (Requires=)", "find /home/agent -maxdepth 1"):
            self.assertIn(want, dep, want)
        self.assertNotIn("trigpoint-door agent\n", dep)
        r = read("README.md")
        self.assertIn("docs/my file.md", r)
        self.assertIn("answered 503 once", r)


if __name__ == "__main__":
    unittest.main()
