# SPDX-License-Identifier: Apache-2.0
"""Joint review J19: the broker's part of item 1 (reaches_paths in the maps, the map's hash sent with each check) and
the broker's lows, each with the test that failed before it."""
import contextlib
import io
import json
import os
import shutil
import time
import unittest

import bkit
from test_review_j15 import BrokerCase

from trigpoint_broker.maps import MapError, ToolMap, map_problem


def _own(base):
    import ownusers
    return ownusers.own(base)   # this run's own test user (J25 G-L3)


HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)

# the tools of the pinned github-mcp-server whose call can reach a path it doesn't name (decided from its source:
# tools/make_github_map.py, REACHES_PATHS)
REACHING = {"add_comment_to_pending_review", "assign_copilot_to_issue", "create_branch", "create_or_update_file",
            "delete_file", "fork_repository", "get_commit", "get_file_contents", "list_commits", "merge_pull_request",
            "pull_request_read", "push_files", "request_copilot_review", "search_code", "update_pull_request_branch"}


class MapsSayWhatReaches(unittest.TestCase):
    """Item 1: every served tool of both maps says whether its call can reach a path it doesn't name; a tool the map
    doesn't mark counts as reaching; the field is true or false."""

    def test_github(self):
        m = ToolMap.load(os.path.join(ROOT, "maps", "github.json"))
        served = [t for t in m.tools if not m.hidden(t)]
        self.assertEqual(len(served), 46)
        for t in served:
            self.assertIn("reaches_paths", m.entry(t), t)
            self.assertEqual(m.entry(t)["reaches_paths"], t in REACHING, t)
            self.assertEqual(m.reaches(t), t in REACHING, t)
        for t in ("get_commit", "pull_request_read", "merge_pull_request", "fork_repository", "create_branch",
                  "update_pull_request_branch"):
            self.assertTrue(m.reaches(t), t)
        for t in ("issue_read", "list_issues"):
            self.assertFalse(m.reaches(t), t)
        self.assertTrue(m.reaches("a_tool_no_map_names"))

    def test_slack(self):
        m = ToolMap.load(os.path.join(ROOT, "maps", "slack.json"))
        for t in m.tools:
            self.assertIs(m.entry(t)["reaches_paths"], False, t)

    def test_unmarked_counts_as_reaching_and_the_field_is_a_bool(self):
        with open(os.path.join(ROOT, "maps", "github.json")) as f:
            data = json.load(f)
        data["tools"]["issue_read"].pop("reaches_paths")
        self.assertIsNone(map_problem(data))
        d = os.path.join(bkit.SCRATCH, "map19-%d" % time.monotonic_ns())
        os.makedirs(d)
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "github.json")
        with open(p, "w") as f:
            json.dump(data, f)
        self.assertTrue(ToolMap.load(p).reaches("issue_read"))
        data["tools"]["issue_read"]["reaches_paths"] = "no"
        self.assertIn("reaches_paths is true or false", map_problem(data))
        with open(p, "w") as f:
            json.dump(data, f)
        with self.assertRaises(MapError):
            ToolMap.load(p)

    def test_the_generator_marks_them(self):
        with open(os.path.join(ROOT, "tools", "make_github_map.py")) as f:
            src = f.read()
        self.assertIn("REACHES_PATHS", src)
        for t in REACHING:
            self.assertIn('"%s"' % t, src)


class CheckCarriesTheMapsHash(BrokerCase):
    """Item 1: the broker sends the sha256 of the map it judged the call by with each check, so the daemon believes a
    map file only at the hash the broker pinned."""

    def test_map_sha256(self):
        br = self.broker()
        with contextlib.redirect_stderr(io.StringIO()):
            br.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 1, "method": "get"})
        checks = [b for b in self.stub.bodies if b.get("tool") == "issue_read"]
        self.assertTrue(checks)
        self.assertEqual(checks[0].get("map_sha256"), br.ups["github"]["map"].sha256)
        self.assertRegex(checks[0]["map_sha256"], "^[0-9a-f]{64}$")


class ResumedCallNoteWaits(BrokerCase):
    """Generalist L2: a call note resumed after a restart doesn't close its ask while an identical call made after the
    restart waits on it (the rule close: notes already had)."""

    def test_a_resumed_call_note_waits_while_a_call_waits_on_the_ask(self):
        br = self.broker()
        held = {"call:" + "c" * 16: {"close": "s7", "server": "github", "tool": "delete_repository", "rid": "c" * 16,
                                     "at": int(time.time())}}
        with open(br.held_path, "w") as f:
            json.dump(held, f)
        os.chmod(br.held_path, 0o600)
        with br._waiters_mu:
            br._waiters["s7"] = 1
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(br.resume_held(), 1)
            time.sleep(1.5)
            self.assertNotEqual(self.stub.asks.get("s7"), "gone")
            self.assertEqual(self.stub.stopped, [])
            with br._waiters_mu:
                br._waiters.pop("s7")
            self.assertTrue(bkit.wait_for(lambda: self.stub.asks.get("s7") == "gone", 10))
            self.assertTrue(bkit.wait_for(lambda: self.stub.stopped, 10))
        self.assertEqual(self.stub.stopped[0].get("rid"), "c" * 16)


class PtraceScope(unittest.TestCase):
    """Box BX-L2: the wall's start check, its watch and status say plainly when neither Yama's ptrace scope nor the
    walled profile holds against tracing, so the agent's unit's end can be forged."""

    def setUp(self):
        from trigpoint_broker import wall
        self.W = wall
        self.d = os.path.join(bkit.SCRATCH, "wall19-%d" % time.monotonic_ns())
        os.makedirs(self.d)
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ("STATE_DIR", "run", "apparmor_state", "ptrace_scope"):
            self.addCleanup(setattr, wall, name, getattr(wall, name))
        wall.STATE_DIR = self.d
        from test_review_j8 import FakeSystem
        self.fake = FakeSystem()
        self.aa = ["complain"]
        self.ps = [0]
        self.real_scope = wall.ptrace_scope
        wall.apparmor_state = lambda: self.aa[0]
        wall.ptrace_scope = lambda: self.ps[0]

        def run(argv, timeout=20):
            if argv[1:2] == ["--version"]:
                return 0, "systemd 255 (255.4)\n+PAM +BPF_FRAMEWORK +APPARMOR\n"
            return self.fake.run(argv, timeout)
        wall.run = run

    def state(self):
        with open(os.path.join(self.d, "state.json")) as f:
            return json.load(f)

    def test_lines(self):
        for scope, aa, sa, said in ((0, "complain", True, True), (None, "not loaded", True, True),
                                    (0, "enforce", False, True), (1, "complain", True, False),
                                    (2, "not loaded", True, False), (0, "enforce", True, False),
                                    (None, "enforce", True, False)):
            lines = self.W.ptrace_lines(scope, aa, sa)
            self.assertEqual(bool(lines), said, (scope, aa, sa))
            if said:
                self.assertIn("can be forged", lines[0])
                self.assertIn("kernel.yama.ptrace_scope", lines[0])

    def test_start_watch_and_status(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["systemd"])
        self.assertIn("can be forged", err.getvalue())
        self.assertEqual(self.state()["ptrace_scope"], 0)
        self.assertIn("nor the AppArmor profile", self.W.in_force_tail(self.state()))
        self.ps[0] = 1
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["watch"])
        self.assertNotIn("can be forged", err.getvalue())
        self.assertEqual(self.state()["ptrace_scope"], 1)
        self.assertNotIn("ptrace", self.W.in_force_tail(self.state()))
        self.ps[0] = 0
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["watch"])
        self.assertIn("can be forged", err.getvalue())
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["watch"])                       # said once while it stays so
        self.assertNotIn("can be forged", err.getvalue())

    def test_the_real_reading(self):
        self.addCleanup(setattr, self.W, "YAMA_SCOPE", self.W.YAMA_SCOPE)
        p = os.path.join(self.d, "scope")
        for text, want in (("2\n", 2), ("0", 0), ("x\n", None)):
            with open(p, "w") as f:
                f.write(text)
            self.W.YAMA_SCOPE = p
            self.assertEqual(self.real_scope(), want, text)
        self.W.YAMA_SCOPE = os.path.join(self.d, "none")
        self.assertIsNone(self.real_scope())


class TestKit(unittest.TestCase):
    """Generalist L3: the suite's ports can be moved (TPB_PORTS, inside 18800-18899), and a test user whose uid a
    process still holds is removed all the same, by its name."""

    def test_ports(self):
        import subprocess
        import sys
        # a part of the suite's own range (TPB_PORTS where it is set: J20 generalist L5), never ports outside it
        lo, hi = bkit.PORTS
        sub = (lo + (hi - lo) // 2, min(hi, lo + (hi - lo) // 2 + 9))
        r = subprocess.run([sys.executable, "-I", "-c", "import sys; sys.path.insert(0, %r); import bkit; "
                            "print(bkit.PORTS, [bkit.free_port() for _ in range(30)])" % HERE],
                           capture_output=True, text=True, timeout=60, env=dict(os.environ, TPB_PORTS="%d-%d" % sub))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith(str(sub)), r.stdout)
        got = json.loads(r.stdout[r.stdout.index("["):])
        self.assertTrue(all(sub[0] <= p <= sub[1] for p in got), got)
        for bad in ("80-90", "18890-18880", "x", "18800-70000"):
            with self.assertRaises(RuntimeError):
                bkit.port_range(bad)
        self.assertEqual(bkit.port_range(""), (18800, 18899))
        self.assertEqual(bkit.port_range("20000-20099"), (20000, 20099))      # any range given (J20 L5)

    def test_a_user_whose_uid_is_held_is_removed(self):
        import pwd
        import signal
        import subprocess
        import ownusers
        if not ownusers.available():
            self.skipTest("needs root, useradd and setpriv (the bench runs as root)")
        u = _own("tpbj19held")
        self.addCleanup(ownusers.remove, [u], 1)
        self.assertTrue(ownusers.make((), (u,)))
        pw = pwd.getpwnam(u)
        p = subprocess.Popen(["setpriv", "--reuid=%d" % pw.pw_uid, "--regid=%d" % pw.pw_gid, "--clear-groups",
                              "sleep", "60"], cwd="/")
        self.addCleanup(p.wait, 10)
        self.addCleanup(p.send_signal, signal.SIGKILL)
        time.sleep(0.3)
        self.assertNotEqual(subprocess.run(["userdel", u], capture_output=True).returncode, 0)   # held: refused
        ownusers.remove([u], tries=2)
        with self.assertRaises(KeyError):
            pwd.getpwnam(u)


class Words(unittest.TestCase):
    def test_deploy_says_it(self):
        with open(os.path.join(ROOT, "DEPLOY.md")) as f:
            d = f.read()
        self.assertIn("kernel.yama.ptrace_scope", d)
        self.assertIn("pin github", d)
        self.assertIn("reaches_paths", d)


if __name__ == "__main__":
    unittest.main()
