# SPDX-License-Identifier: Apache-2.0
"""J19 fix list item 1: whether a call judged at a repo (or wider) asks for an ask entry inside it is the tool's own
mark in the broker's pinned map (reaches_paths); a tool the map doesn't mark, or a map that isn't the pinned one,
counts as reaching. Both routes."""
import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from test_approvals import Base as ApprovalsBase
from test_broker_j16b import HAVE_DOOR, Base, read
from test_broker_j15 import DOOR_SRC
from kit import free_port
import sys
import threading
import time
from trigpoint_daemon import cli
from trigpoint_daemon import tools as T

def _broker_maps():
    """The broker's maps folder: TPD_BROKER_MAPS when it names one with github.json; else a folder of this run's own
    holding the entries these tests use, copied from the broker's GitHub map (tests/broker_github_map.json), so no
    machine's layout is named here."""
    env = os.environ.get("TPD_BROKER_MAPS")
    if env and os.path.isfile(os.path.join(env, "github.json")):
        return os.path.abspath(env)
    import atexit
    import shutil
    import tempfile
    d = tempfile.mkdtemp(prefix="tpd-maps-")
    atexit.register(shutil.rmtree, d, True)
    shutil.copy(os.path.join(os.path.dirname(os.path.abspath(__file__)), "broker_github_map.json"),
                os.path.join(d, "github.json"))
    return d


BROKER_MAPS = _broker_maps()
REACHING = ("get_commit", "pull_request_read", "merge_pull_request", "fork_repository", "create_branch",
            "update_pull_request_branch")
NOT_REACHING = ("issue_read", "list_issues")
ASK = ["github:acme/site/secrets/*", "github:acme/site/.github/*"]


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


@unittest.skipUnless(os.path.isfile(os.path.join(BROKER_MAPS, "github.json")), "the broker's maps aren't here")
class RepoLevelAsk(ApprovalsBase):
    caps_extra = {"tools": {"own": ["github:acme"], "servers": {"github": dict(
        {t: {"class": "read", "to": ["github:acme/*"], "ask": list(ASK)}
         for t in REACHING + NOT_REACHING + ("made_up_tool",)},
        **{t: {"class": "write", "to": ["github:acme/*"], "ask": list(ASK)}
           for t in ("merge_pull_request", "fork_repository", "create_branch", "update_pull_request_branch")})},
        "limits": {"calls_per_min": 500, "asks_per_run": 500, "new_dests_per_run": 500}}}

    def setUp(self):
        super().setUp()
        self.addCleanup(setattr, T, "MAPS_DIR", T.MAPS_DIR)
        self.addCleanup(T.PINNED_MAPS.clear)
        T.PINNED_MAPS.clear()
        T.MAPS_DIR = BROKER_MAPS

    def call(self, tool, caller, map_sha256=None):
        cls = ("write" if tool in ("merge_pull_request", "fork_repository", "create_branch",
                                                "update_pull_request_branch") else "read")
        kw = {"caller": caller}
        if caller == "broker":
            kw.update(inp={"owner": "acme", "repo": "site"}, map_sha256=map_sha256)
        return self.D.tool_call("github", tool, ["github:acme/site"], cls, **kw)["verdict"]

    def test_both_routes(self):
        self.g.start_job_run("trip")
        good = sha(os.path.join(BROKER_MAPS, "github.json"))
        # the broker's route: its check carries the pinned map's sha256, which the daemon keeps
        for tool in REACHING + ("made_up_tool",):
            self.assertEqual(self.call(tool, "broker", good), "ask", tool)
        for tool in NOT_REACHING:
            self.assertEqual(self.call(tool, "broker", good), "ran", tool)
        self.assertEqual(self.D.S["pinned_maps"]["github"], good)
        # the hook's route reads the same map, by the hash the broker gave
        for tool in REACHING + ("made_up_tool",):
            self.assertEqual(self.call(tool, "tools"), "ask", tool)
        for tool in NOT_REACHING:
            self.assertEqual(self.call(tool, "tools"), "ran", tool)

    def test_a_map_that_isnt_the_pinned_one_counts_every_tool_reaching(self):
        self.g.start_job_run("trip")
        self.assertEqual(self.call("issue_read", "broker", "0" * 64), "ask")       # the broker pins another map
        T.PINNED_MAPS.clear()
        self.D.S.pop("pinned_maps", None)
        self.assertEqual(self.call("issue_read", "tools"), "ask")                  # no pinned map known: reaching
        d = tempfile.mkdtemp(prefix="tpd-j19-")
        self.addCleanup(shutil.rmtree, d, True)
        m = json.load(open(os.path.join(BROKER_MAPS, "github.json")))
        with open(os.path.join(d, "github.json"), "w") as f:
            json.dump(m, f)                                                         # the same marks, other bytes
        T.MAPS_DIR = d
        T.pinned_map("github", sha(os.path.join(BROKER_MAPS, "github.json")))
        self.assertEqual(self.call("issue_read", "tools"), "ask")
        # a map without the field: every tool reaching
        for e in m["tools"].values():
            e.pop("reaches_paths", None)
        with open(os.path.join(d, "github.json"), "w") as f:
            json.dump(m, f)
        T.pinned_map("github", sha(os.path.join(d, "github.json")))
        self.assertEqual(self.call("issue_read", "tools"), "ask")
        self.assertEqual(T.reaches("github", "issue_read"), True)

    def test_status_says_what_each_ask_entry_catches(self):
        T.pinned_map("github", sha(os.path.join(BROKER_MAPS, "github.json")))
        notes = T.ask_notes({"servers": {"github": {
            "get_commit": {"class": "read", "to": ["github:acme/*"], "ask": ["github:acme/site/secrets/*"]},
            "issue_read": {"class": "read", "to": ["github:acme/*"], "ask": ["github:acme/site/secrets/*"]},
            "delete_file": {"class": "delete", "to": ["github:acme/*"], "ask": ["github:acme/site/secrets/*"]}}}})
        kinds = {t: k for _, t, _, k in notes}
        self.assertEqual(kinds, {"get_commit": "reaching", "issue_read": "none", "delete_file": "path"})
        lines = cli.ask_lines(notes)
        self.assertTrue(any("get_commit ask" in x and "every call" in x for x in lines), lines)
        self.assertTrue(any("issue_read ask" in x and "catches no call" in x for x in lines), lines)
        self.assertNotIn("ask only for their path as written", " ".join(cli.case_lines(
            [("github", "delete_file", "ask", "github:acme/site/Docs/*")])))
        T.PINNED_MAPS.clear()
        self.assertEqual({k for *_, k in T.ask_notes({"servers": {"github": {
            "issue_read": {"class": "read", "to": ["github:acme/*"], "ask": ["github:acme/site/x"]}}}})}, {"unknown"})

    def test_repo_reads_list_is_gone(self):
        self.assertFalse(hasattr(T, "REPO_READS"))
        self.assertFalse(hasattr(T, "repo_wide"))


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class SeatAfterUpdate(Base):
    """Item 3: the door's seat is the caller's address and its User-Agent; an update of Claude Code changes the latter.
    The run after an update reads 7, and its line names both causes; the door's seat-reset with the update puts it
    right."""

    def setUp(self):
        Base.setUp(self)
        for p in (DOOR_SRC, os.path.join(DOOR_SRC, "tests")):
            if p not in sys.path:
                sys.path.insert(0, p)
        import scripted_upstream
        import test_v05
        self.V = test_v05
        self.up = scripted_upstream.start(free_port())
        self.addCleanup(self.up.server_close)
        self.addCleanup(self.up.shutdown)
        door = os.path.join(self.d, "door")
        os.makedirs(door)
        # watch mode, as the example config ships (pause mode would pause the agent on a second seat: refused, 3)
        self.cfg = test_v05.make_cfg(door, self.up.server_address[1], port=free_port(), mode="watch")
        self.run_ = test_v05.Running(self.cfg)
        self.addCleanup(self.run_.stop)
        self.door = door

    def one_run(self, ua):
        V = self.V
        t0 = time.time()
        st, _ = V.post(self.cfg["port"], "main", V.oai([{"role": "user", "content": "q"}], max_tokens=50),
                       headers=dict(V.spec_hdr({"text": "fine"}), **{"User-Agent": ua}))
        self.assertEqual(st, 200)
        time.sleep(0.05)
        t1 = time.time()
        time.sleep(0.05)
        return self.verdict(t0, t1, agent="twin", door_dir=self.door)

    def test_an_update_then_seat_reset(self):
        self.assertEqual(self.one_run("claude-cli/2.1.337 (external, sdk-cli)")[0], 0)
        time.sleep(12)                                    # past the look-back: each run's own
        rc, line, err = self.one_run("claude-cli/2.1.338 (external, sdk-cli)")      # Claude Code updated
        self.assertEqual(rc, 7, line)
        self.assertIn("the harness changed", line)
        self.assertIn("seat-reset", line)
        from trigpoint_door import cli as dcli, lift as liftmod
        out = dcli.call(self.door, {"cmd": "seat_reset", "token": liftmod.make_claims(dcli.key(self.door), {
            "kind": "seat_reset", "agent": "twin"})})
        self.assertTrue(out.get("ok", True), out)
        # the door's pause from the second seat (watch mode: would_pause only) is a separate matter; after the reset
        # and the look-back, the updated harness's run reads 0
        time.sleep(12)
        rc, line, err = self.one_run("claude-cli/2.1.338 (external, sdk-cli)")
        self.assertEqual(rc, 0, line)

    def test_d_says_it(self):
        dep = " ".join(read("DEPLOY.md").split())
        self.assertIn("seat-reset AGENT", dep)
        self.assertIn("Keep the door's seats by address", dep)


VERDICT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "deploy")
# i386's fcntl (55) through int 0x80, from a 64-bit process: push ebx; mov eax, 55; mov ebx, edi; mov ecx, esi;
# int 0x80; pop ebx; ret (the third argument, F_NOTIFY's flags, in edx already)
IA32_FCNTL = "53b83700000089fb89f1cd805bc3"


class Lows(unittest.TestCase):
    @unittest.skipUnless(os.uname().machine == "x86_64", "the i386 ABI is x86_64's")
    def test_agent_watch_refuses_another_abi(self):
        # generalist L1: fcntl(F_NOTIFY) by i386's int 0x80 set the watch past the filter; now every call of another
        # ABI is refused (EPERM), and agent.service says SystemCallArchitectures=native
        d = tempfile.mkdtemp(prefix="tpd-j19-")
        self.addCleanup(shutil.rmtree, d, True)
        with open(os.path.join(d, "task"), "w") as f:
            f.write("go\n")
        probe = os.path.join(d, "probe.py")
        with open(probe, "w") as f:
            f.write("import ctypes, fcntl, json, mmap, os\nd = os.open('.', os.O_RDONLY)\n"
                    "m = mmap.mmap(-1, 4096, prot=mmap.PROT_READ | mmap.PROT_WRITE | mmap.PROT_EXEC)\n"
                    "m.write(bytes.fromhex(%r))\n"
                    "f = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int)("
                    "ctypes.addressof(ctypes.c_char.from_buffer(m)))\n"
                    "out = {'getfl': fcntl.fcntl(d, fcntl.F_GETFL) >= 0, 'ia32': f(d, 1026, 4)}\n"
                    "print(json.dumps({'type': 'result', 'subtype': 'success', 'is_error': False, 'num_turns': 1, "
                    "'result': json.dumps(out)}))\n" % IA32_FCNTL)
        # without the filter the i386 call runs here (0: the watch set), so the test means something on this kernel
        r = subprocess.run([sys.executable, "-I", probe], capture_output=True, text=True, timeout=60, cwd=d)
        if r.returncode != 0:
            self.skipTest("int 0x80 doesn't run here (%s)" % r.returncode)
        self.assertEqual(json.loads(json.loads(r.stdout.strip().splitlines()[-1])["result"])["ia32"], 0)
        r = subprocess.run([sys.executable, "-I", os.path.join(VERDICT_DIR, "agent-watch"), os.path.join(d, "task"),
                            sys.executable, "-I", probe], capture_output=True, text=True, timeout=60, cwd=d)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(json.loads(r.stdout.strip().splitlines()[-1])["result"])
        self.assertEqual(out, {"getfl": True, "ia32": -1})
        unit = read("deploy/agent.service")
        self.assertIn("\nSystemCallArchitectures=native\n", unit)

    def test_hook_takes_a_trailing_slash_as_the_broker_does(self):
        # fix reviewer L3: the broker's map takes a trailing / on a repo read's path (judged at the repo); the hook
        # refused it
        for p in ("docs/", "docs//", "/docs/", "docs/x/"):
            for tool in ("get_file_contents", "list_commits", "get_file_blame"):
                to = cli.hook_call(json.dumps({"tool_name": "mcp__github__" + tool,
                                               "tool_input": {"owner": "acme", "repo": "site", "path": p}}))[2]
                self.assertEqual(to, ["github:acme/site"], (tool, p))
        for p in ("docs/./", "a//b/", "../x/"):
            to = cli.hook_call(json.dumps({"tool_name": "mcp__github__get_file_contents",
                                           "tool_input": {"owner": "acme", "repo": "site", "path": p}}))[2]
            self.assertIn(cli.PATH_REFUSED, to, p)
        # and tool-check names them as the hook does
        self.assertEqual(cli.check_dest("github", "get_file_contents", "acme/site/docs/"), "github:acme/site")
        # a write still refuses one, at both routes (its path is where it acts)
        to = cli.hook_call(json.dumps({"tool_name": "mcp__github__delete_file", "tool_input": {
            "owner": "acme", "repo": "site", "path": "docs/", "message": "m", "branch": "b"}}))[2]
        self.assertIn(cli.PATH_REFUSED, to)

    def test_words(self):
        spec = " ".join(read("DAEMON_SPEC_V01.md").split())
        self.assertIn("`reaches_paths`", spec)
        self.assertIn("J18 item 1", spec)
        readme = " ".join(read("README.md").split())
        self.assertIn("`reaches_paths`", readme)
        self.assertIn("replaces the folder whole", readme)
        dep = " ".join(read("DEPLOY.md").split())
        self.assertIn("never while the agent runs", dep)
        self.assertIn("can be forged", dep)


if __name__ == "__main__":
    unittest.main()
