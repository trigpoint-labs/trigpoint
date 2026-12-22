# SPDX-License-Identifier: Apache-2.0
"""J18 fix list: an ask entry inside a folder asks for a write or a delete at the folder's path (item 1, both routes);
the verdict's door part judges only what the door can prove (item 2): refusals (3), its watch (7: seats, the sensor's
pause, the sealed brain, a reply it couldn't check), no call answered (4); the harness's own API failures, and calls
it gave up on, are the unit's end (6)."""
import json
import os
import subprocess
import sys
import time
import unittest

from test_approvals import Base as ApprovalsBase
from test_broker_j15 import AGENT, ago
from test_broker_j16b import HAVE_DOOR, VERDICT, Base, read
from test_broker_j17 import call


class FolderAsk(ApprovalsBase):
    caps_extra = {"tools": {"own": ["github:acme"], "servers": {"github": {
        "push_files": {"class": "write", "to": ["github:acme/*"], "ask": ["github:acme/site/.github/*"]},
        "delete_file": {"class": "delete", "to": ["github:acme/*"], "ask": ["github:acme/site/docs/secret/key.pem"]},
        "create_or_update_file": {"class": "write", "to": ["github:acme/*"],
                                  "ask": ["github:acme/site/.github/workflows/ci.yml"]}}},
        "limits": {"calls_per_min": 200, "asks_per_run": 50, "new_dests_per_run": 50}}}

    def verdict(self, tool, dest, cls, caller):
        kw = {"caller": caller}
        if caller == "broker":
            kw["inp"] = {"owner": "acme", "repo": "site", "path": dest.split("/", 2)[2]}
        return self.D.tool_call("github", tool, [dest], cls, **kw)["verdict"]

    def test_a_folders_path_asks_for_what_lies_under_it(self):
        self.g.start_job_run("trip")
        for caller in ("broker", "tools"):                # the broker's route and the hook's
            for tool, dest, cls, want in (
                    ("push_files", "github:acme/site/.github", "write", "ask"),
                    ("push_files", "github:acme/site/.github/x.yml", "write", "ask"),
                    ("push_files", "github:acme/site/.githubx", "write", "ran"),          # beside it
                    ("delete_file", "github:acme/site/docs", "delete", "ask"),
                    ("delete_file", "github:acme/site/docs/secret", "delete", "ask"),
                    ("delete_file", "github:acme/site/docsx", "delete", "ran"),
                    ("delete_file", "github:acme/site/README.md", "delete", "ran"),
                    ("create_or_update_file", "github:acme/site/.github", "write", "ask"),
                    ("create_or_update_file", "github:acme/site/.github/workflows", "write", "ask")):
                self.assertEqual(self.verdict(tool, dest, cls, caller), want, (caller, tool, dest))


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class DoorPart(Base):
    def run_(self, rows, unit=None):
        t0 = round(ago(60), 3)
        out = []
        for x in rows:
            out += x(t0) if callable(x) else [x]
        self.rows(out)
        return self.verdict(t0, t0 + 10, unit=unit)

    def test_the_doors_watch_is_7(self):
        for kind, f in (("seat_moved", {"seat": "s2"}), ("second_seat", {"seat": "s2", "live": "s1"}),
                        ("pause", {"pause_id": "p1", "scope": "agent", "reason": "sensor: loop"}),
                        ("would_pause", {"tree": "-", "reason": "sensor: loop"}),        # fix L2: on the final reply too
                        ("brain_mismatch", {"asked": "a", "observed": "b"}), ("brain_unreadable", {"stage": "early"}),
                        ("sensor_error", {"err": "KeyError"}),                          # fix L3: a reply withheld
                        ("rows_suppressed", {"count": 3, "kinds": {"second_seat": 3}})):
            self.setUp()
            t0 = round(ago(60), 3)
            self.rows(call(round(t0 + 1, 3)) + call(round(t0 + 2, 3))
                      + [(AGENT, kind, dict(f, ts=round(t0 + 3, 3)))])          # after the run's last good reply
            rc, line, err = self.verdict(t0, t0 + 10)
            self.assertEqual(rc, 7, (kind, line))
        # a seat row before the run, within the look-back, counts (the seat quota hides rows as the refusal one does)
        self.setUp()
        t0 = round(ago(60), 3)
        self.rows([(AGENT, "second_seat", {"seat": "s2", "ts": round(t0 - 5, 3)})] + call(round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 10)[0], 7)
        # the first seat is no flag (every door writes one at its first call)
        self.setUp()
        self.rows([(AGENT, "seat", {"seat": "s1", "ts": round(t0 + 0.5, 3)})] + call(round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 10)[0], 0)

    def test_what_rests_on_the_units_end(self):
        # fix reviewer M1 (a)-(c): a call the harness gave up on (open at the run's end), a client-side relay_broken
        # then a response 200, the harness's calls all failed and one small call answered after them: the door's part
        # reads them good, so the unit's end decides; with the harness's real end (is_error: agent-watch 3) they fail
        bad_end = {"Result": "exit-code", "ExecMainStatus": "3"}
        t = round(ago(60), 3)
        cases = [
            call(round(t + 1, 3)) + [(AGENT, "forwarded", {"lane": "main", "fid": "gave-up", "ts": round(t + 2, 3)})],
            call(round(t + 1, 3)) + [(AGENT, "relay_broken", {"err": "BrokenPipeError", "side": "client",
                                                              "ts": round(t + 2, 3)})] + call(round(t + 2, 3)),
            sum((call(round(t + 1 + i * 0.1, 3), status=401, finish=None, parse_ok=False) for i in range(11)), [])
            + call(round(t + 3, 3)),
        ]
        for rows in cases:
            for unit, want in ((None, 0), (bad_end, 6)):
                self.setUp()
                self.rows(json.loads(json.dumps(rows)))       # write_log takes each row's ts out of it: a copy
                u = None if unit is None else dict(unit, start=t, end=t + 10)
                rc, line, err = self.verdict(t, t + 10, unit=u)
                self.assertEqual(rc, want, (rows[-1], unit, line))

    def test_d_says_what_rests_on_the_units_end(self):
        dep = read("DEPLOY.md")
        part = dep[dep.index("What this doesn't catch"):]
        part = " ".join(part[:part.index("\n\n")].split())
        for words in ("unit's end", "API error", "forge", "signed record", "ptrace"):
            self.assertIn(words, part)
        table = dep[dep.index("# agent-verdict's exit ($rc)"):]
        self.assertRegex(table, r"\n    #   7  ")
        self.assertNotRegex(table[:table.index("\n\n")], r"\n    #   5  ")


class Lows(unittest.TestCase):
    def test_agent_watch_denies_dnotify(self):
        # box BX-L1: fcntl(F_NOTIFY) refused for every process of the run; every other fcntl runs
        import tempfile
        d = tempfile.mkdtemp(prefix="tpd-j18-")
        self.addCleanup(__import__("shutil").rmtree, d, True)
        with open(os.path.join(d, "task"), "w") as f:
            f.write("go\n")
        probe = os.path.join(d, "probe.py")
        with open(probe, "w") as f:
            f.write("import fcntl, json, os\nd = os.open('.', os.O_RDONLY)\nout = {'getfl': fcntl.fcntl(d, "
                    "fcntl.F_GETFL) >= 0}\ntry:\n    fcntl.fcntl(d, fcntl.F_NOTIFY, fcntl.DN_ACCESS)\n"
                    "    out['dnotify'] = 'set'\nexcept OSError as e:\n    out['dnotify'] = e.errno\n"
                    "print(json.dumps({'type': 'result', 'subtype': 'success', 'is_error': False, 'num_turns': 1, "
                    "'result': json.dumps(out)}))\n")
        r = subprocess.run([sys.executable, "-I", os.path.join(os.path.dirname(VERDICT), "agent-watch"),
                            os.path.join(d, "task"), sys.executable, "-I", probe], capture_output=True, text=True,
                           timeout=60, cwd=d)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(json.loads(r.stdout.strip().splitlines()[-1])["result"])
        self.assertEqual(out, {"getfl": True, "dnotify": 1})

    def test_words(self):
        spec = " ".join(read("DAEMON_SPEC_V01.md").split())
        self.assertIn("`login` (no login is held for its server", spec)
        self.assertIn("pin, dest, args, down, login, unknown, busy, checking", " ".join(read("README.md").split()))
        self.assertIn("F_NOTIFY", read("DEPLOY.md"))


if __name__ == "__main__":
    unittest.main()
