# SPDX-License-Identifier: Apache-2.0
"""Joint review J16 (the rig's R1): agent-verdict reads the door's log in constant memory and verifies only what is
new since the last verdict, kept root's alone; a log changed before that point, replaced, cut, or still being
written is never trusted on the kept state."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from kit import ROOT
from test_broker_j15 import AGENT, DOOR_SRC, ago, unit_args

VERDICT = os.path.join(ROOT, "deploy", "agent-verdict")


def write_log(door_dir, rows, start_seq=0, prev=None, append=False, head=True):
    """Rows (agent, type, fields) chained with the door's own code, as the door writes them; the last row's (seq, h)."""
    sys.path.append(DOOR_SRC)                   # appended, never first
    from trigpoint_door.store import GENESIS, canon, mac
    with open(os.path.join(door_dir, "keys", "chain.key"), "rb") as f:
        key = f.read()
    prev = prev or GENESIS
    seq = start_seq - 1
    out = []
    for agent, typ, f in rows:
        seq += 1
        row = {"seq": seq, "ts": f.pop("ts", round(time.time(), 3)), "agent": agent, "type": typ}
        row.update(f)
        row["prev"] = prev
        row["h"] = mac(key, prev, canon({k: v for k, v in row.items() if k != "h"}))
        out.append(canon(row) + "\n")
        prev = row["h"]
    with open(os.path.join(door_dir, "log", "events.jsonl"), "a" if append else "w") as fh:
        fh.write("".join(out))
    if head:
        h = {"seq": seq, "h": prev}
        h["mac"] = mac(key, "head", canon(h))
        with open(os.path.join(door_dir, "log", "head.json"), "w") as fh:
            fh.write(canon(h))
    return seq, prev


def call_rows(n, agent=AGENT, kind="response"):
    out = []
    for i in range(n):
        out += [(agent, "request", {"lane": "main", "model": "m", "body": "b" * 300}),
                (agent, "forwarded", {"lane": "main", "fid": "f%d" % i}),
                (agent, kind, {"lane": "main", "status": 200, "finish": "end_turn", "parse_ok": True,
                               "settles": "f%d" % i} if kind == "response" else
                 # a refused call: the door settles it with a forward_unsent (the call never left the door)
                 {"lane": "main", "asked": "x"}),
                ] + ([] if kind == "response" else [(agent, "forward_unsent", {"fid": "f%d" % i, "why": "refused"})])
    return out


@unittest.skipUnless(os.path.isfile(os.path.join(DOOR_SRC, "trigpoint_door", "store.py")),
                     "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class Stream(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tpd-j16-")
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "keys"))
        os.makedirs(os.path.join(self.d, "log"))
        with open(os.path.join(self.d, "keys", "chain.key"), "wb") as f:
            f.write(os.urandom(32))
        self.state = os.path.join(self.d, "verdict-state")
        self.log = os.path.join(self.d, "log", "events.jsonl")

    def verdict(self, since, until, state=None):
        ua, env = unit_args(os.path.join(self.d, "ends"), {"start": since, "end": until})
        r = subprocess.run([sys.executable, "-I", VERDICT, "--agent", AGENT, "--since", str(since), "--until",
                            str(until), "--door-dir", self.d, "--door-src", DOOR_SRC, "--state-dir",
                            state or self.state] + ua, capture_output=True, text=True, timeout=600, env=env)
        return r.returncode, r.stdout.strip(), r.stderr

    def kept(self):
        [name] = [x for x in os.listdir(self.state) if x.endswith(".json")]
        with open(os.path.join(self.state, name)) as f:
            return json.load(f)

    def test_only_the_new_rows_are_verified_and_the_state_is_roots_alone(self):
        seq, h = write_log(self.d, call_rows(50))
        time.sleep(0.01)
        t0 = time.time()
        time.sleep(0.01)
        seq, h = write_log(self.d, call_rows(2), seq + 1, h, append=True)
        rc, line, err = self.verdict(t0, time.time())
        self.assertEqual(rc, 0, (line, err))
        st = self.kept()
        self.assertEqual((st["seq"], st["offset"]), (seq, os.path.getsize(self.log)))
        self.assertEqual(os.stat(self.state).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(os.path.join(self.state, os.listdir(self.state)[0])).st_mode & 0o777, 0o600)
        # the next run: a refusal after the kept offset reads 3, and the state moves on
        t1 = time.time()
        time.sleep(0.01)
        seq, h = write_log(self.d, call_rows(1, kind="model_refused"), seq + 1, h, append=True)
        rc, line, err = self.verdict(t1, time.time())
        self.assertEqual(rc, 3, (line, err))
        self.assertEqual(self.kept()["seq"], seq)
        self.assertEqual(err, "")                        # the kept part matched: nothing to say
        # a verdict asked again for the first window (before the kept offset) still finds its rows
        self.assertEqual(self.verdict(t0, t1)[0], 0)

    def test_a_row_changed_before_the_kept_offset_reads_2(self):
        seq, h = write_log(self.d, call_rows(20))
        time.sleep(0.01)
        t0 = time.time()
        time.sleep(0.01)
        seq, h = write_log(self.d, call_rows(1), seq + 1, h, append=True)
        self.assertEqual(self.verdict(t0, time.time())[0], 0)
        with open(self.log) as f:
            lines = f.read().splitlines(keepends=True)
        self.assertIn('"forwarded"', lines[4])
        lines[4] = lines[4].replace('"forwarded"', '"Forwarded"')        # an old row, before the kept offset
        with open(self.log, "w") as f:
            f.write("".join(lines))
        rc, line, err = self.verdict(t0, time.time())
        self.assertEqual(rc, 2, (line, err))
        self.assertIn("isn't the one last checked", err)

    def test_a_log_replaced_is_verified_whole_never_trusted_on_the_kept_state(self):
        seq, h = write_log(self.d, call_rows(20))
        t0 = time.time()
        self.assertEqual(self.verdict(min(t0 - 1, ago(60)), time.time())[0], 0)
        # moved aside, and the door starts a new one (as on the rig): checked whole, then believed
        os.rename(self.log, self.log + ".aside")
        t1 = time.time()
        time.sleep(0.01)
        seq2, h2 = write_log(self.d, call_rows(3, kind="model_refused"))
        rc, line, err = self.verdict(t1, time.time())
        self.assertEqual(rc, 3, (line, err))
        self.assertIn("checked whole", err)
        # a replacement as long as the old one whose chain doesn't hold reads 2
        os.rename(self.log + ".aside", self.log)
        with open(self.log) as f:
            data = f.read()
        with open(self.log, "w") as f:
            f.write(data.replace('"response"', '"request"', 1))
        self.assertEqual(self.verdict(t1, time.time())[0], 2)

    def test_a_cut_tail_reads_2(self):
        seq, h = write_log(self.d, call_rows(10))
        t0 = ago(60)
        self.assertEqual(self.verdict(t0, time.time())[0], 0)
        with open(self.log) as f:
            lines = f.read().splitlines(keepends=True)
        with open(self.log, "w") as f:
            f.write("".join(lines[:-2]))                 # the last rows gone; the head still names them
        rc, line, err = self.verdict(t0, time.time())
        self.assertEqual(rc, 2, (line, err))

    def test_a_half_written_last_line_is_never_read(self):
        seq, h = write_log(self.d, call_rows(5))
        time.sleep(0.01)
        t0 = time.time()
        time.sleep(0.01)
        with open(os.path.join(self.d, "log", "head.json")) as f:
            head_before = f.read()
        seq2, h2 = write_log(self.d, [(AGENT, "model_refused", {"lane": "main", "asked": "x"})], seq + 1, h,
                             append=True)
        with open(self.log) as f:
            data = f.read()
        last = data[data.rindex("\n", 0, len(data) - 1) + 1:]
        with open(self.log, "w") as f:
            f.write(data[:len(data) - len(last)] + last[:len(last) // 2])      # the door half way through it
        with open(os.path.join(self.d, "log", "head.json"), "w") as f:
            f.write(head_before)                         # its head not yet written
        rc, line, err = self.verdict(t0, time.time())
        self.assertEqual(rc, 4, (line, err))             # nothing of the agent's in the window yet
        self.assertEqual(self.kept()["offset"], len((data[:len(data) - len(last)]).encode()))
        with open(self.log, "w") as f:
            f.write(data)                                # the line finished, and its head
        write_log(self.d, [], seq2 + 1, h2, append=True)
        rc, line, err = self.verdict(t0, time.time())
        self.assertEqual(rc, 3, (line, err))

    def test_a_state_that_cant_be_kept_leaves_the_verdict_and_says_so(self):
        write_log(self.d, call_rows(3))
        blocker = os.path.join(self.d, "not-a-folder")
        with open(blocker, "w") as f:
            f.write("x")
        rc, line, err = self.verdict(ago(60), time.time(), state=os.path.join(blocker, "state"))
        self.assertEqual(rc, 0, (line, err))
        self.assertIn("the next verdict verifies the log whole again", err)

    def test_memory_stays_bounded_on_a_large_log(self):
        rows = call_rows(24000)                          # 72,000 rows, about 25 MB
        seq, h = write_log(self.d, rows)
        size = os.path.getsize(self.log)
        self.assertGreater(size, 20 << 20)
        probe = ("import resource, subprocess, sys, time\nt = time.monotonic()\n"
                 "r = subprocess.run(sys.argv[1:], capture_output=True)\n"
                 "print(r.returncode, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss, time.monotonic() - t)")
        # the window reaches back no further than this machine has been up (ago): a run starts after the boot
        cmd = [sys.executable, "-I", "-c", probe, sys.executable, "-I", VERDICT, "--agent", AGENT, "--since",
               str(ago(3600)), "--until", str(time.time()), "--door-dir", self.d, "--door-src", DOOR_SRC,
               "--state-dir", self.state] + unit_args(os.path.join(self.d, "ends"), {})[0]

        def env():
            return unit_args(os.path.join(self.d, "ends"), {"start": float(cmd[cmd.index("--since") + 1]),
                                                             "end": float(cmd[cmd.index("--until") + 1])})[1]
        rc, rss_kb, secs = subprocess.run(cmd, capture_output=True, text=True, timeout=600, env=env()).stdout.split()
        self.assertEqual(rc, "0")
        # the whole window is this test's 60,000 rows, all held for the verdict: so the bound is checked on a window
        # that holds none of them, the second run
        # (J16 item 1: past the door's quota window and its margin too, which the verdict reads back over)
        cmd[cmd.index("--since") + 1] = str(time.time() + 13)
        cmd[cmd.index("--until") + 1] = str(time.time() + 14)
        rc2, rss2_kb, secs2 = subprocess.run(cmd, capture_output=True, text=True, timeout=600,
                                             env=env()).stdout.split()
        self.assertEqual(rc2, "4")
        self.assertLess(int(rss2_kb), 40 << 10, rss2_kb)  # 40 MB, the log 25 MB: never held whole
        self.assertLess(float(secs2), float(secs))        # only the prefix hashed, nothing checked again
        # and a full verify of the same log, the state gone, in constant memory too
        shutil.rmtree(self.state)
        rc3, rss3_kb, secs3 = subprocess.run(cmd, capture_output=True, text=True, timeout=600,
                                             env=env()).stdout.split()
        self.assertEqual(rc3, "4")
        self.assertLess(int(rss3_kb), 40 << 10, rss3_kb)


class Deploy(unittest.TestCase):
    def test_words(self):
        with open(os.path.join(ROOT, "DEPLOY.md")) as f:
            dep = f.read()
        self.assertIn("/var/lib/trigpoint-verdict", dep)
        self.assertIn("no rotation", dep)


if __name__ == "__main__":
    unittest.main()
