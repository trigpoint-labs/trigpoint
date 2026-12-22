# SPDX-License-Identifier: Apache-2.0
"""J16 fix list (the fix reviewer's): a run is good only if every judge says good, the door's record and the unit's own
end. Item 1: a refusal hidden by the door's per-agent refusal quota (a flood just before or in the run) fails the run;
the quota's window is read from the door's pinned source. Item 2: a call the API answered with an error, or that
failed at the door, fails the run; and so does a unit that didn't end well (agent-verdict --unit). Lows: the head read
first (L1), the runner refuses a unit still running (L3), the exits in one table."""
import http.client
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

from kit import ROOT, free_port
from test_approvals import Base as ApprovalsBase
from test_broker_j15 import AGENT, DOOR_SRC, FAKE_SYSTEMCTL, ago, booted, unit_args
from trigpoint_daemon.core import Refused
from test_broker_j16 import call_rows, write_log

VERDICT = os.path.join(ROOT, "deploy", "agent-verdict")
HAVE_DOOR = os.path.isfile(os.path.join(DOOR_SRC, "trigpoint_door", "store.py"))


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


class Base(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tpd-j16b-")
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "keys"))
        os.makedirs(os.path.join(self.d, "log"))
        with open(os.path.join(self.d, "keys", "chain.key"), "wb") as f:
            f.write(os.urandom(32))
        self.state = os.path.join(self.d, "verdict-state")
        self.seq, self.h = -1, None

    def rows(self, rows, head=True):
        """Append rows (agent, type, fields with ts if wanted), chained as the door does."""
        self.seq, self.h = write_log(self.d, rows, self.seq + 1, self.h, append=True, head=head)

    def verdict(self, since, until, agent=AGENT, unit=None, door_src=DOOR_SRC, door_dir=None, more=()):
        unit = {"start": since, "end": until} if unit is None else unit
        ua, env = unit_args(os.path.join(self.d, "ends"), unit)
        r = subprocess.run([sys.executable, "-I", VERDICT, "--agent", agent, "--since", repr(since), "--until",
                            repr(until), "--door-dir", door_dir or self.d, "--door-src", door_src, "--state-dir",
                            self.state] + ua + list(more), capture_output=True, text=True, timeout=600, env=env)
        return r.returncode, r.stdout.strip(), r.stderr

    def answered(self, n=2, ts=None):
        rows = call_rows(n)
        if ts is not None:
            for _, _, f in rows:
                f["ts"] = ts
        return rows


def flood(ts, n=20, kind="endpoint_refused", agent=AGENT):
    """A refusal flood's rows, as the door writes them for pass-less GETs to /a/AGENT/...: no lane."""
    return [(agent, kind, {"ts": round(ts + i * 0.001, 3), "method": "GET", "path_hash": "0" * 16}) for i in range(n)]


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class Quota(Base):
    """Item 1: every row of the agent's refusal kinds, whatever its lane, in [t0 - window - 1 s, t1] fails the run."""

    def test_a_flood_in_the_run_hides_nothing(self):
        t0 = ago(30)
        # the harness's answered calls, a flood of pass-less GETs, then the harness's call refused and suppressed:
        # no row of its own (the door's 21st in the window)
        self.rows(self.answered(2, ts=round(t0 + 1, 3)) + flood(t0 + 2))
        rc, line, err = self.verdict(t0, t0 + 5)
        self.assertEqual(rc, 3, (line, err))
        self.assertIn("endpoint_refused", line)

    def test_a_flood_just_before_the_run_fails_it(self):
        t0 = ago(30)
        self.rows(flood(t0 - 6) + self.answered(2, ts=round(t0 + 1, 3)))
        rc, line, err = self.verdict(t0, t0 + 5)
        self.assertEqual(rc, 3, (line, err))

    def test_a_flood_starting_exactly_one_window_before_still_fails(self):
        t0 = round(ago(30), 3)
        # the window's first row (always written) exactly REFUSAL_WINDOW (10 s) before t0, the rest a moment later
        self.rows([(AGENT, "endpoint_refused", {"ts": round(t0 - 10.0, 3), "method": "GET"})] + flood(t0 - 9.9, 19)
                  + self.answered(2, ts=round(t0 + 1, 3)))
        rc, line, err = self.verdict(t0, t0 + 5)
        self.assertEqual(rc, 3, (line, err))
        # and one row alone at the edge, with the door's rounding and the runner's clock read (the 1 s margin)
        self.setUp()
        self.rows([(AGENT, "endpoint_refused", {"ts": round(t0 - 10.9, 3), "method": "GET"})]
                  + self.answered(2, ts=round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 5)[0], 3)

    def test_a_refusal_older_than_the_window_doesnt_count(self):
        t0 = ago(30)
        self.rows(flood(t0 - 11.5) + self.answered(2, ts=round(t0 + 1, 3)))
        rc, line, err = self.verdict(t0, t0 + 5)
        self.assertEqual(rc, 0, (line, err))

    def test_every_refusal_kind_counts_whatever_its_lane(self):
        kinds = [("endpoint_refused", {}), ("request_invalid", {"why": "length"}), ("auth_refused", {"lane": "main"}),
                 ("call_refused", {"lane": "cron_reflect", "count": 3}), ("daemon_limit", {"lane": "walk"}),
                 ("envelope", {"level": "day", "used": 9, "limit": 5}), ("refusals_suppressed", {"count": 7}),
                 ("rows_suppressed", {"count": 4, "kinds": {"envelope": 4}}), ("upstream_missing", {"lane": "x"})]
        for kind, f in kinds:
            self.setUp()
            t0 = ago(30)
            self.rows([(AGENT, kind, dict(f, ts=round(t0 - 3, 3)))] + self.answered(2, ts=round(t0 + 1, 3)))
            self.assertEqual(self.verdict(t0, t0 + 5)[0], 3, kind)
        # another quota's suppressed rows that aren't refusals or failures (lineage) don't
        self.setUp()
        t0 = ago(30)
        self.rows([(AGENT, "rows_suppressed", {"ts": round(t0 + 1, 3), "count": 4, "kinds": {"branch": 4}})]
                  + self.answered(2, ts=round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 5)[0], 0)

    def test_another_agents_flood_doesnt_count(self):
        t0 = ago(30)
        self.rows(flood(t0 + 1, agent="agent2") + self.answered(2, ts=round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 5)[0], 0)

    def test_the_doors_agentless_refusals_count(self):
        # a refusal the door can't put to an agent yet ("-": a connection past its cap, a request line too long, a
        # name that isn't an agent's) may be the harness's own call: a process the agent left running can hold the
        # door's connections
        for kind, f in (("connection_refused", {"why": "too many connections at once"}),
                        ("connection_error", {"err": "ConnectionResetError"}),
                        ("request_invalid", {"why": "headers too long"}), ("endpoint_refused", {"method": "GET"}),
                        ("refusals_suppressed", {"count": 9})):
            self.setUp()
            t0 = ago(30)
            self.rows([("-", kind, dict(f, ts=round(t0 - 2, 3)))] + self.answered(2, ts=round(t0 + 1, 3)))
            self.assertEqual(self.verdict(t0, t0 + 5)[0], 3, kind)
        self.setUp()
        t0 = ago(30)
        self.rows([("-", "lift", {"ts": round(t0 + 1, 3)})] + self.answered(2, ts=round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 5)[0], 0)


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class QuotaFromSource(Base):
    """The window's length and the peer interval are the door's own, read from its pinned core.py; not found, can't
    tell."""

    def door_copy(self, edit):
        src = os.path.join(self.d, "door-src")
        os.makedirs(os.path.join(src, "trigpoint_door"))
        for name in ("__init__.py", "store.py"):
            shutil.copy(os.path.join(DOOR_SRC, "trigpoint_door", name), os.path.join(src, "trigpoint_door", name))
        with open(os.path.join(DOOR_SRC, "trigpoint_door", "core.py")) as f:
            core = f.read()
        with open(os.path.join(src, "trigpoint_door", "core.py"), "w") as f:
            f.write(edit(core))
        return src

    def test_a_longer_window_reads_back_further(self):
        src = self.door_copy(lambda c: c.replace("REFUSAL_ROWS, REFUSAL_WINDOW = 20, 10.0",
                                                 "REFUSAL_ROWS, REFUSAL_WINDOW = 20, 30.0"))
        t0 = ago(60)
        self.rows(flood(t0 - 25) + self.answered(2, ts=round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 5, door_src=DOOR_SRC)[0], 0)
        self.assertEqual(self.verdict(t0, t0 + 5, door_src=src)[0], 3)

    def test_a_longer_peer_interval_reads_back_further(self):
        src = self.door_copy(lambda c: c.replace('if now - st["last"] >= 10:', 'if now - st["last"] >= 40:'))
        t0 = ago(60)
        self.rows([(AGENT, "call_refused", {"ts": round(t0 - 35, 3), "lane": "main", "count": 1})]
                  + self.answered(2, ts=round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 5, door_src=DOOR_SRC)[0], 0)
        self.assertEqual(self.verdict(t0, t0 + 5, door_src=src)[0], 3)

    def test_a_source_without_them_is_cant_tell(self):
        t0 = ago(30)
        self.rows(self.answered(2, ts=round(t0 + 1, 3)))
        for edit in (lambda c: c.replace("REFUSAL_ROWS, REFUSAL_WINDOW = 20, 10.0", "REFUSAL_ROWS = 20"),
                     lambda c: c.replace('if now - st["last"] >= 10:', 'if now - st["last"] >= PEER_S:'),
                     lambda c: c.replace("REFUSAL_ROWS, REFUSAL_WINDOW = 20, 10.0", "REFUSAL_ROWS, REFUSAL_WINDOW = 20, '10'")):
            shutil.rmtree(os.path.join(self.d, "door-src"), True)
            rc, line, err = self.verdict(t0, t0 + 5, door_src=self.door_copy(edit))
            self.assertEqual(rc, 2, line)
            self.assertIn("can't tell", line)


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class Failed(Base):
    """Item 2: a call the API answered with an error, or one the door couldn't settle, fails the run (5)."""

    def test_error_statuses_and_the_doors_failure_rows(self):
        # J18 item 2: the door's part judges only what the door can prove. An upstream failure after answered calls
        # isn't one of those (the unit's end says whether the harness ended on it): 0 here
        for kind, f in [("response", {"lane": "main", "status": 401}), ("response", {"lane": "main", "status": 529}),
                        ("response", {"lane": "main", "status": 429}), ("response", {"lane": "main"}),
                        ("forward_unsent", {"fid": "f", "why": "x"}), ("reply_cut", {"lane": "main", "why": "big"}),
                        ("relay_broken", {"err": "x", "side": "upstream"}), ("upstream_unreachable", {}),
                        ("upstream_redirect", {"status": 302}), ("client_gone", {"lane": "main"}),
                        ("rows_suppressed", {"count": 5, "kinds": {"upstream_unreachable": 5}})]:
            self.setUp()
            t0 = ago(30)
            self.rows(self.answered(2, ts=round(t0 + 1, 3)) + [(AGENT, kind, dict(f, ts=round(t0 + 2, 3)))])
            self.assertEqual(self.verdict(t0, t0 + 5)[0], 0, (kind, f))
        # nor are calls the door couldn't settle or hand back: real Claude Code leaves them in runs it recovered from
        # (a connection blip, a call it timed out and made again), so they rest on the unit's end too
        for kind, f in [("forward_unsettled", {"fid": "f", "why": "x"}), ("relay_broken", {"err": "x", "side": "client"}),
                        ("forwarded", {"lane": "main", "fid": "open-one"})]:
            self.setUp()
            t0 = ago(30)
            self.rows(self.answered(2, ts=round(t0 + 1, 3)) + [(AGENT, kind, dict(f, ts=round(t0 + 2, 3)))])
            self.assertEqual(self.verdict(t0, t0 + 5)[0], 0, (kind, f))


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class UnitEnd(Base):
    """Item 2: the unit's own end is the second judge; it can fail a run, never make one good."""

    def setUp(self):
        Base.setUp(self)
        self.t0 = ago(30)
        self.rows(self.answered(2, ts=round(self.t0 + 1, 3)))

    def test_a_good_end_and_a_good_record(self):
        rc, line, err = self.verdict(self.t0, self.t0 + 5, unit={"start": self.t0 + 0.2, "end": self.t0 + 4})
        self.assertEqual(rc, 0, (line, err))

    def test_a_bad_end_fails_the_run(self):
        t0, t1 = self.t0, self.t0 + 5
        for unit in ({"Result": "exit-code", "ExecMainStatus": "3", "start": t0, "end": t1},    # agent-watch: is_error
                     {"Result": "exit-code", "ExecMainStatus": "143", "start": t0, "end": t1},  # a signal, trapped
                     {"Result": "signal", "ExecMainCode": "2", "ExecMainStatus": "9", "start": t0, "end": t1},
                     {"Result": "core-dump", "ExecMainCode": "3", "ExecMainStatus": "11", "start": t0, "end": t1},
                     {"ActiveState": "active", "start": t0},                                    # still running
                     {"ActiveState": "deactivating", "start": t0, "end": t1},
                     {"start": max(t0 - 300, booted() + 0.3),     # the last run's success: no start in this one
                      "end": max(t0 - 200, booted() + 0.6)},
                     {},                                                # never started since boot
                     {"start": t0, "end": t1 + 60}):                    # ended after the runner said it had
            rc, line, err = self.verdict(t0, t1, unit=unit)
            self.assertEqual(rc, 6, (unit, line))
            self.assertIn("the unit's own end wasn't good", line)

    def test_unreadable_state_fails_the_run(self):
        r = subprocess.run([sys.executable, "-I", VERDICT, "--agent", AGENT, "--since", str(self.t0), "--until",
                            str(self.t0 + 5), "--door-dir", self.d, "--door-src", DOOR_SRC, "--state-dir", self.state,
                            "--unit", "agent.service", "--systemctl", os.path.join(self.d, "no-such-systemctl")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 6, r.stdout)

    def test_the_end_is_noted_by_root_as_the_unit_stops(self):
        # systemd unloads a unit that ended well and nothing refers to, its Result with it: the unit's own
        # ExecStopPost=+ notes it while it is still loaded, and the verdict reads the note
        unit = read("deploy", "agent.service")
        self.assertIn("\nExecStopPost=+/usr/bin/python3 -I /opt/trigpoint-daemon/deploy/agent-verdict --note-end "
                      "agent.service\n", unit)
        ua, env = unit_args(os.path.join(self.d, "ends"), {"start": self.t0 + 0.5, "end": self.t0 + 4})
        [note] = os.listdir(os.path.join(self.d, "ends"))
        self.assertEqual(os.stat(os.path.join(self.d, "ends", note)).st_mode & 0o777, 0o600)
        self.assertEqual(os.stat(os.path.join(self.d, "ends")).st_mode & 0o777, 0o700)
        # unloaded since (the stand-in reports what systemctl shows then: inactive, nothing more): still good
        env = dict(env, TPD_FAKE_UNIT=json.dumps({"Result": "success", "ExecMainCode": "0"}))
        r = subprocess.run([sys.executable, "-I", VERDICT, "--agent", AGENT, "--since", str(self.t0), "--until",
                            str(self.t0 + 5), "--door-dir", self.d, "--door-src", DOOR_SRC, "--state-dir", self.state]
                           + ua, capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(r.returncode, 0, r.stdout)

    def test_no_note_or_a_note_not_roots_alone_fails_the_run(self):
        args = [sys.executable, "-I", VERDICT, "--agent", AGENT, "--since", str(self.t0), "--until", str(self.t0 + 5),
                "--door-dir", self.d, "--door-src", DOOR_SRC, "--state-dir", self.state, "--unit", "agent.service",
                "--end-dir", os.path.join(self.d, "ends"), "--systemctl", FAKE_SYSTEMCTL]
        env = dict(os.environ, TPD_FAKE_UNIT="{}")
        r = subprocess.run(args, capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(r.returncode, 6, r.stdout)
        self.assertIn("wasn't noted", r.stdout)
        unit_args(os.path.join(self.d, "ends"), {"start": self.t0 + 0.5, "end": self.t0 + 4})
        os.chmod(os.path.join(self.d, "ends"), 0o755)
        r = subprocess.run(args, capture_output=True, text=True, timeout=60, env=env)
        self.assertEqual(r.returncode, 6, r.stdout)

    def test_the_unit_is_required(self):
        r = subprocess.run([sys.executable, "-I", VERDICT, "--agent", AGENT, "--since", str(self.t0), "--until",
                            str(self.t0 + 5), "--door-dir", self.d, "--door-src", DOOR_SRC, "--state-dir", self.state],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2)

    def test_the_doors_failure_is_named_first(self):
        self.rows([(AGENT, "model_refused", {"lane": "main", "asked": "x", "ts": round(self.t0 + 2, 3)})])
        rc, line, err = self.verdict(self.t0, self.t0 + 5, unit={"Result": "exit-code", "ExecMainStatus": "3",
                                                                 "start": self.t0, "end": self.t0 + 5})
        self.assertEqual(rc, 3, line)
        self.assertIn("the unit's own end wasn't good", line)


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class HeadFirst(Base):
    """L1: the door writes a row, then its head. The head is read first and the log checked up to it."""

    def test_a_row_written_before_its_head_is_left_for_the_next_verdict(self):
        t0 = ago(30)
        self.rows(self.answered(2, ts=round(t0 + 1, 3)))
        upto = self.seq
        self.rows([(AGENT, "response", {"lane": "cron_reflect", "status": 200, "finish": "end_turn", "parse_ok": True})],
                  head=False)   # mid-append
        rc, line, err = self.verdict(t0, t0 + 5)
        self.assertEqual(rc, 0, (line, err))
        [name] = [x for x in os.listdir(self.state) if x.endswith(".json")]
        with open(os.path.join(self.state, name)) as f:
            self.assertEqual(json.load(f)["seq"], upto)
        # its head written: the next verdict reads on from there
        self.rows([(AGENT, "response", {"lane": "cron_reflect", "status": 200, "finish": "end_turn", "parse_ok": True})])
        rc, line, err = self.verdict(t0, t0 + 5)
        self.assertEqual(rc, 0, (line, err))
        with open(os.path.join(self.state, name)) as f:
            self.assertEqual(json.load(f)["seq"], self.seq)
        self.assertNotIn("whole", err)

    def test_a_cut_tail_and_a_missing_head_are_cant_tell(self):
        t0 = ago(30)
        self.rows(self.answered(2, ts=round(t0 + 1, 3)))
        path = os.path.join(self.d, "log", "events.jsonl")
        with open(path) as f:
            lines = f.read().splitlines(keepends=True)
        with open(path, "w") as f:
            f.write("".join(lines[:-1]))
        self.assertEqual(self.verdict(t0, t0 + 5)[0], 2)
        with open(path, "w") as f:
            f.write("".join(lines))
        os.unlink(os.path.join(self.d, "log", "head.json"))
        shutil.rmtree(self.state, True)
        self.assertEqual(self.verdict(t0, t0 + 5)[0], 2)

    def test_a_door_writing_while_the_verdict_reads(self):
        sys.path.append(DOOR_SRC)               # appended, never first
        from trigpoint_door.store import EventLog
        with open(os.path.join(self.d, "keys", "chain.key"), "rb") as f:
            log = EventLog(os.path.join(self.d, "log"), f.read(), fsync=False)
        t0 = time.time()
        for i in range(3000):
            log.append(AGENT, "response" if i % 2 else "forwarded", lane="main", status=200, finish="end_turn",
                       parse_ok=True, fid="f%d" % (i // 2), settles="f%d" % (i // 2), pad="x" * 200)
        t1 = time.time()
        stop = []

        def writer():
            while not stop:
                log.append(AGENT, "response", lane="cron_reflect", status=200, finish="end_turn", parse_ok=True)
        th = threading.Thread(target=writer)
        th.start()
        try:
            codes = [self.verdict(t0, t1, unit={"start": t0, "end": t1})[0] for _ in range(8)]
        finally:
            stop.append(1)
            th.join()
        self.assertEqual(codes, [0] * 8)


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class RealDoor(Base):
    """The fix reviewer's scenes against a real door (trigpoint-door, in this process) and its scripted upstream, on the
    tests' own ports."""

    def setUp(self):
        Base.setUp(self)
        for p in (DOOR_SRC, os.path.join(DOOR_SRC, "tests")):
            if p not in sys.path:
                sys.path.insert(0, p)
        import scripted_upstream
        import test_v05
        self.V = test_v05
        up_port = free_port()
        self.up = scripted_upstream.start(up_port)          # serving on its own thread
        self.addCleanup(self.up.server_close)
        self.addCleanup(self.up.shutdown)
        door = os.path.join(self.d, "door")
        os.makedirs(door)
        self.cfg = test_v05.make_cfg(door, up_port, port=free_port(),
                                     agent_extra={"envelope": {"per_call_out": 1000}})
        self.run_ = test_v05.Running(self.cfg)
        self.addCleanup(self.run_.stop)
        self.door = door

    def get(self, path):
        c = http.client.HTTPConnection("127.0.0.1", self.cfg["port"], timeout=5)
        c.request("GET", path)
        r = c.getresponse()
        r.read()
        c.close()
        return r.status

    def call(self, max_tokens=500, spec=None):
        V = self.V
        return V.post(self.cfg["port"], "main", V.oai([{"role": "user", "content": "q"}], max_tokens=max_tokens),
                      headers=V.spec_hdr(spec or {"text": "fine"}))

    def test_v1_a_flood_then_the_harness_refused_reads_refused(self):
        t0 = time.time()
        for _ in range(2):
            self.assertEqual(self.call()[0], 200)
        for i in range(20):
            self.get("/a/twin/main/v1/x%d" % i)                # the agent's own process: no pass needed
        st, data = self.call(max_tokens=5000)                  # over the per-call cap: refused, and suppressed
        self.assertIn(b"per-call cap", data)                   # the door's refusal, in the model's place
        time.sleep(0.2)
        t1 = time.time()
        own = [r for r in self.run_.door.log.rows() if r["agent"] == "twin" and r["type"] == "envelope"]
        self.assertEqual(own, [])                              # the harness's refusal left no row of its own
        rc, line, err = self.verdict(t0, t1, agent="twin", door_dir=self.door)
        self.assertEqual(rc, 3, (line, err))

    def test_v1_a_flood_before_the_run(self):
        for i in range(20):
            self.get("/a/twin/main/v1/x%d" % i)
        time.sleep(0.3)
        t0 = time.time()
        self.assertEqual(self.call()[0], 200)
        self.assertIn(b"per-call cap", self.call(max_tokens=5000)[1])
        t1 = time.time()
        self.assertEqual([r for r in self.run_.door.log.rows() if r["agent"] == "twin" and r["type"] == "envelope"],
                         [])
        rc, line, err = self.verdict(t0, t1, agent="twin", door_dir=self.door)
        self.assertEqual(rc, 3, (line, err))

    def test_v2_an_expired_key_or_an_overloaded_api_fails_the_run(self):
        for status in (401, 529):
            t0 = time.time()
            for _ in range(3):                                  # Claude Code's retries of its one call
                self.call(spec={"status": status})
            t1 = time.time()
            rc, line, err = self.verdict(t0, t1, agent="twin", door_dir=self.door)
            # J18 item 2: no call answered at the door (4); the harness's is_error would fail its unit too
            self.assertEqual(rc, 4, (status, line, err))
            time.sleep(0.05)
        t0 = time.time()
        self.call()
        self.assertEqual(self.verdict(t0, time.time(), agent="twin", door_dir=self.door)[0], 0)


class RidlessStop(ApprovalsBase):
    """L6: a stop note a broker from before J15 wrote has no rid. It is the taker's when no other call shared the ask
    (only the call that took an allow writes one), so it is taken; for an ask another call shared, never."""
    caps_extra = {"tools": {"own": ["github:acme"], "servers": {"github": {
        "delete_repository": {"class": "delete", "to": ["github:acme/*"], "ask": 1}}},
        "limits": {"calls_per_min": 200}}}

    def taken(self):
        self.g.start_job_run("trip")
        v = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                             inp={"owner": "acme", "repo": "scratch"}, rid="a" * 16)
        aid = v["ask"]
        self.D.S["asks"][aid]["status"] = "approved"     # the owner's allow (signed elsewhere)
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid="a" * 16)["status"], "approved")
        return aid

    def test_a_ridless_stop_for_an_ask_no_other_call_shared(self):
        aid = self.taken()
        self.assertEqual(self.D.broker_stopped(ask=aid, refuse="restart"), {"ok": True})
        self.assertEqual(self.D.S["asks"][aid]["status"], "stopped")
        with self.assertRaises(Refused):                 # once
            self.D.broker_stopped(ask=aid, refuse="restart")

    def test_never_for_a_shared_ask(self):
        self.g.start_job_run("trip")
        v = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                             inp={"owner": "acme", "repo": "scratch"}, rid="a" * 16)
        v2 = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                              inp={"owner": "acme", "repo": "scratch"}, rid="b" * 16)
        self.assertEqual(v["ask"], v2["ask"])
        aid = v["ask"]
        self.D.S["asks"][aid]["status"] = "approved"
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid="a" * 16)["status"], "approved")
        with self.assertRaises(Refused):
            self.D.broker_stopped(ask=aid, refuse="restart")
        with self.assertRaises(Refused):
            self.D.broker_stopped(ask=aid, refuse="restart", rid="b" * 16)
        self.assertEqual(self.D.S["asks"][aid]["status"], "used")
        self.assertEqual(self.D.broker_stopped(ask=aid, refuse="restart", rid="a" * 16), {"ok": True})


class Runner(unittest.TestCase):
    """D's runner block: the unit checked before its start (L3), and the exits in one table, 0 the only good one."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tpd-j16b-r-")
        self.addCleanup(shutil.rmtree, self.d, True)
        dep = read("DEPLOY.md")
        self.block = dep[dep.index("    D=/opt/trigpoint-daemon/bin/trigpoint-daemon; T=/etc/trigpoint/runner.token"):
                         dep.index("\nA run is good only if every judge says good")]

    def test_a_unit_still_running_is_never_started_again(self):
        pre = "\n".join(x[4:] for x in self.block.splitlines()[:4])
        pre = pre.replace("systemctl show", FAKE_SYSTEMCTL + " show").replace("$D run start JOB --token $T --port 781",
                                                                              "echo started")
        for state, ok in (("active", False), ("activating", False), ("deactivating", False), ("reloading", False),
                          ("inactive", True), ("failed", True)):
            r = subprocess.run(["/bin/bash", "-c", "set -u\n" + pre], capture_output=True, text=True, timeout=30,
                               env={"PATH": "/usr/bin:/bin", "TPD_FAKE_UNIT": json.dumps({"ActiveState": state})})
            self.assertEqual(r.returncode == 0 and "started" in r.stdout, ok, (state, r.stdout, r.stderr, pre))

    def test_the_wait_ends_only_when_the_unit_has(self):
        lines = self.block.splitlines()
        a = [i for i, x in enumerate(lines) if x.startswith("    while state=")][0]
        b = [i for i, x in enumerate(lines) if x == "    done"][0]
        loop = "i=0\n" + "\n".join(x[4:] for x in lines[a:b + 1])
        loop = loop.replace("systemctl show", FAKE_SYSTEMCTL + " show").replace("sleep 2", "exit 7")
        for state, waits in (("active", True), ("activating", True), ("deactivating", True), ("inactive", False),
                             ("failed", False)):
            r = subprocess.run(["/bin/bash", "-c", loop], capture_output=True, text=True, timeout=30,
                               env={"PATH": "/usr/bin:/bin", "TPD_FAKE_UNIT": json.dumps({"ActiveState": state})})
            self.assertEqual(r.returncode == 7, waits, state)

    def test_the_exits_in_one_table(self):
        self.assertIn("--unit agent.service", self.block)
        table = self.block[self.block.index("# agent-verdict's exit ($rc): 0 is the only good run"):]
        for code in "023467":                             # J18 item 2: 5 went, 7 came
            self.assertRegex(table, r"\n    #   %s  " % code)
        self.assertNotIn("advisory", read("DEPLOY.md"))
        for p in (("deploy", "agent-verdict"), ("deploy", "agent-watch"), ("deploy", "agent-run"),
                  ("deploy", "agent.service"), ("DAEMON_SPEC_V01.md",)):
            self.assertNotIn("advisory", read(*p), p)
        self.assertIn("A run is good only if every judge says good", read("DAEMON_SPEC_V01.md"))
        self.assertTrue(re.search(r"reserved jobs.*agent name of\s+their own", read("DEPLOY.md"), re.S))
        self.assertIn("wall-clock", read("DEPLOY.md"))


if __name__ == "__main__":
    unittest.main()
