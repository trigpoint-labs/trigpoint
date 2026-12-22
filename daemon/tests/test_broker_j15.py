# SPDX-License-Identifier: Apache-2.0
"""Joint review J15, the daemon's side: the run's verdict from the door's own record, read as root (item 1:
deploy/agent-verdict; agent-watch advisory, its stop signals a failed run), an ask is marked stopped only by the call
that took its allow (item 2), the agent's unit after AppArmor (item 3), API errors judged by is_error and the agent's
own data never taken for a wrapped result (item 6), and DEPLOY's words."""
import json
import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

from kit import ROOT
from test_approvals import Base

from trigpoint_daemon.core import Refused


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


PAUSED = "[trigpoint-door] This agent is paused by its operator's sensor. Nothing was sent to the model. Stop here and wait."


def result(text, is_error=False, **more):
    return json.dumps(dict({"type": "result", "subtype": "success", "is_error": is_error, "num_turns": 1,
                            "result": text}, **more))


from kit import DOOR_SRC  # noqa: E402
AGENT = "agent1"
FAKE_SYSTEMCTL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fake_systemctl.py")


def booted():
    """When this machine booted, as a wall-clock time: where its monotonic clock reads 0."""
    return time.time() - time.monotonic()


def ago(seconds):
    """A wall-clock time `seconds` back, but never before this machine booted (2 s after it at the earliest): a real
    run starts after the boot, and systemd (the stand-in too) gives a unit's start on the monotonic clock, which
    can't go back past it. A CI runner may have booted a minute ago (12 Dec)."""
    return time.time() - max(0.0, min(seconds, time.monotonic() - 2))


def unit_args(end_dir, unit):
    """The agent's unit's end (J16 item 2), noted as its ExecStopPost=+ notes it, with a stand-in systemctl that
    reports `unit` (a dict: systemd's properties, and start and end as wall-clock times); the verdict's arguments
    that read it. A start or end before this machine booted can't be a real unit's: refused here, plainly, so a
    test never reads it as a unit that didn't run."""
    for k in ("start", "end"):
        if unit.get(k) is not None and unit[k] <= booted() + 0.1:
            raise AssertionError("the test's unit %s (%.3f) is before this machine booted (%.3f): build the run with "
                                 "ago(), never time.time() - N" % (k, unit[k], booted()))
    env = dict(os.environ, TPD_FAKE_UNIT=json.dumps(unit))
    subprocess.run(["/usr/bin/python3", "-I", os.path.join(ROOT, "deploy", "agent-verdict"), "--note-end",
                    "agent.service", "--end-dir", end_dir, "--systemctl", FAKE_SYSTEMCTL], env=env, timeout=60)
    return ["--unit", "agent.service", "--end-dir", end_dir, "--systemctl", FAKE_SYSTEMCTL], env


@unittest.skipUnless(os.path.isfile(os.path.join(DOOR_SRC, "trigpoint_door", "store.py")),
                     "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class Verdict(unittest.TestCase):
    """Item 1 (the coordinator's design): the run's verdict from the door's own record, read as root, never from the
    agent's unit. Any refusal of the agent's harness calls in the run fails it; none answered fails it; a log whose
    chain doesn't hold is "can't tell"; another agent's or another lane's rows don't count."""

    def setUp(self):
        import sys
        self.d = tempfile.mkdtemp(prefix="tpd-j15v-")
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "keys"))
        with open(os.path.join(self.d, "keys", "chain.key"), "wb") as f:
            f.write(os.urandom(32))
        if DOOR_SRC not in sys.path:
            sys.path.append(DOOR_SRC)           # appended, never first
        from trigpoint_door.store import EventLog
        with open(os.path.join(self.d, "keys", "chain.key"), "rb") as f:
            self.log = EventLog(os.path.join(self.d, "log"), f.read(), fsync=False)

    def row(self, agent, type_, **f):
        return self.log.append(agent, type_, **f)

    def verdict(self, since, until, *more):
        # the unit's own end (J16 item 2): a good one, its main process within the run, unless a test says otherwise
        ua, env = unit_args(os.path.join(self.d, "ends"), {"start": since, "end": until})
        r = subprocess.run(["/usr/bin/python3", "-I", os.path.join(ROOT, "deploy", "agent-verdict"), "--agent", AGENT,
                            "--since", str(since), "--until", str(until), "--door-dir", self.d, "--door-src", DOOR_SRC,
                            "--state-dir", os.path.join(self.d, "verdict-state")] + ua + list(more),
                           capture_output=True, text=True, timeout=60, env=env)
        return r.returncode, r.stdout.strip()

    def call(self, agent=AGENT, lane="main", answered=True):
        # as the door writes them: the response settles the forwarded call by its fid (J18 item 2)
        fid = os.urandom(8).hex()
        self.row(agent, "request", lane=lane, model="m")
        self.row(agent, "forwarded", lane=lane, fid=fid)
        if answered:
            self.row(agent, "response", lane=lane, status=200, finish="end_turn", parse_ok=True, settles=fid)

    def test_answered(self):
        t0 = time.time()
        self.call()
        self.call()
        rc, line = self.verdict(t0, time.time())
        self.assertEqual(rc, 0, line)

    def test_a_refusal_then_an_answered_call_is_refused(self):
        t0 = time.time()
        self.row(AGENT, "envelope", level="call", used=32000, limit=8000, what="max output asked")   # no lane
        self.call()                                      # a small call the agent's own process made after
        rc, line = self.verdict(t0, time.time())
        self.assertEqual(rc, 3, line)
        self.assertIn("envelope", line)
        for kind, f in (("model_refused", {"lane": "main", "asked": "x"}), ("daemon_limit", {"lane": "main"}),
                        ("refused", {"lane": "main", "pause_id": "p1"}), ("refusals_suppressed", {"count": 3})):
            t0 = time.time()
            self.call()
            self.row(AGENT, kind, **f)
            self.call()
            self.assertEqual(self.verdict(t0, time.time())[0], 3, kind)

    def test_no_answered_call(self):
        t0 = time.time()
        self.row("agent2", "request", lane="main")       # the door's log, with nothing of this agent's in it
        rc, line = self.verdict(t0 - 1, time.time())
        self.assertEqual(rc, 4, line)
        self.call(answered=False)
        # J18 item 2: a call forwarded and never answered: none answered (4); whether the harness ended on it is the
        # unit's end
        self.assertEqual(self.verdict(t0, time.time())[0], 4)

    def test_other_agents_lanes_and_times_dont_count(self):
        t0 = time.time()
        self.row("agent2", "model_refused", lane="main", asked="x")        # another agent at the door
        self.row(AGENT, "response", lane="cron_reflect", status=500)      # another lane's call (J16: a failed one)
        self.call()
        t1 = time.time()
        time.sleep(0.05)
        self.row(AGENT, "model_refused", lane="main", asked="x")           # after the run ended
        rc, line = self.verdict(t0, t1)
        self.assertEqual(rc, 0, line)
        # J17: a failed call counts only as the run's last (any lane): here the harness's next call was answered
        self.assertEqual(self.verdict(t0, t1, "--lanes", "main,cron_reflect")[0], 0)
        self.assertEqual(self.verdict(t0, time.time())[0], 3)
        # J16 item 1: a refusal of the agent's counts whatever its lane (the door's quota is per agent, not per lane)
        t0 = time.time()
        self.row(AGENT, "daemon_limit", lane="cron_reflect")
        self.call()
        self.assertEqual(self.verdict(t0, time.time())[0], 3)

    def test_a_tampered_chain_is_cant_tell(self):
        t0 = time.time()
        self.row(AGENT, "model_refused", lane="main", asked="x")
        self.call()
        path = os.path.join(self.d, "log", "events.jsonl")
        with open(path) as f:
            lines = f.read().splitlines()
        # the refusal's row taken out, the rest kept: the chain no longer holds
        with open(path, "w") as f:
            f.write("\n".join(lines[1:]) + "\n")
        rc, line = self.verdict(t0, time.time())
        self.assertEqual(rc, 2, line)
        self.assertIn("can't tell", line)
        # and a row edited to read as answered
        with open(path, "w") as f:
            f.write("\n".join([lines[0].replace('"model_refused"', '"response"')] + lines[1:]) + "\n")
        self.assertEqual(self.verdict(t0, time.time())[0], 2)

    def test_the_runners_line_end_to_end(self):
        # D's own lines for the verdict, with the door's folder and source moved to the test's: a run whose harness
        # exits 0 after the door refused its call is a failed run
        dep = read("DEPLOY.md")
        block = dep[dep.index("    t0=$(date +%s.%N)"):dep.index("    # agent-verdict's exit ($rc): 0 is the only good")]
        block = "\n".join(x[4:] for x in block.splitlines())
        # the unit: the harness runs in its place, and the fake systemctl reports its end as a good one in the run
        ends = os.path.join(self.d, "ends")
        block = block.replace("systemctl start agent", 'python3 -I -c "$HARNESS"; s=$(date +%s.%N); '
                              'echo "{\\"start\\": $s, \\"end\\": $s}" > "$TPD_FAKE_UNIT_FILE"; '
                              + '/usr/bin/python3 -I {} --note-end agent.service --end-dir {} --systemctl {}'.format(
                                  os.path.join(ROOT, "deploy", "agent-verdict"), ends, FAKE_SYSTEMCTL))
        block = re.sub(r"while state=.*?\ndone", ":", block, flags=re.S)
        block = block.replace("sleep 12", ":") + "\nexit $rc"
        block = block.replace("--unit agent.service", "--unit agent.service --end-dir %s --systemctl %s" % (
            ends, FAKE_SYSTEMCTL))
        block = block.replace("$D run end JOB --token $T --port 781", ":")
        block = block.replace("/opt/trigpoint-daemon/deploy/agent-verdict", os.path.join(ROOT, "deploy",
                                                                                          "agent-verdict"))
        block = block.replace("/var/lib/trigpoint-door", self.d).replace("/opt/trigpoint-door/src", DOOR_SRC)
        block = block.replace("--door-src " + DOOR_SRC, "--door-src %s --state-dir %s" % (
            DOOR_SRC, os.path.join(self.d, "verdict-state")))
        block = block.replace("--agent AGENT", "--agent " + AGENT)
        harness = ("import sys; sys.path.insert(0, %r)\nfrom trigpoint_door.store import EventLog\n"
                   "log = EventLog(%r, open(%r, 'rb').read(), fsync=False)\n"
                   "log.append(%r, 'request', lane='main'); log.append(%r, 'forwarded', lane='main', fid='f1')\n"
                   # as the door writes them: the response settles the forwarded call by its fid (J24 BX-L1 reads it)
                   "log.append(%r, KIND, lane='main', status=200, finish='end_turn', parse_ok=True, settles='f1')\n") % (DOOR_SRC, os.path.join(self.d, "log"),
                                                            os.path.join(self.d, "keys", "chain.key"), AGENT, AGENT,
                                                            AGENT)
        for kind, want in (("'response'", 0), ("'model_refused'", 3)):
            r = subprocess.run(["/bin/bash", "-c", "set -u\n" + block], capture_output=True, text=True, timeout=60,
                               env={"PATH": "/usr/bin:/bin", "HARNESS": harness.replace("KIND", kind),
                                    "TPD_FAKE_UNIT_FILE": os.path.join(self.d, "unit.json")})
            self.assertEqual(r.returncode, want, (kind, r.stdout, r.stderr, block))


class Watch(unittest.TestCase):
    """agent-watch, advisory now: it streams, judges by is_error and the door's openings, never the agent's words or
    its own data (item 6), and a stop signal is a failed run (box BX-M1 b)."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tpd-j15-")
        self.addCleanup(shutil.rmtree, self.d, True)
        with open(os.path.join(self.d, "agent-run"), "w") as f:
            f.write(read("deploy", "agent-run").replace("/srv/agent/", self.d + "/"))
        shutil.copy(os.path.join(ROOT, "deploy", "agent-watch"), os.path.join(self.d, "agent-watch"))
        with open(os.path.join(self.d, "task.run"), "w") as f:
            f.write("task\n")

    def harness(self, body):
        path = os.path.join(self.d, "harness%d.py" % time.monotonic_ns())
        with open(path, "w") as f:
            f.write("import json, os, signal, subprocess, sys, time\nsys.stdin.read()\n" + body)
        return path

    def start(self, body):
        return subprocess.Popen(["/bin/sh", os.path.join(self.d, "agent-run"), "run", "/usr/bin/python3", "-I",
                                 self.harness(body)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
                                env={"PATH": "/usr/bin:/bin", "TMPDIR": self.d})

    def run_harness(self, body):
        p = self.start(body)
        out, err = p.communicate(timeout=60)
        return p.returncode, out, err

    def test_stop_signals_are_a_failed_run(self):
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
            p = self.start("time.sleep(30)\nprint(%r)\n" % result("Done."))
            time.sleep(1.0)
            t0 = time.monotonic()
            p.send_signal(sig)
            out, err = p.communicate(timeout=30)
            self.assertEqual(p.returncode, 128 + sig, (sig, err))
            self.assertLess(time.monotonic() - t0, 12)

    def test_the_output_is_a_socket_pair(self):
        rc, out, err = self.run_harness("import stat\nprint(json.dumps({'type': 'result', 'is_error': False, "
                                        "'result': 'sock %s' % stat.S_ISSOCK(os.fstat(1).st_mode)}))\n")
        self.assertEqual(rc, 0, err)
        self.assertIn("sock True", out)

    def test_the_agents_words_and_data_never_fail_a_run(self):
        for line in (result("API Error codes are now listed in the README, as you asked."),
                     result("Done.", permission_denials=[{"tool_name": "Write", "tool_use_id": "t1",
                                                          "tool_input": {"content": {"type": "result",
                                                                                     "is_error": False}}}])):
            rc, out, err = self.run_harness("print(%r)\n" % line)
            self.assertEqual(rc, 0, (line, err))
        rc, out, err = self.run_harness("print(%r)\n" % result(
            "API Error: Connection refused - a firewall or proxy may be blocking it (ECONNREFUSED)", is_error=True))
        self.assertEqual(rc, 3, err)
        rc, out, err = self.run_harness("print(%r)\n" % result(PAUSED))
        self.assertEqual(rc, 3, err)
        self.assertIn("the run failed", err)
        rc, out, err = self.run_harness("print(%r)\n" % result("Done.", x=json.loads(result(PAUSED))))
        self.assertEqual(rc, 3, err)
        rc, out, err = self.run_harness("print(%r)\n" % result(
            "Done.", permission_denials=[{"tool_name": json.loads(result(PAUSED))}]))
        self.assertEqual(rc, 3, err)


class Unit(unittest.TestCase):
    def test_the_agents_unit(self):
        a = read("deploy", "agent.service")
        # the coordinator's design: the unit as J14 had it, no root watcher, no capability
        self.assertIn("\nExecStart=/bin/sh /opt/trigpoint-daemon/deploy/agent-run run /usr/local/bin/claude -p "
                      "--output-format json\n", a)
        self.assertNotIn("ExecStart=!", a)
        self.assertIn("\nCapabilityBoundingSet=\n", a)
        self.assertIn("\nUser=agent\n", a)
        # item 3: after AppArmor has loaded the profile it runs under
        self.assertIn("Wants=trigpoint-daemon.service trigpoint-broker.service trigpoint-door.service apparmor.service",
                      a)
        self.assertRegex(a, r"\nAfter=[^\n]*apparmor\.service")
        src = read("deploy", "agent-watch")
        self.assertIn("socket.socketpair(", src)
        self.assertNotIn('"API Error")', src)
        self.assertNotIn("setpriv", src)
        self.assertTrue(os.access(os.path.join(ROOT, "deploy", "agent-verdict"), os.X_OK))


class SharedAsk(Base):
    caps_extra = {"tools": {"own": ["github:acme"], "servers": {"github": {
        "delete_repository": {"class": "delete", "to": ["github:acme/*"], "ask": 1}}},
        "limits": {"calls_per_min": 200}}}

    # item 2 (generalist M1): a call that shared an ask and didn't take its allow can't mark it stopped
    def test_only_the_call_that_took_the_allow_marks_it_stopped(self):
        self.g.start_job_run("trip")
        v = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                             inp={"owner": "acme", "repo": "scratch"}, rid="a" * 16)
        self.assertEqual(v["verdict"], "ask", v)
        aid = v["ask"]
        a = self.D.S["asks"][aid]
        a["status"] = "approved"                         # the owner's allow (signed elsewhere)
        self.assertEqual(self.D.ask_status(aid, caller="broker", rid="a" * 16)["status"], "approved")
        self.assertEqual(self.D.S["asks"][aid]["used_by"], "a" * 16)
        # the other call that shared it (J16 L6: the daemon records the share), after a broker restart: its close is
        # harmless, its stop is no such call
        self.D.S["asks"][aid]["status"] = "waiting"
        v2 = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                              inp={"owner": "acme", "repo": "scratch"}, rid="b" * 16)
        self.assertEqual(v2.get("ask"), aid, v2)
        self.D.S["asks"][aid]["status"] = "used"
        self.assertEqual(self.D.ask_status(aid, gone=True, caller="broker", refuse="restart", rid="b" * 16)["status"],
                         "used")
        with self.assertRaises(Refused):
            self.D.broker_stopped(ask=aid, refuse="restart", rid="b" * 16)
        with self.assertRaises(Refused):
            self.D.broker_stopped(ask=aid, refuse="restart")
        with self.assertRaises(Refused):
            self.D.broker_confirm(ask=aid, rid="b" * 16)
        self.assertEqual(self.D.S["asks"][aid]["status"], "used")
        # the call that took it can
        self.assertEqual(self.D.broker_stopped(ask=aid, refuse="restart", rid="a" * 16), {"ok": True})


class Deploy(unittest.TestCase):
    def test_words(self):
        dep = read("DEPLOY.md")
        self.assertIn("deploy/agent-verdict --agent AGENT", dep)
        self.assertIn("A run is good only if every judge says good", dep)
        self.assertNotIn("advisory", dep[dep.index("**The runner.**"):dep.index("## A standby approver")])
        self.assertNotIn("ExecStart=!", dep)
        self.assertNotIn("startswith(OPENINGS)", dep)
        spec = read("DAEMON_SPEC_V01.md")
        self.assertIn("J15", spec)
        readme = read("README.md")
        self.assertNotIn('"cron"', readme.split("\n## ")[0])


if __name__ == "__main__":
    unittest.main()
