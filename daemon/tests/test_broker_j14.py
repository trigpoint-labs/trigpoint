# SPDX-License-Identifier: Apache-2.0
"""Joint review J14, the daemon's side: agent-run's verdict (item 1: every refusal the door gives, never the agent's
own words, never a process the agent leaves running, its output to the log as it comes), the agent's unit (items 2,
4 and the model names), a server down at the broker passes (low), a send signed as a write counts as a send (low),
and DEPLOY's words."""
import json
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from kit import ROOT
from test_approvals import Base

from trigpoint_daemon import tools as T


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


# the door's fixed texts (trigpoint-door, trigpoint_door/core.py), filled in as the door fills them
PAUSE_TEXT = ("[trigpoint-door] This agent is paused by its operator's sensor. Nothing was sent to the model. "
              "Stop here and wait. Pause id {pid}. Reason: {reason}.")
DAEMON_REFUSED_TEXT = ("[trigpoint] The door did not send this call to the model. {line} Wait for the owner; asking "
                       "again changes nothing.")
CALL_REFUSED_TEXT = ("[trigpoint-door] The door did not send this call to the model: {why}. Nothing else is paused. "
                     "Ask your operator if this is unexpected.")
REFUSED = {
    "cap": CALL_REFUSED_TEXT.format(why="the request asks for more output than this agent's per-call cap (8000)"),
    "model": CALL_REFUSED_TEXT.format(why="the model asked for is not on this agent's list"),
    "day": CALL_REFUSED_TEXT.format(why="the day envelope is spent (usd 5.0 of 5.0)"),
    "pause": PAUSE_TEXT.format(pid="p1", reason="a test"),
    "daemon": DAEMON_REFUSED_TEXT.format(line="The day's limit is reached."),
}


def result(text, is_error=False):
    return json.dumps({"type": "result", "subtype": "success", "is_error": is_error, "num_turns": 1, "result": text})


class AgentWatch(unittest.TestCase):
    """Item 1 (fix reviewer M1, box BX-M1): a run the door refused is a failed run, whatever the refusal; the agent's
    own words never fail one; a process the agent leaves running can't make a failed run read as done; the output goes
    to the log as it comes (box BX-L5)."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="tpd-j14-")
        self.addCleanup(shutil.rmtree, self.d, True)
        os.chmod(self.d, 0o755)                          # the harness runs as the agent's user (here nobody): J15 1
        with open(os.path.join(self.d, "agent-run"), "w") as f:
            f.write(read("deploy", "agent-run").replace("/srv/agent/", self.d + "/").replace(
                "AGENT_USER=agent", "AGENT_USER=nobody").replace("AGENT_GROUP=agent", "AGENT_GROUP=nogroup"))
        shutil.copy(os.path.join(ROOT, "deploy", "agent-watch"), os.path.join(self.d, "agent-watch"))
        with open(os.path.join(self.d, "task.run"), "w") as f:
            f.write("task\n")

    def harness(self, body):
        path = os.path.join(self.d, "harness%d.py" % time.monotonic_ns())
        with open(path, "w") as f:
            f.write("import os, subprocess, sys, time\nsys.stdin.read()\n" + body)
        return path

    def run_harness(self, body, **kw):
        return subprocess.run(["/bin/sh", os.path.join(self.d, "agent-run"), "run", "/usr/bin/python3", "-I",
                               self.harness(body)], capture_output=True, text=True,
                              env={"PATH": "/x", "TMPDIR": self.d}, timeout=60, **kw)

    def run_with(self, out, rc=0):
        return self.run_harness("sys.stdout.write(%r)\nsys.exit(%d)\n" % (out, rc))

    def test_every_refusal_the_door_gives_fails_the_run(self):
        for k, text in REFUSED.items():
            r = self.run_with(result(text) + "\n")
            self.assertEqual(r.returncode, 3, (k, r.stderr))
            self.assertIn("the run failed", r.stderr, k)
            self.assertIn(result(text), r.stdout, k)                     # the harness's output, to the log

    def test_the_agents_own_words_dont(self):
        for text in ("Done: two issues read.", "I hit the per-call cap once and retried; done.",
                     "The page said API Error 500, so I read the cached copy. Done.",
                     "Quoting the door: [trigpoint-door] The door did not send this call to the model. It sent the next."):
            r = self.run_with(result(text) + "\n")
            self.assertEqual(r.returncode, 0, (text, r.stderr))

    def test_what_isnt_one_result_line_fails(self):
        for out in ("", "not json at all\n", json.dumps({"type": "other"}) + "\n", result("x", True) + "\n",
                    json.dumps({"type": "result", "result": "no is_error"}) + "\n",
                    result("ok") + "\n" + result("ok") + "\n", "warming up\n" + result("ok") + "\n"):
            self.assertEqual(self.run_with(out).returncode, 3, out)
        self.assertEqual(self.run_with(result("ok") + "\n", rc=1).returncode, 1)      # its own exit, as it was
        self.assertEqual(self.run_with(result("ok")).returncode, 0)                   # no newline at the end

    def test_a_process_left_running_cant_make_a_refused_run_succeed(self):
        refused = result(REFUSED["cap"])
        ok = result("Done.")

        def later(data):
            # a process the harness leaves running, holding its output: it writes after the harness has exited
            code = "import os, time; time.sleep(0.2); os.write(1, %r)" % data.encode()
            return "subprocess.Popen([sys.executable, '-I', '-c', %r])\n" % code
        cases = {
            # a second, good line written after the harness exits
            "a line after": "print(%r, flush=True)\n" % refused + later(ok + "\n"),
            # a good result written before the harness's own, its own wrapped inside: prefix now, the rest after
            "wrapped": "sys.stdout.write(%r); sys.stdout.flush()\n" % (ok[:-1] + ', "x": ') +
                       "print(%r, flush=True)\n" % refused + later("}\n"),
            "wrapped in a list": "sys.stdout.write(%r); sys.stdout.flush()\n" % (ok[:-1] + ', "x": [') +
                                 "print(%r, flush=True)\n" % refused + later("]}\n"),
        }
        for name, body in cases.items():
            r = self.run_harness(body)
            self.assertEqual(r.returncode, 3, (name, r.stdout, r.stderr))
        # and a run the model answered can be made to fail that way, never the other way round
        r = self.run_harness("print(%r, flush=True)\n" % ok + later("junk\n"))
        self.assertIn(r.returncode, (0, 3))

    def test_the_output_reaches_the_log_as_it_comes(self):
        p = subprocess.Popen(["/bin/sh", os.path.join(self.d, "agent-run"), "run", "/usr/bin/python3", "-I",
                              self.harness("print('started', flush=True)\ntime.sleep(3)\nprint(%r)\n" %
                                           result("ok"))], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                             env={"PATH": "/x", "TMPDIR": self.d})
        t0 = time.monotonic()
        first = p.stdout.readline()
        took = time.monotonic() - t0
        rest, _ = p.communicate(timeout=30)
        self.assertEqual(first, b"started\n")
        self.assertLess(took, 2.5)                     # before the harness ended, not kept until it did
        self.assertEqual(p.returncode, 3)              # "started": not the one result line Claude Code writes

    def test_agent_run_hands_the_run_to_agent_watch(self):
        src = read("deploy", "agent-run")
        self.assertIn('exec /usr/bin/python3 -I "$(/usr/bin/dirname "$0")/agent-watch" "$RUN" "$@"', src)
        self.assertTrue(os.access(os.path.join(ROOT, "deploy", "agent-watch"), os.X_OK))


class Unit(unittest.TestCase):
    def test_the_agents_unit(self):
        a = read("deploy", "agent.service")
        # item 2: no terminal pairs (PrivateDevices binds the box's /dev/pts in), item 4: the socket tables
        self.assertIn("\nPrivateDevices=yes\nInaccessiblePaths=-/dev/pts -/dev/ptmx\n", a)
        self.assertIn("\nAppArmorProfile=trigpoint-walled\n", a)
        # fix reviewer L7: every name Claude Code reads its models by
        self.assertIn("ANTHROPIC_DEFAULT_HAIKU_MODEL=MODEL-ID CLAUDE_CODE_SUBAGENT_MODEL=MODEL-ID", a)
        self.assertIn("ANTHROPIC_SMALL_FAST_MODEL=MODEL-ID", a)


TOOLS = {"own": ["github:acme"], "servers": {"github": {
    "issue_read": {"class": "read", "to": ["github:acme/*"]},
    "create_issue": {"class": "write", "to": ["github:acme/*"]}}},
    "limits": {"calls_per_min": 200, "sends_per_run": 2}}


class Lows(Base):
    caps_extra = {"tools": TOOLS}

    # generalist L5: a server down at the broker restarts in seconds: its refusal passes, as busy and checking do
    def test_a_server_down_twice_passes(self):
        self.assertIn("down", T.BROKER_PASSING)
        self.g.start_job_run("trip")
        v1 = self.D.tool_call("github", "create_issue", ["github:acme/site"], "write", "a" * 64, refuse="down",
                              caller="broker")
        v2 = self.D.tool_call("github", "create_issue", ["github:acme/site"], "write", "a" * 64, refuse="down",
                              caller="broker")
        for v in (v1, v2):
            self.assertIn("That passes: make the call again in a moment.", v["line"], v)
            self.assertNotIn("ends here", v["line"], v)

    # generalist L8: a send signed as a write is counted against sends_per_run
    def test_a_send_signed_as_a_write_counts_as_a_send(self):
        t = TOOLS
        s = T.stricter_class(t, "github", "create_issue", "send")
        self.assertEqual(s["servers"]["github"]["create_issue"]["class"], "send")
        self.assertEqual(t["servers"]["github"]["create_issue"]["class"], "write")     # the signed list untouched
        self.assertIs(T.stricter_class(t, "github", "create_issue", "write"), t)
        self.assertIs(T.stricter_class(t, "github", "create_issue", "read"), t)
        d = T.stricter_class(t, "github", "create_issue", "delete")
        self.assertEqual(d["servers"]["github"]["create_issue"]["class"], "delete")
        t2 = {"servers": {"github": {"x": {"class": "send", "to": ["github:acme/*"]}}}}
        self.assertIs(T.stricter_class(t2, "github", "x", "delete"), t2)               # neither lifts the other
        self.g.start_job_run("trip")
        verdicts = [self.D.tool_call("github", "create_issue", ["github:acme/site"], "send", caller="broker")["verdict"]
                    for _ in range(3)]
        self.assertEqual(verdicts, ["ran", "ran", "paused"])


class Deploy(unittest.TestCase):
    def test_words(self):
        dep = read("DEPLOY.md")
        self.assertIn("InaccessiblePaths=-/dev/pts -/dev/ptmx", dep)
        self.assertIn("AppArmorProfile=trigpoint-walled", dep)
        self.assertIn("agent-watch", dep)
        self.assertIn("+BPF_FRAMEWORK", dep)
        self.assertNotIn("no `/dev/pts` shared with a server's pty, J13 box BX-L1)", dep)
        spec = read("DAEMON_SPEC_V01.md")
        self.assertIn("J14", spec)


if __name__ == "__main__":
    unittest.main()
