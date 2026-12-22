# SPDX-License-Identifier: Apache-2.0
"""J17 fix list: a model call that failed upstream fails the run only if it was the run's last (any lane); refusals fail
it whenever they are (item 1). And the lows: the verdict never ends in a traceback (L3), the agent's unit has a run
time limit and inotify filtered, D's runner waits out the door's quota window and has a timeout, D no longer advises
moving the door's log aside."""
import http.server
import json
import os
import re
import socketserver
import subprocess
import sys
import threading
import time
import unittest

from kit import ROOT, free_port
from test_approvals import Base as ApprovalsBase
from test_broker_j15 import AGENT, DOOR_SRC, ago
from test_broker_j16b import HAVE_DOOR, VERDICT, Base, read, unit_args

GOOD = {"status": 200, "finish": "end_turn", "parse_ok": True}
SSE_ERR = {"status": 200, "finish": None, "parse_ok": False}       # as the door writes a stream that ended in an error


def call(ts, lane="main", **out):
    """One model call's rows as the door writes them: request, forwarded, then how it ended."""
    end = dict(GOOD, **out)
    kind = end.pop("type", "response")
    fid = os.urandom(8).hex()
    return [(AGENT, "request", {"lane": lane, "model": "m", "ts": ts}),
            (AGENT, "forwarded", {"lane": lane, "fid": fid, "ts": ts}),
            (AGENT, kind, dict(end, lane=lane, ts=ts, settles=fid) if kind == "response" else dict(end, ts=ts, fid=fid))]


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class LastCall(Base):
    """J17 item 1's cases, read by J18 item 2's rule: the door's part no longer judges upstream failures (the harness's
    last call can't be told from a leftover process's); whether the harness ended on one is the unit's end."""

    def run_(self, calls):
        t0 = round(ago(60), 3)
        rows = []
        for i, c in enumerate(calls):
            rows += call(round(t0 + 1 + i * 0.1, 3), **c)
        self.rows(rows)
        return self.verdict(t0, t0 + 10)

    def test_upstream_failures_arent_the_doors_part(self):
        for first in ({"status": 529, "finish": None, "parse_ok": False},          # cc_errors s529 1
                      {"status": 429, "finish": None, "parse_ok": False},          # s429 1
                      SSE_ERR,                                                      # sse 1: 200, then an error event
                      {"type": "reply_cut", "why": "too big"}, {"type": "forward_unsent", "why": "x"},
                      {"type": "relay_broken", "err": "ConnectionResetError", "side": "upstream"},
                      {"type": "upstream_unreachable"}, {"type": "client_gone"}, {"type": "upstream_redirect"},
                      {"status": 401, "finish": None, "parse_ok": False, "lane": "sub"}):
            for order in ([first, {}], [{}, first]):          # before an answered call, or as the last one
                self.setUp()
                rc, line, err = self.run_(order)
                self.assertEqual(rc, 0, (first, order, line))

    def test_no_call_answered_is_4(self):
        for only in (SSE_ERR, {"status": 401, "finish": None, "parse_ok": False},
                     {"status": 200, "finish": "end_turn", "parse_ok": False}, {"status": 200, "finish": None}):
            self.setUp()
            self.assertEqual(self.run_([only, only])[0], 4, only)

    def test_a_model_that_isnt_the_sealed_brain_is_the_doors_watch(self):
        t0 = round(ago(60), 3)
        self.rows(call(round(t0 + 1, 3)) + [(AGENT, "brain_mismatch", {"asked": "a", "observed": "b",
                                                                        "ts": round(t0 + 2, 3)})]
                  + call(round(t0 + 3, 3)))
        self.assertEqual(self.verdict(t0, t0 + 10)[0], 7)

    def test_refusals_still_fail_whenever_they_are(self):
        t0 = round(ago(60), 3)
        self.rows(call(round(t0 + 1, 3)) + [(AGENT, "model_refused", {"lane": "sub", "asked": "x",
                                                                       "ts": round(t0 + 2, 3)})]
                  + call(round(t0 + 3, 3)))
        self.assertEqual(self.verdict(t0, t0 + 10)[0], 3)

    def test_a_failure_before_the_run_doesnt_count(self):
        t0 = round(ago(60), 3)
        self.rows(call(round(t0 - 3, 3), status=529, finish=None, parse_ok=False) + call(round(t0 + 1, 3)))
        self.assertEqual(self.verdict(t0, t0 + 10)[0], 0)


class Upstream(http.server.BaseHTTPRequestHandler):
    """An Anthropic-shaped stand-in upstream: its first `bad` calls answered as `kind` (s529, s429, sse: 200 then an
    error event), then well; `bad` < 0: all of them."""
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n) or b"{}")
        srv = self.server
        with srv.lock:
            srv.n += 1
            bad = srv.bad < 0 or srv.n <= srv.bad
        start = {"type": "message_start", "message": {"id": "msg_x", "type": "message", "role": "assistant",
                                                      "content": [], "model": "scripted-1", "stop_reason": None,
                                                      "stop_sequence": None,
                                                      "usage": {"input_tokens": 10, "output_tokens": 1}}}
        if bad and srv.kind in ("s529", "s429", "s401"):
            st = int(srv.kind[1:])
            b = json.dumps({"type": "error", "error": {"type": "overloaded_error", "message": "stand-in"}}).encode()
            self.send_response(st)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
            return
        ev = [("message_start", start)]
        if bad:
            ev.append(("error", {"type": "error", "error": {"type": "overloaded_error", "message": "Overloaded"}}))
        else:
            ev += [("content_block_start", {"type": "content_block_start", "index": 0,
                                            "content_block": {"type": "text", "text": ""}}),
                   ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                            "delta": {"type": "text_delta", "text": "done"}}),
                   ("content_block_stop", {"type": "content_block_stop", "index": 0}),
                   ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "end_turn"},
                                      "usage": {"output_tokens": 5}}),
                   ("message_stop", {"type": "message_stop"})]
        b = b"".join(b"event: %s\ndata: %s\n\n" % (e.encode(), json.dumps(d).encode()) for e, d in ev)
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class TS(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


@unittest.skipUnless(HAVE_DOOR, "the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
class RealDoor(Base):
    """The fix reviewer's cc_errors scenes against a real door (trigpoint-door, in this process), the harness's calls made as
    Claude Code makes them (streamed, on the Anthropic wire), retried after an error as it retries."""

    def setUp(self):
        Base.setUp(self)
        for p in (DOOR_SRC, os.path.join(DOOR_SRC, "tests")):
            if p not in sys.path:
                sys.path.insert(0, p)
        import test_v05
        self.V = test_v05
        self.up = TS(("127.0.0.1", free_port()), Upstream)
        self.up.lock, self.up.n, self.up.bad, self.up.kind = threading.Lock(), 0, 0, "sse"
        threading.Thread(target=self.up.serve_forever, daemon=True).start()
        self.addCleanup(self.up.server_close)
        self.addCleanup(self.up.shutdown)
        door = os.path.join(self.d, "door")
        os.makedirs(door)
        self.cfg = test_v05.make_cfg(door, self.up.server_address[1], port=free_port())
        self.run_ = test_v05.Running(self.cfg)
        self.addCleanup(self.run_.stop)
        self.door = door

    def harness(self, kind, bad, calls=3, lane="main"):
        """Calls until one is answered well, at most `calls`: Claude Code's retries."""
        self.up.kind, self.up.bad, self.up.n = kind, bad, 0
        V = self.V
        t0 = time.time()
        for _ in range(calls):
            st, data = V.post(self.cfg["port"], lane, V.anth_body([{"role": "user", "content": "q"}], stream=True),
                              path="messages", anth_auth=True, headers={"anthropic-version": "2023-06-01"})
            if st == 200 and b"message_stop" in data:
                break
        time.sleep(0.05)
        t1 = time.time()
        time.sleep(0.05)
        return self.verdict(t0, t1, agent="twin", door_dir=self.door)

    def test_cc_errors(self):
        # J18 item 2: a run that never got an answer reads 4 at the door (and the harness's is_error fails its unit)
        for kind, bad, lane, want in (("s529", 1, "main", 0), ("s429", 1, "main", 0), ("sse", 1, "main", 0),
                                      ("sse", -1, "main", 4), ("s401", -1, "main", 4), ("s401", -1, "sub", 4)):
            rc, line, err = self.harness(kind, bad, lane=lane)
            self.assertEqual(rc, want, (kind, bad, lane, line, err))
        resp = [r for r in self.run_.door.log.rows() if r["type"] == "response"]
        # the door's own reading of a stream that ended in an error: 200, parse_ok false, no finish
        self.assertTrue(any(r["status"] == 200 and r["parse_ok"] is False and r["finish"] is None for r in resp), resp)


class Words(ApprovalsBase):
    """Generalist L4: a server with no login is unavailable until the owner adds one, never "That passes"; L5: the
    letter-case note is true of a list signed today."""
    caps_extra = {"tools": {"own": ["github:acme"], "servers": {"github": {
        "delete_repository": {"class": "delete", "to": ["github:acme/*"], "ask": 1}}},
        "limits": {"calls_per_min": 200}}}

    def test_no_login_isnt_passing(self):
        from trigpoint_daemon import tools as T
        self.assertIn("login", T.BROKER_REFUSALS)
        self.assertNotIn("login", T.BROKER_PASSING)
        self.g.start_job_run("trip")
        v = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                             refuse="login")
        self.assertEqual(v["verdict"], "refused", v)
        self.assertNotIn("passes", v["line"])
        self.assertIn("until the owner adds one", v["line"])
        v = self.D.tool_call("github", "delete_repository", ["github:acme/scratch"], "delete", caller="broker",
                             refuse="down")
        self.assertIn("That passes", v["line"])

    def test_the_letter_case_note(self):
        from trigpoint_daemon import cli
        lines = cli.case_lines([("github", "delete_file", "to", "github:acme/site/Docs/*")])
        self.assertFalse(lines[0].startswith("since joint review J4"), lines[0])
        self.assertNotIn("now admit", lines[0])
        page = read("web", "console", "console.js")
        self.assertNotIn("Since joint review J4 the path", page)


class Lows(unittest.TestCase):
    def test_a_traceback_is_never_the_verdict(self):
        # L3: a checked prefix that no longer reads as JSON, or anything unexpected, is "can't tell" (2), with a line
        src = read("deploy", "agent-verdict")
        self.assertIn("except Exception", src[src.index("def main("):])
        d = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
        r = subprocess.run([sys.executable, "-I", VERDICT, "--agent", AGENT, "--since", "1", "--until", "2",
                            "--door-dir", "/nonexistent-door", "--door-src", "/nonexistent-src", "--unit",
                            "agent.service", "--state-dir", os.path.join(d, "no-such-state-j17")],
                           capture_output=True, text=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        self.assertNotIn("Traceback", r.stderr)

    def test_the_agents_unit(self):
        unit = read("deploy", "agent.service")
        # inotify filtered (box phase I: Claude Code runs with it denied)
        self.assertRegex(unit, r"\nSystemCallFilter=~inotify_init inotify_init1 inotify_add_watch fanotify_init fanotify_mark\n")
        self.assertNotRegex(unit, r"\n#\s*SystemCallFilter=~inotify")
        # a run time limit, the owner's to set
        self.assertRegex(unit, r"\nRuntimeMaxSec=\d+")

    def test_d(self):
        dep = read("DEPLOY.md")
        runner = dep[dep.index("**The runner.**"):dep.index("## A standby approver")]
        self.assertNotIn("move the door's log aside", dep)
        self.assertIn("lifts every pause", dep)
        self.assertIn("timeout", runner)
        self.assertIn("sleep 12", runner)                 # the door's quota window (10 s) and the margin, waited out
        self.assertIn("rests on the unit's end alone", " ".join(runner.split()))   # J18 item 2
        self.assertTrue(re.search(r"busy", runner))      # BX-L1: a busy leftover process can make an honest run read 6


if __name__ == "__main__":
    unittest.main()
