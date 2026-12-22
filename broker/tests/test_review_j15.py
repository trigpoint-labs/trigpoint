# SPDX-License-Identifier: Apache-2.0
"""Joint review J15: the fixes, each with the test that failed before it."""
import contextlib
import io
import json
import os
import re
import shutil
import threading
import time
import unittest

import bkit

from trigpoint_broker import backstop as redact
from trigpoint_broker.backstop import MARK, Backstop as Redactor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOKS = {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


def chunks(s, n):
    return [s[i:i + n] for i in range(0, len(s), n)]


def flat(x, out):
    if isinstance(x, str) or type(x) in (int, float):
        out.append(x)
    elif isinstance(x, dict):
        for k, v in x.items():
            if k != "type":                              # a content item's "text": not part of what it says
                flat(v, out)
    elif isinstance(x, list):
        for v in x:
            flat(v, out)
    return out


def codes_back(obj, secret):
    """The secret's last 20 letters, back from the strings joined as they are and read as codes in each base, or from
    the numbers as codes."""
    core = redact.skeleton(secret)[-20:]
    items = flat(obj, [])
    text = "".join(x for x in items if isinstance(x, str))
    looks = ["".join(chr(int(v)) for v in items if not isinstance(v, str) and 32 <= v < 0x110000)]
    looks.append("".join(chr(int(x)) for x in re.findall(r"\d{2,3}", text) if 32 <= int(x) < 127))
    looks.append("".join(chr(int(x, 16)) for x in re.findall(r"0x([0-9a-fA-F]{2})", text)))
    looks.append("".join(chr(int(x, 2)) for x in re.findall(r"[01]{8}", text)))
    looks.append("".join(chr(int(x, 16)) for x in re.findall(r"\\u\{([0-9a-fA-F]+)\}", text)))
    return any(core in redact.skeleton(x) for x in looks)


class J15Item4Redactor(unittest.TestCase):
    """Item 4: codes cut in the middle of a code across strings (fixed-width wrapping), whole numbers written as
    floats, and ES6 \\u{67} escapes."""

    def shapes(self, t):
        codes = [ord(c) for c in t]
        texts = {"decimal": " ".join(str(c) for c in codes), "0x": " ".join("0x%02x" % c for c in codes),
                 "binary": " ".join(format(c, "08b") for c in codes), "comma": ",".join(str(c) for c in codes)}
        for name, text in texts.items():
            for n in (5, 7, 11, 13):
                yield "%s cut every %d, a list" % (name, n), {"content": [], "structuredContent": {"c": chunks(text, n)}}
                yield "%s cut every %d, content items" % (name, n), {"content": [
                    {"type": "text", "text": x} for x in chunks(text, n)]}
        yield "floats", {"content": [], "structuredContent": {"c": [float(c) for c in codes]}}
        yield "floats and ints in turn", {"content": [], "structuredContent": {"c": [
            float(c) if k % 2 else c for k, c in enumerate(codes)]}}
        yield "ES6 escapes", {"content": [{"type": "text", "text": "".join("\\u{%x}" % c for c in codes)}]}
        yield "ES6 escapes, split", {"content": [], "structuredContent": {"c": ["\\u{%x}" % c for c in codes]}}

    def test_ordinary_numbers_stay(self):
        r = Redactor()
        r.hold("login", TOKS["classic"])
        for obj in ({"content": [], "structuredContent": {"v": [1.5, 2.0, 116.0, 3.25, 1e20, -4.0]}},
                    {"content": [{"type": "text", "text": x} for x in chunks("prices 10 20 30 40 50 60 70 80 90 " * 4,
                                                                              13)]},
                    {"content": [{"type": "text", "text": "a \\u{1F600} smile, \\u{41}"}]}):
            self.assertEqual(r.scrub(obj), (obj, 0))
        out, _ = r.scrub({"structuredContent": {"v": [116.0, 2]}})
        self.assertIs(type(out["structuredContent"]["v"][0]), float)        # given back as it came


ASK_ARGS = {"owner": "acme", "repo": "scratch"}


class BrokerCase(unittest.TestCase):
    def broker(self, verdict=None, cfg=None):
        self.stub = bkit.StubDaemon(verdict)
        self.addCleanup(self.stub.close)
        self.bench = bkit.Bench(self.stub.port, self.stub.token, self.stub.pub.hex())
        self.addCleanup(self.bench.close)
        self.bench.pin()
        from trigpoint_broker.broker import Broker
        conf = self.bench.loaded()
        if cfg:
            cfg(conf)
        br = Broker(conf)
        self.addCleanup(br.stop)
        br.ASK_POLL_S = 0.3
        with contextlib.redirect_stderr(io.StringIO()):
            br.start_upstream("github")
        return br


class J15Item2SharedAsk(BrokerCase):
    """Item 2: identical calls sharing one ask: when one takes the allow, the others' notes go before it is written,
    and every stop of an ask carries the request id of the call it is for."""

    def test_the_others_notes_go_before_the_call_is_written(self):
        br = self.broker(lambda b: {"verdict": "ask", "ask": "s1", "line": "waiting for the owner"})
        up = br.ups["github"]["up"]
        real = up.call
        seen = []

        def call(tool, args, *a, **k):
            seen.append({key: dict(rec) for key, rec in br._held.items()})
            return real(tool, args, *a, **k)
        up.call = call
        who = {"pass": "p1", "session": "s"}
        outs = []
        ts = [threading.Thread(target=lambda: outs.append(br.call("github__delete_repository", dict(ASK_ARGS),
                                                                 who=who))) for _ in range(2)]
        with contextlib.redirect_stderr(io.StringIO()):
            for t in ts:
                t.start()
            self.assertTrue(bkit.wait_for(lambda: len([k for k, r in br._held.items() if r.get("close") == "s1"]) == 2,
                                          10))
            self.stub.asks["s1"] = "approved"
            for t in ts:
                t.join(30)
        self.assertEqual(len(seen), 1)                                    # it ran once
        others = [k for k, r in seen[0].items() if r.get("close") == "s1"]
        self.assertLessEqual(len(others), 1, seen[0])                     # its own note only, up to its write
        self.assertEqual(len(self.bench.fake_calls()), 1)

    def test_a_stop_after_a_restart_names_the_call(self):
        br = self.broker()
        held = {"call:" + "b" * 16: {"close": "s9", "server": "github", "tool": "delete_repository", "rid": "b" * 16,
                                     "at": int(time.time())}}
        with open(br.held_path, "w") as f:
            json.dump(held, f)
        os.chmod(br.held_path, 0o600)
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(br.resume_held(), 1)
            self.assertTrue(bkit.wait_for(lambda: self.stub.stopped, 10))
        self.assertEqual(self.stub.stopped[0].get("rid"), "b" * 16)
        self.assertEqual(self.stub.stopped[0].get("ask"), "s9")

    # generalist L2: a close left for later doesn't close an ask an identical call made again now waits on
    def test_a_close_for_later_waits_while_a_call_waits_on_the_ask(self):
        br = self.broker()
        with br._waiters_mu:
            br._waiters["s2"] = 1
        with contextlib.redirect_stderr(io.StringIO()):
            br._close_later("s2")
            time.sleep(1.5)
            self.assertNotEqual(self.stub.asks.get("s2"), "gone")
            with br._waiters_mu:
                br._waiters.pop("s2")
            self.assertTrue(bkit.wait_for(lambda: self.stub.asks.get("s2") == "gone", 10))

    # generalist L4: a call whose note can't be taken off (held.json unwritable) isn't written
    def test_a_note_that_cant_be_taken_off_stops_the_call(self):
        br = self.broker()
        br._write_held = lambda: False
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 1, "method": "get"})
        self.assertIn("couldn't note that the call is being sent", res["content"][0]["text"])
        self.assertEqual(self.bench.fake_calls(), [])
        self.assertTrue(bkit.wait_for(lambda: self.stub.stopped, 10))


class J15StandIn(unittest.TestCase):
    # generalist L5: the stand-in keeps the login's kind and length, nothing else
    def test_kind_and_length_only(self):
        from trigpoint_broker.upstream import stand_in
        for t in ("ghp_" + "1" * 36, "github_pat_" + "A" * 22 + "_" + "7" * 59,
                  "xoxb-111111111111-2222222222222-" + "Z" * 24, "plainsecret"):
            s = stand_in(t)
            self.assertEqual(len(s), len(t), t)
            self.assertNotEqual(s, t)
            pre = re.match(r"(github_pat_|gh[pousr]_|xox[bpae]-)?", t).group()
            self.assertTrue(s.startswith(pre))
            # not each character's class: of a few stand-ins, one at least isn't all digits or all capitals (one alone
            # is, by chance, about once in 400 for an 11-character body: J28 F-L4)
            bodies = [x[len(pre):].replace("_", "").replace("-", "") for x in [s] + [stand_in(t) for _ in range(5)]]
            self.assertTrue(any(not (b.isdigit() or b.isupper()) for b in bodies), (t, bodies))


class J15Deploy(unittest.TestCase):
    """Items 3, 5: the units after apparmor.service; the profile's locks, tracing and counters; inotify."""

    def test_units_and_profile(self):
        w = read("deploy", "trigpoint-wall.service")
        self.assertIn("Wants=network-pre.target apparmor.service", w)
        self.assertRegex(w, r"\nAfter=[^\n]*apparmor\.service")
        b = read("deploy", "trigpoint-broker.service")
        self.assertRegex(b, r"\nWants=[^\n]*apparmor\.service")
        self.assertRegex(b, r"\nAfter=[^\n]*apparmor\.service")
        self.assertIn("\nSystemCallFilter=~inotify_init inotify_init1 inotify_add_watch fanotify_init fanotify_mark\n",
                      b)
        prof = read("deploy", "trigpoint-walled.apparmor")
        self.assertIn("\n  /{,**} rwlmix,\n", prof)
        self.assertNotIn("rwlkmix", prof)
        for rule in ("/srv/trigpoint-tools/{,**} k,", "/srv/agent/work/{,**} k,", "deny ptrace (trace),",
                     "deny /sys/class/net/{,**} r,", "deny /sys/devices/**/net/{,**} r,"):
            self.assertIn(rule, prof)
        self.assertNotIn("/etc/{,**} k", prof)


class J15WallState(unittest.TestCase):
    """Item 3 and fix reviewer L4: every check refreshes what is in force; only a profile loaded to enforce, read by a
    systemd built +APPARMOR, is said to be."""

    def setUp(self):
        from trigpoint_broker import wall
        self.W = wall
        self.d = os.path.join(bkit.SCRATCH, "wall15-%d" % time.monotonic_ns())
        os.makedirs(self.d)
        self.addCleanup(shutil.rmtree, self.d, True)
        for name in ("STATE_DIR", "run", "apparmor_state"):
            self.addCleanup(setattr, wall, name, getattr(wall, name))
        wall.STATE_DIR = self.d
        from test_review_j8 import FakeSystem
        self.fake = FakeSystem()
        self.aa = ["not loaded"]
        wall.apparmor_state = lambda: self.aa[0]

        def run(argv, timeout=20):
            if argv[1:2] == ["--version"]:
                return 0, "systemd 255 (255.4)\n+PAM +BPF_FRAMEWORK %sAPPARMOR\n" % self.sd[0]
            return self.fake.run(argv, timeout)
        self.sd = ["+"]
        wall.run = run

    def state(self):
        with open(os.path.join(self.d, "state.json")) as f:
            return json.load(f)

    def test_the_minute_check_refreshes_it(self):
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["systemd"])                     # at boot, before AppArmor loaded its profiles
        self.assertEqual(self.state()["apparmor"], "not loaded")
        self.assertIn("isn't loaded", err.getvalue())
        self.aa[0] = "enforce"
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["watch"])
        self.assertEqual(self.state()["apparmor"], "enforce")
        self.assertIn("now in force", err.getvalue())
        self.assertIn("in force", self.W.in_force_tail(self.state()))

    def test_only_enforce_is_in_force(self):
        for st in ("unknown", "complain", "unconfined", "kill", None):
            lines = self.W.in_force_lines(True, st)
            self.assertTrue(lines, st)
            self.assertNotIn("in force", self.W.in_force_tail({"socket_bind": True, "apparmor": st}).split(";")[-1]
                             .replace("not to enforce", ""), st)
        self.assertEqual(self.W.in_force_lines(True, "enforce"), [])
        self.assertIn("-APPARMOR", self.W.in_force_lines(True, "enforce", False)[0])
        self.sd[0] = "-"
        self.aa[0] = "enforce"
        with contextlib.redirect_stderr(io.StringIO()) as err:
            self.W.main(["systemd"])
        self.assertIn("-APPARMOR", err.getvalue())
        self.assertIs(self.state()["sd_apparmor"], False)


if __name__ == "__main__":
    unittest.main()
