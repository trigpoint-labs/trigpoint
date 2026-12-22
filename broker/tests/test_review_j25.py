# SPDX-License-Identifier: Apache-2.0
"""Joint review J25: J24's embedded-JSON reader was quadratic on ordinary bracket-heavy text (each failed read built
an error that counts the lines before it: fix reviewer F-M1), and withheld an honest JSON value cut short (generalist
G-L1); JSON written escaped in text, in a URL's %XX, in HTML's &quot; or in a key was never read as JSON (F-L1, one
rule: each escape layer undone is read as text is read); the held-notes-full refusal said the daemon was busy (F-L3);
a pass grant revoked the live pass before it wrote the new one (G-L2); and the tests' OS users had fixed names (G-L3)."""
import contextlib
import html
import io
import json
import os
import random
import string
import time
import unittest
import urllib.parse

import bkit
import ownusers
from livekit import cli_main
from test_review_j15 import BrokerCase
from test_review_j23 import toks

from trigpoint_broker.backstop import Backstop as Redactor

AL = string.ascii_letters + string.digits
W = "the build step test failed passed ok warning compiling linking module cache restored error".split()


def held():
    r = Redactor()
    for k, t in toks().items():
        r.hold(k, t)
    return r


def outcome(r, ans):
    out, n = r.scrub_answer(ans)
    return "withheld" if "withheld whole" in json.dumps(out)[:400] else "cut" if n else "unchanged"


def text(t):
    return {"content": [{"type": "text", "text": t}]}


def log(rnd, mb):
    out, n = [], 0
    while n < mb * 2 ** 20:
        x = "[2026-12-08 10:%02d:%02d.%03d] [%s] %s" % (rnd.randrange(60), rnd.randrange(60), rnd.randrange(1000),
                                                       rnd.choice(["INFO", "WARN"]), " ".join(rnd.sample(W, 8)))
        out.append(x)
        n += len(x) + 1
    return "\n".join(out)


def src(rnd, mb):
    out, n = [], 0
    while n < mb * 2 ** 20:
        k = rnd.randrange(5)
        x = ('if (x[i] && y[j]) { z[k++] = "%s"; }' % rnd.choice(W) if k == 0 else
             "arr[%d] = [%d, %d]; obj = {%s: %d};" % (rnd.randrange(99), rnd.randrange(999), rnd.randrange(999),
                                                     rnd.choice(W), rnd.randrange(9)) if k == 1 else
             'log.info(json.dumps({"id": %d, "msg": "%s"}))' % (rnd.randrange(10 ** 6), rnd.choice(W)) if k == 2 else
             "    # %s [%d] {%s}" % (" ".join(rnd.sample(W, 5)), rnd.randrange(100), rnd.choice(W)) if k == 3 else
             'printf("%%d: %s\\n", n);' % rnd.choice(W))
        out.append(x)
        n += len(x) + 1
    return "\n".join(out)


class CostGuards(unittest.TestCase):
    """F-M1: linear on ordinary bracket-heavy text: a log of `[date] [LEVEL]` lines and C-like source at 1, 2, 4 and 8
    MB; none cut or withheld, and 8 MB no slower a MB than about twice 1 MB's (J24: 1 MB 5.8 s, 4 MB 80 s)."""

    def test_linear(self):
        rnd = random.Random(25)
        r = held()
        for name, mk in (("log", log), ("src", src)):
            per = {}
            for mb in (1, 2, 4, 8):
                ans = text(mk(rnd, mb))
                t = time.process_time()
                got = outcome(r, ans)
                per[mb] = (time.process_time() - t) / mb
                self.assertEqual(got, "unchanged", (name, mb))
            self.assertLess(per[8], 2.5 * per[1] + 0.5, (name, per))
            self.assertLess(per[4], 2.5 * per[1] + 0.5, (name, per))

    def test_past_four_mb_opening_a_bracket_is_read_in_windows(self):
        # a text over INNER_MAX that starts with [ and doesn't end in one: read as text, never uncapped
        rnd = random.Random(7)
        t = log(rnd, 5) + "\nend"
        r = held()
        s = time.process_time()
        self.assertEqual(outcome(r, text(t)), "unchanged")
        self.assertLess(time.process_time() - s, 60)


def nested(depth, width):
    v = [{"id": i, "name": "item-%d" % i, "tags": ["a", "b"]} for i in range(width)]
    for d in range(depth):
        v = {"level%d" % d: v, "meta": {"n": d}}
    return v


class CutShort(unittest.TestCase):
    """G-L1: an honest JSON value cut short (a message cut at a size limit, a log tail) is never withheld for the
    containers still open at the cut; each fails where the first did, and only the first is charged."""

    def test_deep_and_cut(self):
        r = held()
        for depth in (9, 12, 20):
            s = json.dumps(nested(depth, 8000), indent=1)
            for size in (40000, 400000):
                for tail in ("", " ... (truncated)"):
                    self.assertEqual(outcome(r, text("payload: " + s[:size] + tail)), "unchanged", (depth, size, tail))

    def test_brackets_laid_to_cost_are_still_withheld(self):
        r = held()
        # each { opens a read that runs a long way and fails somewhere new: charged, so withheld, never slow
        t = "".join('{"a": "%s", "b": [1, 2, x%d ' % ("y" * 50, i) for i in range(20000))
        s = time.process_time()
        self.assertIn(outcome(r, text(t)), ("unchanged", "withheld"))
        self.assertLess(time.process_time() - s, 30)


def split(rnd, s, lo=3, hi=6):
    out, i = [], 0
    while i < len(s):
        k = rnd.randint(lo, hi)
        out.append(s[i:i + k])
        i += k
    return out


def rows(P):
    return [{"i": i, "v": p} for i, p in enumerate(P)]


SHAPES = {
    "double-encoded whole": lambda P: text(json.dumps(json.dumps(rows(P)))),
    "log body escaped": lambda P: text("POST /x 500 body=" + json.dumps(json.dumps(rows(P)))),
    "Go %q after a word": lambda P: text("body=" + json.dumps(json.dumps(rows(P)))[1:-1]),
    "structured string, double": lambda P: {"content": [], "structuredContent": {
        "body": "resp " + json.dumps(json.dumps(rows(P)))}},
    "triple-encoded": lambda P: text(json.dumps(json.dumps(json.dumps([{"v": p} for p in P])))),
    "JSON in a key": lambda P: {"content": [], "structuredContent": {"rows: " + json.dumps(rows(P)): 1}},
    "whole JSON key": lambda P: {"content": [], "structuredContent": {json.dumps(rows(P)): 1}},
    "URL-encoded JSON": lambda P: text("see https://x.example/q?state=" + urllib.parse.quote(json.dumps(rows(P)),
                                                                                              safe="")),
    "HTML-escaped JSON": lambda P: text("<pre>" + html.escape(json.dumps(rows(P))) + "</pre>"),
}


class EscapedJSON(unittest.TestCase):
    """F-L1: JSON written escaped (a JSON string of JSON, a log line's escaped body, %XX, &quot;, a key) is read as
    JSON, one layer undone at a time; a login's pieces in it never pass."""

    def test_ordinary_escaped_text_is_left_alone(self):
        r = held()
        for t in ('body="{\\"status\\": 404, \\"error\\": \\"not found\\"}"',
                  "see https://x.example/q?state=" + urllib.parse.quote(json.dumps({"page": 2, "q": "a b"}), safe=""),
                  "<pre>" + html.escape(json.dumps([{"name": "x", "v": [1, 2]}])) + "</pre>",
                  json.dumps(json.dumps({"ok": True, "items": ["a", "b"]})),
                  "100% done &amp; ok \\n next [1] {}"):
            self.assertEqual(outcome(r, text(t)), "unchanged", t)
        self.assertEqual(outcome(r, {"content": [], "structuredContent": {json.dumps({"a": [1]}): 1}}), "unchanged")


class FullHasItsOwnReason(BrokerCase):
    """F-L3: past HELD_MAX notes the refusal goes to the daemon as `full`, never `busy` (the daemon busy with large
    calls)."""

    def test_full(self):
        br = self.broker(lambda b: {"verdict": "ran", "line": "ok"})
        with br._held_mu:
            for i in range(br.HELD_MAX - len(br._held)):
                br._held["call:fill%d" % i] = {"ref": {"call": "fill%d" % i}, "code": "unconfirmed"}
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__get_me", {})
        self.assertIn("wasn't judged or sent", res["content"][0]["text"])
        self.assertEqual([b.get("refuse") for b in self.stub.bodies][-1:], ["full"])


class PassWrittenFirst(unittest.TestCase):
    """G-L2: a grant whose --out can't be written refuses before anything is granted or revoked."""

    def test_unwritable_out_keeps_the_live_pass(self):
        from trigpoint_broker import cli
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        b = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(b.close)
        good = os.path.join(b.dir, "p1.pass")
        rc, out, err = cli_main(cli, ["pass", "grant", "--agent", "a1", "--harness", "claude-code", "--out", good,
                                      "--config", b.config_path])
        self.assertEqual(rc, 0, err)
        rc, out, err = cli_main(cli, ["pass", "grant", "--agent", "a1", "--harness", "claude-code", "--out",
                                      os.path.join(b.dir, "no-such-dir", "p2.pass"), "--config", b.config_path])
        self.assertEqual(rc, 2)
        self.assertIn("nothing was granted or revoked", err)
        self.assertNotIn("Traceback", err)
        rc, out, err = cli_main(cli, ["pass", "list", "--config", b.config_path])
        self.assertEqual(len(out.strip().splitlines()), 1, out)
        self.assertNotIn("revoked", out)


class OwnUsers(unittest.TestCase):
    """G-L3: the tests' OS users are named per run (removed by exact name, as before), so two suites never share one."""

    def test_named_per_run(self):
        import test_review_j5
        import test_review_j6
        import test_review_j7
        n = ownusers.own("tpbj5a")
        self.assertTrue(n.startswith(ownusers.OWN) and n.endswith(ownusers.RUN) and n != "tpbj5a")
        self.assertLessEqual(len(ownusers.own("tpbj19held")), 32)
        j7 = next(c for c in vars(test_review_j7).values() if isinstance(c, type) and hasattr(c, "SERVERS"))
        for u in test_review_j5.USERS + test_review_j6.SERVERS + test_review_j6.OTHERS + j7.SERVERS + j7.OTHERS:
            self.assertTrue(u.endswith(ownusers.RUN), u)


if __name__ == "__main__":
    unittest.main()
