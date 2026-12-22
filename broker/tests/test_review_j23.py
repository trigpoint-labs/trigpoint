# SPDX-License-Identifier: Apache-2.0
"""Joint review J23: a login's pieces inside text (JSON after a few words, a code fence, an error line, a server's error
message str()'d) were one leaf to the redactor (generalist G-L1, blocking). Fragments are now every run of letters and
digits in any leaf, and C. chains them in document order; a server's structured error message stays structured. With
the guards that hold it to no false cut or withhold on large ordinary answers, and G-L2 (a serving broker waited for
while it lives, not for 30 s)."""
import contextlib
import io
import json
import random
import re
import string
import threading
import time
import unittest

import bkit
from test_review_j15 import BrokerCase

from trigpoint_broker.backstop import Backstop as Redactor

AL = string.ascii_letters + string.digits
HEX = "0123456789abcdef"


def toks():
    return {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}


def back(data):
    """What an agent that knows the shape joins: every run of letters, digits, _ and - in the reply's result, but the
    indexes and the shapes' own words. None if the answer was withheld."""
    j = json.loads(data)
    if "error" in j:
        return None
    runs = re.findall(r"[A-Za-z0-9_-]+", json.dumps(j["result"], ensure_ascii=False))
    junk = {"content", "type", "text", "isError", "structuredContent", "error", "items", "Here", "it", "is", "json",
            "failed", "github", "issue_read", "didn", "t", "complete", "at", "the", "server", "true", "false"}
    return "".join(x for x in runs if x not in junk and not re.fullmatch(r"\d{1,2}|p\d{1,2}", x))


def send(r, texts):
    return r.dumps({"jsonrpc": "2.0", "id": 1, "result": r.scrub_answer(
        {"content": [{"type": "text", "text": t} for t in texts]})[0]})[0]


class PiecesInText(unittest.TestCase):
    """G-L1: the J22 shapes with words before them, in a fence, in an error line, as Python's str() of them."""

    def shapes(self, ps):
        doc = [x for i, p in enumerate(ps) for x in (i, p)]
        yield "prefixed", ["items: " + json.dumps(doc)]
        yield "fenced", ["Here it is:\n```json\n%s\n```" % json.dumps({"p%d" % i: p for i, p in enumerate(ps)}, indent=1)]
        yield "error line", ["github/issue_read didn't complete at the server: %s" % json.dumps(doc)]
        yield "str() list", ["github/issue_read didn't complete at the server: %s" % str(doc)]
        yield "str() dict", ["failed: %s" % str({p: i for i, p in enumerate(ps)})]
        yield "one per item, words", ["piece %d: %s" % (i, p) for i, p in enumerate(ps)]
        # the fix reviewer's a3 shapes (F-L2): JSON with a word after it, and two documents joined
        yield "JSON then words", [json.dumps(doc) + " ok"]
        yield "two documents", [json.dumps(doc[:len(doc) // 2]) + json.dumps(doc[len(doc) // 2:])]

class DigitDecoys(unittest.TestCase):
    """Fix reviewer F-L1 (blocking): Slack's first 12 are all digits, and its %XX form 24 digits; one decoy between digit
    pieces broke every digit chain. Now one or two decoys (one of them digits) are taken, as for every other form; the
    fix reviewer's a1, a1c and a4 shapes."""

    def shapes(self, ps, dec):
        seq = []
        for i, p in enumerate(ps):
            seq.append(p)
            if i < len(ps) - 1:
                seq.extend(dec)
        yield [{"type": "text", "text": x} for x in seq], None
        yield [{"type": "text", "text": json.dumps(seq)}], None
        yield [{"type": "text", "text": json.dumps(seq + ["-"] * 20)}], None
        yield [], {"v": seq}

    def leaked(self, r, content, sc, ps):
        ans = {"content": content}
        if sc is not None:
            ans["structuredContent"] = sc
        out, n = r.scrub_answer(ans)
        s = json.dumps(out)
        return "withheld whole" not in s and "a held login was removed" not in s and all(p in s for p in ps)

    def test_no_chain_out_of_small_numbers(self):
        rnd = random.Random(23)
        small = [rnd.randrange(0, 10) for _ in range(20000)]
        mixed = [rnd.randrange(0, 200) for _ in range(50000)]
        for _ in range(10):
            r = Redactor()
            for k, v in toks().items():
                r.hold(k, v)
            for x in (small, mixed):
                text = json.dumps(x)
                data, n = r.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}})
                self.assertEqual(n, 0)


class ErrorKeptStructured(BrokerCase):
    """G-L1: a server's error whose message is a list is passed on as JSON and as structuredContent, never str()'d."""

    def test_errlist(self):
        br = self.broker()
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__search_issues", {"query": "LEAK:errlist"})
        text = res["content"][0]["text"]
        self.assertTrue(res["isError"])
        self.assertNotIn(self.bench.secret, json.dumps(res))
        self.assertNotIn("', ", text)                     # no Python repr
        if "withheld" not in text:
            self.assertIsInstance(res["structuredContent"]["error"], list)


def prose(rnd, n):
    words = ("the of and to a in is it you that he was for on are with as I his they be at one have this from or had "
             "by but some what there we can out other were all your when up use word how said an each she which do "
             "fix bug PR CI v2 x86 OK id db UI e2e").split()
    out, size = [], 0
    while size < n:
        w = rnd.choice(words) if rnd.random() > 0.03 else str(rnd.randrange(3000))
        out.append(w + rnd.choice((" ", " ", ", ", ". ", "\n", ": ", " (", ") ")))
        size += len(out[-1])
    return "".join(out)


class Guards(unittest.TestCase):
    """No false cut or withhold on large ordinary answers with three random logins held (the design check's addendum:
    a withheld honest answer is a medium), and the cost linear."""

    def corpora(self):
        rnd = random.Random(2323)
        sha = lambda n=40: "".join(rnd.choices(HEX, k=n))       # noqa: E731
        diff = "\n".join("%s%s # %s" % (rnd.choice("+- "), prose(rnd, 60).replace("\n", " "), sha(rnd.choice((7, 40))))
                         for _ in range(4000))
        issues = [{"number": rnd.randrange(9000), "id": rnd.randrange(10 ** 9, 10 ** 10), "title": prose(rnd, 50),
                   "created_at": "2026-%02d-%02dT%02d:%02d:00Z" % (rnd.randrange(1, 13), rnd.randrange(1, 29),
                                                                  rnd.randrange(24), rnd.randrange(60)),
                   "head_sha": sha(), "comments": rnd.randrange(30), "body": prose(rnd, 300)} for _ in range(500)]
        slack = [{"user": "U0" + "".join(rnd.choices(string.ascii_uppercase + string.digits, k=9)),
                  "ts": "%d.%06d" % (rnd.randrange(1600000000, 1800000000), rnd.randrange(10 ** 6)),
                  "text": prose(rnd, 200)} for _ in range(1000)]
        nums = [rnd.randrange(200) for _ in range(20000)]
        return {"prose": prose(rnd, 300000), "diff": diff, "issues": json.dumps(issues), "slack": json.dumps(slack),
                "numbers": ", ".join(map(str, nums)), "issues as text": "Found: " + json.dumps(issues[:100], indent=1)}

    def test_no_false_cut_or_withhold(self):
        cs = self.corpora()
        for _ in range(3):
            r = Redactor()
            for k, v in toks().items():
                r.hold(k, v)
            for name, text in cs.items():
                data, n = r.dumps({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": text}]}})
                self.assertEqual(n, 0, name)
                self.assertEqual(json.loads(data)["result"]["content"][0]["text"], text)

    def test_cost_stays_linear_on_prose(self):
        r = Redactor()
        for k, v in toks().items():
            r.hold(k, v)
        rnd = random.Random(5)
        small, big = prose(rnd, 100000), prose(rnd, 400000)

        def run(t):
            s = time.perf_counter()
            r.dumps({"content": [{"type": "text", "text": t}]})
            return time.perf_counter() - s
        run(small)
        a = min(run(small) for _ in range(3))
        b = min(run(big) for _ in range(3))
        self.assertLess(b / a, 8, (a, b))


class StatusSaysTheMapMoved(BrokerCase):
    """Box team BX-L2: with GitHub's map changed on disk and the broker left running, status said `github: ok`; it now
    says the map on disk is no longer the pinned one, as the daemon's status does."""

    def status(self):
        from trigpoint_broker import cli
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            cli.main(["status", "--config", self.bench.config_path])
        return out.getvalue()

    def test_changed_then_pinned(self):
        br = self.broker()
        br.write_status()
        self.assertNotIn("no longer the pinned one", self.status())
        path = self.bench.config["upstreams"]["github"]["map"]
        with open(path, "ab") as f:
            f.write(b" ")
        self.assertIn("its map on disk (%s) is no longer the pinned one" % path, self.status())
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.bench.pin(["github"])
        self.assertNotIn("no longer the pinned one", self.status())


class WaitReady(unittest.TestCase):
    """G-L2: a serving thread is waited for while it lives (a loaded machine may take more than 30 s), and a dead one
    ends the wait at once."""

    def test_slow_and_dead(self):
        ready = threading.Event()
        t = threading.Thread(target=lambda: (time.sleep(2.5), ready.set()), daemon=True)
        t.start()
        self.assertTrue(bkit.wait_ready(ready, t, limit=60))
        dead = threading.Thread(target=lambda: None)
        dead.start()
        dead.join()
        s = time.monotonic()
        self.assertFalse(bkit.wait_ready(threading.Event(), dead, limit=60))
        self.assertLess(time.monotonic() - s, 5)


if __name__ == "__main__":
    unittest.main()
