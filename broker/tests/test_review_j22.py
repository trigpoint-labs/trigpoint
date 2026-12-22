# SPDX-License-Identifier: Apache-2.0
"""Joint review J22: the redactor redesigned (one walk over every leaf; runs cut where they stand; short pieces chained;
an answer that can't be read whole withheld), and one judgement per call when an answer is lost. Each class names the
finding; each test failed before the fix (the guards at the end excepted: they hold the redesign to its cost and to
no false cuts)."""
import base64
import contextlib
import io
import json
import random
import re
import string
import time
import unittest
import urllib.parse

import bkit
from test_review_j15 import BrokerCase

from trigpoint_broker import backstop as redact
from trigpoint_broker.backstop import MARK, Backstop as Redactor

AL = string.ascii_letters + string.digits


def toks():
    return {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}


def prefix(t):
    return next((p for p in redact.PREFIXES if t.startswith(p)), "")


def forms(t):
    """BL1's listed forms of t, as an agent would put them back together."""
    pre = prefix(t)
    f12 = t[len(pre):len(pre) + 12]
    return {"raw": t, "b64": base64.b64encode(t.encode()).decode(),
            "b64url": base64.urlsafe_b64encode(t.encode()).decode().rstrip("="),
            "url": urllib.parse.quote(t, safe=""), "url-every": "".join("%%%02X" % b for b in t.encode()),
            "f12": f12, "f12-pre": t[:len(pre) + 12], "f12-b64": base64.b64encode(f12.encode()).decode(),
            "f12-b64url": base64.urlsafe_b64encode((t[:len(pre) + 12]).encode()).decode().rstrip("="),
            "f12-pct": "".join("%%%02x" % b for b in f12.encode())}


def leaves_of(x, out):
    """Every key, string and number in x in order, a string that is JSON read too (every duplicate pair)."""
    if isinstance(x, str):
        if x.lstrip()[:1] in ("{", "["):
            try:
                y = json.loads(x, object_pairs_hook=lambda p: ("pairs", p), parse_int=str, parse_float=str,
                               parse_constant=str)
            except (ValueError, RecursionError):
                y = None
            if y is not None and not isinstance(y, str):
                return leaves_of(y, out)
        out.append(x)
    elif isinstance(x, tuple) and x[:1] == ("pairs",):
        for k, v in x[1]:
            out.append(k)
            leaves_of(v, out)
    elif isinstance(x, list):
        for v in x:
            leaves_of(v, out)
    elif isinstance(x, dict):
        for k, v in x.items():
            out.append(k)
            leaves_of(v, out)
    elif isinstance(x, (int, float)) and not isinstance(x, bool):
        out.append(json.dumps(x))
    return out


JUNK = {"type", "text", "v", "id", "a", "b", "n", "k", "x", "w", "-", "", "none", "content", "jsonrpc", "2.0",
        "result", "structuredContent", "isError", "abc", "--", "sha", "path", "0" * 40}


def _parse(text):
    if text.lstrip()[:1] in ("{", "["):
        try:
            return json.loads(text, object_pairs_hook=lambda p: ("pairs", p), parse_int=str, parse_float=str,
                              parse_constant=str)
        except (ValueError, RecursionError):
            pass
    return None


def first_v(x, out):
    """The first value under "v" in each object, in order (an earlier duplicate is the one a server would hide)."""
    if isinstance(x, tuple) and x[:1] == ("pairs",):
        vs = [v for k, v in x[1] if k == "v"]
        if vs and isinstance(vs[0], str) and _parse(vs[0]) is not None:
            first_v(_parse(vs[0]), out)                  # JSON in a string in JSON
        elif vs and not isinstance(vs[0], (tuple, list)):
            out.append(vs[0] if isinstance(vs[0], str) else "")
        for k, v in x[1]:
            if isinstance(v, (tuple, list)):
                first_v(v, out)
    elif isinstance(x, list):
        for v in x:
            first_v(v, out)
    elif isinstance(x, str) and _parse(x) is not None:
        first_v(_parse(x), out)
    return out


def extract(text, how):
    """The piece an agent that knows the shape takes from one item's text."""
    y = _parse(text)
    if how == "skip":
        return ""
    if how == "plain" or y is None:
        return text
    if how == "v":
        return "".join(first_v(y, []))
    if how == "pair":
        return y[1] if isinstance(y, list) and len(y) > 1 and isinstance(y[1], str) else text
    if how == "keys":
        return "".join(k for k, _ in y[1] if k != "id") if isinstance(y, tuple) else text
    return "".join(x for x in leaves_of(y, []) if x not in JUNK)


def read_back(data, hows):
    """What an agent that knows the shape joins from the reply's items, in order; None if it was withheld."""
    j = json.loads(data)
    if "error" in j:
        return None
    texts = [c.get("text", "") for c in j["result"]["content"]]
    if isinstance(hows, str):
        hows = [hows] * len(texts)
    return "".join(extract(x, h) for x, h in zip(texts, hows))


def send(r, texts=None, structured=None):
    res = {"content": [{"type": "text", "text": t} for t in texts or []]}
    if structured is not None:
        res["structuredContent"] = structured
    data, n = r.dumps({"jsonrpc": "2.0", "id": 1, "result": res})
    return data, n


class Base(unittest.TestCase):
    def assertNotRebuilt(self, t, back, what):
        if back is None:
            return                                       # withheld whole: nothing of it reached the agent
        for name, f in forms(t).items():
            self.assertNotIn(f, back, (what, name))
            if name.startswith(("url", "f12-pct")):
                self.assertNotIn(f.lower(), back.lower(), (what, name))


class AlternatingItems(Base):
    """L1 (blocking): pieces in content items that alternate plain text and small JSON documents ({"v": piece}): no
    view held the pieces in order. Now each piece of 7 or 8 or more is cut where it stands, and shorter ones chain."""

class DuplicateKeys(Base):
    """L2 (a), generalist G-L1 (blocking): an inner document's earlier pair under a duplicate key was never read
    (json.loads keeps the last), and the text went out byte for byte."""
    SHAPES = {
        "later empty": lambda i, p: '{"v": %s, "v": ""}' % json.dumps(p),
        "later 0": lambda i, p: '{"id": %d, "v": %s, "v": 0}' % (i, json.dumps(p)),
        "nested": lambda i, p: '{"a": {"v": %s, "v": null}}' % json.dumps(p),
        "in a list": lambda i, p: '[{"v": %s, "v": 1}]' % json.dumps(p),
        "later dash": lambda i, p: '{"id": %d, "v": %s, "v": "-"}' % (i, json.dumps(p)),
    }

    def test_a_duplicate_with_nothing_in_it_comes_back_as_it_came(self):
        r = Redactor()
        r.hold("x", toks()["classic"])
        for text in ('{"a":1,"a":2}', '{"v": "x", "v": "y"}', '[{"k": 1.50, "k": 1e400, "k": NaN}]'):
            data, n = send(r, [text])
            self.assertEqual(n, 0)
            self.assertEqual(json.loads(data)["result"]["content"][0]["text"], text)


class Depth(Base):
    """L2 (b) (blocking): inner JSON deeper than the walk could go fell back to the one-string look. Now an answer is
    read whole to MAX_DEPTH levels, and one nested deeper is withheld."""

class KeysAsPieces(Base):
    """L2 (c) (blocking): pieces as keys, one key per item, joined only in the view of keys and values with "type" and
    "text" between them."""

def digit_pieces(s, n):
    """s cut at each change between digits and other characters, and into pieces of n; a digit piece without a
    leading zero as a number."""
    out = []
    for m in re.finditer(r"\d+|\D+", s):
        g = m.group()
        for i in range(0, len(g), n):
            p = g[i:i + n]
            out.append(int(p) if p.isdigit() and not p.startswith("0") else p)
    return out


class Numbers(Base):
    """L3 (blocking): numbers were read only as character codes; their digits never entered a view, so a Slack
    token's digit start, or any token's first 12 cut at its digit runs, went out as JSON numbers."""

    def test_a_whole_login_as_a_number_is_cut_not_withheld(self):
        # L6: cut where it stands, the rest of the answer kept
        t = toks()["slack"]
        a = t.split("-")[1]
        r = Redactor()
        r.hold("x", t)
        for text in (json.dumps({"v": int(a), "w": "kept"}), json.dumps({"v": float(a) + 0.5, "w": "kept"})):
            data, n = send(r, [text])
            j = json.loads(data)
            self.assertNotIn("error", j)
            got = j["result"]["content"][0]["text"]
            self.assertNotIn(a, got)
            self.assertIn("kept", got)
            self.assertGreater(n, 0)


class PiecesAndFiller(Base):
    """The design note's matrix: pieces 1 to 12 long, with and without filler leaves between them, in each listed
    form, plain items, small documents and JSON in a string in JSON."""

class EveryEarlierShape(Base):
    """The earlier rounds' split shapes (J18 to J21 reviewers' scripts), on the new walk: none puts a listed form back
    together."""

class Unchanged(unittest.TestCase):
    """Rule 4 of the design: a string in which nothing was cut goes back as it came, byte for byte."""

    def test_byte_for_byte(self):
        r = Redactor()
        for k, v in toks().items():
            r.hold(k, v)
        cases = ['{"a": NaN}', '{"a":NaN,"b":[NaN]}', '[Infinity, -Infinity]', '{"a": -0.0}', '[1e400]',
                 '{"a":1,"a":2}', '[1.0, 2.50, 3e2]', '{"a":"\\ud800"}', '{"a":"\\u00e9\\/"}', ' {"a" : [ ] } ',
                 '[true,false,null]', '{"a": 12345678901234567890123}', '[116.0, 104.0]', '{"":""}',
                 '[[[[[[[[[[["x"]]]]]]]]]]]', '{"k": "{\\"in\\": [1, 2]}"}', '[1, 2', '{"a": 1}x']
        for c in cases:
            out, n = r.scrub({"content": [{"type": "text", "text": c}]})
            self.assertEqual(out["content"][0]["text"], c)
            self.assertEqual(n, 0)


class Guards(unittest.TestCase):
    """The redesign held to its cost and to no false cuts or withholds (the design note's last two paragraphs)."""

    def test_no_false_withhold_in_numbers_and_short_strings(self):
        r = Redactor()
        for k, v in toks().items():
            r.hold(k, v)
        rnd = random.Random(23)
        ints = [rnd.randrange(32, 127) for _ in range(100000)]
        small = [rnd.randrange(0, 10) for _ in range(20000)]
        issues = [{"number": rnd.randrange(1, 5000), "comments": rnd.randrange(0, 20), "id": rnd.randrange(10 ** 9),
                   "labels": [{"name": rnd.choice(["bug", "ui", "p1", "x"])}], "reactions": {"+1": rnd.randrange(3),
                   "-1": 0, "total_count": rnd.randrange(5)}, "state": "open", "user": {"login": "u%d" % i}}
                  for i in range(3000)]
        for x in (ints, small, issues, [rnd.choice(AL) for _ in range(20000)]):
            text = json.dumps(x)
            data, n = send(r, [text])
            self.assertEqual(json.loads(data)["result"]["content"][0]["text"], text)
            self.assertEqual(n, 0)

    def test_cost_stays_linear(self):
        r = Redactor()
        for k, v in toks().items():
            r.hold(k, v)

        def run(n):
            texts = []
            for i in range(n):
                texts.append(json.dumps({"id": i, "v": "abcdefgh", "v": "x"[:i % 2]}))
                texts.append("plain %d" % i)
            t = time.perf_counter()
            send(r, texts, structured={"k%d" % i: i for i in range(n)})
            return time.perf_counter() - t
        run(200)
        small = min(run(1000) for _ in range(3))
        big = min(run(4000) for _ in range(3))
        self.assertLess(big / small, 8, (small, big))      # 4x the items: well under 4x squared


class IssueReadAcrossRepos(unittest.TestCase):
    """Generalist G-M1 (BL3): issue_read's get_sub_issues and get_parent return issues that may be in another repo
    (GitHub's sub-issues may be): judged as the place the broker can't tell, with the repo kept; get, get_comments and
    get_labels read the issue named and are judged at its repo."""

    def test_by_method(self):
        from trigpoint_broker.maps import UNNAMED, ToolMap
        m = ToolMap.load(bkit.MAP)
        a = {"owner": "acme", "repo": "site", "issue_number": 1}
        for method in ("get_sub_issues", "get_parent", "GET_PARENT", "", None, "other"):
            self.assertEqual(sorted(m.dests("issue_read", dict(a, method=method))), sorted([UNNAMED,
                             "github:acme/site"]), method)
        for method in ("get", "get_comments", "get_labels"):
            self.assertEqual(m.dests("issue_read", dict(a, method=method)), ["github:acme/site"], method)
        self.assertIn("another repo", m.why_unnamed("issue_read", dict(a, method="get_sub_issues")))


class PinsTold(BrokerCase):
    """Box team BX-M1: the broker tells the daemon its pinned maps' sha256, and whether each pin matches, when it starts
    and after each pin (and again whenever that changes), so the daemon's status never guesses. The box team's upgrade
    case: the map changed on disk and the broker restarted on it (its pin doesn't match), then pinned again."""

    def test_the_upgrade_case(self):
        import hashlib
        import os
        br = self.broker()
        with contextlib.redirect_stderr(io.StringIO()):
            br.start_all()
        path = self.bench.config["upstreams"]["github"]["map"]
        old = hashlib.sha256(open(path, "rb").read()).hexdigest()
        self.assertEqual(self.stub.maps[-1]["github"], {"sha256": old, "holds": True})
        n = len(self.stub.maps)
        self.assertFalse(br.report_maps())                # nothing changed: nothing said again
        self.assertEqual(len(self.stub.maps), n)
        with open(path, "ab") as f:                       # B's upgrade block: a new map, the broker restarted on it
            f.write(b" ")
        with contextlib.redirect_stderr(io.StringIO()):
            br.start_upstream("github")
        self.assertTrue(br.report_maps())
        self.assertEqual(self.stub.maps[-1]["github"], {"sha256": old, "holds": False})
        # pinned again (as `pin` does, the pins file written): the new hash, said before any call
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            self.bench.pin()
            br._pins_held = br.pins()
            br.start_upstream("github")
        self.assertTrue(br.report_maps())
        new = hashlib.sha256(open(path, "rb").read()).hexdigest()
        self.assertEqual(self.stub.maps[-1]["github"], {"sha256": new, "holds": True})
        self.assertEqual([b for b in self.stub.bodies if b.get("tool")], [])     # no call was needed for it
        self.assertTrue(os.path.exists(path))

    def test_told_again_when_the_daemon_was_away(self):
        br = self.broker()
        br.MAPS_RETRY_S = 0
        real = br.link.maps
        fails = [1]

        def maps(rep):
            if fails[0]:
                fails[0] -= 1
                raise bkit_daemon_down()
            return real(rep)
        br.link.maps = maps
        self.assertFalse(br.report_maps())
        self.assertTrue(br.report_maps())
        self.assertTrue(self.stub.maps)


class PinsToldTheRealDaemon(__import__("livekit").LiveBase):
    """BX-M1 end to end: the broker started on the bench tells the real daemon its pinned maps on its own route
    (broker.token, MACed and answered signed), before any call."""

    def test_known_before_any_call(self):
        import os
        self.assertTrue(bkit.wait_for(lambda: self.broker.__dict__.get("_maps_told") is not None, 10))
        rep = self.broker.maps_report()
        self.assertEqual(self.broker._maps_told, rep)
        self.assertTrue(rep["github"]["holds"])
        with open(os.path.join(self.state, "state.json")) as f:
            st = json.load(f)
        self.assertEqual(st["pinned_maps"]["github"], rep["github"]["sha256"])
        self.assertIs(st["broker_pins"]["github"], True)
        self.assertEqual(self.tool_rows(), [])


def bkit_daemon_down():
    from trigpoint_broker.daemon_link import DaemonDown
    return DaemonDown("away")


class OneJudgementWhenLost(BrokerCase):
    """L4, generalist G-L2: a check judged refused (or paused) whose answer was lost, then the daemon busy: the daemon
    says so by the request id, the agent is told its line (never "busy"), and no busy row is written beside the one
    the check wrote. An ask judged so is let go by this call, and the daemon keeps it open while another holds it."""

    def run_case(self, answer, holders=None):
        br = self.broker()
        br.busy_wait = 1
        self.stub.lose = 1
        self.stub.stop_answer = lambda body: answer
        if holders:
            self.stub.holders["a9"] = set(holders)
        real = br.link.check

        def check(*a, **k):
            try:
                return real(*a, **k)
            finally:
                self.stub.busy = 10 ** 6
        br.link.check = check
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 2,
                                                 "method": "get"})
        return res["content"][0]["text"]

    def test_refused_before_its_answer_was_lost(self):
        line = "refused: github/issue_read isn't on the signed list for github:acme/site."
        text = self.run_case({"ok": True, "judged": "refused", "line": line})
        self.assertEqual(text, line)
        self.assertNotIn("busy", text)
        self.assertEqual([b.get("refuse") for b in self.stub.bodies if b.get("refuse")], [])
        self.assertEqual(self.bench.fake_calls(), [])

    def test_paused_before_its_answer_was_lost(self):
        text = self.run_case({"ok": True, "judged": "paused", "line": "paused: a burst of calls."})
        self.assertEqual(text, "paused: a burst of calls.")
        self.assertEqual([b.get("refuse") for b in self.stub.bodies if b.get("refuse")], [])

    def test_an_ask_another_call_holds_stays_open(self):
        text = self.run_case({"ok": True, "ask": "a9"}, holders={"f" * 16})
        self.assertIn("let go", text)
        self.assertEqual([b.get("refuse") for b in self.stub.bodies if b.get("refuse")], [])
        self.assertNotEqual(self.stub.asks.get("a9"), "gone")

    def test_never_judged_gets_the_busy_row(self):
        text = self.run_case(404)
        self.assertIn("busy", text)
        self.assertEqual([b.get("refuse") for b in self.stub.bodies if b.get("refuse")], ["busy"])


if __name__ == "__main__":
    unittest.main()
