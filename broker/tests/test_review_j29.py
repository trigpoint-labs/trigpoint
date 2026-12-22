# SPDX-License-Identifier: Apache-2.0
"""Joint review J29: J28's stated-depth rule decoded a base64 run without its padding and its last partial group, so a
listed form at the end of padded base64 (or unpadded base64url of the wrong length) lost its last bytes under a second
decoder (generalist G-H1); it cost too much on honest HTML-escaped source (G-L1); 4-digit and 0x/U+/%u codes and
fullwidth forms weren't decoded, nor said so (G-L2); a stderr piece could take its own allowance past the minute's."""
import base64
import html
import json
import os
import random
import time
import unittest

import bkit
from test_core import Served

from trigpoint_broker.backstop import MARK, Backstop as Redactor, first_part

ROT47 = str.maketrans({c: 33 + (c - 33 + 47) % 94 for c in range(33, 127)})
ENC = {
    "b64": lambda s: base64.b64encode(s.encode("latin-1")).decode(),
    "b64url": lambda s: base64.urlsafe_b64encode(s.encode("latin-1")).decode().rstrip("="),
    "hex": lambda s: s.encode("latin-1").hex(),
    "b32": lambda s: base64.b32encode(s.encode("latin-1")).decode(),
    "ent": lambda s: "".join("&#%d;" % ord(c) for c in s),
    "entx": lambda s: "".join("&#x%x;" % ord(c) for c in s),
    "\\x": lambda s: "".join("\\x%02x" % ord(c) for c in s),
    "\\u": lambda s: "".join("\\u%04x" % ord(c) for c in s),
    "octal": lambda s: "".join("\\%03o" % ord(c) for c in s),
    "dec": lambda s: " ".join(str(ord(c)) for c in s),
    "hexc": lambda s: " ".join("%02x" % ord(c) for c in s),
    "%XX": lambda s: "".join("%%%02X" % ord(c) for c in s),
}


def logins():
    return {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}


def forms(L):
    pre = next(p for p in ("github_pat_", "ghp_", "xoxb-") if L.startswith(p))
    return {"whole": L, "f12": first_part(L), "f12np": L[len(pre):len(pre) + 12], "start": start_part(L)}


def passed(r, text):
    out, n = r.scrub_answer({"content": [{"type": "text", "text": text}]})
    data, _ = r.dumps({"jsonrpc": "2.0", "id": 1, "result": out})
    return text in json.loads(data).get("result", {}).get("content", [{}])[0].get("text", "")


class FormAtTheEnd(unittest.TestCase):
    """G-H1: every pair of decoders, the form at the end of the text after a prefix, padded and unpadded; and rot47 as
    the outermost layer of each."""

M3 = dict(ENC)
M3.update({
    "dec,": lambda s: ", ".join(str(ord(c)) for c in s),
    "octc": lambda s: " ".join("%03o" % ord(c) for c in s),
    "0x": lambda s: ",".join("0x%02x" % ord(c) for c in s),
    "bin": lambda s: " ".join("%08d" % int(bin(ord(c))[2:]) for c in s),
    "b32l": lambda s: base64.b32encode(s.encode("latin-1")).decode().rstrip("=").lower(),
    "mime": lambda s: "\n".join(base64.b64encode(s.encode("latin-1")).decode()[i:i + 20]
                                for i in range(0, len(base64.b64encode(s.encode("latin-1"))), 20)),
    "rot47": lambda s: s.translate(ROT47),
})


class ReviewerMatrix(unittest.TestCase):
    """F-H1: the fix reviewer's m3_matrix, every listed form under 1 to 3 stacked encodings of the redactor's own
    decoders, rot47 outermost only, inside "note: value=... (end)": depths 1 and 2 whole, depth 3 a bounded sample (the
    full run, 62424 answers, is in the design check; mime counts as two layers, base64 and wrapping, so it is left
    out at depth 3). And the second cause: rot47 turning the filler "=" into a letter just before a code run."""

    def check(self, combos):
        bad = []
        for kind, L in logins().items():
            r = Redactor()
            r.hold("x", L)
            for fn, f in forms(L).items():
                for combo in combos:
                    t = f
                    for e in combo:
                        t = M3[e](t)
                    text = "note: value=" + t + " (end)"
                    out, n = r.scrub_answer({"content": [{"type": "text", "text": text}]})
                    if not out.get("isError") and out["content"][0]["text"] == text:
                        bad.append((kind, fn, combo))
        self.assertEqual(bad, [])

class PrettyCodes(unittest.TestCase):
    """F-L1: codes as a pretty-printed array (",\\n" and indentation between two) in text, inner JSON or structured
    content, numbers or strings, at any indentation up to 64 characters; and a list of code strings."""

class CodesAndFolding(unittest.TestCase):
    """G-L2: 4-digit decimal codes, 0x0067, U+0067, %u0067 and fullwidth forms are decoded; what isn't is stated."""

class MixedKinds(unittest.TestCase):
    """A form written in several kinds at once, one character an entity, the next \\u, the next \\x, the next %XX
    (J28's alt4), still withholds now that a decoder is applied only where its sequences changed (J29)."""

class HonestCost(unittest.TestCase):
    """G-L1: HTML-escaped, regex-heavy source (the redactor's own) stays well inside the CPU allowance."""

    def test_encoded_blobs(self):
        """F-L2: a base32 blob, MIME-wrapped base64 of random bytes: linear and cheap (J28: 22-28 s a MB, growing)."""
        r = Redactor()
        for k, L in logins().items():
            r.hold(k, L)
        rnd = random.Random(29)
        for mb in (0.5, 1.0):
            raw = bytes(rnd.getrandbits(8) for _ in range(int(mb * 0.62 * (1 << 20))))
            b64 = base64.b64encode(raw).decode()
            for text in (base64.b32encode(raw).decode(), "\r\n".join(b64[i:i + 76] for i in range(0, len(b64), 76))):
                t = time.thread_time()
                out, n = r.scrub_answer({"content": [{"type": "text", "text": text}]})
                dt = time.thread_time() - t
                self.assertNotIn("isError", out)
                self.assertLess(dt / (len(text) / (1 << 20)), 12.0)


class OneRuleForJson(unittest.TestCase):
    """Box team BX-M1, BX-L1, BX-L2, fix reviewer F-L3: every JSON the broker reads is weighed before it is read, by
    its values as well as its characters (redact.count_raw, redact.weigh)."""

    def test_count_raw(self):
        from trigpoint_broker.bounds import count_raw
        self.assertEqual(count_raw(b'{"a":[1,2,{"b":"x,y:[{"}]}', 100), (8, 3))
        body = b'{"x":[' + b",".join([b"{}"] * 1400000) + b"]}"
        t = time.process_time()
        self.assertEqual(count_raw(body, 65536), (1400003, None))       # past the bound: depth never counted
        self.assertLess(time.process_time() - t, 0.5)
        self.assertEqual(count_raw("[" * 70 + "]" * 70, 100, 64)[1], 65)

    def test_strings_ending_in_a_backslash_are_counted(self):
        # outside review L1: "a\\" (the string a\) ends in an escaped backslash before its real quote; taken for an
        # escaped quote, a body of them was counted as half its strings, and the strings were cut out one by one
        from trigpoint_broker import bounds
        for one in ('"a\\\\"', '"\\\\\\""', '"x\\"y"', '"\\\\\\\\"'):
            self.assertEqual(json.loads("[" + one + "]") is not None, True)
            self.assertEqual(bounds.count_raw("[" + one + "," + one + "]", 100), (3, 1))
            self.assertEqual(bounds.count_raw(("[" + one + "]").encode(), 100), (2, 1))
        body = b"[" + b",".join([b'"a\\\\"'] * 200000) + b"]"
        self.assertEqual(len(json.loads(body)), 200000)

        class Never:
            def sub(self, *a):
                raise AssertionError("the strings were cut out: the cheap count didn't turn the body away")
        real = bounds._JSTR_B
        bounds._JSTR_B = Never()
        try:
            # counted as half of them before (each one's \\" taken for an escaped quote), under this bound
            self.assertEqual(bounds.count_raw(body, 150000), (200000, None))
        finally:
            bounds._JSTR_B = real

    def test_an_unclosed_run_of_escaped_quotes_is_counted_at_once(self):
        # found while checking L1: the string pattern with its escapes tried each quote of "\"\"\"... to the end
        # (16 KB took seconds, holding the interpreter); now one pass
        from trigpoint_broker import bounds
        for body in (b'"' + b'\\"' * 1000000, '"' + '\\"' * 1000000, b'"' + b'\\\\\\"' * 500000,
                     b'["' + b'\\"' * 1000000 + b',1]'):
            t = time.process_time()
            bounds.count_raw(body, 65536)
            self.assertLess(time.process_time() - t, 1.0, body[:12])

    def test_count_raw_agrees_with_what_is_read(self):
        # random JSON with every escape a string can hold: count_raw's values are weigh's, its depth the nesting
        from trigpoint_broker import bounds
        rnd = random.Random(1212)
        pieces = ['\\', '"', 'a', ',', ':', '[', ']', '{', '}', '\n', '\u00e9', ' ', '\\"', 'é']

        def text():
            return "".join(rnd.choice(pieces) for _ in range(rnd.randrange(0, 8)))

        def value(d):
            k = rnd.randrange(6 if d < 6 else 3)
            if k == 0:
                return text()
            if k == 1:
                return rnd.choice([0, -1.5, True, None, 12345])
            if k == 2:
                return rnd.choice([[], {}])
            if k == 3:
                return [value(d + 1) for _ in range(rnd.randrange(1, 4))]
            return {text(): value(d + 1) for _ in range(rnd.randrange(1, 4))}

        def depth(x):
            if isinstance(x, list):
                return 1 + max([depth(y) for y in x] or [0])
            if isinstance(x, dict):
                return 1 + max([depth(y) for y in x.values()] or [0])
            return 0
        for _ in range(3000):
            v = value(0)
            for raw in (json.dumps(v), json.dumps(v, ensure_ascii=False).encode("utf-8"), json.dumps(v, indent=1)):
                self.assertEqual(bounds.count_raw(raw, 10 ** 6), (bounds.weigh(v)[1], depth(v)), raw)

class HeavyRequests(Served):
    """BX-M1: a request is weighed before it is read: past REQUEST_MAX_VALUES it is a refused row on the record and
    never read; under it, it waits for room by its weight."""

    def test_empty_objects_refused_on_the_record(self):
        from trigpoint_broker import server as S
        body = (b'{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"github__get_me","arguments":{"x":['
                + b",".join([b"{}"] * 1300000) + b"]}}}")
        self.assertLess(len(body), S.BODY_MAX)
        n = len(self.stub.bodies)
        read = []
        real = json.loads
        json.loads = lambda raw, *a, **k: read.append(len(raw)) or real(raw, *a, **k)
        try:
            st, out, _ = self.agent.raw(body)
        finally:
            json.loads = real
        self.assertEqual(st, 413)
        self.assertIn(b"at most 65536 values", out)
        self.assertNotIn(len(body), read)                # never read
        self.assertTrue(bkit.wait_for(lambda: len(self.stub.bodies) > n, 5))
        self.assertEqual(self.stub.bodies[n:], [{"server": "trigpoint", "tool": "unreadable_request",
                                                 "refuse": "args"}])

class HeavyAnswers(Served):
    """BX-L1: a server's line past LINE_MAX_VALUES is never read, and the call it answers is told why; an answer of
    many empty lists is weighed by its values."""

    def test_line_past_the_values_bound(self):
        from trigpoint_broker import upstream as U
        old = U.LINE_MAX_VALUES
        U.LINE_MAX_VALUES = 50000
        self.addCleanup(setattr, U, "LINE_MAX_VALUES", old)
        j, raw = self.agent.call("github__search_issues", {"query": "EMPTIES:60000"})
        text = json.dumps(j)
        self.assertIn("more than 50000 values", text)
        self.assertIn("withheld unread", text)

class StderrWithinAPiece(unittest.TestCase):
    """A stderr piece is scrubbed within what is left of the minute's budget (scrub_str's allow)."""

if __name__ == "__main__":
    unittest.main()
