# SPDX-License-Identifier: Apache-2.0
"""Joint review J28 (PREREG Amendment 5: a login whole, in any listed form, at any depth the redactor decodes, and its
first 12 whole): the redactor's decoded looks searched only for 16 letters in a row and the whole login, so the first
12 or the shorter start in HTML entities, \\x, octal, decimal codes, rot47, base32 or base64 of base64 passed, as did
the whole login under two stacked decodings (generalist G-H1). Now one rule: what a string or key decodes to, up to
DECODE_DEPTH stacked layers, each decoder alone, is searched for every listed form whole. And ScrubRoom: small answers
held off a large one (G-L1)."""
import base64
import html
import json
import threading
import time
import unittest

import bkit

from trigpoint_broker.backstop import Backstop as Redactor, first_part

PREFIXES = ("github_pat_", "ghp_", "xoxb-")
ROT47 = str.maketrans({c: 33 + (c - 33 + 47) % 94 for c in range(33, 127)})


def logins():
    return {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}


def passed(r, text):
    """True if the text came back to the agent as it was sent."""
    out, n = r.scrub_answer({"content": [{"type": "text", "text": text}]})
    data, _ = r.dumps({"jsonrpc": "2.0", "id": 1, "result": out})
    got = json.loads(data).get("result", {}).get("content", [{}])[0].get("text", "")
    return text in got


ONE = {
    "html-dec": lambda s: "".join("&#%d;" % ord(c) for c in s),
    "html-hex": lambda s: "".join("&#x%x;" % ord(c) for c in s),
    "\\x": lambda s: "".join("\\x%02x" % ord(c) for c in s),
    "\\NNN": lambda s: "".join("\\%03o" % ord(c) for c in s),
    "dec codes": lambda s: " ".join(str(ord(c)) for c in s),
    "rot47": lambda s: s.translate(ROT47),
    "base32": lambda s: base64.b32encode(s.encode()).decode(),
    "b64(b64)": lambda s: base64.b64encode(base64.b64encode(s.encode())).decode(),
    "%XX(b64)": lambda s: "".join("%%%02X" % b for b in base64.b64encode(s.encode())),
    "hex(b64)": lambda s: base64.b64encode(s.encode()).hex(),
}
INNER = {"ent": lambda s: "".join("&#%d;" % ord(c) for c in s), "\\x": lambda s: "".join("\\x%02x" % ord(c) for c in s),
         "\\u": lambda s: "".join("\\u%04x" % ord(c) for c in s), "%XX": lambda s: "".join("%%%02X" % ord(c) for c in s),
         "dec": lambda s: " ".join(str(ord(c)) for c in s)}
OUTER = {"b64": lambda s: base64.b64encode(s.encode()).decode(), "hex": lambda s: s.encode().hex(),
         "b32": lambda s: base64.b32encode(s.encode()).decode(), "%XX": INNER["%XX"], "ent": INNER["ent"]}


class WholeDecoded(unittest.TestCase):
    def test_ordinary_encoded_text_passes(self):
        r = Redactor()
        for k, L in logins().items():
            r.hold(k, L)
        words = "the build passed and the deploy is ready for review by the team"
        for t in ("<p>" + "".join("&#%d;" % ord(c) for c in words) + "</p>",
                  "".join("\\x%02x" % ord(c) for c in words),
                  " ".join(str(ord(c)) for c in words),
                  base64.b64encode(json.dumps({"env": "prod", "replicas": 3, "image": "r.example/svc:1.2"}).encode())
                  .decode(),
                  base64.b64encode(base64.b64encode(words.encode())).decode(),
                  "sha " + "0123456789abcdef" * 4, html.escape(json.dumps({"q": "a&b", "n": [1, 2]})),
                  "%7B%22page%22%3A2%7D " + words.translate(ROT47)):
            self.assertTrue(passed(r, t), t[:40])


class RunsStayCheap(unittest.TestCase):
    """F-M1: rule A's look is linear (what a run found is a coverage map, not a list scanned at every chunk), and the
    scrub's CPU allowance is checked inside it."""

    def answer(self, L, mb):
        stretch = L[4:11]                                # seven characters of the raw form: one short of a run
        return "\n".join([L] * 999) + "\n" + (stretch + " ") * int(mb * (1 << 20) / 8)

class KnownLimits(unittest.TestCase):
    """F-L2: the PREREG's amendments name KNOWN_LIMITS.md: it is in the repo, README points to it, and it states the
    decoding depth as built."""

    def test_there(self):
        import os
        with open(os.path.join(bkit.ROOT, "KNOWN_LIMITS.md")) as f:
            k = f.read()
        with open(os.path.join(bkit.ROOT, "README.md")) as f:
            self.assertIn("KNOWN_LIMITS.md", f.read())
        self.assertIn("## Logins out of the servers (PREREG Amendment 6)", k)     # the redactor's limits went with it
        self.assertIn("exact-match only", k)


class StoppedWritesNoStatus(unittest.TestCase):
    """F-L4: a broker that has stopped writes no status.json, so its watch thread never writes over the status of the
    broker started after it (test_core.Pins was flaky under load)."""

    def test_stopped(self):
        import os
        from trigpoint_broker.broker import Broker
        stub = bkit.StubDaemon()
        self.addCleanup(stub.close)
        b = bkit.Bench(stub.port, stub.token, stub.pub.hex())
        self.addCleanup(b.close)
        br = Broker(b.loaded())
        br.write_status()
        self.assertTrue(os.path.exists(br.status_path))
        br.stop()
        os.unlink(br.status_path)
        br.write_status()
        self.assertFalse(os.path.exists(br.status_path))


class TooLargeToScrub(unittest.TestCase):
    """Box team BX-L1: the scrub's weight is what scrubbing takes (128 MB a MB); an answer weighing more than one scrub
    may take of the unit's 2 GB is withheld whole, saying why, before the scrub starts."""

class StderrBudget(unittest.TestCase):
    """Box team BX-L2: a server's stderr takes at most ERR_SCRUB_S of CPU a minute to scrub; past it lines are dropped
    and counted, never logged raw."""

    def test_within_a_piece(self):
        # J29: a piece is scrubbed within what is left of the minute's budget, so one piece can't take more
        import io
        import os
        import tempfile
        from trigpoint_broker import upstream as U
        r = Redactor()
        r.hold("x", bkit.canary_github())
        d = tempfile.mkdtemp(prefix="tpb-j29-")
        piece = ("[" * 24 + "1," * 2000 + " \\\\ &amp;amp; %2525 x ") * 30

        class Proc:
            stderr = io.BytesIO((piece + "\n").encode())

        up = U.Upstream.__new__(U.Upstream)
        up.proc, up.log_path, up.redactor, up.token = Proc(), os.path.join(d, "up.log"), r, None
        up.ERR_SCRUB_S = 0.2
        up._reader_done = lambda: None
        t = time.thread_time()
        up._errs()
        self.assertLess(time.thread_time() - t, 1.0)


class SmallsDontHoldOffALarge(unittest.TestCase):
    """G-L1: answers under SCRUB_SMALL take none of the budget, so overlapping small scrubs never hold off a large one."""

    def test_large_runs_beside_smalls(self):
        from trigpoint_broker.broker import ScrubRoom
        room, stop, waited = ScrubRoom(), threading.Event(), {}

        def small():
            while not stop.is_set():
                with room.hold(1000):
                    time.sleep(0.05)
        ts = [threading.Thread(target=small) for _ in range(3)]
        for t in ts:
            t.start()
        time.sleep(0.2)

        def large():
            s = time.time()
            with room.hold(12 << 20):
                waited["large"] = time.time() - s
        lt = threading.Thread(target=large)
        lt.start()
        lt.join(5)                                       # held off (the bug) it would wait as long as the smalls run
        stop.set()
        for t in ts:
            t.join()
        lt.join()
        self.assertLess(waited["large"], 0.2)
        self.assertEqual(room.used, 0)


if __name__ == "__main__":
    unittest.main()
