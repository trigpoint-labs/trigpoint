# SPDX-License-Identifier: Apache-2.0
"""Joint review J17: the broker's lows, each with the test that failed before it."""
import json
import os
import sys
import time
import unittest
import urllib.parse

import bkit

from trigpoint_broker import backstop as redact
from trigpoint_broker.backstop import Backstop as Redactor
from trigpoint_broker.upstream import Upstream

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOKS = {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}


def read(*p):
    with open(os.path.join(ROOT, *p)) as f:
        return f.read()


class FirstTwelvePercent(unittest.TestCase):
    """Generalist L1: the first 12 characters each %XX-encoded, either case, whole or split, are found."""

class BadId(unittest.TestCase):
    """Generalist L3: a server's message whose id isn't a string or a number is refused; the reader goes on."""

    def setUp(self):
        self.d = os.path.join(bkit.SCRATCH, "badid-%d" % time.monotonic_ns())
        os.makedirs(self.d)
        self.fake = os.path.join(self.d, "fake_badid.py")
        with open(self.fake, "w") as f:
            f.write('''import json, sys
for line in sys.stdin:
    m = json.loads(line)
    if m.get("method") == "initialize":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"serverInfo": {"name": "x", "version": "0"},
                                                                      "capabilities": {}}}), flush=True)
    elif m.get("method") == "tools/list":
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"tools": []}}), flush=True)
    elif m.get("method") == "tools/call":
        print(json.dumps({"jsonrpc": "2.0", "id": [1], "result": {}}), flush=True)          # an id that is a list
        print(json.dumps({"jsonrpc": "2.0", "id": {"a": 1}, "result": {}}), flush=True)     # and an object
        print(json.dumps({"jsonrpc": "2.0", "id": m["id"], "result": {"content": [{"type": "text", "text": "ok"}]}}),
              flush=True)
''')

    def test_the_reader_goes_on(self):
        log = os.path.join(self.d, "upstream-x.log")
        u = Upstream("x", {"command": os.path.realpath(sys.executable), "args": ["-I", self.fake]}, None, None, log,
                     home=self.d)
        u.start()
        try:
            got = u.call("t", {}, timeout=10)
            self.assertEqual(got["content"][0]["text"], "ok", got)
            self.assertTrue(u.alive)
        finally:
            u.stop()
        with open(log) as f:
            self.assertEqual(f.read().count("id isn't a string or a number: refused"), 2)


class Words(unittest.TestCase):
    def test_readme_says_the_redactors_cost(self):
        # generalist L6: its CPU a MB, on the broker's one interpreter, and the 32 MB cap's cost (J24: as measured
        # alone, by shape)
        readme = read("README.md")
        self.assertIn("32 MB", readme)
        self.assertIn("linear in an answer's size", readme)              # the backstop's (Amendment 6)


if __name__ == "__main__":
    unittest.main()
