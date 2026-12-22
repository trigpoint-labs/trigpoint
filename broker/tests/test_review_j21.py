# SPDX-License-Identifier: Apache-2.0
"""Joint review J21: a login cut across content items that are each a small JSON document (fix L1, blocking), an ask
whose answer was lost and then found the daemon busy (fix L3), and how max_inflight is read (cosmetic)."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import time
import unittest

import bkit
from test_review_j15 import BrokerCase
import test_review_j20 as J20

from trigpoint_broker import backstop as redact
from trigpoint_broker.backstop import Backstop as Redactor

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
TOKS = {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}
SHAPES = {
    "v": lambda i, p: {"v": p},
    "id-v": lambda i, p: {"id": i, "v": p},
    "v-id": lambda i, p: {"v": p, "id": i},
    "pair": lambda i, p: [i, p],
    "sha-path": lambda i, p: {"sha": "0" * 40, "path": p},
    "nested": lambda i, p: {"a": {"b": [p]}},
}


def values(x):
    """Every string in x, in order (what an agent would join)."""
    if isinstance(x, str):
        return x
    if isinstance(x, dict):
        return "".join(values(v) for v in x.values())
    if isinstance(x, list):
        return "".join(values(v) for v in x)
    return ""


class InnerJsonPieces(unittest.TestCase):
    """Fix L1: the pieces' string values are joined as one view across sibling content items, as plain items are."""

    def test_an_inner_document_without_a_login_is_given_back_as_it_came(self):
        r = Redactor()
        r.hold("x", TOKS["classic"])
        texts = ['{"a": 1,  "b": [1.0, "x"]}', '[1, 2, {"k": "v"}]', '{"v": "plain"}']
        out, n = r.scrub_answer({"content": [{"type": "text", "text": t} for t in texts]})
        self.assertEqual(n, 0)
        self.assertEqual([c["text"] for c in out["content"]], texts)

    def test_cost_stays_linear(self):
        r = Redactor()
        for k, v in TOKS.items():
            r.hold(k, v)

        def run(n):
            ans = {"content": [{"type": "text", "text": json.dumps({"id": i, "v": "abcdefgh"})} for i in range(n)]}
            t = time.perf_counter()
            r.scrub_answer(ans)
            return time.perf_counter() - t
        run(200)
        small = min(run(1000) for _ in range(3))
        big = min(run(4000) for _ in range(3))
        self.assertLess(big / small, 8, (small, big))      # 4x the items: well under 4x squared


class AskLostThenBusy(BrokerCase):
    """Fix L3: a check judged an ask, its answer lost, then the daemon busy: no busy row beside the ask; the ask is
    closed unless another call of this broker waits on it."""

    def run_case(self, waiting):
        br = self.broker()
        br.busy_wait = 1
        self.stub.lose = 1
        self.stub.stop_answer = lambda body: {"ok": True, "ask": "a9"}
        real = br.link.check

        def check(*a, **k):
            try:
                return real(*a, **k)
            finally:
                self.stub.busy = 10 ** 6
        br.link.check = check
        if waiting:
            # another call the daemon told to wait on the ask holds it (J22 L5: counted by the daemon as the verdict
            # is handed out, so the broker lets go and the daemon keeps the ask open for that one)
            self.stub.holders["a9"] = {"f" * 16}
        with contextlib.redirect_stderr(io.StringIO()):
            res = br.call("github__issue_read", {"owner": "acme", "repo": "site", "issue_number": 2,
                                                 "method": "get"})
        return res["content"][0]["text"]

    def test_closed_when_nothing_waits(self):
        text = self.run_case(False)
        self.assertIn("busy", text)
        self.assertEqual([b.get("refuse") for b in self.stub.bodies if b.get("refuse")], [])
        self.assertEqual(self.stub.asks.get("a9"), "gone")
        self.assertEqual(self.bench.fake_calls(), [])

    def test_left_for_a_call_that_waits(self):
        self.run_case(True)
        self.assertEqual([b.get("refuse") for b in self.stub.bodies if b.get("refuse")], [])
        self.assertNotEqual(self.stub.asks.get("a9"), "gone")


class InflightNumbers(J20.Inflight):
    """Cosmetic: max_inflight read as the door reads it (int(...)): 8.0 and "8" are 8, not the default."""
    test_lines = test_start_watch_and_status = None      # J20's own, run there

    def test_numbers(self):
        for v, want in ((8.0, (8, 4)), ("8", (8, 4)), (12, (12, 4)), (True, (1, 4))):
            self.door({"max_inflight": v})
            self.assertEqual(self.W.inflight_now(), want, v)
        self.door({"max_inflight": 8.0})
        self.assertEqual(self.W.inflight_lines(self.W.inflight_now()), [])
        self.door({"max_inflight": "eight"})
        self.assertIn("isn't a number the door can read", self.W.inflight_lines(self.W.inflight_now())[0])

    def test_upgrade_lines_take_any_value(self):
        d = open(os.path.join(ROOT, "DEPLOY.md")).read().split("\n")
        i = next(n for n, x in enumerate(d) if x.startswith("    python3 -I -c 'import json, sys"))
        j = next(n for n in range(i, len(d)) if d[n].rstrip().endswith("f.close()'"))
        cfg = os.path.join(self.d, "door-config.json")
        snippet = "\n".join(x[4:] for x in d[i:j + 1]).replace("/etc/trigpoint-door/config.json", cfg)
        with open(cfg, "w") as f:
            json.dump({"agents": {"a": {"max_inflight": "8"}, "b": {"max_inflight": 8.0}, "c": {"max_inflight": "x"},
                                  "d": {"max_inflight": 12}, "e": {}, "f": {"max_inflight": "16"}}}, f)
        r = subprocess.run(["bash", "-c", snippet], capture_output=True, text=True, timeout=30)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(cfg) as f:
            got = {k: v["max_inflight"] for k, v in json.load(f)["agents"].items()}
        self.assertEqual(got, {"a": 8, "b": 8, "c": 8, "d": 12, "e": 8, "f": 16})


if __name__ == "__main__":
    unittest.main()
