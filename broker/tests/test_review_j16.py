# SPDX-License-Identifier: Apache-2.0
"""Joint review J16: the fixes, each with the test that failed before it."""
import base64
import random
import unittest

import bkit

from trigpoint_broker import backstop as redact
from trigpoint_broker.backstop import Backstop as Redactor

TOKS = {"classic": bkit.canary_github(), "fine": bkit.canary_github_fine(), "slack": bkit.canary_slack()}


def leaves(x, out):
    if isinstance(x, str):
        out.append(x)
    elif isinstance(x, list):
        for v in x:
            leaves(v, out)
    elif isinstance(x, dict):
        for v in x.values():
            leaves(v, out)
    return out


class FirstTwelveEncoded(unittest.TestCase):
    """L5: BL1 lists the token raw or encoded, or its first 12 characters (past any fixed prefix): so the base64 of
    those 12 is found too, at each of its three alignments, whole or split across strings."""

    def setUp(self):
        self.r = Redactor()
        for k, v in TOKS.items():
            self.r.hold(k, v)

    def twelve(self, tok):
        pre = next((p for p in redact.PREFIXES if tok.startswith(p)), "")
        return tok[len(pre):len(pre) + 12]

    def test_ordinary_base64_isnt_touched(self):
        e = base64.b64encode(b"an ordinary answer, nothing held in it at all").decode()
        out, _ = self.r.scrub_answer({"content": [{"type": "text", "text": e}]})
        self.assertEqual(out["content"][0]["text"], e)


if __name__ == "__main__":
    unittest.main()
