# SPDX-License-Identifier: Apache-2.0
"""trigpoint-disc from end to end, as a separate process: keys, a new disc, rows, growth, export and import."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from .fixture import _rb

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run(*args, ok=True):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-disc")] + list(args),
                       capture_output=True, text=True)
    if ok and r.returncode != 0:
        raise AssertionError("trigpoint-disc %s failed:\n%s%s" % (" ".join(args), r.stdout, r.stderr))
    return r


class CLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-cli-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def p(self, *parts):
        return os.path.join(self.tmp, *parts)

    def test_whole_life(self):
        """MUST: IMP-1, IMP-2, EXP-1"""
        keys = self.p("keys")
        run("keygen", keys, "--disc", "cli-disc")
        self.assertEqual(oct(os.stat(self.p("keys", "owner.key")).st_mode & 0o777), "0o600")
        for name, text in (("charter.md", "# Charter\n"), ("map.md", "# Map\n"), ("v2.md", "# Charter v2\n"),
                           ("idea.txt", "Change the charter.\n")):
            with open(self.p(name), "w") as f:
                f.write(text)
        with open(self.p("caps.json"), "w") as f:
            json.dump({"spend_cents_per_day": 100}, f)
        with open(self.p("reflection.json"), "w") as f:
            json.dump({"trigger": {"rows": 500, "notable": 2}, "min_gap_s": 1800, "max_gap_s": 86400,
                       "budget": {"tokens": 1000}, "lands_in": "growth"}, f)
        d = self.p("disc")
        T = "2026-11-25T01:00:%02d.000Z"
        run("init", d, "--disc", "cli-disc", "--owner-key", self.p("keys", "owner.key"), "--log-key",
            self.p("keys", "log.key"), "--paper", "charter.md=" + self.p("charter.md"), "--paper",
            "map.md=" + self.p("map.md"), "--caps", self.p("caps.json"), "--reflection", self.p("reflection.json"),
            "--harness", "h=sha256:" + "1" * 64, "--brain", "b=sha256:" + "2" * 64, "--time", T % 0)
        run("append", d, "--type", "tool-call", "--data", '{"tool":"search","n":1}', "--time", T % 1)
        run("propose", d, "--id", "charter-v2", "--file", self.p("idea.txt"), "--target", "paper:charter.md",
            "--time", T % 2)
        run("decide", d, "--id", "charter-v2", "--accept", "--owner-key", self.p("keys", "owner.key"), "--time",
            T % 3)
        run("change", d, "--paper", "charter.md", "--file", self.p("v2.md"), "--owner-key",
            self.p("keys", "owner.key"), "--growth", "charter-v2", "--time", T % 4)
        run("seal", d, "--harness", "h=sha256:" + "1" * 64, "--brain", "b=sha256:" + "2" * 64, "--time", T % 5)
        r = run("export", d, self.p("x.disc"), ok=False)
        self.assertEqual(r.returncode, 1)                 # the place changed since the manifest was signed
        self.assertIn("refused", r.stderr)
        run("checkpoint", d, "--log-key", self.p("keys", "log.key"))
        run("sign", d, "--log-key", self.p("keys", "log.key"))
        run("export", d, self.p("x.disc"))
        run("export", d, self.p("y.disc"))
        self.assertEqual(_rb(self.p("x.disc")), _rb(self.p("y.disc")))
        run("import", self.p("x.disc"), self.p("copy"))
        run("export", self.p("copy"), self.p("z.disc"))
        self.assertEqual(_rb(self.p("x.disc")), _rb(self.p("z.disc")))
        run("export", d, self.p("pub.disc"), "--public", "--log-key", self.p("keys", "log.key"))
        r = run("import", self.p("x.disc"), self.p("copy"), ok=False)
        self.assertEqual(r.returncode, 2)          # a target that is not empty: no result about the disc (IMP-1)
        for root, _, files in os.walk(self.p("copy")):
            for f in files:
                self.assertNotIn(b"PRIVATE+KEY", _rb(os.path.join(root, f)))


if __name__ == "__main__":
    unittest.main()
