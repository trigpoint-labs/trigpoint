# SPDX-License-Identifier: Apache-2.0
"""SPEC.md section 16 is the one source of "what this does not show"; the README holds a word-for-word copy, kept by
tools/gen_limits.py. These tests show that the copy matches, and that a drift on either side is caught."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "gen_limits.py")


def run(*args):
    return subprocess.run([sys.executable, TOOL] + list(args), capture_output=True, text=True, timeout=60)


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


class LimitsSync(unittest.TestCase):
    def test_readme_block_matches_spec_section_16(self):
        r = run("--check")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("matches SPEC.md section 16", r.stdout)

    def test_block_is_the_whole_section(self):
        """Every line of section 16's body is in the README's block, in order; the block sits under the README's
        "What this does NOT show" heading."""
        spec, readme = read("SPEC.md"), read("README.md")
        body = spec.split("## 16. What this does not show\n", 1)[1].split("\n## ", 1)[0].strip("\n")
        block = readme.split("<!-- limits:begin -->", 1)[1].split("<!-- limits:end -->", 1)[0]
        self.assertIn(body, block)
        self.assertGreater(body.count("\n- **"), 20)
        heading = readme.index("\n## What this does NOT show\n")
        self.assertLess(heading, readme.index("<!-- limits:begin -->"))
        self.assertNotIn("\n## ", readme[heading + 1:readme.index("<!-- limits:end -->")])

    def test_a_drift_is_caught_and_mended(self):
        tmp = tempfile.mkdtemp(prefix="tp-limits-")
        try:
            spec, readme = os.path.join(tmp, "SPEC.md"), os.path.join(tmp, "README.md")
            cases = (("README.md", "Times are the writer's clock.", "Times are the true time."),
                     ("SPEC.md", "Times are the writer's clock.", "Times are the true time."),
                     ("README.md", "- **That the rows are true.**", "- **That the rows are mostly true.**"))
            for name, old, new in cases:
                with self.subTest(side=name, drift=new):
                    shutil.copy(os.path.join(ROOT, "SPEC.md"), spec)
                    shutil.copy(os.path.join(ROOT, "README.md"), readme)
                    target = spec if name == "SPEC.md" else readme
                    with open(target, encoding="utf-8") as f:
                        text = f.read()
                    self.assertIn(old, text)
                    with open(target, "w", encoding="utf-8") as f:
                        f.write(text.replace(old, new, 1))
                    r = run("--check", "--spec", spec, "--readme", readme)
                    self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                    self.assertIn("differs from SPEC.md section 16", r.stdout)
                    self.assertEqual(run("--spec", spec, "--readme", readme).returncode, 0)    # rewrite the block
                    self.assertEqual(run("--check", "--spec", spec, "--readme", readme).returncode, 0)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_a_readme_without_the_block_cannot_be_checked(self):
        tmp = tempfile.mkdtemp(prefix="tp-limits-")
        try:
            readme = os.path.join(tmp, "README.md")
            with open(readme, "w", encoding="utf-8") as f:
                f.write(read("README.md").replace("<!-- limits:end -->", ""))
            r = run("--check", "--readme", readme)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
