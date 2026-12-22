# SPDX-License-Identifier: Apache-2.0
"""tools/numbers.py: it reads the tree, not a typed list. On a made-up tree it finds the commits, the versions, the
stated figures with the line each came from, and the harness list; on a folder that is no release tree it refuses."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(TOOLS, "numbers.py")


class Numbers(unittest.TestCase):
    def setUp(self):
        self.t = tempfile.mkdtemp(prefix="numbers-")
        self.addCleanup(shutil.rmtree, self.t, True)

    def put(self, rel, text):
        p = os.path.join(self.t, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as f:
            f.write(text)

    def run_it(self, *args):
        return subprocess.run([sys.executable, "-B", SCRIPT, self.t] + list(args), capture_output=True, text=True,
                              env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))

    def test_reads_the_tree(self):
        self.put("SOURCES.txt", "disc " + "a" * 40 + "\npreview 1\n")
        self.put("disc/pyproject.toml", '[project]\nversion = "9.8.7"\n')
        self.put("disc/tests/__init__.py", "")
        self.put("disc/tests/test_x.py", "import unittest\nclass T(unittest.TestCase):\n"
                                         "    def test_a(self): pass\n    def test_b(self): pass\n")
        self.put("README.md", "# T\n\nIt serves 46 of its 151 tools, at US$2 in.\n\n```sh\necho 99 bottles\n```\n"
                              "See SPEC.md section\n16.\n\nHermes, Claude Code and\nStrands were run, and the drop took about 70 s and US$10.\n")
        self.put("KNOWN_LIMITS.md", "# K\n\nAt most 50 rows a pause, saved every 25, so up to 24 lost; 32 MB.\n")
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stderr)
        out = r.stdout
        self.assertIn("- disc " + "a" * 40, out)
        self.assertIn("- disc: 9.8.7 (disc/pyproject.toml)", out)
        self.assertIn("- the parts agree: 9.8.7", out)
        self.assertIn("- disc: 2 tests", out)
        self.assertIn("- README.md:3: 46 of its 151; US$2", out)
        self.assertIn("- KNOWN_LIMITS.md:3: 50; 25; 24; 32 MB", out)
        self.assertIn("- README.md:11: Hermes, Claude Code, Strands", out)
        self.assertIn("70 s; US$10", out)
        self.assertNotIn("99", out.split("## Figures")[1])           # code blocks aren't stated figures
        self.assertNotIn("README.md:9", out)                         # nor are section numbers, across a line break

    def test_flags_a_part_whose_version_differs(self):
        self.put("SOURCES.txt", "disc " + "a" * 40 + "\n")
        self.put("disc/pyproject.toml", '[project]\nversion = "0.1.0"\n')
        self.put("door/pyproject.toml", '[project]\nversion = "0.1.0"\n')
        self.put("daemon/trigpoint_daemon/__init__.py", '__version__ = "0.1.0.dev0"\n')
        out = self.run_it("--no-tests").stdout
        self.assertIn("- daemon: 0.1.0.dev0 (daemon/trigpoint_daemon/__init__.py)", out)
        self.assertIn("- FLAG: daemon is 0.1.0.dev0, where the disc is 0.1.0", out)
        self.assertNotIn("FLAG: door", out)

    @unittest.skipUnless(shutil.which("git"), "needs git")
    def test_counts_what_git_tracks(self):
        """In a git checkout, files are counted with git ls-files: an ignored .venv or an untracked file is not."""
        self.put("SOURCES.txt", "disc " + "a" * 40 + "\n")
        self.put("disc/pyproject.toml", '[project]\nversion = "0.1.0"\n')
        self.put(".gitignore", ".venv/\n")
        g = ["git", "-C", self.t, "-c", "user.name=t", "-c", "user.email=t@example.com"]
        subprocess.run(g + ["init", "-q"], check=True)
        subprocess.run(g + ["add", "-A"], check=True)
        subprocess.run(g + ["commit", "-q", "-m", "t"], check=True)
        self.put(".venv/lib/x.py", "")
        self.put("disc/untracked.txt", "")
        out = self.run_it("--no-tests").stdout
        self.assertIn("## Files (tracked by git)", out)
        self.assertIn("- whole tree: 3", out)
        self.assertIn("- disc/: 1", out)

    def test_refuses_a_folder_that_is_no_release_tree(self):
        self.assertEqual(self.run_it("--no-tests").returncode, 2)


if __name__ == "__main__":
    unittest.main()
