# SPDX-License-Identifier: Apache-2.0
"""tools/drift_lock.py: the checker's code may not change without disc/SPEC.md (or its change log)."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, TOOLS)
import drift_lock as D  # noqa: E402

SCRIPT = os.path.join(TOOLS, "drift_lock.py")


def run(*args, stdin=None):
    p = subprocess.run([sys.executable, SCRIPT] + list(args), input=stdin, capture_output=True, text=True)
    return p.returncode, p.stdout + p.stderr


class Judge(unittest.TestCase):
    def test_nothing_of_the_checker(self):
        self.assertEqual(D.judge(["README.md", "disc/trigpoint_disc/cli.py", "daemon/x.py"]), (True, [], []))

    def test_checker_without_spec_fails(self):
        ok, code, spec = D.judge(["disc/trigpoint_disc/check.py", "disc/README.md"])
        self.assertFalse(ok)
        self.assertEqual(code, ["disc/trigpoint_disc/check.py"])

    def test_each_checker_file_counts(self):
        for f in D.CHECKER:
            self.assertFalse(D.judge([f])[0], f)

    def test_checker_with_spec(self):
        self.assertTrue(D.judge(["disc/trigpoint_disc/verify.py", "disc/SPEC.md"])[0])

    def test_a_change_log_line_counts(self):
        self.assertTrue(D.judge(["disc/bin/trigpoint-verify", "disc/SPEC_CHANGES_v0.1-rc4.md"])[0])

    def test_spec_alone_is_fine(self):
        self.assertTrue(D.judge(["disc/SPEC.md"])[0])

    def test_another_parts_spec_does_not_count(self):
        self.assertFalse(D.judge(["disc/trigpoint_disc/roles.py", "daemon/DAEMON_SPEC_V01.md", "SPEC.md"])[0])


class CommandLine(unittest.TestCase):
    def test_files_from_stdin(self):
        rc, out = run("--files", "-", stdin="disc/trigpoint_disc/check.py\n")
        self.assertEqual(rc, 1, out)
        self.assertIn("disc/trigpoint_disc/check.py", out)
        rc, out = run("--files", "-", stdin="disc/trigpoint_disc/check.py\ndisc/SPEC.md\n")
        self.assertEqual(rc, 0, out)
        rc, out = run("--files", "-", stdin="")
        self.assertEqual(rc, 0, out)

    def test_a_missing_file_is_could_not_run(self):
        rc, out = run("--files", os.path.join(tempfile.gettempdir(), "no-such-file-for-drift-lock"))
        self.assertEqual(rc, 2, out)

    def test_the_list_is_the_checkers_import_closure(self):
        rc, out = run("--check-list")
        self.assertEqual(rc, 0, out)

    def test_the_closure_holds_the_checks_and_not_the_writer(self):
        c = D.closure()
        self.assertIn("disc/trigpoint_disc/check.py", c)
        self.assertIn("disc/trigpoint_disc/profiles/sealed_run.py", c)
        self.assertNotIn("disc/trigpoint_disc/place.py", c)
        self.assertNotIn("disc/trigpoint_disc/cli.py", c)


@unittest.skipUnless(os.environ.get("TP_DRIFT_GIT_TEST") == "1" and shutil.which("git"),
                     "makes a throwaway git repository with commits: set TP_DRIFT_GIT_TEST=1 (CI does)")
class AgainstGit(unittest.TestCase):
    """The --base/--head route, on a throwaway repository in a temporary folder."""

    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="drift-")
        self.env = dict(os.environ, GIT_AUTHOR_NAME="test", GIT_AUTHOR_EMAIL="test@example.invalid",
                        GIT_COMMITTER_NAME="test", GIT_COMMITTER_EMAIL="test@example.invalid")
        self.git("init", "-q")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def git(self, *a):
        return subprocess.run(["git", "-C", self.d] + list(a), env=self.env, capture_output=True, text=True,
                              check=True).stdout.strip()

    def commit(self, files):
        for path, text in files.items():
            full = os.path.join(self.d, path)
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, "a") as f:
                f.write(text)
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def test_push_ranges(self):
        c1 = self.commit({"disc/SPEC.md": "spec\n", "disc/trigpoint_disc/check.py": "x = 1\n"})
        c2 = self.commit({"disc/trigpoint_disc/check.py": "y = 2\n"})
        c3 = self.commit({"disc/SPEC_CHANGES_v0.1-rc4.md": "- check.py: y, format unchanged\n"})
        c4 = self.commit({"disc/README.md": "words\n"})
        self.assertEqual(run("--base", c1, "--head", c2, "--repo", self.d)[0], 1)
        self.assertEqual(run("--base", c1, "--head", c3, "--repo", self.d)[0], 0)
        self.assertEqual(run("--base", c3, "--head", c4, "--repo", self.d)[0], 0)
        self.assertEqual(run("--base", "nosuchrev", "--head", c4, "--repo", self.d)[0], 2)


if __name__ == "__main__":
    unittest.main()
