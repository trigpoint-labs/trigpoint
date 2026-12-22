# SPDX-License-Identifier: Apache-2.0
"""The door's pin (19 Dec): deploy/trigpoint-door.pin.json is door/'s tree at HEAD, so the box install's "From the
release" block (DEPLOY.md) takes the door this checkout holds. tools/repin_door.py writes the pin and checks it; this
fails when door/ changed and the pin didn't. A tree with no git (a release unpacked from an archive) skips the
HEAD check and says so."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from kit import ROOT

TOOL = os.path.join(ROOT, "tools", "repin_door.py")
REPO = os.path.dirname(ROOT)
GIT_ENV = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_AUTHOR_NAME="t",
               GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t", GIT_COMMITTER_EMAIL="t@example.invalid")


def in_git(path):
    if not shutil.which("git"):
        return False
    r = subprocess.run(["git", "-C", path, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                       env=GIT_ENV)
    return r.returncode == 0 and os.path.realpath(r.stdout.strip()) == os.path.realpath(path)


def run(*args, cwd=None):
    return subprocess.run([sys.executable, "-I", TOOL] + list(args), capture_output=True, text=True, cwd=cwd,
                          timeout=60)


class ThisRepository(unittest.TestCase):
    def test_the_pin_is_door_at_head(self):
        if not in_git(REPO):
            self.skipTest("not a git checkout: no HEAD:door to check the pin against")
        r = run("--check", "--repo", REPO)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("the pin is door/ at HEAD", r.stdout)

    def test_the_pin_names_a_tree_and_no_commit(self):
        with open(os.path.join(ROOT, "deploy", "trigpoint-door.pin.json")) as f:
            pin = json.load(f)
        self.assertNotIn("commit", pin)
        self.assertEqual(len(pin["tree"]), 40)
        self.assertEqual(len(pin["archive_sha256"]), 64)
        self.assertIn("--mtime=", pin["archive"])                      # a tree's archive is stamped with the clock
        self.assertTrue(pin["archive"].endswith(" " + pin["tree"]))
        self.assertIn("door/", pin["what"])


class AScratchRepository(unittest.TestCase):
    def setUp(self):
        if not shutil.which("git"):
            self.skipTest("no git here")
        self.d = tempfile.mkdtemp(prefix="tpd-pin-")
        self.addCleanup(shutil.rmtree, self.d, True)
        os.makedirs(os.path.join(self.d, "door"))
        os.makedirs(os.path.join(self.d, "daemon", "deploy"))
        self.put("door/core.py", "# the door\n")
        self.put("daemon/deploy/trigpoint-door.pin.json", json.dumps({"tree": "0" * 40, "commit": "1" * 40}))
        self.git("init", "-q")
        self.commit()

    def put(self, rel, text):
        with open(os.path.join(self.d, rel), "w") as f:
            f.write(text)

    def git(self, *a):
        return subprocess.run(["git", "-C", self.d] + list(a), capture_output=True, text=True, env=GIT_ENV,
                              check=True).stdout.strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "x")

    def test_a_stale_pin_fails_and_a_repin_matches(self):
        r = run("--check", "--repo", self.d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("door/ at HEAD is %s" % self.git("rev-parse", "HEAD:door"), r.stdout)
        self.assertIn("the pin names a commit", r.stdout)
        r = run("--repo", self.d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.commit()
        r = run("--check", "--repo", self.d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        with open(os.path.join(self.d, "daemon", "deploy", "trigpoint-door.pin.json")) as f:
            pin = json.load(f)
        self.assertEqual(pin["tree"], self.git("rev-parse", "HEAD:door"))
        self.assertNotIn("commit", pin)
        # the archive the pin names is the one it hashes, and the same each time (its files' times fixed)
        a = subprocess.run(["git", "-C", self.d] + pin["archive"].split()[1:], capture_output=True, env=GIT_ENV,
                           check=True).stdout
        self.assertEqual(hashlib.sha256(a).hexdigest(), pin["archive_sha256"])
        # door/ changes, the pin doesn't: the check fails again
        self.put("door/core.py", "# the door, changed\n")
        self.commit()
        r = run("--check", "--repo", self.d)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("run python3 daemon/tools/repin_door.py", r.stdout)

    def test_an_unreadable_pin_cant_run(self):
        os.unlink(os.path.join(self.d, "daemon", "deploy", "trigpoint-door.pin.json"))
        r = run("--check", "--repo", self.d)
        self.assertEqual(r.returncode, 2, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
