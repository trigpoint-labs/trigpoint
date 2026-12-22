# SPDX-License-Identifier: Apache-2.0
"""The release tree's modes, as assemble.sh leaves them: the top folder and every folder 0755, every file 0644 or
(an executable) 0755, so a copy or an unpacked tarball is readable by another user (the daemon's, say)."""
import os
import stat
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SKIP = {".git", "__pycache__", ".venv", "venv", "node_modules"}      # made by git, Python or a test run, not shipped


@unittest.skipUnless(os.path.isfile(os.path.join(ROOT, "SOURCES.txt")), "not a tree assemble.sh built (no SOURCES.txt)")
class TreeModes(unittest.TestCase):
    def test_modes(self):
        bad, files = [], 0
        if stat.S_IMODE(os.stat(ROOT).st_mode) != 0o755:
            bad.append(". %o" % stat.S_IMODE(os.stat(ROOT).st_mode))
        for top, dirs, names in os.walk(ROOT):
            dirs[:] = [d for d in dirs if d not in SKIP]
            for d in dirs:
                m = stat.S_IMODE(os.lstat(os.path.join(top, d)).st_mode)
                if m != 0o755:
                    bad.append("%s/ %o" % (os.path.relpath(os.path.join(top, d), ROOT), m))
            for n in names:
                st = os.lstat(os.path.join(top, n))
                if not stat.S_ISREG(st.st_mode):
                    continue
                files += 1
                m = stat.S_IMODE(st.st_mode)
                if m not in (0o644, 0o755):
                    bad.append("%s %o" % (os.path.relpath(os.path.join(top, n), ROOT), m))
        self.assertGreater(files, 100)
        self.assertEqual(bad, [])


if __name__ == "__main__":
    unittest.main()
