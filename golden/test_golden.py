# SPDX-License-Identifier: Apache-2.0
"""The golden path: six end-to-end tests, each from a fresh checkout, each running only steps README.md and
AGENTS.md give, word for word (golden/doccheck.py runs them and compares their output with the docs').

    python3 -m unittest discover -s golden -v

Each test starts in a new, empty folder and installs the disc into a new virtual environment, as the docs do, so
it needs network access for pip's build tools (setuptools) unless they are in pip's cache.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import doccheck  # noqa: E402

README_INSTALL = ["readme-install"]
AGENTS_SETUP = ["agents-get", "agents-install", "agents-own-disc"]


class GoldenPath(unittest.TestCase):
    maxDiff = None

    def go(self, names):
        ok, transcript, failures = doccheck.run(names)
        if not ok:
            self.fail("\n".join("%s block %d: %s" % f for f in failures) + "\n\ntranscript:\n" + transcript)

    def test_1_install(self):
        """README's install and AGENTS.md steps 1 and 2, from a fresh checkout: the commands are there and run."""
        self.go(README_INSTALL)
        self.go(["agents-get", "agents-install"])

    def test_2_quickstart(self):
        """README's quickstart: the example disc checks, with its owner and witness pinned (AGENTS.md step 3 too)."""
        self.go(README_INSTALL + ["readme-example"])
        self.go(["agents-get", "agents-install", "agents-example"])

    def test_3_recorded_call_and_checker(self):
        """One recorded tool call passes the checker, and the export with one byte changed fails it."""
        self.go(README_INSTALL + ["readme-own-disc"])

    @unittest.skipUnless(sys.platform.startswith("linux"), "the daemon preview runs on Linux test boxes only")
    def test_4_pause_and_signed_lift(self):
        """The daemon pauses; a lift with no signature, or one by a key the roles don't name, is refused; the owner
        key's signed lift is recorded and checks from the record (AGENTS.md step 7)."""
        self.go(AGENTS_SETUP + ["agents-daemon-lift"])

    def test_5_approval(self):
        """A limits change is refused with no approval or a changed one, and recorded with a valid one (step 5)."""
        self.go(AGENTS_SETUP + ["agents-approval"])

    def test_6_export_and_verify_on_a_second_checkout(self):
        """An export checks on a second, clean checkout with only the owner's public key (AGENTS.md step 6)."""
        self.go(AGENTS_SETUP + ["agents-second-checkout"])


class DocsHoldTheRegions(unittest.TestCase):
    def test_every_region_is_used(self):
        used = set(README_INSTALL + AGENTS_SETUP + ["readme-example", "readme-own-disc", "agents-example",
                                                   "agents-daemon-lift", "agents-approval", "agents-second-checkout"])
        have = set(doccheck.regions())
        self.assertEqual(have - used, set(), "a golden region no test runs")
        self.assertEqual(used - have, set(), "a test runs a region the docs lack")

    def test_the_matcher(self):
        m = doccheck.matches
        self.assertTrue(m("a\n...\nc\n", "a\nb\nb\nc\n"))
        self.assertTrue(m("...\nc\n", "c\n"))
        self.assertFalse(m("a\nc\n", "a\nb\nc\n"))
        self.assertFalse(m("a\n...\n", "b\n"))
        self.assertTrue(m("...\n", ""))


if __name__ == "__main__":
    unittest.main()
