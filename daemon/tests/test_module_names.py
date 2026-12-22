# SPDX-License-Identifier: Apache-2.0
"""No daemon test module is named like a door test module, and no test puts the door's paths first on sys.path: the
daemon's tests import the door's (scripted_upstream, the door's own code), and a door module of a daemon test's name
would be imported in its place (CI, 12 Dec: test_outside_review)."""
import os
import re
import unittest

from kit import DOOR_SRC

HERE = os.path.dirname(os.path.abspath(__file__))


class Names(unittest.TestCase):
    def test_no_daemon_test_module_is_named_like_a_door_one(self):
        door = os.path.join(DOOR_SRC, "tests")
        if not os.path.isdir(door):
            self.skipTest("the door's source (trigpoint-door) isn't here: TPD_DOOR_SRC")
        ours = {f for f in os.listdir(HERE) if f.endswith(".py")}
        theirs = {f for f in os.listdir(door) if f.endswith(".py")}
        self.assertEqual(sorted(ours & theirs), [], "rename the daemon's: a door test module of the same name is "
                                                    "imported in its place")

    def test_no_test_puts_a_door_path_first(self):
        bad = []
        for f in sorted(os.listdir(HERE)):
            if f.endswith(".py") and f != os.path.basename(__file__):
                with open(os.path.join(HERE, f)) as fh:
                    for n, line in enumerate(fh, 1):
                        if re.match(r"\s*sys\.path\.insert\(0, .*DOOR", line):
                            bad.append("%s:%d" % (f, n))
        self.assertEqual(bad, [], "append the door's paths, never put them first")


if __name__ == "__main__":
    unittest.main()
