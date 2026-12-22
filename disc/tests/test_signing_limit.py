# SPDX-License-Identifier: Apache-2.0
"""The drop audit's item 78: SPEC.md section 16 (and so the README's copy of it) says that every signature this
release makes is made by pure-Python Ed25519 and P-256 code that is not constant-time, while the code says so."""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _flat(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return re.sub(r"\s+", " ", f.read())


class SigningLimit(unittest.TestCase):
    ITEM = ("- **That a key was kept from timing side channels.** Every signature this release makes, by "
            "`trigpoint-disc`")

    def test_section_16_and_the_readme_copy_state_it(self):
        spec = _flat("SPEC.md")
        sec16 = spec[spec.index("## 16. What this does not show"):spec.index("## 17. ")]
        self.assertIn(self.ITEM, sec16)
        self.assertIn("pure-Python Ed25519 and P-256 code, which is not constant-time", sec16)
        self.assertIn("so the checker is not affected", sec16)
        self.assertIn(self.ITEM, _flat("README.md"))

    def test_the_code_it_describes_is_still_that_code(self):
        """If signing moves to another library, this item must change with it."""
        self.assertIn("This code is not constant-time.", _flat("trigpoint_disc/ed25519.py"))
        self.assertIn("the arithmetic is not constant-time", _flat("trigpoint_disc/p256_sign.py"))
        self.assertIn("ed25519.sign(self._seed", _flat("trigpoint_disc/roles.py"))
        self.assertIn("p256_sign.sign(self._priv", _flat("trigpoint_disc/roles.py"))


if __name__ == "__main__":
    unittest.main()
