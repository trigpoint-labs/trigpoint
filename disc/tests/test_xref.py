# SPDX-License-Identifier: Apache-2.0
"""PREREG D7: tools/spec_xref.py passes, and would fail if SPEC.md and the code drifted apart."""
import importlib.util
import os
import subprocess
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOOL = os.path.join(ROOT, "tools", "spec_xref.py")


def _load():
    spec = importlib.util.spec_from_file_location("spec_xref", TOOL)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Xref(unittest.TestCase):
    def test_passes(self):
        r = subprocess.run([sys.executable, TOOL], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("requirements no test names: none", r.stdout)
        self.assertIn("that no SPEC.md table defines: none", r.stdout)
        self.assertIn("fields the leak probe reports: 28; that no SPEC.md table defines: none", r.stdout)

    def test_controls(self):
        x = _load()
        with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as f:
            text = f.read()
        ids, problems = x.spec_requirements(text)
        self.assertEqual(problems, [])
        self.assertGreater(len(ids), 60)
        # a MUST added outside a named requirement is caught
        _, problems = x.spec_requirements(text + "\nA checker MUST also do this.\n")
        self.assertTrue(problems)
        # a requirement whose identifier no test names is caught
        ids2, _ = x.spec_requirements(text + "\n- **[NEW-1]** A checker MUST do something new.\n")
        self.assertIn("NEW-1", set(ids2) - set(x.test_names()))
        # a checked field missing from the SPEC tables is caught
        fields = x.spec_fields(text.replace("`prev`", "prev"))
        self.assertNotIn("prev", fields)
        self.assertIn("prev", x.checked_fields())
        # a leak-probe report field missing from the SPEC tables is caught
        self.assertIn("user_dns", x.probe_fields())
        self.assertNotIn("user_dns", x.spec_fields(text.replace("`user_dns`", "user_dns")))


if __name__ == "__main__":
    unittest.main()
