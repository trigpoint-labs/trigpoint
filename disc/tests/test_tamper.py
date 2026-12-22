# SPDX-License-Identifier: Apache-2.0
"""PREREG D4 (export, import and the eight tamper cases) and D5 (a stripped standard part fails)."""
import os

from trigpoint_disc import place

from . import fixture as F
from .fixture import _rb, _wb, _wt  # noqa: F401
from .helpers import DiscCase


class D4(DiscCase):
    def test_round_trip_and_determinism(self):
        """MUST: IMP-2, EXP-1, EXP-2"""
        self.assertEqual(place.export_bytes(self.base), self.export)
        src = os.path.join(self.tmp, "d4.disc")
        _wb(src, self.export)
        dst = self.fresh()
        place.import_disc(src, dst)
        self.assertEqual(place.export_bytes(dst), self.export)

    def test_eight_cases_refused_and_named(self):
        """MUST: IMP-1, VER-1, MEM-1, MEM-3, MEM-4, MSIG-1, MSIG-2, WIT-3, WIT-4"""
        cases = F.d4_cases(self.export, self.base, self.tmp)
        self.assertEqual(sorted({c[0] for c in cases}), [str(i) for i in range(1, 9)])
        for case, how, data, cls in cases:
            with self.subTest(case=case, how=how):
                rep = F.run_check(data)
                self.assertEqual(rep.result, "fails")
                self.assertIn(cls, [f.cls for f in rep.failures], "\n".join(map(str, rep.failures)))
                src = os.path.join(self.tmp, "case.disc")
                _wb(src, data)
                dst = self.fresh()
                with self.assertRaises(place.Refused) as cm:
                    place.import_disc(src, dst)
                self.assertFalse(os.path.exists(dst), "import wrote something for case %s" % case)
                self.assertIn(cls, [f.cls for f in cm.exception.report.failures])
                self.assertFalse(os.path.exists(os.path.join(self.tmp, "escape")))

    def test_first_failure_names_the_case(self):
        """MUST: VER-1"""
        for case, how, data, cls in F.d4_cases(self.export, self.base, self.tmp):
            with self.subTest(case=case, how=how):
                rep = F.run_check(data)
                first = rep.failures[0].cls
                if case == "4":
                    self.assertEqual(first, "manifest-edited")
                elif case in ("6", "7"):
                    self.assertEqual({f.cls for f in rep.failures}, {cls})
                else:
                    self.assertEqual(first, cls)


class D5(DiscCase):
    def test_control(self):
        """MUST: PART-1"""
        self.assertClean(F.run_check(self.export))

    def test_each_stripped_part_fails(self):
        """MUST: PART-1"""
        cases = F.d5_cases(self.export)
        self.assertEqual(len(cases), 3 * 2 + 8)        # one per required field: lock 2, witness 1, reflection 5 (rc3)
        for part, how, data, want in cases:
            with self.subTest(part=part, how=how):
                rep = F.run_check(data)
                self.assertEqual(rep.result, "fails")
                self.assertTrue(any(f.cls == "not-a-disc" and f.msg == want for f in rep.failures),
                                "%s / %s: wanted %r, got\n%s" % (part, how, want, "\n".join(map(str, rep.failures))))
