# SPDX-License-Identifier: Apache-2.0
"""ROLE-9: an approver's scope (the owner's approvals decision, 1 Dec 2026). A scoped approver approves only what its
scope holds; its approval of anything else is refused by the writer and fails the checker; the owner alone sets it."""
import importlib.util
import os
import shutil
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, place
from trigpoint_disc import roles as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("make_example_agent_approver_scope", os.path.join(ROOT, "tools/make_example_agent.py"))
EX = importlib.util.module_from_spec(spec)
spec.loader.exec_module(EX)


def fails(path):
    p = place.Place(path)
    p.checkpoint(EX.LOG)
    p.sign(EX.LOG)
    disc, rep = checker.read_place(path)
    return [(f.must if hasattr(f, "must") else str(f)) for f in checker.check(disc, rep).failures], \
        " ".join(str(f) for f in checker.check(disc, rep).failures)


class Scope(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix="scope-")
        self.addCleanup(shutil.rmtree, self.d, True)
        self.owner = R.LocalKey("ed25519", EX.OWNER)
        self.log = R.Key("ed25519", ed25519.public_key(EX.LOG))
        self.standby_priv = 0x1234567 + 99
        self.standby = R.LocalKey("es256", self.standby_priv)
        self.full = R.LocalKey("es256", EX.ES256)
        self.p = place.Place.create(os.path.join(self.d, "p"), EX.DISC, self.owner, EX.LOG, EX.PAPERS, EX.CAPS,
                                    EX.REFLECTION, EX.HARNESS, EX.BRAIN, EX.t(0),
                                    approvers=[R.Key("es256", self.full.public)], genesis_nonce=EX.GENESIS_NONCE)

    def scoped(self, words):
        rr = self.p.roles_in_force()
        owners = list(rr["owners"].values())
        appr = [R.Key("es256", self.full.public), R.Key("es256", self.standby.public, scope=words)]
        self.p.change_roles(self.log, owners, appr, self.owner, EX.t(5))

    def test_a_scoped_approver_cannot_approve_a_limits_or_papers_change(self):
        """MUST: ROLE-9"""
        self.scoped(["lift_once", "keep_paused"])
        with self.assertRaises(place.DiscError) as e:
            self.p.change_caps(dict(EX.CAPS, hosts=3), self.standby, EX.t(6))
        self.assertIn("ROLE-9", str(e.exception))
        with self.assertRaises(place.DiscError):
            self.p.change_paper("keeps.md", b"x\n", self.standby, EX.t(6))
        self.p.change_caps(dict(EX.CAPS, hosts=3), self.full, EX.t(7))      # an unscoped approver still can
        self.assertEqual(fails(self.p.path)[0], [])

    def test_the_report_names_a_scoped_approver_with_its_scope(self):
        """MUST: ROLE-9"""
        self.scoped(["lift_once", "keep_paused"])
        p = place.Place(self.p.path)
        p.checkpoint(EX.LOG)
        p.sign(EX.LOG)
        disc, rep = checker.read_place(self.p.path)
        checker.check(disc, rep)
        lines = [k for k in rep.keys if k.startswith("in the roles in force") and "scope" in k]
        self.assertEqual(len(lines), 1)
        self.assertIn("approver (scope: lift_once, keep_paused only)", lines[0])

    def test_the_signing_tool_never_names_a_scoped_key_for_a_row_its_scope_doesnt_hold(self):
        """MUST: ROLE-9"""
        self.scoped(["lift_once", "keep_paused"])
        try:
            self.p.change_caps(dict(EX.CAPS, hosts=3), R.Propose(EX.t(6), EX.t(600), "a-nonce-of-sixteen"), EX.t(6))
        except place.Proposed as e:
            signers, dec = e.signers, e.decision
        self.assertNotIn("%s:%s" % self.standby.id, signers)
        self.assertIn("%s:%s" % self.full.id, signers)
        allowed, _ = self.p.decision_facts(dec, EX.t(6))
        self.assertNotIn(self.standby.id, allowed)
        # an accept too: its action is "approve" on a proposal item (round 15 reader M1)
        self.p.propose("p9", b"Add: a line.\n", "paper:keeps.md", EX.t(7))
        try:
            self.p.decide("p9", True, R.Propose(EX.t(8), EX.t(600), "another-nonce-of-16"), EX.t(8))
        except place.Proposed as e:
            signers, dec = e.signers, e.decision
        self.assertNotIn("%s:%s" % self.standby.id, signers)
        allowed, _ = self.p.decision_facts(dec, EX.t(8))
        self.assertEqual(sorted("%s:%s" % k for k in allowed), signers)

    def test_approve_says_a_scoped_key_is_scoped_and_never_cuts_the_list(self):
        """MUST: ROLE-9"""
        import json
        import subprocess
        import sys
        self.scoped(["lift_once", "keep_paused"])
        cf = os.path.join(self.d, "caps.json")
        with open(cf, "w") as f:
            json.dump(dict(EX.CAPS, hosts=4), f)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-disc"), "decision", "caps",
                            self.p.path, "--file", cf], capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        dfile = os.path.join(self.d, "d.json")
        with open(dfile, "wb") as f:
            f.write(r.stdout)
        kf = os.path.join(self.d, "standby.key")
        with open(kf, "w") as f:
            f.write(R.es256_key_text(self.standby_priv))
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-disc"), "approve", dfile, "--key", kf,
                            "--place", self.p.path], capture_output=True)
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"scope (lift_once, keep_paused)", r.stderr)
        self.assertIn(b"they authorise", r.stderr)

    def test_a_scope_holding_change_lets_it_approve_a_change_and_no_growth(self):
        self.scoped(["change"])
        self.p.change_caps(dict(EX.CAPS, hosts=3), self.standby, EX.t(6))
        self.p.propose("p1", b"Add: one.\n", "paper:keeps.md", EX.t(7))
        with self.assertRaises(place.DiscError) as e:
            self.p.decide("p1", True, self.standby, EX.t(8))
        self.assertIn("ROLE-9", str(e.exception))
        self.assertEqual(fails(self.p.path)[0], [])

    def test_the_checker_fails_a_scoped_approval_written_anyway(self):
        """MUST: ROLE-9"""
        self.scoped(["lift_once"])
        real = R.scope_problem
        R.scope_problem = lambda k, t: None                  # a writer that broke ROLE-9
        try:
            self.p.change_caps(dict(EX.CAPS, hosts=3), self.standby, EX.t(6))
        finally:
            R.scope_problem = real
        musts, text = fails(self.p.path)
        self.assertIn("ROLE-9", text)

    def test_scope_words_are_the_formats_and_an_owner_has_none(self):
        rr = self.p.roles_in_force()
        owners = list(rr["owners"].values())
        for bad in (["lift"], [], ["change", "change"], [1]):
            with self.assertRaises(place.DiscError):
                self.p.change_roles(self.log, owners, [R.Key("es256", self.standby.public, scope=bad)], self.owner,
                                    EX.t(5))
        with self.assertRaises(place.DiscError):
            self.p.change_roles(self.log, [R.Key(o.kind, o.public, scope=["change"]) for o in owners],
                                [R.Key("es256", self.full.public)], self.owner, EX.t(5))

    def test_only_an_owner_sets_a_scope(self):
        rr = self.p.roles_in_force()
        with self.assertRaises(place.DiscError):              # an approver can't approve a roles statement (ROLE-5)
            self.p.change_roles(self.log, list(rr["owners"].values()),
                                [R.Key("es256", self.full.public, scope=["change", "growth"])], self.full, EX.t(5))

    def test_the_reserved_words_parse_and_mean_nothing_here(self):
        self.scoped(["call"])
        e = self.p.roles_in_force()["approvers"]
        k = [v for v in e.values() if v.scope is not None][0]
        self.assertEqual(k.scope, ("call",))
        self.assertTrue(k.may("call") and not k.may("change"))
        self.assertEqual(fails(self.p.path)[0], [])


if __name__ == "__main__":
    unittest.main()
