# SPDX-License-Identifier: Apache-2.0
"""The answer for offloaded rows not checked, and for a run signer given as --witness (16 Dec 2026, rc5).

When an archive a disc's offloaded rows name was not given with --archive, the check reached only the rows the disc
holds: the default display's first line then speaks of the rows on this disc, not the record, and a note: line says
which archive was not given. When a --witness key is one of a sealed-run disc's own run signers, a note: line says
that its cosignatures add little (SPEC.md section 15, "A run signer given as a witness"). --detail, --quiet and
--json are as they were, byte for byte."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import fmt, verify

from . import fixture as F
from . import rollover_fixture as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = os.path.join(ROOT, "examples", "agent")
SEALED = os.path.join(ROOT, "examples", "sealed-run")
SEALED_DISC = os.path.join(SEALED, "example-sealed-run.disc")
OPEN = "the rows on this disc are intact (its offloaded rows were not checked: give their archive with --archive)"
MORE_PASS = "more: --detail prints the full report, with the keys used and what this result does not show"


def cli(*args):
    env = {"PATH": os.path.dirname(sys.executable), "LANG": "C.UTF-8"}
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "trigpoint-verify")] + list(args),
                       capture_output=True, text=True, env=env)
    return r.returncode, r.stdout, r.stderr


class Sentences(unittest.TestCase):
    """MUST: VER-11"""

    def test_each_word_has_its_offloaded_sentence(self):
        self.assertEqual(verify.UNCHECKED, OPEN)
        self.assertEqual(set(verify.ANSWER_OFFLOADED), set(verify.ANSWER))
        self.assertEqual(verify.ANSWER_OFFLOADED["witnessed"],
                         OPEN + ", and for each log with rows, a witness you trust signed it at two sizes at two "
                         "times: what it saw at the first had not changed by the second, by the witness's own clock")
        self.assertEqual(verify.ANSWER_OFFLOADED["consistent-unwitnessed"],
                         OPEN + ", and match what you pinned, but no witness you trust has seen it all grow, so it "
                         "could have been rewritten before anyone outside looked")
        self.assertEqual(verify.ANSWER_OFFLOADED["unanchored"],
                         OPEN + ", but some or all of it rests only on keys from the disc itself, so it shows only "
                         "that it agrees with itself (--owner pins the owner's key)")
        for sentence in verify.ANSWER_OFFLOADED.values():
            self.assertNotIn("the record is intact", sentence)
            self.assertNotIn("\n", sentence)


class Offloaded(unittest.TestCase):
    """MUST: VER-11, ARC-3"""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-offl-")
        saved = fmt.MAX_MEMBERS
        fmt.MAX_MEMBERS = R.BOUND
        try:
            cls.b = R.build(os.path.join(cls.tmp, "roll"))
        finally:
            fmt.MAX_MEMBERS = saved
        cls.wv = os.path.join(cls.tmp, "w.vkey")
        with open(cls.wv, "w") as f:
            f.write(F.witness_vkey() + "\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def lines(self, *args):
        code, out, err = cli(*args)
        self.assertEqual((code, err), (0, ""), out)
        return out.splitlines()

    def test_unanchored_without_archives(self):
        rep = verify.run(self.b.live, None, [])
        self.assertEqual(rep.result, "unanchored")
        first = rep.archives[0]
        out = self.lines(self.b.live)
        self.assertEqual(out, [
            "unanchored: " + verify.ANSWER_OFFLOADED["unanchored"],
            "note: this disc's offloaded rows were not checked: archive %s (%s), which its offloaded rows name, was "
            "not given; give it with --archive (and 1 more not given)" % (first["period"], first["archive"]),
            MORE_PASS, "result: unanchored"])

    def test_witnessed_without_archives(self):
        out = self.lines(self.b.live, "--witness", self.wv)
        self.assertEqual(out[0], "witnessed: " + OPEN + ", and for each log with rows, a witness you trust signed it "
                         "at two sizes at two times: what it saw at the first had not changed by the second, by the "
                         "witness's own clock")
        self.assertTrue(out[1].startswith("note: this disc's offloaded rows were not checked: archive "), out)
        self.assertEqual(out[2:], [MORE_PASS, "result: witnessed"])

    def test_one_archive_of_two_given(self):
        rep = verify.run(self.b.live, None, [verify.pin_text(self.wv, "--witness")], archives=self.b.archives[:1])
        missing = [a for a in rep.archives if not a.get("given")]
        self.assertEqual(len(missing), 1)
        out = verify.display(rep, "answer", self.b.live).splitlines()
        self.assertEqual(out[0], "%s: %s" % (rep.result, verify.ANSWER_OFFLOADED[rep.result]))
        self.assertEqual(out[1], "note: this disc's offloaded rows were not checked: archive %s (%s), which its "
                         "offloaded rows name, was not given; give it with --archive" % (missing[0]["period"],
                                                                                         missing[0]["archive"]))

    def test_every_archive_given_is_the_record(self):
        out = self.lines(self.b.live, "--witness", self.wv, *sum((["--archive", a] for a in self.b.archives), []))
        self.assertEqual(out, ["witnessed: " + verify.ANSWER["witnessed"], MORE_PASS, "result: witnessed"])

    def test_kept_in_fails_and_diverged_too(self):
        rep = verify.run(self.b.live, None, [])
        rep.diverged, rep.result = ["a conflict [VER-3]"], "diverged"
        out = verify.display(rep, "answer", self.b.live).splitlines()
        self.assertEqual(out[0], "diverged: a conflict [VER-3]")
        self.assertTrue(out[1].startswith("note: this disc's offloaded rows were not checked: "), out)
        rep.diverged = []
        rep.fail("disc", "MAN-1", "a rule broken")
        rep.result = "fails"
        out = verify.display(rep, "answer", self.b.live).splitlines()
        self.assertTrue(out[1].startswith("note: this disc's offloaded rows were not checked: "), out)

    def test_other_displays_as_they_were(self):
        _, quiet, _ = cli("--quiet", self.b.live, "--witness", self.wv)
        self.assertEqual(quiet, "result: witnessed\n")
        _, detail, _ = cli("--detail", self.b.live, "--witness", self.wv)
        self.assertNotIn(OPEN, detail)
        self.assertNotIn("this disc's offloaded rows were not checked", detail)
        self.assertIn("cannot check: the offloaded rows, unless their archive is given: ", detail)
        _, js, _ = cli("--json", self.b.live, "--witness", self.wv)
        self.assertNotIn("were not checked", js)


class RunSignerAsWitness(unittest.TestCase):
    """MUST: VER-11, SRUN-9"""

    NOTE = ("note: your --witness trigpoint/example-sealed-run/sealed-run/observer is this disc's own run signer "
            "(observer), so its cosignatures add little: no rule asks a run signer to keep a witness's promises "
            "(SPEC.md section 15, \"A run signer given as a witness\")")

    def test_the_observer_given_as_witness(self):
        code, out, _ = cli(SEALED_DISC, "--owner", os.path.join(SEALED, "owner.vkey"),
                           "--witness", os.path.join(SEALED, "observer.vkey"))
        self.assertEqual(code, 0)
        self.assertEqual(out.splitlines(), ["consistent-unwitnessed: " + verify.ANSWER["consistent-unwitnessed"],
                                            self.NOTE, MORE_PASS, "result: consistent-unwitnessed"])

    def test_in_a_witnessed_answer(self):
        rep = verify.run(SEALED_DISC, None, [verify.pin_text(os.path.join(SEALED, "observer.vkey"), "--witness")])
        self.assertEqual(rep.witness_run_signers, [("trigpoint/example-sealed-run/sealed-run/observer", "observer")])
        rep.result = "witnessed"
        self.assertEqual(verify.display(rep, "answer", SEALED_DISC).splitlines(),
                         ["witnessed: " + verify.ANSWER["witnessed"], self.NOTE, MORE_PASS, "result: witnessed"])

    def test_not_for_another_witness_or_another_profile(self):
        _, out, _ = cli(SEALED_DISC, "--witness", os.path.join(AGENT, "witness.vkey"))
        self.assertNotIn("run signer", out)
        _, out, _ = cli(SEALED_DISC)
        self.assertNotIn("run signer", out)
        # the agent disc has no run signers: the same key given as --witness there is just a witness
        rep = verify.run(os.path.join(AGENT, "example-agent.disc"), None,
                         [verify.pin_text(os.path.join(SEALED, "observer.vkey"), "--witness")])
        self.assertEqual(rep.witness_run_signers, [])

    def test_other_displays_as_they_were(self):
        args = (SEALED_DISC, "--witness", os.path.join(SEALED, "observer.vkey"))
        _, quiet, _ = cli("--quiet", *args)
        self.assertEqual(quiet, "result: unanchored\n")
        _, detail, _ = cli("--detail", *args)
        self.assertNotIn("is this disc's own run signer", detail)
        _, js, _ = cli("--json", *args)
        self.assertNotIn("run_signers", js)


if __name__ == "__main__":
    unittest.main()
