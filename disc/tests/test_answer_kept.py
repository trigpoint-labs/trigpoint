# SPDX-License-Identifier: Apache-2.0
"""What the default display keeps (the blind review of 16 Dec 2026, M-2 and L-6): the answer is never more
reassuring than the full report about a pin the user gave that did not count. In every result, before the more: line,
one plain line for each kind: a --refusal record only listed; a --known at size 0; a --known matching an archive whose
link archive was not given; --known for some logs only; and the ML-DSA witness line whenever the full report has it.
--quiet and --json are as they were."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, merkle, note, place, verify

from . import fixture as F
from . import rollover_fixture as R
from .test_mldsa_reserve import mldsa
from .test_n7fix import DISC, refusal, signed_checkpoint

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def cli(*args):
    env = {"PATH": os.path.dirname(sys.executable), "LANG": "C.UTF-8"}
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "trigpoint-verify")] + list(args),
                       capture_output=True, text=True, env=env)
    return r.returncode, r.stdout, r.stderr


class Kept(unittest.TestCase):
    """MUST: VER-11, VER-3, VER-6, VER-10, PWIT-2"""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-kept-")
        base = os.path.join(cls.tmp, "base")
        F.build(base, record_rows=30, every=10)
        cls.base = base
        cls.export = os.path.join(cls.tmp, "d.disc")
        F._wb(cls.export, place.export_bytes(base))
        cls.wv = os.path.join(cls.tmp, "w.vkey")
        with open(cls.wv, "w") as f:
            f.write(F.witness_vkey() + "\n")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def file(self, name, data):
        p = os.path.join(self.tmp, name)
        F._wb(p, data)
        return p

    def assertKept(self, out, line_start, result):
        lines = out.splitlines()
        more = next(i for i, x in enumerate(lines) if x.startswith("more: "))
        hits = [i for i, x in enumerate(lines) if x.startswith(line_start)]
        self.assertEqual(len(hits), 1, out)
        self.assertLess(hits[0], more, out)
        self.assertEqual(lines[-1], "result: %s" % result, out)
        self.assertEqual(sum(x.startswith("result: ") for x in lines), 1, out)

    def records(self):
        with open(os.path.join(self.base, "witness", "record", "30.note"), "rb") as f:
            held = f.read()
        text, sigs = note.parse_note(held)
        held = text + b"\n" + b"".join(s.raw for s in sigs if s.name == fmt.origin(DISC, "record"))
        offered = signed_checkpoint(fmt.origin(DISC, "record"), 30, bytes(32))
        good = refusal(held, offered, "fork", 409)
        # the same record signed by the trusted witness's own key under another key name: listed, not trusted
        rec = jcs.loads(good)
        rec["witness"] = note.Verifier("other.name.invalid", ed25519.public_key(F.WITNESS),
                                       note.ALG_COSIGNATURE_V1).vkey()
        del rec["sig"]
        rec["sig"] = note.b64encode(ed25519.sign(F.WITNESS, fmt.refusal_message(rec)))
        return self.file("good.json", good), self.file("other.json", jcs.dumps(rec) + b"\n")

    def test_m2_a_refusal_record_only_listed_is_said_in_the_answer(self):
        """The reviewer's refusal_probe.py: a fork refusal by the trusted witness's key under a name the user did not
        pin. The full report lists it, not trusted; the answer now says so too, before the more: line."""
        good, other = self.records()
        code, out, err = cli(self.export, "--witness", self.wv, "--refusal", other)
        self.assertEqual((code, err), (0, ""))
        self.assertTrue(out.startswith("witnessed: "), out)
        self.assertKept(out, "note: your --refusal record 1 was listed, not counted: it is by other.name.invalid, a "
                        "witness you did not name with --witness", "witnessed")
        _, detail, _ = cli("--detail", self.export, "--witness", self.wv, "--refusal", other)
        self.assertIn("note: refusal record 1 is by other.name.invalid, a witness you did not name with --witness: "
                      "listed, not trusted", detail)
        # --quiet as it was: the result line alone
        code, quiet, _ = cli("--quiet", self.export, "--witness", self.wv, "--refusal", other)
        self.assertEqual((code, quiet), (0, "result: witnessed\n"))
        # control: the same record under the pinned name counts, and the result is diverged
        code, out, _ = cli(self.export, "--witness", self.wv, "--refusal", good)
        self.assertEqual(code, 3, out)
        self.assertTrue(out.startswith("diverged: witness "), out)
        self.assertNotIn("was listed, not counted", out)

    def test_m2_two_records_only_listed_are_one_line(self):
        _, other = self.records()
        code, out, _ = cli(self.export, "--witness", self.wv, "--refusal", other, "--refusal", other)
        self.assertEqual(code, 0, out)
        self.assertKept(out, "note: your --refusal record 1 was listed, not counted: ", "witnessed")
        self.assertIn("(and 1 more like it)", out)

    def test_m2_a_known_at_size_zero(self):
        zero = self.file("zero.note", signed_checkpoint(fmt.origin(DISC, "record"), 0, merkle.EMPTY_ROOT))
        code, out, _ = cli(self.export, "--known", zero)
        self.assertEqual(code, 0, out)
        self.assertKept(out, "note: your --known checkpoint of log record at size 0 binds nothing: it does not anchor "
                        "the log", "unanchored")

    def test_m2_known_for_some_logs_only(self):
        p = place.Place(self.base)
        k = self.file("growth.note", p.read("witness/growth/%d.note" % p.checkpoint_sizes("growth")[-1]))
        code, out, _ = cli(self.export, "--known", k)
        self.assertEqual(code, 0, out)
        self.assertKept(out, "note: you gave --known for log growth but none for logs lock, record: this does not "
                        "show that the copy is not behind on them", "unanchored")
        # and none when every log has one
        ks = [self.file("%s.note" % log, p.read("witness/%s/%d.note" % (log, p.checkpoint_sizes(log)[-1])))
              for log in p.logs() if p.checkpoint_sizes(log)]
        code, out, _ = cli(self.export, *sum((["--known", k] for k in ks), []))
        self.assertNotIn("you gave --known for", out)

    def test_m2_a_known_matching_an_archive_not_linked(self):
        root = tempfile.mkdtemp(prefix="tp-kept-roll-")
        self.addCleanup(shutil.rmtree, root, True)
        saved = fmt.MAX_MEMBERS
        fmt.MAX_MEMBERS = R.BOUND
        try:
            b = R.build(root)
        finally:
            fmt.MAX_MEMBERS = saved
        a1 = b.archives[0]
        k = self.file("k12.note", place.Place(a1).read(fmt.checkpoint_path("calls", 12)))
        rep = verify.run(b.live, None, [], known=[k], archives=[a1])
        out = verify.display(rep, "answer", b.live)
        self.assertKept(out, "note: your --known checkpoint of log calls at size 12 matches archive %s, but an "
                        "archive linking it to this disc was not given: it does not anchor the log" % a1,
                        rep.result)
        rep = verify.run(b.live, None, [], known=[k], archives=b.archives)
        self.assertNotIn("does not anchor", verify.display(rep, "answer", b.live))

    def test_l6_the_mldsa_witness_line_in_every_result(self):
        d = os.path.join(self.tmp, "pq")
        F.build(d, record_rows=6, every=3)
        place.Place(d).change_witnesses([F.witness_vkey(), mldsa().vkey()], F.OWNER, F.t(10 ** 8))
        place.Place(d).checkpoint(F.LOG)
        place.Place(d).sign(F.LOG)
        rep = verify.run(d, None, [])
        line = verify.unchecked_witness_line(rep.witnesses_not_checked[0])
        self.assertIn(line, verify.display(rep, "full", d).splitlines())
        self.assertKept(verify.display(rep, "answer", d), "witness: ", rep.result)
        # with a --known not judged (the quiet display's elif leaves it out there), and in fails and diverged
        rep.known_unjudged = [{"log": "record", "size": 2, "cut": 3, "period": "p", "archive": "a"}]
        out = verify.display(rep, "answer", d)
        self.assertKept(out, "witness: ", rep.result)
        self.assertKept(out, "note: your --known checkpoint of log record at size 2 was not judged", rep.result)
        self.assertNotIn("witness: ", verify.display(rep, "quiet", d))
        rep.known_unjudged = []
        rep.diverged = ["a conflict [VER-3]"]
        rep.result = "diverged"
        self.assertKept(verify.display(rep, "answer", d), "witness: ", "diverged")
        rep.diverged = []
        rep.fail("disc", "MAN-1", "a rule broken")
        rep.result = "fails"
        self.assertKept(verify.display(rep, "answer", d), "witness: ", "fails")

    def test_json_as_it_was(self):
        """The new field is the default display's only: --json names no new key."""
        _, other = self.records()
        code, out, _ = cli("--json", self.export, "--witness", self.wv, "--refusal", other)
        self.assertEqual(code, 0)
        self.assertNotIn("not_counted", json.loads(out))
        self.assertNotIn("not_counted", checker.Report().to_json())


if __name__ == "__main__":
    unittest.main()
