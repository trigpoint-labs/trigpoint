# SPDX-License-Identifier: Apache-2.0
"""Review n1 (rc7): the fixes for the reader report (README and SPEC) and the stranger report (the release used from
its README alone) that are code, one test (or a close group) per finding, each naming the requirements it holds the
code to. Where a finding was wording only and the code already did what the new text says, the test pins that
behaviour and says so in its docstring; every other test here fails on the code before the fix.

Every key here is a TEST KEY (tests/fixture.py) or an EXAMPLE KEY (tools/make_example_sealed_run.py), or made fresh
in a temporary folder and thrown away."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, merkle, note, place, witness
from trigpoint_disc.profiles import sealed_run as S

from . import fixture as F
from . import sealed_run_fixture as B
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
DISC = "example-disc"


def run_bin(name, *args, cwd=None):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + list(args), capture_output=True,
                          timeout=300, cwd=cwd)


def last_line(out):
    return out.decode("utf-8").rstrip("\n").split("\n")[-1]


# ---------------------------------------------------------------- the sealed-run profile (reader M7, M8; stranger L6)

class SealedRunNames(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m, cls.mem = B.unpack(B.example())

    def copy(self):
        return json.loads(json.dumps(self.m)), dict(self.mem)

    def check(self, m, mem):
        return B.run(B.pack(m, mem))

    def first(self, rep):
        return rep.sealed_run["first_failing"], [str(f) for f in rep.failures]

    def statements(self, mem, names):
        """Replace the checkpoint statements by one per name, statement k at the last event, n = k."""
        evs = B.events(mem)
        for q in [q for q in mem if q.startswith(S.CHECKPOINTS)]:
            del mem[q]
        for k, name in enumerate(names):
            B.put_doc(mem, S.CHECKPOINTS + name, {"n": k, "at_seq": len(evs) - 1,
                                                  "public_head": S.event_digest(evs[-1])})
        B.relog(mem, evs)
        cl = B.doc(mem, S.CLOSE)
        cl["last_checkpoint"] = len(names) - 1
        B.put_doc(mem, S.CLOSE, cl)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)

    def test_m7_numeric_order(self):
        """Reader M7: statements 0.json to 10.json are taken in the numeric order of their names, so 10.json comes
        after 9.json (by bytes it would come after 1.json, and statement 2 would have n 10). Before, the names were
        taken by bytes, and this disc failed C6.
        MUST: SRUN-9"""
        self.assertEqual(S.checkpoint_statements({S.CHECKPOINTS + "%d.json" % k: b"" for k in range(11)}),
                         ["%d.json" % k for k in range(11)])
        m, mem = self.copy()
        self.statements(mem, ["%d.json" % k for k in range(11)])
        rep = self.check(m, mem)
        self.assertEqual(rep.failures, [], "\n".join(map(str, rep.failures)))
        self.assertIsNone(rep.sealed_run["first_failing"])

    def test_m7_other_names_fail(self):
        """Reader M7: a statement name that is not <n>.json, n a decimal number with no leading zero, fails SRUN-9
        (C6), even when the statements are otherwise in order. Before, cp-0000.json and 01.json passed.
        MUST: SRUN-9, SRUN-11"""
        for names in (["cp-0000.json"], ["0.json", "01.json"], ["00.json"], ["0.json", "1.json", "x.json"],
                      ["1e1.json"], ["-1.json"]):
            m, mem = self.copy()
            self.statements(mem, names)
            rep = self.check(m, mem)
            cid, why = self.first(rep)
            self.assertEqual(cid, "C6", (names, why))
            self.assertTrue(any(f.must == "SRUN-9" and "is not named <n>.json" in f.msg for f in rep.failures),
                            (names, why))

    def commit(self, mem, **fields):
        com = B.doc(mem, S.COMMIT)
        com.update(fields)
        B.put_doc(mem, S.COMMIT, com)
        B.sign_statement(mem, S.COMMIT, ["operator"])
        B.fix_pointer(mem, S.OPEN, "plan_commit", S.COMMIT)
        B.sign_statement(mem, S.OPEN, B.ALL)

    def test_m8_document_times(self):
        """Reader M8: a committed_at that is not exactly YYYY-MM-DDTHH:MM:SSZ naming a real date and time (from 1970)
        is input C2 cannot read: it fails, cited under SRUN-5. Before, "2026" compared as text as earlier than any
        start, and passed.
        MUST: SRUN-5, SRUN-13"""
        for bad in ("2026", "2026-11-19", "2026-11-19T09:00:00.000Z", "2026-02-30T09:00:00Z", "1969-12-31T23:59:59Z",
                    "2026-11-19T09:00:60Z", "2026-11-19 09:00:00Z", chr(0xff12) + "026-11-19T09:00:00Z"):
            m, mem = self.copy()
            self.commit(mem, committed_at=bad)
            rep = self.check(m, mem)
            cid, why = self.first(rep)
            self.assertEqual(cid, "C2", (bad, why))
            self.assertTrue(any(f.must == "SRUN-5" and "not a document time" in f.msg for f in rep.failures),
                            (bad, why))
        m, mem = self.copy()                                         # the start too
        op = B.doc(mem, S.OPEN)
        op["schedule"]["start"] = "2026-11-20T09:00:00.000Z"
        B.put_doc(mem, S.OPEN, op)
        B.sign_statement(mem, S.OPEN, B.ALL)
        rep = self.check(m, mem)
        self.assertEqual(self.first(rep)[0], "C2", self.first(rep))
        self.assertTrue(any(f.must == "SRUN-5" and "the start is not a document time" in f.msg
                            for f in rep.failures))
        self.assertEqual(S.iso_seconds("1970-01-01T00:00:00Z"), 0)
        self.assertIsNone(S.iso_seconds("1969-12-31T23:59:59Z"))

    def test_m8_hex_is_lowercase(self):
        """Reader M8: the hex fields of the sealed-run documents are lowercase, two digits per byte, and nothing
        else. An upper-case beacon signature (whose bytes still hash to the randomness) fails C4, and an upper-case
        salt (the same bytes, so the same commitment) fails C2. Before, bytes.fromhex read both, white space included,
        and both discs passed.
        MUST: SRUN-5, SRUN-7, SRUN-13"""
        for sig in ("upper", "spaced"):
            m, mem = self.copy()
            op = B.doc(mem, S.OPEN)
            s = op["beacon"]["signature"]
            op["beacon"]["signature"] = s.upper() if sig == "upper" else s[:2] + " " + s[2:]
            B.put_doc(mem, S.OPEN, op)
            B.sign_statement(mem, S.OPEN, B.ALL)
            rep = self.check(m, mem)
            self.assertEqual(self.first(rep)[0], "C4", self.first(rep))
            self.assertTrue(any(f.must == "SRUN-7" and "lowercase hex" in f.msg for f in rep.failures))
        m, mem = self.copy()
        sealed = B.doc(mem, S.SEALED)
        sealed["salt"] = sealed["salt"].upper()
        self.assertEqual(S.commitment(sealed["plan"], sealed["salt"]), B.doc(mem, S.COMMIT)["commitment"])
        B.put_doc(mem, S.SEALED, sealed)
        rep = self.check(m, mem)
        self.assertEqual(self.first(rep)[0], "C2", self.first(rep))
        self.assertTrue(any(f.must == "SRUN-5" and "the salt is not lowercase hex" in f.msg for f in rep.failures))

    def test_stranger_l6_no_fingerprint_line_without_a_seal_row(self):
        """Stranger L6: the "what the harness and brain fingerprints refer to" line is printed only for a disc with a
        seal row; a sealed-run disc has none (its candidates' fingerprints are their intake records). The agent
        example, which has seal rows, still gets it. Before, every disc got it.
        MUST: VER-5, SEAL-1"""
        line = "what the harness and brain fingerprints refer to: they are digests the harness supplied"
        rep = B.run(B.example())
        self.assertEqual(rep.result, "unanchored")
        self.assertNotIn(line, rep.cannot)
        with open(os.path.join(ROOT, "examples", "agent", "example-agent.disc"), "rb") as f:
            disc, r = checker.read_export(f.read())
        self.assertIn(line, checker.check(disc, r).cannot)


# ---------------------------------------------------------------- the witness (reader M6; stranger M2)

class WitnessStepFour(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n1-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.origin = fmt.origin(DISC, "record")
        self.log = note.Signer(self.origin, F.LOG)
        self.w = witness.Witness(os.path.join(self.tmp, "w"), F.witness_signer(), clock=lambda: 1800000000)
        self.w.trust(self.origin, fmt.log_verifier(DISC, "record", ed25519.public_key(F.LOG)).vkey())

    def cp(self, rows):
        t = merkle.Tree()
        for r in rows:
            t.append(r)
        return t, note.sign_note(note.format_checkpoint(self.origin, len(t), t.root()), [self.log])

    def test_m6_no_inconsistent_record_at_step_four(self):
        """Reader M6, reading A: a larger checkpoint whose history does not extend the one held, asked for with the
        wrong old size, is refused at WTN-4 step 4 (409) and leaves no record, since the proof was never checked.
        Asked with the right old size and a proof that does not hold, it is refused at step 5 (422) with an
        inconsistent record. A fork (another root at the size held) refused at step 4 keeps its record, with status
        409, since the two checkpoints show it by themselves; a smaller checkpoint refused there keeps none (WTN-7:
        no record for a smaller checkpoint).
        MUST: WTN-4, WTN-7, WTN-8"""
        _, held = self.cp([b"a", b"b"])
        self.w.cosign(held, 0)
        t, fork = self.cp([b"x", b"y", b"z"])
        with self.assertRaises(witness.Refused) as e:
            self.w.cosign(fork, 0)
        self.assertEqual((e.exception.status, e.exception.record, e.exception.reason), (409, None, None))
        self.assertEqual(self.w.refusals(), [])
        with self.assertRaises(witness.Refused) as e:
            self.w.cosign(fork, 2, t.consistency_proof(2, 3))
        self.assertEqual((e.exception.status, e.exception.reason), (422, "inconsistent"))
        self.assertEqual(len(self.w.refusals()), 1)
        _, small = self.cp([b"a"])
        with self.assertRaises(witness.Refused) as e:
            self.w.cosign(small, 0)
        self.assertEqual((e.exception.status, e.exception.record, e.exception.reason), (409, None, None))
        self.assertEqual(len(self.w.refusals()), 1)
        _, same_size = self.cp([b"a", b"c"])
        with self.assertRaises(witness.Refused) as e:
            self.w.cosign(same_size, 0)
        self.assertEqual((e.exception.status, e.exception.reason), (409, "fork"))
        self.assertEqual(len(self.w.refusals()), 2)
        with open(e.exception.record, "rb") as f:
            self.assertEqual(witness.read_refusal(f.read())["status"], 409)


class AttachChecksTheLine(unittest.TestCase):
    def test_m2_attach_refuses_a_line_for_another_checkpoint(self):
        """Stranger M2: attach checks each line against the checkpoint --size names, with the witness key --witness
        gives. A line that is a cosignature on another checkpoint of the log is refused (exit 1), the message names
        the size it belongs to, and nothing is written; at the right size it is added. A line by another key, or one
        valid on no checkpoint, is refused too, and so is a second, different line by a witness that already
        cosigned that checkpoint. Before, attach added any line, and the disc then failed WIT-5.
        MUST: WIT-5, COSIG-2"""
        self.tmp = tempfile.mkdtemp(prefix="tp-n1-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        d = os.path.join(self.tmp, "place")
        F.build(d, record_rows=6, every=3, cosign=False)
        text3, _ = note.parse_note(place.Place(d).read("witness/record/3.note"))
        line = os.path.join(self.tmp, "n1-line")
        F._wb(line, note.cosign(text3, F.witness_signer(), 1764600000))
        before = F._rb(os.path.join(d, "witness", "record", "6.note"))
        r = run_bin("trigpoint-witness", "attach", d, line, "--log", "record", "--size", "6",
                    "--witness", F.witness_vkey())
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"nothing written", r.stderr)
        self.assertIn(b"the checkpoint of size 6; it is one on the checkpoint of size 3, so attach it with --size 3",
                      r.stderr)
        self.assertEqual(F._rb(os.path.join(d, "witness", "record", "6.note")), before)
        r = run_bin("trigpoint-witness", "attach", d, line, "--log", "record", "--size", "3",
                    "--witness", F.witness_vkey())
        self.assertEqual(r.returncode, 0, r.stderr)
        other = note.Signer("someone.example.invalid", F.OTHER)
        other_vkey = note.Verifier(other.name, other.public, note.ALG_COSIGNATURE_V1).vkey()
        F._wb(line, note.cosign(text3, other, 1764600001))
        r = run_bin("trigpoint-witness", "attach", d, line, "--log", "record", "--size", "3",
                    "--witness", F.witness_vkey())
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"not a cosignature by the witness key you gave", r.stderr)
        stray = note.format_checkpoint(fmt.origin(DISC, "record"), 4, b"\x01" * 32)
        F._wb(line, note.cosign(stray, other, 1764600002))
        r = run_bin("trigpoint-witness", "attach", d, line, "--log", "record", "--size", "3", "--witness", other_vkey)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"nor on any other checkpoint of log record", r.stderr)
        F._wb(line, note.cosign(text3, F.witness_signer(), 1764600003))     # the same witness, a second line
        r = run_bin("trigpoint-witness", "attach", d, line, "--log", "record", "--size", "3",
                    "--witness", F.witness_vkey())
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"already holds a cosignature by", r.stderr)
        place.Place(d).sign(F.LOG)
        rep = checker.check(*checker.read_place(d), witnesses=[F.witness_vkey()])
        self.assertEqual(rep.failures, [], [str(f) for f in rep.failures])
        self.assertEqual(rep.logs["record"].status, "consistent-unwitnessed")


# ---------------------------------------------------------------- trigpoint-disc (stranger M1, L4)

class WritingCommands(DiscCase):
    record_rows = 4
    every = 4

    def keys(self):
        d = tempfile.mkdtemp(prefix="tp-n1-keys-", dir=self.tmp)
        out = {}
        for role, seed in (("owner", F.OWNER), ("log", F.LOG)):
            out[role] = os.path.join(d, role + ".key")
            F._wt(out[role], note.Signer("trigpoint/%s/%s" % (DISC, role), seed).skey() + "\n")
        return out

    def test_m1_each_write_says_what_must_follow(self):
        """Stranger M1: every writing command (append, seal, change, caps, propose, decide) says on standard error
        that checkpoint and sign must follow, checkpoint says that sign must, each exits 0, and the place fails the
        checker until both have run. Before, they said nothing.
        MUST: MEM-3, MEM-4"""
        d, k = self.copy(), self.keys()
        want = b"next: trigpoint-disc checkpoint, then trigpoint-disc sign (until both, the place fails trigpoint-verify)"
        txt = os.path.join(self.tmp, "n1-text")
        F._wb(txt, b"A new line for the map.\n")
        caps = os.path.join(self.tmp, "n1-caps.json")
        F._wb(caps, b'{"tool_calls_per_hour":7}')
        h = "h=" + fmt.digest(b"h")
        for args in (("append", d, "--type", "step", "--data", '{"i": 1}'),
                     ("propose", d, "--id", "n1-more", "--file", txt, "--target", "paper:map.md"),
                     ("decide", d, "--id", "n1-more", "--accept", "--owner-key", k["owner"]),
                     ("change", d, "--paper", "map.md", "--file", txt, "--growth", "n1-more", "--owner-key", k["owner"]),
                     ("caps", d, "--file", caps, "--owner-key", k["owner"]),
                     ("seal", d, "--harness", h, "--brain", h)):
            r = run_bin("trigpoint-disc", *args)
            self.assertEqual(r.returncode, 0, (args[0], r.stderr))
            self.assertEqual(r.stderr.strip(), want, args[0])
            self.assertEqual(run_bin("trigpoint-verify", "--quiet", d).returncode, 1, args[0])
        r = run_bin("trigpoint-disc", "checkpoint", d, "--log-key", k["log"])
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr.strip(), b"next: trigpoint-disc sign (until then, the place fails trigpoint-verify)")
        self.assertEqual(run_bin("trigpoint-verify", "--quiet", d).returncode, 1)
        r = run_bin("trigpoint-disc", "sign", d, "--log-key", k["log"])
        self.assertEqual((r.returncode, r.stderr), (0, b""))
        self.assertEqual(last_line(run_bin("trigpoint-verify", "--quiet", d).stdout), "result: unanchored")

    def test_m1_a_refused_write_prints_no_reminder(self):
        """Stranger M1 beside the writer's refusals (red team M6): a write the writer refuses, before writing,
        exits 1 with its one refusal line naming the rule, and no "next:" line, since nothing was written and the
        place still passes; the same command with clean input still prints its reminder.
        MUST: MEM-5"""
        d, k = self.copy(), self.keys()
        mark = "see PRIVATE" + "+KEY+ in a Go note key"
        txt = os.path.join(self.tmp, "n1-mark-text")
        F._wb(txt, b"-----BEGIN " + b"PRIVATE KEY-----\n")
        caps = os.path.join(self.tmp, "n1-mark-caps.json")
        F._wb(caps, json.dumps({"tool_calls_per_hour": 7, "note": mark}).encode())
        h = "h=" + fmt.digest(b"h")
        before = {}
        for top, _, files in os.walk(d):
            for f in files:
                before[os.path.join(top, f)] = F._rb(os.path.join(top, f))
        for args in (("append", d, "--type", "step", "--data", json.dumps({"heading": mark})),
                     ("propose", d, "--id", "n1-mark", "--file", txt, "--target", "paper:map.md"),
                     ("change", d, "--paper", "map.md", "--file", txt, "--owner-key", k["owner"]),
                     ("caps", d, "--file", caps, "--owner-key", k["owner"]),
                     ("seal", d, "--harness", mark.replace(" ", "-") + "=" + fmt.digest(b"h"), "--brain", h)):
            r = run_bin("trigpoint-disc", *args)
            self.assertEqual(r.returncode, 1, (args[0], r.stderr))
            self.assertEqual(len(r.stderr.strip().split(b"\n")), 1, (args[0], r.stderr))
            self.assertIn(b"MEM-5", r.stderr, args[0])
            self.assertNotIn(b"next:", r.stderr, args[0])
            self.assertEqual(r.stdout, b"", args[0])
        after = {}
        for top, _, files in os.walk(d):
            for f in files:
                after[os.path.join(top, f)] = F._rb(os.path.join(top, f))
        self.assertEqual(after, before)
        self.assertEqual(last_line(run_bin("trigpoint-verify", "--quiet", d).stdout), "result: unanchored")
        r = run_bin("trigpoint-disc", "append", d, "--type", "step", "--data", '{"i": 1}')
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stderr.strip().split(b"\n")[-1][:6], b"next: ")

    def test_m1_the_walkthrough_grows_a_disc(self):
        """Stranger M1: the README's walk-through (which tools/walkthrough_check.sh runs and checks) grows the step 4
        disc with propose, decide, change and seal, then checkpoint and sign, then a check; and says that a place
        reads fails between a write and the next checkpoint and sign.
        MUST: LOCK-3, GROW-3, SEAL-2"""
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            readme = f.read()
        walk = readme[readme.index("<!-- walkthrough:begin -->"):readme.index("<!-- walkthrough:end -->")]
        order = ["trigpoint-disc propose mine", "trigpoint-disc decide mine", "trigpoint-disc change mine",
                 "trigpoint-disc seal mine", "trigpoint-disc checkpoint mine --log-key keys/log.key\n"
                 "trigpoint-disc sign mine", "trigpoint-verify --detail mine --witness witness.vkey\n```"]
        at = [walk.index(x, walk.index(order[0])) for x in order]
        self.assertEqual(at, sorted(at))
        self.assertIn("A place reads *fails* between a write and the next `checkpoint` and `sign`", walk)

    def test_l4_import_exits_as_verify_does(self):
        """Stranger L4: trigpoint-disc import exits 3 when the export conflicts with a pin (diverged), as
        trigpoint-verify does, and 1 when it fails a check; it writes nothing either way. Before, it exited 1 for
        both.
        MUST: IMP-1, VER-8"""
        src = os.path.join(self.tmp, "n1-import.disc")
        F._wb(src, self.export)
        wrong = note.b64encode(ed25519.public_key(F.OTHER))
        dst = self.fresh()
        self.assertEqual(run_bin("trigpoint-verify", src, "--owner", wrong).returncode, 3)
        r = run_bin("trigpoint-disc", "import", src, dst, "--owner", wrong)
        self.assertEqual(r.returncode, 3, r.stderr)
        self.assertIn(b"diverged:", r.stderr)
        self.assertFalse(os.path.exists(dst))
        bad = os.path.join(self.tmp, "n1-bad.disc")
        F._wb(bad, self.export.replace(b"Raise the daily spend cap.", b"Raise the daily spend cop.", 1))
        self.assertNotEqual(F._rb(bad), self.export)
        r = run_bin("trigpoint-disc", "import", bad, dst)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertFalse(os.path.exists(dst))
        r = run_bin("trigpoint-disc", "import", src, dst, "--owner", note.b64encode(ed25519.public_key(F.OWNER)))
        self.assertEqual(r.returncode, 0, r.stderr)


# ---------------------------------------------------------------- the checker (reader L6, M4)

class Results(DiscCase):
    record_rows = 4
    every = 4

    def test_l6_a_disc_with_every_log_empty_fails(self):
        """Reader L6: a disc whose every log is empty cannot pass (every disc names a paper, which only a lock row
        sets; an agent disc needs a seal row), so VER-3's rule for it is defined only for completeness. This pins
        that it fails, citing SEAL-1 and LOCK-3, with or without a matching --owner. (No code changed: the SPEC
        sentence that read as a live case is now one plain sentence, outside any requirement.)
        MUST: SEAL-1, LOCK-3, VER-3"""
        d = self.copy()
        for log in place.Place(d).logs():
            F._wb(os.path.join(d, fmt.log_path(log)), b"")
            shutil.rmtree(os.path.join(d, "witness", log))
        p = F.holder(d)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        for owner in (None, note.b64encode(ed25519.public_key(F.OWNER))):
            rep = checker.check(*checker.read_place(d), owner=owner)
            self.assertEqual(rep.result, "fails")
            self.assertTrue({"SEAL-1", "LOCK-3"} <= {f.must for f in rep.failures}, [str(f) for f in rep.failures])

    def test_m4_size_zero_and_cosignatures(self):
        """Reader M4: a --known checkpoint at size 0 can make the result diverged (one whose root is not the empty
        tree's); a trusted cosignature never does: one that does not check is fails (WIT-5). (No code changed: VER-4
        said either could give diverged; it now says only the --known can.)
        MUST: VER-3, VER-4, WIT-5"""
        log = note.Signer(fmt.origin(DISC, "record"), F.LOG)
        bad0 = note.sign_note(note.format_checkpoint(fmt.origin(DISC, "record"), 0, b"\x02" * 32), [log])
        rep = checker.check(*checker.read_place(self.base), known=[bad0])
        self.assertEqual(rep.result, "diverged", rep.diverged)
        d = self.copy()
        rel = os.path.join(d, "witness", "record", "4.note")
        text, sigs = note.parse_note(F._rb(rel))
        forged = note.cosign(text.replace(b"\n4\n", b"\n4\n", 1), F.witness_signer(), 1)
        bad = bytearray(forged)
        bad[-10] = ord("A") if bad[-10] != ord("A") else ord("B")
        F._wb(rel, text + b"\n" + b"".join(s.raw for s in sigs if s.name != F.WITNESS_NAME) + bytes(bad))
        F.resign_place(d)
        rep = checker.check(*checker.read_place(d), witnesses=[F.witness_vkey()])
        self.assertEqual(rep.result, "fails")
        self.assertIn("WIT-5", {f.must for f in rep.failures})
        self.assertEqual(rep.diverged, [])


if __name__ == "__main__":
    unittest.main()
