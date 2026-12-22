# SPDX-License-Identifier: Apache-2.0
"""Review round 8 (rc14) fixes (review/n8/REPORT_READER.md, REPORT_STRANGER.md, REPORT_REDTEAM.md). Each test fails
on the tree of v0.1-rc14 (main 20b9f27), unless its docstring says it records what both trees share.
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock as mock

from trigpoint_disc import check as checker
from trigpoint_disc import fmt, jcs, merkle, note, place, verify, witness

from . import fixture as F
from . import sealed_run_fixture as B
from .helpers import unguarded

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "SPEC.md")
README = os.path.join(ROOT, "README.md")


def _text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _flat(text):
    return " ".join(text.split())


def has(case, text, piece):
    """A document holds piece, however its lines are wrapped (and a failure prints the piece, not the document)."""
    case.assertTrue(_flat(piece) in _flat(text), "not found: %r" % piece)


def hasnt(case, text, piece):
    case.assertFalse(_flat(piece) in _flat(text), "still there: %r" % piece)


def requirement(ident):
    """The text of one requirement of SPEC.md, from its identifier to the next one, flattened."""
    spec = _flat(_text(SPEC))
    m = re.search(r"\*\*\[%s\]\*\*(.*?)(?=\*\*\[[A-Z]+-[0-9]+\]\*\*|$)" % re.escape(ident), spec)
    return m.group(1)


# ---------------------------------------------------------------- red team M1: a refused checkpoint is spent once

class RedM1OneRecordPerRefusedCheckpoint(unittest.TestCase):
    """Red team M1 (a01): a stranger with one export, moving the size held forward with good proofs and sending
    every larger checkpoint with a bad proof at each size held, keeps at most one `inconsistent` record per distinct
    checkpoint the witness has not cosigned, and moves the witness's clock at most one second per distinct
    checkpoint (and per cosignature)."""

    ORIGIN = fmt.origin("example-disc", "record")

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="n8-m1-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pl = os.path.join(self.tmp, "p")
        F.build(self.pl, record_rows=13, every=1, cosign=False, growth=False)
        self.exp = os.path.join(self.tmp, "x.disc")
        F._wb(self.exp, place.export_bytes(self.pl))
        self.clock = [1800000000]
        self.w = witness.Witness(os.path.join(self.tmp, "ws"), F.witness_signer(), clock=lambda: self.clock[0])
        for origin, vk in witness.disc_origins(self.exp):
            self.w.trust(origin, vk)
        self.sizes = sorted(int(n[:-5]) for n in os.listdir(os.path.join(self.pl, "witness", "record")))

    def req(self, old, size, bad=False):
        body = witness.request_for(self.exp, "record", old, size)
        if bad:
            o, proof, signed = witness.parse_request(body)
            body = witness.make_request(o, [bytes(32)] * max(1, len(proof)), signed)
        return body

    def test_a_stranger_spends_one_record_per_checkpoint_however_the_size_held_moves(self):
        """WTN-7: the a01 sequence on 12 checkpoints. Old code: one record per (size held, checkpoint), so 30 kept
        here; now at most one per checkpoint not cosigned, and the clock lead at most one second per checkpoint sent
        and per cosignature.
        MUST: WTN-7, WTN-10"""
        sizes = self.sizes
        self.w.add_checkpoint(self.req(0, sizes[0]))
        cosigned, sent = {sizes[0]}, set()
        for k in range(len(sizes) // 2):
            held = sizes[k]
            for s in sizes[k + 1:]:
                with self.assertRaises(witness.Refused) as cm:
                    self.w.add_checkpoint(self.req(held, s, bad=True))
                self.assertEqual(cm.exception.reason, "inconsistent")
                self.assertIsNotNone(cm.exception.record)
                sent.add(s)
            self.w.add_checkpoint(self.req(held, sizes[k + 1]))
            cosigned.add(sizes[k + 1])
        kept = self.w.refusals(self.ORIGIN)
        self.assertEqual(len(kept), len(sent - cosigned))
        offered = sorted(note.parse_checkpoint(note.parse_note(fmt.read_note_field(
            witness.read_refusal(F._rb(r))["offered"]))[0]).size for r in kept)
        self.assertEqual(offered, sorted(sent - cosigned))
        lead = self.w.load(self.ORIGIN)["time"] - self.clock[0]
        self.assertLessEqual(lead, len(sent) + len(cosigned) - 1)

    def test_a_request_after_the_size_held_moved_gets_the_record_kept(self):
        """WTN-7: refused at size held 1, the size-12 checkpoint is refused again at size held 2 with the record kept
        (which names the checkpoint held when it was made) and no new timestamp.
        MUST: WTN-7"""
        s = self.sizes
        self.w.add_checkpoint(self.req(0, s[0]))
        with self.assertRaises(witness.Refused) as cm:
            self.w.add_checkpoint(self.req(s[0], s[-1], bad=True))
        first = cm.exception.record
        self.w.add_checkpoint(self.req(s[0], s[1]))
        t = self.w.load(self.ORIGIN)["time"]
        with self.assertRaises(witness.Refused) as cm:
            self.w.add_checkpoint(self.req(s[1], s[-1], bad=True))
        self.assertEqual(cm.exception.record, first)
        self.assertEqual(self.w.load(self.ORIGIN)["time"], t)
        rec = witness.read_refusal(F._rb(first))
        self.assertEqual(note.parse_checkpoint(note.parse_note(fmt.read_note_field(rec["held"]))[0]).size, s[0])
        self.assertEqual(len(self.w.refusals(self.ORIGIN)), 1)

    def test_spec_and_readme_state_the_bound_exactly(self):
        """WTN-7 and section 16 state what a stranger can spend per distinct checkpoint, keyed by the checkpoint
        refused and not by the size held; the old per-size-held key and the "once" that did not hold are gone."""
        w7 = requirement("WTN-7")
        for piece in ("at most one record per origin, log key, reason, size refused and root refused in each trust of "
                      "that log key", "whatever size it held when it made the record",
                      "for each distinct checkpoint the log key signed that the witness has not cosigned when it is "
                      "sent", "as 1,000 less the `inconsistent` records the witness already keeps for the origin"):
            has(self, w7, piece)
        for old in ("It spends nothing again for the same checkpoint",
                    "at most one record per origin, log key, size held, size refused and root refused",
                    "With 1,000 distinct checkpoints the log key signed above the sizes the witness held"):
            hasnt(self, _text(SPEC), old)
            hasnt(self, _text(README), old)
        hasnt(self, _text(README), "log key, size held, size refused and root refused")


# ---------------------------------------------------------------- red team M2: a checkpoint of size 0 held

class RedM2SizeZeroHeld(unittest.TestCase):
    def test_a_failing_proof_from_size_0_is_refused_with_no_record(self):
        """WTN-7 (a16): holding the growth log's checkpoint of size 0, the witness refuses the size-2 checkpoint sent
        with a one-line proof from size 0 (422) with no record and no new timestamp. This records what both trees
        do; the SPEC test below fails on the old text.
        MUST: WTN-4, WTN-7"""
        tmp = tempfile.mkdtemp(prefix="n8-m2-")
        self.addCleanup(shutil.rmtree, tmp, True)
        pl = os.path.join(tmp, "p")
        F.build(pl, record_rows=8, every=4, cosign=False, growth=False)
        w = witness.Witness(os.path.join(tmp, "ws"), F.witness_signer(), clock=lambda: 1900000000)
        for o, vk in witness.disc_origins(pl):
            w.trust(o, vk)
        og = fmt.origin("example-disc", "growth")
        w.add_checkpoint(witness.request_for(pl, "growth", 0, 0))
        t = w.load(og)["time"]
        p = place.Place(pl)
        p.propose("a", b"a\n", "caps", F.t(10 ** 7))
        p.propose("b", b"b\n", "caps", F.t(10 ** 7 + 1))
        p.checkpoint(F.LOG)
        with self.assertRaises(witness.Refused) as cm:
            w.cosign(p.read(fmt.checkpoint_path("growth", 2)), 0, [bytes(32)])
        self.assertEqual((cm.exception.status, cm.exception.record, cm.exception.reason), (422, None, None))
        self.assertEqual(w.load(og)["time"], t)
        self.assertEqual(w.refusals(og), [])

    def test_a_size_0_checkpoint_with_another_root_gets_a_fork_record(self):
        """WTN-7: at a held size 0 the fork record is still written: a size-0 checkpoint with a root other than the
        empty tree's, signed by the log key (what both trees do).
        MUST: WTN-7"""
        tmp = tempfile.mkdtemp(prefix="n8-m2-")
        self.addCleanup(shutil.rmtree, tmp, True)
        pl = os.path.join(tmp, "p")
        F.build(pl, record_rows=4, cosign=False, growth=False)
        w = witness.Witness(os.path.join(tmp, "ws"), F.witness_signer(), clock=lambda: 1900000000)
        for o, vk in witness.disc_origins(pl):
            w.trust(o, vk)
        og = fmt.origin("example-disc", "growth")
        w.add_checkpoint(witness.request_for(pl, "growth", 0, 0))
        bad = note.sign_note(note.format_checkpoint(og, 0, bytes(32)), [note.Signer(og, F.LOG)])
        with self.assertRaises(witness.Refused) as cm:
            w.cosign(bad, 0, [])
        self.assertEqual((cm.exception.status, cm.exception.reason), (422, "fork"))
        self.assertIsNotNone(cm.exception.record)

    def test_spec_says_size_1_or_more(self):
        """WTN-7 names the size held for an `inconsistent` record, and says what is done at size 0."""
        w7 = requirement("WTN-7")
        has(self, w7, "or larger, while the one it holds is of size 1 or more, with a consistency proof from the one "
                      "it holds that fails (`inconsistent`)")
        has(self, w7, "*A checkpoint of size 0 held.*")


# ---------------------------------------------------------------- red team lows

def run_tool(module, args, env_extra=None, cwd=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=ROOT)
    env.update(env_extra or {})
    p = subprocess.run([sys.executable, "-m", module] + list(args), capture_output=True, env=env, cwd=cwd,
                       timeout=300)
    return p.returncode, p.stdout, p.stderr


class RedL1SignRefusesAStrayTmpFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="n8-l1-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pl = os.path.join(self.tmp, "p")
        F.build(self.pl, record_rows=4, cosign=False, growth=False)

    def test_sign_refuses_a_tmp_file_a_killed_write_left(self):
        """MEM-1 (a12): a "~tmp-" file in a place that no write of this command is making is a stray file like any
        other: sign refuses it, exit 1, and signs nothing.
        MUST: MEM-1"""
        F._wb(os.path.join(self.pl, "papers", "~tmp-deadbeef"), b"left by a killed write")
        before = F._rb(os.path.join(self.pl, "manifest.json"))
        with self.assertRaises(place.DiscError) as cm:
            place.Place(self.pl).sign(F.LOG)
        self.assertIn("MEM-1", str(cm.exception))
        self.assertIn("~tmp-deadbeef", str(cm.exception))
        self.assertEqual(F._rb(os.path.join(self.pl, "manifest.json")), before)

    def test_a_file_this_command_is_writing_is_passed_over(self):
        """The one "~tmp-" file a listing passes over is one this process is writing now (safeio.IN_PROGRESS).
        MUST: MEM-1"""
        path = os.path.join(self.pl, "papers", "~tmp-0123456789abcdef")
        F._wb(path, b"being written")
        with mock.patch.object(place.safeio, "IN_PROGRESS", {path}):
            self.assertNotIn("papers/~tmp-0123456789abcdef", place.Place(self.pl).member_files())
        self.assertIn("papers/~tmp-0123456789abcdef", place.Place(self.pl).member_files())


class RedL2AnyOutputEncoding(unittest.TestCase):
    def test_the_full_report_exits_0_under_ascii_and_latin_1(self):
        """VER-8, VER-11 (a08): a passing disc whose checkpoints carry a line by a key named in Chinese gives exit 0
        in the full report under PYTHONIOENCODING=ascii and latin-1, the name written as a backslash escape.
        MUST: VER-8, VER-11"""
        tmp = tempfile.mkdtemp(prefix="n8-l2-")
        self.addCleanup(shutil.rmtree, tmp, True)
        pl = os.path.join(tmp, "p")
        p = F.build(pl, record_rows=6, every=3, cosign=False, growth=False)
        s = note.Signer("中文-witness", F.test_seed("n8 l2"))
        for size in p.checkpoint_sizes("record"):
            text, _ = note.parse_note(p.read(fmt.checkpoint_path("record", size)))
            p.add_cosignature("record", size, note.cosign(text, s, 1764500000 + size))
        p.sign(F.LOG)
        exp = os.path.join(tmp, "x.disc")
        F._wb(exp, place.export_bytes(pl))
        for enc in ("ascii", "latin-1"):
            for mode in ([], ["--detail"], ["--quiet"]):
                code, out, err = run_tool("trigpoint_disc.verify", mode + [exp], {"PYTHONIOENCODING": enc})
                self.assertEqual(code, 0, (enc, mode, err))
                self.assertTrue(out.decode(enc).rstrip("\n").endswith("result: unanchored"))
            self.assertIn(b"\\u4e2d\\u6587-witness", run_tool("trigpoint_disc.verify", ["--detail", exp],
                                                               {"PYTHONIOENCODING": enc})[1])

    def test_spec_says_so(self):
        """Section 14's printing rule names the output encoding, and what a backslash does."""
        has(self, _text(SPEC), "so the output encoding never changes the result or the exit status")
        has(self, _text(SPEC), "the tools refuse a name that holds a backslash or a character they escape")


class RedL3OriginsPrintAsTheyAre(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="n8-l3-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state = os.path.join(self.tmp, "ws")
        self.assertEqual(run_tool("trigpoint_disc.witness", ["init", self.state])[0], 0)

    def test_an_origin_the_tools_print_escaped_is_refused(self):
        """WTN-1, section 15.1 (a13): trust refuses an origin holding ESC, a bidirectional control or a backslash
        (exit 1, nothing trusted), and the printed forms of the two origins a13 used can no longer both be held.
        MUST: WTN-1"""
        from trigpoint_disc import ed25519
        vk = note.Verifier("x", ed25519.public_key(F.LOG)).vkey()
        for origin in ("evil\x1b[31m/x", "evil\\x1b[31m/x", "a‮b", "back\\slash"):
            code, out, err = run_tool("trigpoint_disc.witness", ["trust", self.state, origin, vk])
            self.assertEqual(code, 1, (origin, err))
            self.assertIn(b"nothing is trusted", err)
        self.assertEqual(os.listdir(os.path.join(self.state, "logs")) if os.path.isdir(
            os.path.join(self.state, "logs")) else [], [])
        self.assertEqual(run_tool("trigpoint_disc.witness", ["trust", self.state, "plain/origin", vk])[0], 0)

    def test_a_witness_key_name_with_a_backslash_is_refused(self):
        """Section 15.1: keygen refuses a key name holding a backslash, as it refuses one it would print escaped
        (exit 2, no file), so a printed name is the name.
        MUST: WTN-6"""
        out = os.path.join(self.tmp, "w.key")
        code, _, err = run_tool("trigpoint_disc.witness", ["keygen", "w\\x1b.example", out])
        self.assertEqual(code, 2, err)
        self.assertFalse(os.path.exists(out))


class RedL4EmptyTreeConsistency(unittest.TestCase):
    def test_0_to_0_holds_only_for_the_empty_root(self):
        """TREE-4 (a11): from size 0 to size 0 only the empty proof, and only the empty tree's root.
        MUST: TREE-4"""
        self.assertFalse(merkle.verify_consistency(0, 0, b"x" * 32, b"x" * 32, []))
        self.assertTrue(merkle.verify_consistency(0, 0, merkle.EMPTY_ROOT, merkle.EMPTY_ROOT, []))
        self.assertFalse(merkle.verify_consistency(0, 0, merkle.EMPTY_ROOT, b"x" * 32, []))
        self.assertTrue(merkle.verify_consistency(0, 3, merkle.EMPTY_ROOT, b"y" * 32, []))


class RedL5TrustABrokenContainer(unittest.TestCase):
    def test_bytes_that_are_not_a_container_are_refused_exit_1(self):
        """EXP-1, VER-8 (a13): trust --disc on an empty file, or on bytes that are not a container, exits 1 as a
        failed check, as trigpoint-verify and import do; a path that names nothing is still exit 2.
        MUST: EXP-1, VER-8"""
        tmp = tempfile.mkdtemp(prefix="n8-l5-")
        self.addCleanup(shutil.rmtree, tmp, True)
        state = os.path.join(tmp, "ws")
        self.assertEqual(run_tool("trigpoint_disc.witness", ["init", state])[0], 0)
        for name, data in (("empty", b""), ("junk", b"not a container at all\n" * 40)):
            path = os.path.join(tmp, name)
            F._wb(path, data)
            code, out, err = run_tool("trigpoint_disc.witness", ["trust", state, "--disc", path])
            self.assertEqual(code, 1, err)
            self.assertIn(b"EXP-1", err)
            self.assertEqual(run_tool("trigpoint_disc.verify", ["--quiet", path])[0], 1)
        self.assertEqual(run_tool("trigpoint_disc.witness", ["trust", state, "--disc",
                                                             os.path.join(tmp, "nothing")])[0], 2)


class RedL6CafileSentence(unittest.TestCase):
    def test_a_fifo_cafile_is_said_in_a_sentence(self):
        """LEAK-8 (a17): a --cafile that is a FIFO is refused, exit 2, in a sentence, with no "[Errno" text.
        MUST: LEAK-8"""
        tmp = tempfile.mkdtemp(prefix="n8-l6-")
        self.addCleanup(shutil.rmtree, tmp, True)
        fifo = os.path.join(tmp, "fifo")
        os.mkfifo(fifo)
        code, out, err = run_tool("trigpoint_disc.leakprobe", ["--cafile", fifo, "--user", "nobody"])
        self.assertEqual(code, 2)
        self.assertNotIn(b"[Errno", err)
        self.assertIn(b"is not a regular file", err)


# ---------------------------------------------------------------- reader M1: every change value is held to its rules

def _fails(rep, must, text):
    return [f for f in rep.failures if f.must == must and text in f.msg]


class ReaderM1ReplacedValues(unittest.TestCase):
    """Reader M1: a change row's value is judged as its row records it, whether or not a later change replaces it.
    Each disc here ends with a good value in force, which the manifest holds; only the replaced value is bad."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="n8-rm1-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def disc(self, write):
        pl = os.path.join(self.tmp, "p%d" % len(os.listdir(self.tmp)))
        p = F.build(pl, record_rows=4, cosign=False, growth=False)
        with unguarded():
            write(p)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        return F.run_check(F.resign_place(pl))

    def test_a_replaced_reflection_slot_with_a_bad_gap_fails(self):
        """CHG-1, FIELD-1, REFL-1: a slot whose max_gap_s is below its min_gap_s, then replaced by a good one: fails,
        REFL-1, on its row.
        MUST: CHG-1, FIELD-1, REFL-1"""
        rep = self.disc(lambda p: (p.change_reflection(dict(F.REFLECTION, max_gap_s=60), F.OWNER),
                                   p.change_reflection(dict(F.REFLECTION, min_gap_s=7200), F.OWNER)))
        self.assertEqual(rep.result, "fails")
        self.assertTrue(_fails(rep, "REFL-1", "'s value: the reflection slot's max_gap_s (60 s) is less than its "
                                              "min_gap_s"), rep.failures)

    def test_a_replaced_reflection_slot_in_the_old_cron_form(self):
        """REFL-1 (rc3): a replaced value in the earlier cron form passes, its schedule unread, so a disc made before
        rc3 moves to the new form when the owner approves a new slot; one that mixes `schedule` with the new fields
        is not the earlier form, and fails, REFL-1, on its row, once, saying what replaced `schedule`.
        MUST: CHG-1, FIELD-1, REFL-1"""
        old = {"schedule": "61 * * * * (not read)", "budget": {"proposals": 1}, "lands_in": "growth"}
        rep = self.disc(lambda p: (p.change_reflection(old, F.OWNER),
                                   p.change_reflection(dict(F.REFLECTION, min_gap_s=7200), F.OWNER)))
        self.assertEqual(rep.result, "unanchored", rep.failures)
        rep = self.disc(lambda p: (p.change_reflection(dict(F.REFLECTION, schedule="0 4 * * 1"), F.OWNER),
                                   p.change_reflection(dict(F.REFLECTION, min_gap_s=7200), F.OWNER)))
        self.assertEqual(rep.result, "fails")
        said = [f.msg for f in rep.failures if f.must == "REFL-1" and "holds `schedule`" in f.msg]
        self.assertEqual(len(said), 1, rep.failures)
        self.assertIn("a trigger on new data", said[0])
        self.assertFalse([f for f in rep.failures if "'schedule'" in f.msg], rep.failures)

    def test_a_replaced_reflection_slot_with_an_unknown_field_fails(self):
        """FIELD-1's refusal of a field the table does not list, under REFL-1, for a replaced value.
        MUST: CHG-1, FIELD-1, REFL-1"""
        rep = self.disc(lambda p: (p.change_reflection(dict(F.REFLECTION, extra=1), F.OWNER),
                                   p.change_reflection(dict(F.REFLECTION, min_gap_s=7200), F.OWNER)))
        self.assertEqual(rep.result, "fails")
        self.assertTrue(_fails(rep, "REFL-1", "holds a field the format does not define: 'extra'"), rep.failures)

    def test_a_replaced_oversize_witness_list_fails_unread(self):
        """PWIT-2's bound for a replaced value: 257 entries, replaced by one: fails, and its keys are not read.
        MUST: CHG-1, PWIT-2"""
        w = F.witness_vkey()

        def write(p):
            with mock.patch.object(fmt, "MAX_WITNESSES", 1000):
                p.change_witnesses([w] * 257, F.OWNER)
            p.change_witnesses([w], F.OWNER)
        rep = self.disc(write)
        self.assertEqual(rep.result, "fails")
        self.assertTrue(_fails(rep, "PWIT-2", "names 257 keys, more than the 256 the format allows; none of them is "
                                              "read"), rep.failures)

    def test_a_replaced_sealed_run_block_with_an_unknown_field_fails(self):
        """SRUN-1 for a replaced block: one with an unknown field, replaced by the example's own: fails, SRUN-1, on
        its row, in envelopes (C1).
        MUST: CHG-1, FIELD-1, SRUN-1"""
        m, mem = B.unpack(B.example())
        B.pack(m, mem, mutate=lambda m: m["sealed_run"].update(extra=1))       # the owner approves the bad block
        rep = B.run(B.pack(m, mem))                                              # and then the example's again
        self.assertEqual(rep.result, "fails")
        self.assertTrue(_fails(rep, "SRUN-1", "'s value: the sealed_run block holds a field the format does not "
                                              "define: 'extra'"), rep.failures)
        self.assertEqual(rep.sealed_run["first_failing"], "C1")

    def test_good_replaced_values_pass_and_each_fault_is_reported_once(self):
        """CHG-1: good values replaced by good values pass; a bad value in force is reported once (by the
        manifest's checks), not again on its row. This records what both trees do: the old tree never judged a row's
        value at all.
        MUST: CHG-1"""
        rep = self.disc(lambda p: p.change_reflection(dict(F.REFLECTION, min_gap_s=7200), F.OWNER))
        self.assertEqual(rep.result, "unanchored", rep.failures)
        rep = self.disc(lambda p: p.change_reflection(dict(F.REFLECTION, max_gap_s=60), F.OWNER))
        self.assertEqual(len([f for f in rep.failures if f.must == "REFL-1"]), 1, rep.failures)

    def test_the_writer_refuses_a_bad_value(self):
        """CHG-1: the writer runs the same check, and refuses before it writes (a sealed run's block too).
        MUST: CHG-1"""
        pl = os.path.join(self.tmp, "w")
        p = F.build(pl, record_rows=4, cosign=False, growth=False)
        before = F._rb(os.path.join(pl, "logs", "lock.jsonl"))
        for target, value in (("reflection", dict(F.REFLECTION, extra=1)), ("witnesses", [F.witness_vkey()] * 257),
                              ("sealed-run", {"id": "r", "operator": "op", "signers": {}})):
            self.assertTrue(place.value_refusal(target, value), target)
        with self.assertRaises(place.DiscError):
            with mock.patch.object(place, "reflection_refusal", lambda *a: None):
                p.change_reflection(dict(F.REFLECTION, extra=1), F.OWNER)
        self.assertEqual(F._rb(os.path.join(pl, "logs", "lock.jsonl")), before)

    def test_field_1_and_chg_1_say_it_in_one_wording(self):
        """FIELD-1 and CHG-1 hold the same sentence; FIELD-1 no longer leaves a value out."""
        s = ("Every `value` of a `change` row is held, as its row records it and whether or not a later change "
             "replaces it, to the rules of the manifest field it sets that read the value alone")
        has(self, requirement("FIELD-1"), s)
        has(self, requirement("CHG-1"), s)
        hasnt(self, _text(SPEC), "which is judged as the manifest field it sets (LOCK-3)")


# ---------------------------------------------------------------- reader M2 and L4: the sealed-run sheet and names

class ReaderM2DecisionFieldByField(unittest.TestCase):
    def sheet(self, change):
        m, mem = B.unpack(B.example())
        sheet = B.doc(mem, "sealed-run/result-sheet.json")
        change(sheet["decision"])
        B.new_sheet(mem, sheet)
        return B.run(B.pack(m, mem))

    def test_a_third_member_of_decision_is_kept_unread(self):
        """SRUN-10, section 18.2.1: decision with a third member passes (it was refused as a whole object).
        MUST: SRUN-10"""
        rep = self.sheet(lambda d: d.update(note="the operator's own words"))
        self.assertEqual(rep.failures, [])
        self.assertIsNone(rep.sealed_run["first_failing"])

    def test_type_and_winner_are_still_compared(self):
        """SRUN-10: a wrong type, a wrong winner, a missing winner and a winner of another JSON type each fail C7
        (what both trees do: field by field keeps every comparison the whole object made).
        MUST: SRUN-10"""
        for change in (lambda d: d.update(type="tie"), lambda d: d.update(winner="setup-a"),
                       lambda d: d.pop("winner"), lambda d: d.update(winner=["setup-b"])):
            rep = self.sheet(change)
            self.assertEqual(rep.sealed_run["first_failing"], "C7", rep.failures)

    def test_spec_says_field_by_field(self):
        has(self, requirement("SRUN-10"), "The `decision` is compared field by field")
        has(self, requirement("SRUN-10"), "Any other member of `decision` is a field no check reads")


class ReaderL4StatementNames(unittest.TestCase):
    def test_a_gap_in_the_names_fails(self):
        """SRUN-9: statements 0.json, 1.json and 3.json (n 0, 1 and 2) fail C6: the names have a gap.
        MUST: SRUN-9"""
        m, mem = B.unpack(B.example())
        mem["sealed-run/checkpoints/3.json"] = mem.pop("sealed-run/checkpoints/2.json")
        rep = B.run(B.pack(m, mem))
        self.assertEqual(rep.sealed_run["first_failing"], "C6", rep.failures)
        self.assertTrue(_fails(rep, "SRUN-9", "with no gap"), rep.failures)

    def test_spec_says_no_gap(self):
        has(self, requirement("SRUN-9"), "With k statements, their names MUST be `0.json` to `<k - 1>.json`, each "
                                         "once, with no gap")


# ---------------------------------------------------------------- reader lows

class ReaderLows(unittest.TestCase):
    def test_l1_leak_1_comes_before_leak_4(self):
        """L1: an unknown outcome word stops the run before LEAK-4's order.
        MUST: LEAK-1, LEAK-4"""
        has(self, requirement("LEAK-1"), "This check of the report comes before any judging: a report that fails it "
                                         "gives no verdict even when another of its routes got through")
        has(self, requirement("LEAK-4"), "an unknown word stops the run before this order, LEAK-1")

    def test_l1_the_probe_refuses_an_unknown_word_before_judging(self):
        """L1: a child report with one route through and one with an unknown outcome word is no verdict
        (CannotRun), whatever got through: the check is made before judge() (what both trees do).
        MUST: LEAK-1"""
        from trigpoint_disc import leakprobe
        routes = [{"id": "name a.example:443/tls", "kind": "name", "host": "a.example", "addr": "", "port": 443,
                   "proto": "tls", "group": "model"},
                  {"id": "name b.example:443/tls", "kind": "name", "host": "b.example", "addr": "", "port": 443,
                   "proto": "tls", "group": "model"}]
        uid = os.geteuid()
        report = {"uid": uid, "euid": uid, "results": [dict(routes[0], outcome="tls"),
                                                       dict(routes[1], outcome="maybe")]}
        done = subprocess.CompletedProcess([], 0, stdout=json.dumps(report), stderr="")
        with mock.patch.object(leakprobe, "switch_command", lambda *a: ("test", ["true"])), \
                mock.patch.object(leakprobe.subprocess, "run", lambda *a, **k: done):
            with self.assertRaises(leakprobe.CannotRun) as cm:
                leakprobe.run_as("agent", uid, routes, 1, None, 4)
        self.assertIn("'maybe'", str(cm.exception))

    def test_l3_ver_6_names_the_two_ways(self):
        """L3: VER-6 says which of VER-3's cases a record's checkpoint is judged by."""
        has(self, requirement("VER-6"), "VER-3's other cases for a `--known`, such as extension lines, do not apply")

    def test_l5_section_16_says_seals_are_ordered_by_times(self):
        """L5: SEAL-2's pointer to section 16 lands on a sentence about seals."""
        has(self, _text(SPEC), "so seals and changes are ordered by the writer's times only")

    def test_l6_prohibitions_in_capitals(self):
        """L6: ROLE-3, GROW-2, SRUN-8 (and REFL-1's old cron form, since rc3) state their prohibitions with MUST
        NOT."""
        has(self, requirement("ROLE-3"), "a later one MUST NOT hold it")
        has(self, requirement("GROW-2"), "an id MUST NOT be decided more than once")
        has(self, requirement("SRUN-8"), "A row of `record` MUST NOT be of type `seal`")
        has(self, requirement("REFL-1"), "The slot MUST NOT hold `schedule`")
        for old in ("no later one may hold it", "each id is decided at most once", "No row of `record` may be"):
            hasnt(self, _text(SPEC), old)

    def test_l7_imp_3_names_the_error_and_a_killed_import(self):
        """L7: IMP-3 binds an error the importer sees, and says what a killed import can leave."""
        has(self, requirement("IMP-3"), "an import that stops part way on an error the importer sees")
        has(self, requirement("IMP-3"), "it can leave that new folder beside the place (a name that begins "
                                        "`.import-`)")

    def test_l8_apr_5_hedged(self):
        has(self, requirement("APR-5"), "assertions in this repository's vectors that their sources say real devices "
                                        "or a published suite made")
        hasnt(self, _text(SPEC), "19 real-device and suite assertions")

    def test_l9_garbled_sentences(self):
        hasnt(self, _text(SPEC), "recording an approval after its expiry among it")
        hasnt(self, _text(SPEC), "whose disc id D is not E")
        has(self, requirement("ROLE-5"), "`after_row` as APR-12 gives and `growth_row` as ROLE-8 gives")

    def test_l10_readme_place_points_to_what_step_3_shows(self):
        hasnt(self, _text(README), "(exit 1, as `export` shows in step 3)")
        has(self, _text(README), "a row that reads but breaks a rule is a check the disc fails instead: *fails*, "
                                 "and `export` refuses, exit 1 (step 3 shows both, with their exit statuses)")

    def test_l11_intro_terms_glossed_where_used(self):
        intro = _text(README).split("## Install")[0]
        for piece in ("(the row that names the disc's keys and what each may do", "around its gate (the one program it "
                      "is meant to reach models through, step 5)", "(the leak probe's words, defined in step 5)",
                      "their checkpoints (a log's size and Merkle root, signed)"):
            has(self, intro, piece)

    def test_l12_one_exit_table_names_every_command(self):
        """L12: README holds one table of every command's exit statuses, each command of the four tools named."""
        readme = _text(README)
        table = readme.split("## Exit statuses, every command")[1].split("\n## ")[0]
        from trigpoint_disc import cli
        subs = [a for a in cli.build_parser()._actions if a.__class__.__name__ == "_SubParsersAction"][0].choices
        for name in subs:
            self.assertTrue(re.search(r"`(trigpoint-disc )?%s`" % name, table), name)
        wsubs = [a for a in witness.build_parser()._actions if a.__class__.__name__ == "_SubParsersAction"][0].choices
        for name in wsubs:
            self.assertTrue(re.search(r"`trigpoint-witness [^`]*\b%s\b" % name, table) or "`%s`" % name in table,
                            name)
        for tool in ("`trigpoint-verify`", "`trigpoint-leakprobe`"):
            self.assertIn(tool, table)


class StrangerLows(unittest.TestCase):
    def test_1_an_entry_for_a_key_that_exists(self):
        """Stranger 1: keygen --entry-for writes the entry of an existing Ed25519 key with its custody, makes no
        key, and roles --add-approver / init --approver read it; README gives the by-hand form for Ed25519 too.
        MUST: KEY-2, ROLE-2"""
        tmp = tempfile.mkdtemp(prefix="n8-s1-")
        self.addCleanup(shutil.rmtree, tmp, True)
        bin_ = os.path.join(ROOT, "bin", "trigpoint-disc")
        run = lambda *a: subprocess.run([sys.executable, bin_] + list(a), capture_output=True, cwd=tmp)
        self.assertEqual(run("keygen", "--disc", "d", "--out", "laptop", "--role", "approver").returncode, 0)
        before = sorted(os.listdir(tmp))
        r = run("keygen", "--entry-for", "laptop.vkey", "--custody", "hsm", "--out", "laptop")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(os.listdir(tmp)), sorted(before + ["laptop.entry.json"]))
        from trigpoint_disc import roles as R
        with open(os.path.join(tmp, "laptop.entry.json")) as f:
            key = R.key_from_spec(f.read())
        self.assertEqual((key.kind, key.custody), ("ed25519", "hsm"))
        with open(os.path.join(tmp, "laptop.vkey")) as f:
            self.assertEqual(key.public, R.key_from_spec(f.read()).public)
        for bad in (["--disc", "d"], ["--kind", "es256"]):
            self.assertEqual(run("keygen", "--entry-for", "laptop.vkey", "--custody", "hsm", "--out", "x",
                                 *bad).returncode, 2)
        self.assertEqual(run("keygen", "--entry-for", "laptop.vkey", "--out", "y").returncode, 2)
        has(self, _text(README), '`{"kind":"ed25519","public":"<base64 of the 32-byte key>","fingerprint":'
                                 '"sha256:<hex>","custody":"self_held"}`')

    def test_2_to_7(self):
        readme = _text(README)
        has(self, readme, "with at least one cap: `{}` is refused (SPEC.md LOCK-1)")                     # 2
        has(self, readme, "--custody owner=self_held --custody log=platform_held")                      # 3
        has(self, readme, "trigpoint-disc append second --log errands --type errand")                   # 3
        has(self, readme, "--paper stands-for.md=stands-for.md --paper boundaries.md=boundaries.md")     # 3
        has(self, readme, "(later in this step it does so for `tablet`)")                               # 4
        hasnt(self, readme, "(step 4 does so for `tablet`)")
        has(self, readme, "To run something first, go to \"A walk-through\" after Install")             # 5
        intro = readme.split("## Install")[0]
        self.assertTrue(all(len(ln) <= 120 for ln in intro.split("\n")), "an unwrapped line in the intro")  # 6
        has(self, readme, "leave it out when the sentence is enough")                                   # 7
