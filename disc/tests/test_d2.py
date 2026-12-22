# SPDX-License-Identifier: Apache-2.0
"""PREREG D2 on a log of 100,000 rows: growth is provable, and cutting is caught.

Set TRIGPOINT_D2_ROWS to use another size (the line asks for at least 100,000)."""
import os
import random
import shutil
import tempfile
import time
import unittest

from trigpoint_disc import ed25519, fmt, merkle, note, place, witness

from . import fixture as F

ROWS = int(os.environ.get("TRIGPOINT_D2_ROWS", "100000"))
EVERY = 1000


class D2(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-d2-")
        cls.base = os.path.join(cls.tmp, "base")
        t0 = time.time()
        F.build(cls.base, disc="fixture-100k", record_rows=ROWS, every=EVERY)
        cls.build_s = time.time() - t0
        cls.export = place.export_bytes(cls.base)
        with open(os.path.join(cls.base, "logs", "record.jsonl"), "rb") as f:
            cls.data = f.read()
        cls.lines = cls.data.split(b"\n")[:-1]
        cls.tree = merkle.Tree()
        for ln in cls.lines:
            cls.tree.append(ln)
        cls.m = (ROWS // 2 // EVERY) * EVERY            # the checkpoint a witness holds: 50,000

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_fixture_size_and_rows_format(self):
        """MUST: ROW-1, ROW-2, ROW-3, ROW-4, LOG-1"""
        self.assertGreaterEqual(len(self.lines), 100000 if ROWS >= 100000 else ROWS)
        rep = F.run_check(self.export)
        self.assertEqual(rep.failures, [])

    def test_successive_checkpoints_consistent(self):
        """MUST: TREE-4, WIT-4"""
        t0 = time.time()
        rep = F.run_check(self.export, witnesses=[F.witness_vkey()])
        elapsed = time.time() - t0
        info = rep.logs["record"]
        sizes = sorted(info.checkpoints)
        self.assertEqual(len(sizes), ROWS // EVERY + 1)
        self.assertEqual(info.proofs, len(sizes) - 1)          # every pair of successive checkpoints
        self.assertEqual(rep.result, "witnessed")
        self.assertLess(elapsed, 60)
        # and again with only the checkpoints and proofs, as a witness holding no rows would
        for a, b in zip(sizes, sizes[1:]):
            self.assertTrue(merkle.verify_consistency(a, b, info.checkpoints[a][0].root, info.checkpoints[b][0].root,
                                                      self.tree.consistency_proof(a, b)))

    def test_inclusion_for_1000_random_rows(self):
        """MUST: TREE-3, WIT-1"""
        rng = random.Random(2)
        n = len(self.lines)
        root = self.tree.root()
        for i in rng.sample(range(n), 1000):
            proof = self.tree.inclusion_proof(i, n)
            self.assertTrue(merkle.verify_inclusion(i, n, merkle.leaf_hash(self.lines[i]), proof, root))

    def test_each_edit_breaks_the_proof(self):
        """MUST: TREE-4"""
        m = self.m
        root_m = self.tree.root(m)                       # what the witness holds: 32 bytes and a size
        n = len(self.lines)
        self.assertTrue(merkle.verify_consistency(m, n, root_m, self.tree.root(), self.tree.consistency_proof(m, n)))
        edits = F.d2_edits(self.lines, m)
        self.assertEqual(len(edits), 5)
        for name, edited in edits.items():
            with self.subTest(edit=name):
                t = merkle.Tree()
                for ln in edited:
                    t.append(ln)
                n2 = len(t)
                # the editor holds the log key, signs the edited tree, and offers the best proof it can make
                if n2 < m:
                    self.assertFalse(merkle.verify_consistency(m, n2, root_m, t.root(), []))
                    continue
                proof = t.consistency_proof(m, n2)
                self.assertFalse(merkle.verify_consistency(m, n2, root_m, t.root(), proof))

    def test_control_flat_head_needs_the_whole_file(self):
        """The control: the old flat head catches these edits only with the whole file in hand."""
        m = self.m
        old = F.legacy_head(b"".join(x + b"\n" for x in self.lines[:m]))
        proof_bytes = 32 * len(self.tree.consistency_proof(m, len(self.lines)))
        for name, edited in F.d2_edits(self.lines, m).items():
            with self.subTest(edit=name):
                new_file = b"".join(x + b"\n" for x in edited)
                new = F.legacy_head(new_file)
                # heads alone: only the counts can be compared
                heads_only_catches = new["rows"] < old["rows"] or new["bytes"] < old["bytes"]
                # the whole file: its first old["bytes"] bytes must hash to the old head
                import hashlib
                whole_file_catches = hashlib.sha256(new_file[:old["bytes"]]).hexdigest() != old["sha256"]
                self.assertTrue(whole_file_catches)
                if "cut back" not in name:
                    self.assertFalse(heads_only_catches, "the heads alone cannot tell this edit from growth")
                self.assertGreater(len(new_file), 1000 * proof_bytes)

    def test_witness_cosigns_and_refuses_each_edit(self):
        """D3 and D9 on the 100,000-row log: a witness that holds only checkpoints cosigns every checkpoint of the
        record log in turn. Holding the one at m, it refuses each of the five edits, signed by the log key and sent
        with the best proof the editor can make, keeps one `inconsistent` refusal record for each edited checkpoint
        above the size it holds (one per size held, size refused and root refused, so no refusal spends the record
        another root needs), and still follows the honest log afterwards, keeping those records.
        MUST: WTN-4, WTN-7"""
        state = os.path.join(self.tmp, "witness-state")
        ticks = iter(range(1800000000, 1900000000))
        w = witness.Witness(state, note.Signer("witness-d2.example.invalid", F.test_seed("witness d2")),
                            lambda: next(ticks))
        origin = fmt.origin("fixture-100k", "record")
        w.trust(origin, fmt.log_verifier("fixture-100k", "record", ed25519.public_key(F.LOG)).vkey())
        sizes = place.Place(self.base).checkpoint_sizes("record")
        held, m = None, self.m

        def offer(s):
            nonlocal held
            b = F._rb(os.path.join(self.base, "witness", "record", "%d.note" % s))
            old = held or 0
            proof = self.tree.consistency_proof(old, s) if 0 < old < s else []
            w.add_checkpoint(witness.make_request(old, proof, b))
            held = s

        for s in sizes:
            if s <= m:
                offer(s)
        st = w.load(origin)
        self.assertEqual(st["size"], m)
        self.assertLess(os.path.getsize(w._path(origin)), 1024)
        recorded = 0
        for name, edited in F.d2_edits(self.lines, m).items():
            with self.subTest(edit=name):
                t = merkle.Tree()
                for ln in edited:
                    t.append(ln)
                n2 = len(t)
                cp = note.sign_note(note.format_checkpoint(origin, n2, t.root()), [note.Signer(origin, F.LOG)])
                proof = t.consistency_proof(m, n2) if n2 > m else []
                with self.assertRaises(witness.Refused) as cm:
                    w.add_checkpoint(witness.make_request(m, proof, cp))
                e = cm.exception
                # a smaller checkpoint may lie on the history held: refused with no record (WTN-7)
                self.assertEqual((e.status, e.reason), (400, None) if n2 < m else (422, "inconsistent"))
                self.assertEqual(e.record is None, n2 < m)
                if n2 >= m:
                    recorded += 1
                self.assertEqual(w.load(origin)["checkpoint"], st["checkpoint"])
        self.assertEqual(len(w.refusals(origin)), recorded)
        self.assertGreaterEqual(recorded, 3)
        for s in sizes:
            if s > m:
                offer(s)
        self.assertEqual(w.load(origin)["size"], len(self.lines))
        self.assertEqual(len(w.refusals(origin)), recorded)        # none of them was on the honest history

    def test_checker_catches_each_edit(self):
        """MUST: WIT-3, WIT-4, VER-3"""
        m = self.m
        known = F._rb(os.path.join(self.base, "witness", "record", "%d.note" % m))
        for name, edited in F.d2_edits(self.lines, m).items():
            with self.subTest(edit=name):
                # a holder of both keys: edit, sign a new checkpoint, re-sign the manifest; the older signed
                # checkpoints are still in the disc
                d = os.path.join(self.tmp, "edit")
                shutil.rmtree(d, ignore_errors=True)
                shutil.copytree(self.base, d)
                F.write_log_lines(d, "record", edited)
                F.holder(d).checkpoint(F.LOG, logs=["record"])
                rep = F.run_check(F.resign_place(d))
                self.assertEqual(rep.result, "fails")
                self.assertTrue({f.cls for f in rep.failures} & {"row-changed", "log-cut"})
                # the same holder also repairs the chain and drops every older checkpoint: the disc holds together, and only a
                # checkpoint held outside it (here the witness's copy at m) catches the edit
                F.write_log_lines(d, "record", F.rechain(edited))
                shutil.rmtree(os.path.join(d, "witness", "record"))
                F.holder(d).checkpoint(F.LOG, logs=["record"])
                data = F.resign_place(d)
                rep = F.run_check(data)
                self.assertEqual(rep.failures, [], "\n".join(map(str, rep.failures)))
                self.assertEqual(rep.result, "unanchored")
                rep = F.run_check(data, known=[known])
                self.assertEqual(rep.result, "diverged")


if __name__ == "__main__":
    unittest.main()
