# SPDX-License-Identifier: Apache-2.0
"""The RFC 9162 section 2.1 tree: published CT vectors, every proof for sizes 1-8 from an independent
implementation (github.com/transparency-dev/merkle), and proofs that must fail."""
import json
import os
import random
import unittest

from trigpoint_disc import merkle

V = os.path.join(os.path.dirname(__file__), "vectors")


def _load(name):
    with open(os.path.join(V, name)) as f:
        return json.load(f)


H = bytes.fromhex


def _tree(leaves):
    t = merkle.Tree()
    for x in leaves:
        t.append(x)
    return t


class PublishedVectors(unittest.TestCase):
    def setUp(self):
        self.pub = _load("merkle-ct-published.json")
        self.ref = _load("merkle-ct-sizes-1-8.json")
        self.leaves = [H(x) for x in self.ref["leaves"]]
        self.t = _tree(self.leaves)

    def test_empty_tree(self):
        """MUST: TREE-1"""
        self.assertEqual(merkle.EMPTY_ROOT.hex(), self.pub["empty_root"])
        self.assertEqual(merkle.Tree().root(), merkle.EMPTY_ROOT)
        self.assertEqual(merkle.mth([]), merkle.EMPTY_ROOT)

    def test_one_leaf_and_roots_1_to_8(self):
        """MUST: TREE-1, TREE-2"""
        for n in range(1, 9):
            self.assertEqual(self.t.root(n).hex(), self.pub["roots_sizes_1_to_8"][n - 1], n)
            self.assertEqual(merkle.mth(self.leaves[:n]).hex(), self.pub["roots_sizes_1_to_8"][n - 1], n)
            self.assertEqual(_tree(self.leaves[:n]).root().hex(), self.ref["roots"][n])

    def test_published_inclusion_proofs(self):
        """MUST: TREE-3"""
        for v in self.pub["inclusion"]:
            i, n = v["index"], v["size"]
            proof = [H(x) for x in v["proof"]]
            self.assertEqual(self.t.inclusion_proof(i, n), proof)
            self.assertTrue(merkle.verify_inclusion(i, n, self.t.leaf(i), proof, self.t.root(n)))

    def test_published_consistency_proofs(self):
        """MUST: TREE-4"""
        for v in self.pub["consistency"]:
            m, n = v["size1"], v["size2"]
            proof = [H(x) for x in v["proof"]]
            self.assertEqual(self.t.consistency_proof(m, n), proof)
            self.assertTrue(merkle.verify_consistency(m, n, self.t.root(m), self.t.root(n), proof))

    def test_every_proof_sizes_1_to_8_matches_reference(self):
        """MUST: TREE-3, TREE-4"""
        self.assertEqual(len(self.ref["inclusion"]), 36)
        self.assertEqual(len(self.ref["consistency"]), 36)
        for v in self.ref["inclusion"]:
            i, n = v["index"], v["size"]
            proof = [H(x) for x in v["proof"]]
            self.assertEqual(self.t.inclusion_proof(i, n), proof, (i, n))
            self.assertTrue(merkle.verify_inclusion(i, n, self.t.leaf(i), proof, self.t.root(n)))
        for v in self.ref["consistency"]:
            m, n = v["size1"], v["size2"]
            proof = [H(x) for x in v["proof"]]
            self.assertEqual(self.t.consistency_proof(m, n), proof, (m, n))
            self.assertTrue(merkle.verify_consistency(m, n, self.t.root(m), self.t.root(n), proof))


class BadProofs(unittest.TestCase):
    """The corruptions of github.com/transparency-dev/merkle proof/verify_test.go, applied to every proof of the
    eight-leaf CT tree. Each must fail."""

    def setUp(self):
        ref = _load("merkle-ct-sizes-1-8.json")
        self.t = _tree([H(x) for x in ref["leaves"]])
        self.some = H("abacaba000000000000000000000000000000000000000000060061e00123456")

    @staticmethod
    def _flip(proof, j):
        p2 = list(proof)
        p2[j] = bytes([p2[j][0] ^ 8]) + p2[j][1:]
        return p2

    def test_inclusion_corruptions_fail(self):
        """MUST: TREE-3"""
        t, n_checked = self.t, 0
        for n in range(1, 9):
            root = t.root(n)
            for i in range(n):
                proof, leaf = t.inclusion_proof(i, n), t.leaf(i)
                self.assertTrue(merkle.verify_inclusion(i, n, leaf, proof, root))
                probes = [(i - 1, n, leaf, proof, root), (i + 1, n, leaf, proof, root), (i ^ 2, n, leaf, proof, root),
                          (i, n * 2, leaf, proof, root), (i, n // 2, leaf, proof, root),
                          (i, n, merkle.leaf_hash(b"WrongLeaf"), proof, root), (i, n, leaf, proof, merkle.EMPTY_ROOT),
                          (i, n, leaf, proof, self.some), (i, n, leaf, proof + [b""], root),
                          (i, n, leaf, proof + [root], root), (i, n, leaf, [b""] + proof, root),
                          (i, n, leaf, [root] + proof, root)]
                probes += [(i, n, leaf, self._flip(proof, j), root) for j in range(len(proof))]
                if proof:
                    probes.append((i, n, leaf, proof[:-1], root))
                if len(proof) > 1:
                    probes.append((i, n, leaf, [proof[0], self.some] + proof[1:], root))
                for a in probes:
                    if a[0] < 0 or (a[0], a[1]) == (i, n) and a[2:] == (leaf, proof, root):
                        continue
                    self.assertFalse(merkle.verify_inclusion(*a), (i, n, a[:2]))
                    n_checked += 1
        self.assertGreater(n_checked, 400)

    def test_consistency_corruptions_fail(self):
        """MUST: TREE-4"""
        t, n_checked = self.t, 0
        for n in range(1, 9):
            for m in range(1, n):
                proof, r1, r2 = t.consistency_proof(m, n), t.root(m), t.root(n)
                self.assertTrue(merkle.verify_consistency(m, n, r1, r2, proof))
                probes = [(m - 1, n, r1, r2, proof), (m + 1, n, r1, r2, proof), (m ^ 2, n, r1, r2, proof),
                          (m, n * 2, r1, r2, proof), (m, n // 2, r1, r2, proof),
                          (m, n, b"WrongRoot", r2, proof), (m, n, r1, b"WrongRoot", proof), (m, n, r2, r1, proof),
                          (m, n, r1, r2, []), (m, n, r1, r2, proof + [b""]), (m, n, r1, r2, proof + [r1]),
                          (m, n, r1, r2, proof + [r2]), (m, n, r1, r2, [b""] + proof), (m, n, r1, r2, [r1] + proof),
                          (m, n, r1, r2, [r2] + proof), (m, n, r1, r2, [proof[0]] + proof), (m, n, r1, r2, proof[:-1])]
                probes += [(m, n, r1, r2, self._flip(proof, j)) for j in range(len(proof))]
                for a in probes:
                    if a[0] == m and a[1] == n and a[2:] == (r1, r2, proof):
                        continue
                    self.assertFalse(merkle.verify_consistency(*a), (m, n, a[:2]))
                    n_checked += 1
        self.assertGreater(n_checked, 400)

    def test_sizes_out_of_range(self):
        with self.assertRaises(merkle.ProofError):
            self.t.inclusion_proof(5, 5)
        with self.assertRaises(merkle.ProofError):
            self.t.consistency_proof(6, 5)
        with self.assertRaises(merkle.ProofError):
            self.t.root(len(self.t) + 1)


class AgainstTheDefinition(unittest.TestCase):
    def test_random_trees_match_mth(self):
        """MUST: TREE-2"""
        rng = random.Random(9162)
        for _ in range(200):
            n = rng.randrange(1, 130)
            leaves = [rng.randbytes(rng.randrange(20)) for _ in range(n)]
            t = _tree(leaves)
            for size in {n, rng.randrange(1, n + 1), 1}:
                self.assertEqual(t.root(size), merkle.mth(leaves[:size]))
            i = rng.randrange(n)
            self.assertTrue(merkle.verify_inclusion(i, n, merkle.leaf_hash(leaves[i]), t.inclusion_proof(i), t.root()))
            m = rng.randrange(0, n + 1)
            self.assertTrue(merkle.verify_consistency(m, n, t.root(m), t.root(), t.consistency_proof(m)))


if __name__ == "__main__":
    unittest.main()
