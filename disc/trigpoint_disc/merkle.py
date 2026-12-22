# SPDX-License-Identifier: Apache-2.0
"""The Merkle tree of RFC 9162 section 2.1 (the same tree as RFC 6962), with SHA-256.

    leaf_hash(d)  = SHA-256(0x00 || d)
    node_hash(l, r) = SHA-256(0x01 || l || r)
    MTH({})       = SHA-256("")

Tree keeps every complete subtree hash, so the root at any earlier size, and inclusion and consistency proofs
between any two sizes, cost O(log^2 n) hashes each after the leaves are in.

verify_inclusion and verify_consistency follow the algorithms of RFC 9162 sections 2.1.3.2 and 2.1.4.2 step by step.
They need only the proof, the sizes and the roots: never the leaves.
"""
import hashlib

__all__ = ["EMPTY_ROOT", "leaf_hash", "node_hash", "mth", "Tree", "Stream", "verify_inclusion",
           "verify_consistency", "root_from_inclusion", "ProofError", "frontier_heights", "root_from_frontier"]

EMPTY_ROOT = hashlib.sha256(b"").digest()


class ProofError(ValueError):
    pass


def leaf_hash(data):
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left, right):
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n):
    """The largest power of two smaller than n (n > 1)."""
    return 1 << ((n - 1).bit_length() - 1)


def frontier_heights(k):
    """The heights of the largest aligned complete subtrees that cover leaves [0, k), left to right: one per set bit
    of k, the highest first (SPEC.md OFF-3's frontier)."""
    return [h for h in range(k.bit_length() - 1, -1, -1) if k >> h & 1]


def root_from_frontier(k, hashes):
    """The tree hash of the first k leaves, from the frontier at k (the hashes of frontier_heights(k), in order).
    Raises ProofError if the frontier does not have one hash of 32 bytes per set bit of k."""
    if k < 0 or len(hashes) != bin(k).count("1") or any(len(h) != 32 for h in hashes):
        raise ProofError("a frontier at size %d holds %d hashes of 32 bytes, one per set bit of the size"
                         % (k, bin(k).count("1") if k >= 0 else 0))
    if k == 0:
        return EMPTY_ROOT
    acc = hashes[-1]
    for h in reversed(hashes[:-1]):
        acc = node_hash(h, acc)
    return acc


def mth(leaves):
    """MTH(D[n]) straight from the definition, over leaf data. Slow; for tests and small inputs."""
    n = len(leaves)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaf_hash(leaves[0])
    k = _split(n)
    return node_hash(mth(leaves[:k]), mth(leaves[k:]))


class Tree:
    """An append-only tree. levels[h][i - start(h)] is the hash of the complete subtree over leaves
    [i*2**h, (i+1)*2**h).

    A tree begun from a frontier (Tree.from_frontier: a log whose rows before k were offloaded, SPEC.md OFF-2 and
    OFF-3) holds, below k, only the frontier's nodes: its roots at every size from k on, and the consistency proofs
    between such sizes, are computed as for a whole tree, since every hash they need is a frontier node or lies at or
    after k. A hash below k that is no frontier node raises ProofError."""

    def __init__(self):
        self.levels = [[]]
        self.base = 0

    @classmethod
    def from_frontier(cls, k, hashes):
        """The tree of a log of k leaves whose leaves are gone, from its frontier at k (frontier_heights(k))."""
        root_from_frontier(k, hashes)                     # the frontier's form (ProofError)
        t = cls()
        t.base = k
        t.levels = [[] for _ in range(max(k.bit_length(), 1))]
        for h, x in zip(frontier_heights(k), hashes):
            t.levels[h].append(x)
        return t

    def _start(self, h):
        """The index of the first node held at height h: 0 for a whole tree."""
        if not self.base:
            return 0
        i = self.base >> h
        return i - (i & 1)

    def __len__(self):
        return self._start(0) + len(self.levels[0])

    def append(self, data):
        self.append_hash(leaf_hash(data))

    def append_hash(self, h):
        levels = self.levels
        levels[0].append(h)
        lvl = 0
        while (self._start(lvl) + len(levels[lvl])) % 2 == 0:
            if len(levels) == lvl + 1:
                levels.append([])
            row = levels[lvl]
            levels[lvl + 1].append(node_hash(row[-2], row[-1]))
            lvl += 1

    def leaf(self, i):
        j = i - self._start(0)
        if j < 0:
            raise ProofError("leaf %d is before the tree's base (%d): only its frontier is held" % (i, self.base))
        return self.levels[0][j]

    def _range(self, lo, hi):
        """MTH of leaves [lo, hi). 0 <= lo < hi <= len(self)."""
        n = hi - lo
        if n & (n - 1) == 0 and lo % n == 0:
            h = n.bit_length() - 1
            j = (lo >> h) - self._start(h)
            if j < 0 or h >= len(self.levels) or j >= len(self.levels[h]):
                raise ProofError("the subtree [%d, %d) is before the tree's base (%d) and is no node of its "
                                 "frontier" % (lo, hi, self.base))
            return self.levels[h][j]
        k = _split(n)
        return node_hash(self._range(lo, lo + k), self._range(lo + k, hi))

    def frontier(self, n=None):
        """The frontier at size n (default the whole tree): the hashes of frontier_heights(n), in order."""
        n = len(self) if n is None else n
        if not 0 <= n <= len(self):
            raise ProofError("size %d is beyond the tree (%d leaves)" % (n, len(self)))
        out, lo = [], 0
        for h in frontier_heights(n):
            out.append(self._range(lo, lo + (1 << h)))
            lo += 1 << h
        return out

    def root(self, n=None):
        n = len(self) if n is None else n
        if not 0 <= n <= len(self):
            raise ProofError("size %d is beyond the tree (%d leaves)" % (n, len(self)))
        if n and n < self.base:
            raise ProofError("size %d is before the tree's base (%d)" % (n, self.base))
        return EMPTY_ROOT if n == 0 else self._range(0, n)

    def inclusion_proof(self, m, n=None):
        """PATH(m, D[n]) of RFC 9162 section 2.1.3.1."""
        n = len(self) if n is None else n
        if not 0 <= m < n <= len(self):
            raise ProofError("no inclusion proof for leaf %d in a tree of size %d" % (m, n))
        return self._path(m, 0, n)

    def _path(self, m, lo, hi):
        n = hi - lo
        if n == 1:
            return []
        k = _split(n)
        if m < k:
            return self._path(m, lo, lo + k) + [self._range(lo + k, hi)]
        return self._path(m - k, lo + k, hi) + [self._range(lo, lo + k)]

    def consistency_proof(self, m, n=None):
        """PROOF(m, D[n]) of RFC 9162 section 2.1.4.1. Empty when m == 0 or m == n."""
        n = len(self) if n is None else n
        if not 0 <= m <= n <= len(self):
            raise ProofError("no consistency proof from size %d to size %d" % (m, n))
        if m == 0 or m == n:
            return []
        return self._subproof(m, 0, n, True)

    def _subproof(self, m, lo, hi, b):
        n = hi - lo
        if m == n:
            return [] if b else [self._range(lo, hi)]
        k = _split(n)
        if m <= k:
            return self._subproof(m, lo, lo + k, b) + [self._range(lo + k, hi)]
        return self._subproof(m - k, lo + k, hi, False) + [self._range(lo, lo + k)]


class Stream:
    """The tree of a stream of leaves, in memory that does not grow with the leaves: the roots, and the consistency
    proofs, at sizes named before the leaves are read.

        s = Stream(sizes=[4, 8], pairs=[(4, 8)])
        for d in leaves: s.append(d)       # it stops hashing once it is past every size it was asked about
        s.root(8); s.consistency_proof(4, 8)

    It keeps the frontier (one hash per set bit of the count so far), the right-edge ranges [lo, s) of each size s
    asked about when the count reaches s, and the complete subtrees that the asked-for proofs need. So a log of n
    rows costs O(log n) hashes held, plus O(log n) per size and per proof asked about, whatever n is. The roots and
    proofs are those of Tree (RFC 9162 sections 2.1.1 and 2.1.4.1)."""

    def __init__(self, sizes=(), pairs=(), base=None, frontiers=()):
        """base: (k, frontier hashes) for a log whose rows before k were offloaded (SPEC.md OFF-3): the stream then
        starts at k, and its leaves are rows k on. frontiers: sizes at which to keep the frontier itself
        (frontier_at), as OFF-4 compares an offloaded row's frontier with a log that still holds its rows."""
        self.n = 0
        self.frontier = []                 # [(height, hash)], heights strictly decreasing
        self.at = {s for s in sizes if s > 0} | {b for a, b in pairs if b > 0}
        self.snap = {s for s in frontiers if s > 0}
        self.frontiers = {}                # size -> the frontier at that size, for the sizes in self.snap
        self.at |= self.snap
        self.folds = {}                    # (lo, s) -> MTH of leaves [lo, s), for s in self.at
        self.want = set()                  # (height, index) of complete subtrees a proof needs
        self.nodes = {}
        for a, b in pairs:
            for lo, hi in self._proof_ranges(a, b):
                k = hi - lo
                if k & (k - 1) == 0 and lo % k == 0:
                    self.want.add((k.bit_length() - 1, lo // k))
        self.last = max(self.at) if self.at else 0
        if base is not None:
            k, hashes = base
            root_from_frontier(k, hashes)                 # the frontier's form (ProofError)
            lo = 0
            for h, x in zip(frontier_heights(k), hashes):
                self.frontier.append((h, x))
                if (h, lo >> h) in self.want:
                    self.nodes[(h, lo >> h)] = x
                lo += 1 << h
            self.n = k
            if k:
                self._fold()

    def __len__(self):
        return self.n

    def needs_more(self):
        """Whether a later leaf can still change an answer asked for."""
        return self.n < self.last

    def skip(self, k):
        """k more leaves, past every size asked about: counted, not hashed."""
        if self.n < self.last:
            raise ProofError("a leaf before the last size asked about cannot be skipped")
        self.n += k

    def append(self, data):
        if self.n >= self.last:            # past every size asked about: count only
            self.n += 1
            return
        self.append_hash(leaf_hash(data))

    def append_hash(self, h):
        idx, height, node = self.n, 0, h
        if self.want and (0, idx) in self.want:
            self.nodes[(0, idx)] = h
        while self.frontier and self.frontier[-1][0] == height:
            node = node_hash(self.frontier.pop()[1], node)
            height += 1
            idx >>= 1
            if self.want and (height, idx) in self.want:
                self.nodes[(height, idx)] = node
        self.frontier.append((height, node))
        self.n += 1
        if self.n in self.at:
            self._fold()

    def _fold(self):
        acc, lo = None, self.n
        for hh, nd in reversed(self.frontier):
            lo -= 1 << hh
            acc = nd if acc is None else node_hash(nd, acc)
            self.folds[(lo, self.n)] = acc
        if self.n in self.snap:
            self.frontiers[self.n] = [nd for _, nd in self.frontier]

    def frontier_at(self, size):
        """The frontier at a size named in frontiers (the hashes of frontier_heights(size), in order)."""
        if size == 0:
            return []
        if size not in self.frontiers:
            raise ProofError("the frontier at size %d was not asked for, or the stream is shorter" % size)
        return list(self.frontiers[size])

    def root(self, size):
        if size == 0:
            return EMPTY_ROOT
        if (0, size) not in self.folds:
            raise ProofError("the root at size %d was not asked for, or the stream is shorter" % size)
        return self.folds[(0, size)]

    def _range(self, lo, hi, end):
        k = hi - lo
        if k & (k - 1) == 0 and lo % k == 0 and (k.bit_length() - 1, lo // k) in self.nodes:
            return self.nodes[(k.bit_length() - 1, lo // k)]
        if hi == end and (lo, hi) in self.folds:
            return self.folds[(lo, hi)]
        raise ProofError("the range [%d, %d) was not kept" % (lo, hi))

    @staticmethod
    def _proof_ranges(m, n):
        """The ranges [lo, hi) whose hashes PROOF(m, D[n]) holds, in order."""
        out = []
        if m <= 0 or m >= n:
            return out

        def sub(m, lo, hi, b):
            k = hi - lo
            if m == k:
                if not b:
                    out.append((lo, hi))
                return
            s = _split(k)
            if m <= s:
                sub(m, lo, lo + s, b)
                out.append((lo + s, hi))
            else:
                sub(m - s, lo + s, hi, False)
                out.append((lo, lo + s))

        sub(m, 0, n, True)
        return out

    def consistency_proof(self, m, n):
        """PROOF(m, D[n]) for a pair (m, n) asked for. Empty when m == 0 or m == n."""
        if not 0 <= m <= n <= self.n:
            raise ProofError("no consistency proof from size %d to size %d" % (m, n))
        return [self._range(lo, hi, n) for lo, hi in self._proof_ranges(m, n)]


def root_from_inclusion(index, size, leaf, proof):
    """RFC 9162 section 2.1.3.2, steps 1-4: the root that the proof leads to. Raises ProofError."""
    if index < 0 or size < 0:
        raise ProofError("a leaf index or tree size is negative")
    if index >= size:
        raise ProofError("leaf index is not below the tree size")
    fn, sn = index, size - 1
    r = leaf
    for p in proof:
        if len(p) != 32:
            raise ProofError("a proof hash is not 32 bytes")
        if sn == 0:
            raise ProofError("the proof is too long")
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    if sn != 0:
        raise ProofError("the proof is too short")
    return r


def verify_inclusion(index, size, leaf, proof, root):
    """True if proof shows the leaf hash at index in the tree of this size and root."""
    try:
        return root_from_inclusion(index, size, leaf, proof) == root
    except ProofError:
        return False


def verify_consistency(first, second, first_root, second_root, proof):
    """RFC 9162 section 2.1.4.2. True if the tree of size `second` and root `second_root` is an append-only
    extension of the tree of size `first` and root `first_root`."""
    if first > second or first < 0:
        return False
    if first == 0:                  # every tree extends the empty one; no proof is needed or allowed, and the
        # first root must be the empty tree's (SPEC.md TREE-4), at second 0 too, so (0, 0, X, X, []) holds only for
        # the empty tree's root
        return not proof and first_root == EMPTY_ROOT and (second != 0 or second_root == EMPTY_ROOT)
    if first == second:
        return not proof and first_root == second_root
    if not proof:
        return False
    if any(len(p) != 32 for p in proof):
        return False
    path = list(proof)
    if first & (first - 1) == 0:     # first is an exact power of 2
        path.insert(0, first_root)
    fn, sn = first - 1, second - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == first_root and sr == second_root and sn == 0
