# SPDX-License-Identifier: Apache-2.0
"""A test-only HSS signer (RFC 8554), for the tests of trigpoint_disc/hss.py and of approval_pq. Not shipped as a
tool, and never used by trigpoint_disc: the format records an approval_pq exactly as given and never makes one.

    k = TestHSS(label, levels=((6, 3), (6, 3)))    # a TEST KEY made from a published string
    k.public()                                     # the HSS public key bytes (L || LMS public key)
    k.sign(message, index)                         # the HSS signature at that joined index (stateless: a test picks it)

Each level's I and SEED come from SHA-256 of the label (RFC 8554 Appendix A derives each one-time private key from
I, q and SEED); a child tree's I and SEED from its parent's SEED and leaf. Trees are built on first use and kept.
A real signer keeps its index in durable state and never signs twice at one; this one takes the index as given, so
that the tests can make a reused or falling index on purpose. Nothing here is secret.
"""
import hashlib
import struct

from trigpoint_disc import hss

N = 32


def _h(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def _u32(x):
    return struct.pack(">I", x)


class _Tree:
    def __init__(self, lms_type, ots_type, ident, seed, c_variant=b""):
        self.lms_type, self.ots_type, self.ident, self.seed = lms_type, ots_type, ident, seed
        self.c_variant = c_variant
        self.h = hss.LMS[lms_type]
        self.w, self.p, self.ls = hss.LMOTS[ots_type]
        leaves = 1 << self.h
        self.nodes = [b""] * (2 * leaves)
        for q in range(leaves):
            k = self._ots_public(q)
            self.nodes[leaves + q] = _h(ident, _u32(leaves + q), hss.D_LEAF, k)
        for r in range(leaves - 1, 0, -1):
            self.nodes[r] = _h(ident, _u32(r), hss.D_INTR, self.nodes[2 * r], self.nodes[2 * r + 1])

    def _x(self, q, i):
        return _h(self.ident, _u32(q), struct.pack(">H", i), b"\xff", self.seed)     # RFC 8554 Appendix A

    def _chain(self, q, i, tmp, a, b):
        pre = self.ident + _u32(q) + struct.pack(">H", i)
        for j in range(a, b):
            tmp = hashlib.sha256(pre + bytes((j,)) + tmp).digest()
        return tmp

    def _ots_public(self, q):
        end = (1 << self.w) - 1
        return _h(self.ident, _u32(q), hss.D_PBLC, *(self._chain(q, i, self._x(q, i), 0, end)
                                                     for i in range(self.p)))

    def public(self):
        return _u32(self.lms_type) + _u32(self.ots_type) + self.ident + self.nodes[1]

    def sign(self, q, message):
        c = _h(b"test C", self.c_variant, self.seed, _u32(q), message)       # the randomiser: any 32 bytes do
        qh = _h(self.ident, _u32(q), hss.D_MESG, c, message)
        qc = qh + hss._cksm(qh, self.w, self.ls)
        ys = [self._chain(q, i, self._x(q, i), 0, hss._coef(qc, i, self.w)) for i in range(self.p)]
        path, r = [], (1 << self.h) + q
        while r > 1:
            path.append(self.nodes[r ^ 1])
            r //= 2
        return _u32(q) + _u32(self.ots_type) + c + b"".join(ys) + _u32(self.lms_type) + b"".join(path)


class TestHSS:
    __test__ = False                                  # not a test case

    def __init__(self, label, levels=((hss.KIND_LMS, hss.KIND_LMOTS), (hss.KIND_LMS, hss.KIND_LMOTS)), variant=b"",
                 c_variant=b""):
        """variant: changes every child tree (the same top key, other bottom keys under each top leaf); c_variant:
        changes every randomiser C (the same keys, other signatures). Both are for the tests that make a top-level
        one-time key sign twice on purpose (PQ-5)."""
        self.label, self.levels, self.variant, self.c_variant = label, tuple(levels), variant, c_variant
        root = _h(b"trigpoint-disc TEST HSS key, published, not secret: ", label.encode("utf-8"))
        self._top = (root[:16], _h(b"seed", root))
        self._trees = {}

    def _tree(self, path):
        """The tree reached by the leaves in path (a tuple of each level's q above it); () is the top."""
        t = self._trees.get(path)
        if t is None:
            ident, seed = self._top
            for q in path:
                seed, ident = (_h(b"child seed", self.variant, seed, _u32(q)),
                               _h(b"child I", self.variant, seed, _u32(q))[:16])
            lms_type, ots_type = self.levels[len(path)]
            t = self._trees[path] = _Tree(lms_type, ots_type, ident, seed, self.c_variant)
        return t

    def public(self):
        return _u32(len(self.levels)) + self._tree(()).public()

    def split(self, index):
        qs = []
        for lms_type, _ in reversed(self.levels):
            h = hss.LMS[lms_type]
            qs.append(index & ((1 << h) - 1))
            index >>= h
        return tuple(reversed(qs))

    def sign(self, message, index):
        qs = self.split(index)
        out = _u32(len(self.levels) - 1)
        for depth, q in enumerate(qs):
            tree = self._tree(qs[:depth])
            if depth + 1 < len(qs):
                child = self._tree(qs[:depth + 1]).public()
                out += tree.sign(q, child) + child
            else:
                out += tree.sign(q, bytes(message))
        return out

    def fingerprint(self):
        return "sha256:" + hashlib.sha256(self.public()).hexdigest()
