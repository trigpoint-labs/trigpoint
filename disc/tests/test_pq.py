# SPDX-License-Identifier: Apache-2.0
"""The post-quantum approval (SPEC.md section 3.3.1, PQ-1 to PQ-6; PREREG_PQ.md): the HSS verifier against RFC 8554
Appendix F and the test signer's keys; a disc PQ-locked from a roles statement on, every tamper of its HSS
signatures and keys failing with its rule; the index rules; what must carry an approval_pq; the writer recording one
exactly as given and never making one; the report's "PQ-locked since row N"; and the fallback when the verifier is
off."""
import json
import os
import shutil
import tempfile
import unittest
from unittest import mock

from trigpoint_disc import approval as A
from trigpoint_disc import check as checker
from trigpoint_disc import fmt, hss, jcs, note, place
from trigpoint_disc import roles as R

from . import fixture as F
from .helpers import DiscCase
from .hss_signer import TestHSS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VECTORS = os.path.join(ROOT, "tests", "vectors", "rfc8554-appendix-f.json")
KEY_A = TestHSS("pq key A")
KEY_B = TestHSS("pq key B")
MSG = b"\x5a" * 32

# where each field of an hss-sha256-h10x2 signature sits (5,076 bytes)
LMS1 = 4 + 4 + 32 + 67 * 32 + 4 + 320          # 2,508
FIELDS = {"Nspk": 0, "top q": 4, "top LM-OTS type": 8, "top C": 12, "top y[0]": 44, "top y[66]": 44 + 66 * 32,
          "top LMS type": 4 + 4 + 4 + 32 + 67 * 32, "top path": 4 + LMS1 - 320, "top path end": 4 + LMS1 - 1,
          "child LMS type": 4 + LMS1, "child LM-OTS type": 4 + LMS1 + 4, "child I": 4 + LMS1 + 8,
          "child T": 4 + LMS1 + 24, "bottom q": 4 + LMS1 + 56, "bottom LM-OTS type": 4 + LMS1 + 60,
          "bottom C": 4 + LMS1 + 64, "bottom y[33]": 4 + LMS1 + 96 + 33 * 32,
          "bottom LMS type": 4 + LMS1 + 56 + 4 + 4 + 32 + 67 * 32, "bottom path": 5076 - 320, "last byte": 5075}


def cited(rep):
    return {f.must for f in rep.failures}


def flip(b, at, bit=0):
    b = bytearray(b)
    b[at] ^= 1 << bit
    return bytes(b)


class Vectors(unittest.TestCase):
    """V1: RFC 8554 Appendix F through the general verifier; the format's kind refuses both."""

    @classmethod
    def setUpClass(cls):
        with open(VECTORS, "rb") as f:
            cls.cases = json.load(f)["cases"]

    def parts(self, c):
        return tuple(bytes.fromhex(c[k]) for k in ("public_key", "message", "signature"))

    def test_appendix_f_cases_pass_and_fail_when_changed(self):
        """MUST: PQ-2"""
        self.assertEqual([c["case"] for c in self.cases], [1, 2])
        for c, index, (h_top, h_bot), ots in ((self.cases[0], 5 * 32 + 10, (5, 5), (8, 8)),
                                              (self.cases[1], 3 * 32 + 4, (10, 5), (4, 8))):
            pub, msg, sig = self.parts(c)
            with self.subTest(case=c["case"]):
                self.assertEqual(hss.verify(pub, msg, sig), index)
                # one bit in every field: Nspk, each level's q, types, C, a y, path, the child key; key; message
                p_top = {4: 67, 8: 34}[ots[0]]
                top = 4 + 4 + 32 * (p_top + 1) + 4 + 32 * h_top
                at = [0, 4, 8, 12, 44, 4 + 4 + 4 + 32 * (p_top + 1), top + 3, 4 + top, 4 + top + 4, 4 + top + 8,
                      4 + top + 24, 4 + top + 56, 4 + top + 60, 4 + top + 64, 4 + top + 100, len(sig) - 1]
                for a in at:
                    self.assertIsNone(hss.verify(pub, msg, flip(sig, a)), a)
                for a in (3, 7, 11, 12, 27, 28, 59):
                    self.assertIsNone(hss.verify(flip(pub, a), msg, sig), a)
                self.assertIsNone(hss.verify(pub, flip(msg, 0), sig))
                self.assertIsNone(hss.verify(pub, msg, sig + b"\0"))
                self.assertIsNone(hss.verify(pub, msg, sig[:-1]))

    def test_the_kind_refuses_other_parameters(self):
        """MUST: PQ-1, PQ-2"""
        pub, msg, sig = self.parts(self.cases[0])
        self.assertEqual(hss.check_h10x2(pub, msg, sig).code, "key")         # LMS type 5, LM-OTS type 4
        pub, msg, sig = self.parts(self.cases[1])
        self.assertEqual(hss.check_h10x2(pub, msg, sig).code, "length")      # bottom level H5 / W8: 3,860 bytes
        other = TestHSS("one level", levels=((6, 3),))                        # L = 1
        self.assertEqual(hss.key_problem(other.public())[:40], hss.REASONS["key"][:40])


class OwnKeys(unittest.TestCase):
    """V2: the test signer's hss-sha256-h10x2 signatures pass at every index the prereg names."""

    def test_signatures_at_the_named_indices(self):
        """MUST: PQ-2"""
        pub = KEY_A.public()
        self.assertEqual(len(pub), hss.KEY_SIZE)
        self.assertIsNone(hss.key_problem(pub))
        for index in (0, 1, 1023, 1024, 5 * 1024 + 7, 1023 * 1024, 2 ** 20 - 1):
            sig = KEY_A.sign(MSG, index)
            self.assertEqual(len(sig), hss.SIG_SIZE)
            r = hss.check_h10x2(pub, MSG, sig)
            self.assertTrue(r.ok, (index, r))
            self.assertEqual((r.index, hss.index_of(sig), hss.verify(pub, MSG, sig)), (index, index, index))
            self.assertFalse(hss.check_h10x2(KEY_B.public(), MSG, sig))
            self.assertFalse(hss.check_h10x2(pub, flip(MSG, 31), sig))


def pq_value(key, required_for=None):
    v = {"key": R.PQKey(key.public()).entry()}
    if required_for is not None:
        v["required_for"] = list(required_for)
    return v


def apq(key, h, index):
    return {"kind": R.PQ_KIND, "key": key.fingerprint(), "sig": note.b64encode(key.sign(h, index))}


class PQCase(DiscCase):
    """A disc PQ-locked from lock row 7 on: a roles statement sets pq (key A, every item required) with key A's proof
    of possession (approval_pq_new, index 0), then a caps change (index 1), an accept (2), a decline (3), a roles
    statement replacing key A by key B, signed by key A's top last leaf (1023 * 1024) and by key B (approval_pq_new,
    index 0), and a paper change by key B (index 1)."""
    record_rows = 6
    every = 3
    T = F.t(10 ** 9)

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.pqd = os.path.join(cls.tmp, "pq")
        shutil.copytree(cls.base, cls.pqd)
        p = place.Place(cls.pqd)
        cls.lock0 = len(p.rows("lock"))
        cur = p.roles_in_force()
        keys = (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()))
        cls.given(p, "change_roles", keys, None, None, 0, pq=R.parse_pq(pq_value(KEY_A, R.PQ_ITEMS)),
                  new=(KEY_A, 0))
        cls.since = len(p.rows("lock")) - 1
        cls.given(p, "change_caps", ({"hosts": 9},), KEY_A, 1, 1)
        p.propose("pq-one", b"One.\n", "caps", F.t(10 ** 9 + 2000))
        cls.given(p, "decide", ("pq-one", True), KEY_A, 2, 3)
        p.propose("pq-two", b"Two.\n", "caps", F.t(10 ** 9 + 4000))
        cls.given(p, "decide", ("pq-two", False), KEY_A, 3, 5, reason="no")
        cls.given(p, "change_roles", keys, KEY_A, hss.TOP_LAST_LEAF, 6,
                  pq=R.parse_pq(pq_value(KEY_B, R.PQ_ITEMS)), new=(KEY_B, 0))
        cls.given(p, "change_paper", ("map.md", F.PAPERS["map.md"] + b"- pq/\n"), KEY_B, 1, 7)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)

    @classmethod
    def given(cls, p, method, args, key, index, step, new=None, facts=True, **kw):
        """Record a decision approved elsewhere: the classical approval by the owner's key, the approval_pq by key at
        index (key None: none), and, new=(key, index), a roles statement's approval_pq_new by the pq key it
        introduces, all over the H the writer printed. Returns the decision."""
        t = F.t(10 ** 9 + step * 1000)
        reason = kw.pop("reason", None)
        extra = {"reason": reason} if reason is not None else {}
        try:
            getattr(p, method)(*args, R.Propose(t, F.t(10 ** 9 + step * 1000 + 60000), "pq-nonce-%05d-%s" % (
                step, method)), t, **extra, **kw)
        except place.Proposed as e:
            dec, pq_key, pq_new_key = e.decision, e.pq_key, e.pq_new_key
        if facts:                               # the keys the writer printed are the ones that sign here
            assert pq_key == (None if key is None else R.label(R.PQ_KIND, key.fingerprint())), pq_key
            assert pq_new_key == (None if new is None else R.label(R.PQ_KIND, new[0].fingerprint())), pq_new_key
        h = A.decision_hash(dec)
        src = R.Given(dec, R.LocalKey("ed25519", F.OWNER).approve(h), None if key is None else apq(key, h, index),
                      None if new is None else apq(new[0], h, new[1]))
        getattr(p, method)(*args, src, t, **extra, **kw)
        return dec

    def pq_copy(self):
        d = self.fresh()
        shutil.copytree(self.pqd, d)
        return d

    def edit_check(self, log, pick, fn, d=None):
        """fn(data) on the first row of log that pick(row) chooses; chain repaired, checkpoints and manifest signed
        again by the log key (what the daemon alone can do); the export checked."""
        d = d or self.pq_copy()

        def edit(rows):
            i = next(i for i, r in enumerate(rows) if pick(r))
            fn(rows[i]["data"])
            return rows
        self.edit_log(d, log, edit, repair_chain=True)
        self.relog_checkpoints(d, log)
        return self.resign_check(d)


def by_index(i):
    return lambda r: isinstance(r["data"].get("approval_pq"), dict) and \
        hss.index_of(note.b64decode(r["data"]["approval_pq"]["sig"])) == i


class Locked(PQCase):
    def test_the_pq_disc_passes_and_says_since_which_row(self):
        """MUST: PQ-2, PQ-3, PQ-4, PQ-6"""
        rep = checker.check(*checker.read_place(self.pqd))
        self.assertClean(rep)
        self.assertEqual(rep.pq, {"since_row": self.since, "key": R.label(R.PQ_KIND, KEY_B.fingerprint()),
                                  "required_for": list(R.PQ_ITEMS), "checked": True,
                                  "required_since": {k: self.since for k in R.PQ_ITEMS}})
        rows = place.Place(self.pqd).rows("lock") + place.Place(self.pqd).rows("growth")
        with_pq = [r for r in rows if "approval_pq" in r["data"]]
        self.assertEqual(len(with_pq), 5)      # the statement that sets pq is judged by the roles before it
        self.assertEqual(len([r for r in rows if "approval_pq_new" in r["data"]]), 2)
        for r in with_pq:                      # the statement, and so diff_sha256, leaves approval_pq out
            self.assertEqual(r["data"]["decision"]["diff_sha256"], R.statement_digest(r["data"]))
            self.assertNotIn("approval_pq", R.statement(r["data"]))

    def test_report_lines(self):
        """The full report says "PQ-locked since row N", never "PQ-locked" alone; --json carries it; a disc with no pq
        has neither. MUST: PQ-3"""
        exp = place.export_bytes(self.pqd)
        work = tempfile.mkdtemp(prefix="tp-pqr-")
        self.addCleanup(shutil.rmtree, work, True)
        F._wb(os.path.join(work, "pq.disc"), exp)
        F._wb(os.path.join(work, "plain.disc"), self.export)
        from .test_roles import run_bin
        r = run_bin("trigpoint-verify", "--detail", os.path.join(work, "pq.disc"))
        self.assertEqual(r.returncode, 0, r.stdout)
        lines = [x for x in r.stdout.decode().splitlines() if "PQ-locked" in x]
        self.assertEqual(len(lines), 1)
        self.assertTrue(lines[0].startswith("pq: PQ-locked since row %d of the lock log (" % self.since), lines[0])
        self.assertIn("key: in the roles in force: pq key", r.stdout.decode())
        j = json.loads(run_bin("trigpoint-verify", "--json", os.path.join(work, "pq.disc")).stdout)
        self.assertEqual(j["pq"]["since_row"], self.since)
        r = run_bin("trigpoint-verify", "--detail", os.path.join(work, "plain.disc"))
        self.assertNotIn(b"pq", r.stdout.lower().replace(b"pqr", b""))
        self.assertNotIn("pq", json.loads(run_bin("trigpoint-verify", "--json",
                                                  os.path.join(work, "plain.disc")).stdout))


class Tampers(PQCase):
    """T: every tamper of an HSS signature, key, index or level fails with its rule."""

    def sig_edit(self, fn):
        def edit(data):
            data["approval_pq"]["sig"] = note.b64encode(fn(note.b64decode(data["approval_pq"]["sig"])))
        return edit

    def test_every_field_of_the_signature(self):
        """MUST: PQ-2"""
        for name, at in sorted(FIELDS.items()):
            with self.subTest(field=name):
                rep = self.edit_check("lock", by_index(1), self.sig_edit(lambda s, at=at: flip(s, at)))
                self.assertIn("PQ-2", cited(rep), [str(f) for f in rep.failures])
        for name, fn in (("a byte added", lambda s: s + b"\0"), ("a byte removed", lambda s: s[:-1]),
                         ("Nspk 0", lambda s: b"\0\0\0\0" + s[4:]), ("Nspk 2", lambda s: b"\0\0\0\2" + s[4:]),
                         ("top q 1", lambda s: s[:4] + b"\0\0\0\1" + s[8:]),
                         ("bottom q 7", lambda s: s[:FIELDS["bottom q"]] + b"\0\0\0\7" + s[FIELDS["bottom q"] + 4:]),
                         ("another index's signature of another message", lambda s: KEY_A.sign(MSG, 0))):
            with self.subTest(field=name):
                rep = self.edit_check("lock", by_index(1), self.sig_edit(fn))
                self.assertIn("PQ-2", cited(rep), [str(f) for f in rep.failures])

    def test_the_growth_log_and_the_last_leaf_too(self):
        """MUST: PQ-2"""
        for log, i in (("growth", 2), ("growth", 3), ("lock", hss.TOP_LAST_LEAF)):
            with self.subTest(log=log, index=i):
                rep = self.edit_check(log, by_index(i), self.sig_edit(lambda s: flip(s, FIELDS["bottom C"])))
                self.assertIn("PQ-2", cited(rep))

    def test_every_field_of_the_key(self):
        """MUST: PQ-1"""
        def key_edit(fn, fix_fp=False):
            def edit(data):
                k = data["pq"]["key"]
                k["public"] = note.b64encode(fn(note.b64decode(k["public"])))
                if fix_fp:
                    k["fingerprint"] = fmt.digest(note.b64decode(k["public"]))
            return edit
        first = lambda r: r["type"] == "roles" and "pq" in r["data"]        # noqa: E731
        for name, fn in (("L", lambda k: flip(k, 3)), ("L = 1", lambda k: b"\0\0\0\1" + k[4:]),
                         ("L = 3", lambda k: b"\0\0\0\3" + k[4:]), ("LMS type", lambda k: flip(k, 7)),
                         ("LM-OTS type", lambda k: flip(k, 11)), ("I", lambda k: flip(k, 12)),
                         ("T", lambda k: flip(k, 59)), ("a byte added", lambda k: k + b"\0"),
                         ("a byte removed", lambda k: k[:-1])):
            for fix in (False, True):
                with self.subTest(field=name, fingerprint_made_to_match=fix):
                    rep = self.edit_check("lock", first, key_edit(fn, fix))
                    if fix and name in ("I", "T"):
                        # a key of the right form, named consistently: the approvals by key A now name another key
                        self.assertIn("PQ-4", cited(rep), [str(f) for f in rep.failures])
                    else:
                        self.assertIn("PQ-1", cited(rep), [str(f) for f in rep.failures])
        rep = self.edit_check("lock", first, lambda data: data["pq"]["key"].update(fingerprint=fmt.digest(b"x")))
        self.assertIn("PQ-1", cited(rep))
        rep = self.edit_check("lock", first, lambda data: data["pq"]["key"].update(kind="ed25519"))
        self.assertIn("PQ-1", cited(rep))

    def test_a_key_changed_with_every_name_of_it(self):
        """The pq key's I changed, its fingerprint and every approval_pq's key made to match: the signatures then
        fail. MUST: PQ-2"""
        d = self.pq_copy()
        old = KEY_A.fingerprint()
        pub = flip(KEY_A.public(), 20)
        new = fmt.digest(pub)

        def edit(rows):
            for r in rows:
                if r["type"] == "roles" and r["data"].get("pq", {}).get("key", {}).get("fingerprint") == old:
                    r["data"]["pq"]["key"].update(public=note.b64encode(pub), fingerprint=new)
                ap = r["data"].get("approval_pq")
                if isinstance(ap, dict) and ap["key"] == old:
                    ap["key"] = new
            return rows
        for log in ("lock", "growth"):
            self.edit_log(d, log, edit, repair_chain=True)
            self.relog_checkpoints(d, log)
        rep = self.resign_check(d)
        self.assertTrue(has(rep, "PQ-2", "does not check out (signature)"), [str(f) for f in rep.failures])


class Indices(PQCase):
    """R: an index used twice, or falling, fails PQ-5; the top level's last leaf only replaces the key (PQ-6)."""

    def build(self, steps):
        """A copy of the base disc set to pq key A (every item required), then caps changes, each signed by key A
        at its index (the writer's index check off, so that the checker's is what judges). steps: [(index, kind)],
        kind "caps" or "roles-keep" (a roles statement that keeps key A)."""
        d = self.fresh()
        shutil.copytree(self.base, d)
        p = place.Place(d)
        cur = p.roles_in_force()
        keys = (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()))
        PQCase.given(p, "change_roles", keys, None, None, 9, pq=R.parse_pq(pq_value(KEY_A, R.PQ_ITEMS)),
                     new=(KEY_A, 0))
        with mock.patch.object(R, "index_problem", lambda *a, **k: []), \
                mock.patch.object(place.Place, "_order_why", lambda *a: None):
            for n, (index, kind) in enumerate(steps):
                if kind == "caps":
                    PQCase.given(p, "change_caps", ({"hosts": 20 + n},), KEY_A, index, 10 + n)
                else:
                    PQCase.given(p, "change_roles", keys, KEY_A, index, 10 + n)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        return checker.check(*checker.read_place(d))

    def test_reuse_and_falling(self):
        """MUST: PQ-5"""
        self.assertClean(self.build([(3, "caps"), (7, "caps"), (1024, "caps")]))
        rep = self.build([(5, "caps"), (5, "caps")])
        self.assertEqual(cited(rep), {"PQ-5"}, [str(f) for f in rep.failures])
        rep = self.build([(7, "caps"), (3, "caps")])
        self.assertEqual(cited(rep), {"PQ-5"}, [str(f) for f in rep.failures])

    def test_reuse_across_the_two_logs(self):
        """The same index in the lock log and in the growth log: PQ-5 (each log's in its own order; no index twice
        in the disc). MUST: PQ-5"""
        d = self.pq_copy()
        lock = place.Place(d).rows("lock")
        ap = next(r["data"]["approval_pq"] for r in lock if by_index(1)(r))

        def edit(data):                       # the accept's approval_pq replaced by index 0's own signature (over
            data["approval_pq"] = dict(ap)    # another H, so it fails PQ-2 too): a reuse is still a reuse
        rep = self.edit_check("growth", by_index(2), edit, d=d)
        self.assertIn("PQ-2", cited(rep))
        with mock.patch.object(hss, "check_h10x2", lambda pub, m, s: hss.Result(True, index=hss.index_of(s))):
            rep = F.run_check(F.resign_place(d))
        self.assertTrue(has(rep, "PQ-5", "which lock row %d used before" % (self.since + 1)),
                        [str(f) for f in rep.failures])

    def test_the_top_levels_last_leaf(self):
        """MUST: PQ-6"""
        rep = self.build([(hss.TOP_LAST_LEAF + 3, "caps")])
        self.assertEqual(cited(rep), {"PQ-6"}, [str(f) for f in rep.failures])
        rep = self.build([(hss.TOP_LAST_LEAF, "roles-keep")])
        self.assertEqual(cited(rep), {"PQ-6"}, [str(f) for f in rep.failures])
        self.assertClean(checker.check(*checker.read_place(self.pqd)))       # replacing the key: it passes

    def test_the_writer_refuses_what_these_fail(self):
        """MUST: PQ-5, PQ-6"""
        d = self.pq_copy()
        p = place.Place(d)
        for index, rule in ((0, "PQ-5"), (1023, None), (5, "PQ-5"), (hss.TOP_LAST_LEAF + 1, "PQ-6")):
            with self.subTest(index=index):
                if rule is None:
                    PQCase.given(p, "change_caps", ({"hosts": 31},), KEY_B, index, 40)
                    continue
                with self.assertRaisesRegex(place.DiscError, rule):
                    PQCase.given(p, "change_caps", ({"hosts": 32 + index % 7},), KEY_B, index, 41)


def has(rep, must, text):
    """A failure citing must whose message holds text. (An edit to a row changes its digest, which later decisions
    name as their place, so the edits here also break APR-12, ROLE-6 or ROLE-8 further on: what is asserted is the
    rule the edit itself breaks, on its own row.)"""
    return any(f.must == must and text in f.msg for f in rep.failures)


class Required(PQCase):
    """Q: what must carry an approval_pq, by which key, beside what."""

    def test_a_required_decision_without_one_fails(self):
        """MUST: PQ-4"""
        for log, pick in (("lock", by_index(1)), ("growth", by_index(2)), ("growth", by_index(3)),
                          ("lock", by_index(hss.TOP_LAST_LEAF))):
            with self.subTest(log=log):
                rep = self.edit_check(log, pick, lambda data: data.pop("approval_pq"))
                self.assertTrue(has(rep, "PQ-4", "and it carries none"), [str(f) for f in rep.failures])

    def test_not_alone_not_unasked_not_another_key(self):
        """MUST: PQ-4"""
        def classical_broken(data):
            raw = bytearray(note.b64decode(data["approval"]["sig"]))
            raw[0] ^= 1
            data["approval"]["sig"] = note.b64encode(bytes(raw))
        rep = self.edit_check("lock", by_index(1), classical_broken)
        self.assertIn("APR-3", cited(rep))
        self.assertTrue(has(rep, "PQ-4", "alone approves nothing"), [str(f) for f in rep.failures])
        # an approval_pq on a row whose roles name no pq key
        d = self.pq_copy()
        first_change = lambda r: r["type"] == "change"                 # noqa: E731

        def add(data):
            h = A.decision_hash(data["decision"])
            data["approval_pq"] = apq(KEY_A, h, 900)
        rep = self.edit_check("lock", first_change, add, d=d)
        self.assertTrue(has(rep, "PQ-4", "name no pq key"), [str(f) for f in rep.failures])
        # by another HSS key than the roles name
        rep = self.edit_check("lock", by_index(1), lambda data: data.update(
            approval_pq=apq(KEY_B, A.decision_hash(data["decision"]), 900)))
        self.assertTrue(has(rep, "PQ-4", "not the pq key of the roles that judge it"), [str(f) for f in rep.failures])

    def test_items_not_required_need_none(self):
        """With the default required_for (change, roles), an accept needs no approval_pq. MUST: PQ-3, PQ-4"""
        d = self.fresh()
        shutil.copytree(self.base, d)
        p = place.Place(d)
        cur = p.roles_in_force()
        PQCase.given(p, "change_roles", (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values())),
                     None, None, 0, pq=R.parse_pq(pq_value(KEY_A)), new=(KEY_A, 0))
        self.assertNotIn("required_for", p.rows("lock")[-1]["data"]["pq"])
        p.propose("plain", b"Plain.\n", "caps", F.t(10 ** 9 + 1000))
        p.decide("plain", True, F.OWNER, F.t(10 ** 9 + 2000))
        with self.assertRaisesRegex(place.DiscError, "PQ-4"):
            p.change_caps({"hosts": 2}, F.OWNER, F.t(10 ** 9 + 3000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = checker.check(*checker.read_place(d))
        self.assertClean(rep)
        self.assertEqual(rep.pq["required_for"], ["change", "roles"])

    def test_the_writer(self):
        """The writer records an approval_pq exactly as given, refuses a required decision without one (by either
        route), and never makes one. MUST: PQ-4"""
        d = self.pq_copy()
        p = place.Place(d)
        with self.assertRaisesRegex(place.DiscError, "PQ-4.*nothing was signed"):
            p.change_caps({"hosts": 50}, F.OWNER, F.t(10 ** 9 + 50000))
        t = F.t(10 ** 9 + 51000)
        try:
            p.change_caps({"hosts": 50}, R.Propose(t, F.t(10 ** 9 + 99000), "pq-writer-nonce-0001"), t)
        except place.Proposed as e:
            dec = e.decision
        h = A.decision_hash(dec)
        classical = R.LocalKey("ed25519", F.OWNER).approve(h)
        before = F._rb(os.path.join(d, "logs", "lock.jsonl"))
        with self.assertRaisesRegex(place.DiscError, "PQ-4"):
            p.change_caps({"hosts": 50}, R.Given(dec, classical), t)
        with self.assertRaisesRegex(place.DiscError, "PQ-2"):
            p.change_caps({"hosts": 50}, R.Given(dec, classical, apq(KEY_B, b"\0" * 32, 3)), t)
        self.assertEqual(F._rb(os.path.join(d, "logs", "lock.jsonl")), before)
        given = apq(KEY_B, h, 3)
        p.change_caps({"hosts": 50}, R.Given(json.loads(json.dumps(dec)), dict(classical), dict(given)), t)
        self.assertEqual(p.rows("lock")[-1]["data"]["approval_pq"], given)
        # an approval file carries it through from_json as given
        f = R.Given.from_json(jcs.dumps({"decision": dec, "approval": classical, "approval_pq": given}))
        self.assertEqual(f.approval_pq, given)
        with self.assertRaisesRegex(ValueError, "PQ-2"):
            R.Given.from_json(jcs.dumps({"decision": dec, "approval": classical, "approval_pq": {"kind": 1}}))
        # no code of the library signs with HSS: it holds a verifier only
        for name in os.listdir(os.path.join(ROOT, "trigpoint_disc")):
            if name.endswith(".py"):
                with open(os.path.join(ROOT, "trigpoint_disc", name), encoding="utf-8") as fh:
                    self.assertNotIn("hss_signer", fh.read(), name)


class History(PQCase):
    """PQ-3: the form of pq, never dropped, a replaced key never named again."""

    def test_form(self):
        """MUST: PQ-3"""
        for rf in ([], ["change"], ["roles", "roles"], ["roles", "growth"], "roles"):
            with self.subTest(required_for=rf):
                with self.assertRaises(R.KeyProblem) as e:
                    R.parse_pq({"key": R.PQKey(KEY_A.public()).entry(), "required_for": rf})
                self.assertEqual(e.exception.must, "PQ-3")
        with self.assertRaises(R.KeyProblem) as e:
            R.parse_pq({"key": R.PQKey(KEY_A.public()).entry(), "extra": 1})
        self.assertEqual(e.exception.must, "PQ-3")
        first = lambda r: r["type"] == "roles" and "pq" in r["data"]          # noqa: E731
        rep = self.edit_check("lock", first, lambda data: data["pq"].update(required_for=["change"]))
        self.assertIn("PQ-3", cited(rep))

    def test_never_dropped_and_never_named_again(self):
        """MUST: PQ-3"""
        d = self.pq_copy()
        p = place.Place(d)
        cur = p.roles_in_force()
        keys = (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()))
        with self.assertRaisesRegex(place.DiscError, "PQ-3"):
            PQCase.given(p, "change_roles", keys, KEY_B, 10, 60, pq=R.parse_pq(pq_value(KEY_A, R.PQ_ITEMS)))
        last = lambda r: r["type"] == "roles" and r["data"].get("seq") == 2              # noqa: E731
        rep = self.edit_check("lock", last, lambda data: data.pop("pq"))
        self.assertIn("PQ-3", cited(rep))
        # key A, replaced by key B at seq 2, named again by seq 3 (written with the writer's own PQ-3 check off)
        # (its approval_pq_new left out: key A's indices are spent past the top's last leaf, so any proof by it now
        # also fails PQ-5 or PQ-6; the disc fails PQ-7 for that too)
        with mock.patch.object(R, "pq_history_problems", lambda *a, **k: []), \
                mock.patch.object(place.Place, "_pq_new_why", lambda *a: None):
            PQCase.given(p, "change_roles", keys, KEY_B, 11, 61, pq=R.parse_pq(pq_value(KEY_A, R.PQ_ITEMS)),
                         facts=False)
        h = F.holder(d)                     # past the writer's own check of rows since the manifest (ROLE-7)
        h.checkpoint(F.LOG)
        h.sign(F.LOG)
        rep = checker.check(*checker.read_place(d))
        self.assertEqual(cited(rep), {"PQ-3", "PQ-7"}, [str(f) for f in rep.failures])
        self.assertTrue(has(rep, "PQ-3", "never named again"))


class Fallback(PQCase):
    """F: with the verifier off, an approval_pq is a checker-error, "approval kind not checked by this version":
    no conformance result, never a pass."""

    def test_no_verifier_no_pass(self):
        """MUST: PQ-2"""
        with mock.patch.object(hss, "AVAILABLE", False):
            rep = checker.check(*checker.read_place(self.pqd))
        self.assertEqual(rep.result, "fails")
        self.assertFalse(rep.conformance)
        self.assertTrue(rep.failures and all(f.cls == checker.CHECKER_ERROR and R.NOT_CHECKED in f.msg
                                             for f in rep.failures))
        self.assertFalse(rep.pq["checked"])
        with mock.patch.object(hss, "AVAILABLE", False):
            rep = checker.check(*checker.read_place(self.base))
        self.assertClean(rep)                  # a disc with no approval_pq is not touched


class Sizes(PQCase):
    def test_sizes(self):
        """What an approval_pq costs a row (measured, not a pass line)."""
        self.assertEqual((hss.KEY_SIZE, hss.SIG_SIZE), (60, 5076))
        rows = place.Place(self.pqd).rows("lock")
        r = next(r for r in rows if by_index(1)(r))
        self.assertEqual(len(r["data"]["approval_pq"]["sig"]), 6768)


class Cli(PQCase):
    def test_roles_pq_key_add_pq_and_decision_facts(self):
        """trigpoint-disc roles --pq-key with a key file is refused (the new key's proof, PQ-7, is made elsewhere);
        made with decision, approved, given both HSS signatures with add-pq, and recorded with --approval, it sets
        pq; --pq-required-for alone restates the key in force; decision then names the pq key. MUST: PQ-3, PQ-4,
        PQ-7"""
        from .test_roles import run_bin
        work = tempfile.mkdtemp(prefix="tp-pqcli-")
        self.addCleanup(shutil.rmtree, work, True)
        d = os.path.join(work, "place")
        shutil.copytree(self.base, d)
        w = lambda name: os.path.join(work, name)                     # noqa: E731
        F._wt(w("owner.key"), note.Signer(fmt.owner_key_name("example-disc"), F.OWNER).skey())
        lit = "%s:%s" % (R.PQ_KIND, note.b64encode(KEY_A.public()))
        r = run_bin("trigpoint-disc", "roles", d, "--pq-key", lit, "--pq-required-for", "change", "--owner-key",
                    w("owner.key"), "--time", self.T)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(b"PQ-3", r.stderr + r.stdout)
        r = run_bin("trigpoint-disc", "roles", d, "--pq-required-for", "change,roles", "--owner-key", w("owner.key"),
                    "--time", self.T)
        self.assertEqual(r.returncode, 2, r.stderr)                    # no pq key in force to restate
        r = run_bin("trigpoint-disc", "roles", d, "--pq-key", lit, "--owner-key", w("owner.key"), "--time", self.T)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"PQ-7", r.stderr)
        r = run_bin("trigpoint-disc", "decision", "roles", d, "--pq-key", lit, "--time", self.T, "--out", w("d.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"approval_pq_new", r.stderr)
        facts = json.loads(F._rb(w("d.json")))
        self.assertEqual(facts["roles"]["pq_new_key"], R.label(R.PQ_KIND, KEY_A.fingerprint()))
        self.assertNotIn("pq_key", facts["roles"])
        r = run_bin("trigpoint-disc", "approve", w("d.json"), "--key", w("owner.key"), "--out", w("a.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        h = A.decision_hash(facts["decision"])
        F._wb(w("bad.sig"), KEY_A.sign(b"\0" * 32, 0))
        r = run_bin("trigpoint-disc", "add-pq", w("a.json"), "--sig", w("bad.sig"), "--pq-key", lit, "--new",
                    "--out", w("b.json"))
        self.assertEqual(r.returncode, 1, r.stderr)                    # not a signature of this H: nothing written
        self.assertFalse(os.path.exists(w("b.json")))
        F._wb(w("new.sig"), KEY_A.sign(h, 0))
        r = run_bin("trigpoint-disc", "add-pq", w("a.json"), "--sig", w("new.sig"), "--pq-key", lit, "--out",
                    w("b.json"))
        self.assertEqual(r.returncode, 1, r.stderr)                    # the file names A as the new key, not pq_key
        r = run_bin("trigpoint-disc", "add-pq", w("a.json"), "--sig", w("new.sig"), "--pq-key", lit, "--new",
                    "--out", w("b.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_bin("trigpoint-disc", "roles", d, "--pq-key", lit, "--approval", w("b.json"), "--time", self.T)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(place.Place(d).rows("lock")[-1]["data"]["pq"], pq_value(KEY_A))
        F._wb(w("caps.json"), b'{"hosts":3}')
        r = run_bin("trigpoint-disc", "decision", "caps", d, "--file", w("caps.json"), "--time", self.T, "--out",
                    w("c.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        cdec = json.loads(F._rb(w("c.json")))
        self.assertEqual(cdec["roles"]["pq_key"], R.label(R.PQ_KIND, KEY_A.fingerprint()))
        # add-pq checks the signature over H; with --place, the index too (index 0 is the proof's: used); without
        # it, it says that the index is judged only when the decision is recorded
        r = run_bin("trigpoint-disc", "approve", w("c.json"), "--key", w("owner.key"), "--out", w("ca.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        F._wb(w("c0.sig"), KEY_A.sign(A.decision_hash(cdec["decision"]), 0))
        r = run_bin("trigpoint-disc", "add-pq", w("ca.json"), "--sig", w("c0.sig"), "--pq-key", lit, "--place", d,
                    "--out", w("cb.json"))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"PQ-5", r.stderr)
        self.assertFalse(os.path.exists(w("cb.json")))
        r = run_bin("trigpoint-disc", "add-pq", w("ca.json"), "--sig", w("c0.sig"), "--pq-key", lit, "--out",
                    w("cb.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"only when the decision is recorded", r.stderr)
        r = run_bin("trigpoint-disc", "caps", d, "--file", w("caps.json"), "--approval", w("cb.json"), "--time",
                    self.T)
        self.assertEqual(r.returncode, 1, r.stderr)                    # the writer refuses the reused index
        self.assertIn(b"PQ-5", r.stderr)
        F._wb(w("c1.sig"), KEY_A.sign(A.decision_hash(cdec["decision"]), 1))
        r = run_bin("trigpoint-disc", "add-pq", w("ca.json"), "--sig", w("c1.sig"), "--pq-key", lit, "--place", d,
                    "--out", w("cc.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"checked against", r.stderr)
        # --pq-required-for alone: the key in force, restated with the new items (its decision needs no proof)
        r = run_bin("trigpoint-disc", "decision", "roles", d, "--pq-required-for", "change,roles,accept", "--time",
                    self.T)
        self.assertEqual(r.returncode, 0, r.stderr)
        out = json.loads(r.stdout)
        self.assertNotIn("pq_new_key", out["roles"])
        self.assertEqual(out["roles"]["pq_key"], R.label(R.PQ_KIND, KEY_A.fingerprint()))


class TopLeafOnce(PQCase):
    """A1 (H1): a top-level one-time key signs once: two approval_pqs under one top leaf carry the same top part."""

    def disc(self, second, writer_checks=False):
        d = self.fresh()
        shutil.copytree(self.base, d)
        p = place.Place(d)
        cur = p.roles_in_force()
        PQCase.given(p, "change_roles", (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values())),
                     None, None, 0, pq=R.parse_pq(pq_value(KEY_A, R.PQ_ITEMS)), new=(KEY_A, 0))
        PQCase.given(p, "change_caps", ({"hosts": 61},), KEY_A, 5 * 1024, 1)
        if writer_checks:
            return p
        with mock.patch.object(R, "index_problem", lambda *a, **k: []):
            PQCase.given(p, "change_caps", ({"hosts": 62},), second, 5 * 1024 + 1, 2)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        return checker.check(*checker.read_place(d))

    def test_two_bottom_keys_under_one_top_leaf(self):
        """Indices 5120 and 5121 rise, but the top leaf 5 signs two bottom keys: PQ-5, checker and writer.
        MUST: PQ-5"""
        other_child = TestHSS("pq key A", variant=b"another bottom key")
        self.assertEqual(other_child.public(), KEY_A.public())
        rep = self.disc(other_child)
        self.assertEqual(cited(rep), {"PQ-5"}, [str(f) for f in rep.failures])
        self.assertTrue(has(rep, "PQ-5", "top-level leaf 5"))
        other_c = TestHSS("pq key A", c_variant=b"another top signature")     # same bottom key, another C
        rep = self.disc(other_c)
        self.assertEqual(cited(rep), {"PQ-5"}, [str(f) for f in rep.failures])
        self.assertClean(self.disc(KEY_A))                                      # the same top part: it passes
        p = self.disc(None, writer_checks=True)
        with self.assertRaisesRegex(place.DiscError, "PQ-5"):
            PQCase.given(p, "change_caps", ({"hosts": 62},), other_child, 5 * 1024 + 1, 2)
        PQCase.given(p, "change_caps", ({"hosts": 62},), KEY_A, 5 * 1024 + 1, 2)


class CrossLogOrder(PQCase):
    """A2 (M1): the order a growth decision's lock_row, and a roles statement's growth_row, bind between the logs."""

    def start(self):
        d = self.fresh()
        shutil.copytree(self.base, d)
        p = place.Place(d)
        cur = p.roles_in_force()
        keys = (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()))
        PQCase.given(p, "change_roles", keys, None, None, 0, pq=R.parse_pq(pq_value(KEY_A, R.PQ_ITEMS)),
                     new=(KEY_A, 0))
        return d, p, keys

    def finish(self, d):
        p = place.Place(d)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        return checker.check(*checker.read_place(d))

    def test_an_accept_below_the_change_its_lock_row_names(self):
        """MUST: PQ-5"""
        d, p, _ = self.start()
        PQCase.given(p, "change_caps", ({"hosts": 71},), KEY_A, 9, 1)
        p.propose("x-one", b"One.\n", "caps", F.t(10 ** 9 + 1500))
        with self.assertRaisesRegex(place.DiscError, "PQ-5"):
            PQCase.given(p, "decide", ("x-one", True), KEY_A, 2, 2)
        with mock.patch.object(place.Place, "_order_why", lambda *a: None):
            PQCase.given(p, "decide", ("x-one", True), KEY_A, 2, 3)
        rep = self.finish(d)
        self.assertEqual(cited(rep), {"PQ-5"}, [str(f) for f in rep.failures])
        self.assertTrue(has(rep, "PQ-5", "below the index 9"))

    def test_a_roles_statement_below_the_growth_row_it_names(self):
        """A roles statement whose growth_row names an accept signed at 5, itself signed at 4: PQ-5 by that binding
        alone. MUST: PQ-5"""
        d, p, keys = self.start()
        p.propose("x-two", b"Two.\n", "caps", F.t(10 ** 9 + 1500))
        PQCase.given(p, "decide", ("x-two", True), KEY_A, 5, 2)
        with self.assertRaisesRegex(place.DiscError, "PQ-5"):
            PQCase.given(p, "change_roles", keys, KEY_A, 4, 3)
        with mock.patch.object(place.Place, "_order_why", lambda *a: None):
            PQCase.given(p, "change_roles", keys, KEY_A, 4, 4)
        rep = self.finish(d)
        self.assertEqual(cited(rep), {"PQ-5"}, [str(f) for f in rep.failures])

    def test_rows_with_no_order_between_them_pass(self):
        """An accept decided before a change was recorded names a lock row before it: no order binds the two, so a
        lower index there passes. MUST: PQ-5"""
        d, p, _ = self.start()
        p.propose("x-three", b"Three.\n", "caps", F.t(10 ** 9 + 1500))
        t = F.t(10 ** 9 + 2000)
        try:
            p.decide("x-three", True, R.Propose(t, F.t(10 ** 9 + 90000), "pq-order-nonce-0001"), t)
        except place.Proposed as e:
            dec = e.decision
        PQCase.given(p, "change_caps", ({"hosts": 72},), KEY_A, 9, 3)
        h = A.decision_hash(dec)
        p.decide("x-three", True, R.Given(dec, R.LocalKey("ed25519", F.OWNER).approve(h), apq(KEY_A, h, 2)),
                 F.t(10 ** 9 + 4000))
        self.assertClean(self.finish(d))


class ReportSince(PQCase):
    """A3 (M2): the pq: line and --json say, per item, the row from which it has been required."""

    def test_widened_later(self):
        """MUST: PQ-3"""
        d = self.fresh()
        shutil.copytree(self.base, d)
        p = place.Place(d)
        cur = p.roles_in_force()
        keys = (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()))
        PQCase.given(p, "change_roles", keys, None, None, 0, pq=R.parse_pq(pq_value(KEY_A, ["roles"])),
                     new=(KEY_A, 0))
        since = len(p.rows("lock")) - 1
        p.change_caps({"hosts": 81}, F.OWNER, F.t(10 ** 9 + 1000))          # classical only: not required yet
        PQCase.given(p, "change_roles", keys, KEY_A, 1, 2, pq=R.parse_pq(pq_value(KEY_A, ["change", "roles"])))
        widened = len(p.rows("lock")) - 1
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = checker.check(*checker.read_place(d))
        self.assertClean(rep)
        self.assertEqual(rep.pq["since_row"], since)
        self.assertEqual(rep.pq["required_since"], {"roles": since, "change": widened})
        from trigpoint_disc import verify
        line = [x for x in verify.render(rep, "x.disc", 1).splitlines() if x.startswith("pq:")]
        self.assertEqual(len(line), 1)
        self.assertIn("roles from row %d, change from row %d" % (since, widened), line[0])
        self.assertNotIn("every decision", line[0])


class Possession(PQCase):
    """A4 (M3): a roles statement that sets or replaces the pq key carries approval_pq_new, the new key's signature
    of the same decision (PQ-7)."""

    def test_checker(self):
        """MUST: PQ-7"""
        first = lambda r: r["type"] == "roles" and "approval_pq_new" in r["data"]          # noqa: E731
        rep = self.edit_check("lock", first, lambda data: data.pop("approval_pq_new"))
        self.assertTrue(has(rep, "PQ-7", "carries no approval_pq_new"), [str(f) for f in rep.failures])
        rep = self.edit_check("lock", first, lambda data: data.update(
            approval_pq_new=apq(KEY_B, A.decision_hash(data["decision"]), 7)))
        self.assertTrue(has(rep, "PQ-7", "not the pq key of its own statement"), [str(f) for f in rep.failures])
        rep = self.edit_check("lock", first, lambda data: data.update(
            approval_pq_new=apq(KEY_A, b"\1" * 32, 7)))
        self.assertTrue(has(rep, "PQ-2", "approval_pq_new"), [str(f) for f in rep.failures])
        last = lambda r: r["type"] == "change" and "approval_pq" in r["data"]               # noqa: E731
        rep = self.edit_check("lock", last, lambda data: data.update(
            approval_pq_new=apq(KEY_A, A.decision_hash(data["decision"]), 700)))
        self.assertTrue(has(rep, "PQ-7", "not a roles statement that names a new pq key"),
                        [str(f) for f in rep.failures])

    def test_writer_and_a_key_with_no_signer(self):
        """The reviewer's t5_brick.py: a well-formed key nobody can sign with is refused, by every route, nothing
        written. MUST: PQ-7"""
        import hashlib
        import struct
        d = self.fresh()
        shutil.copytree(self.base, d)
        p = place.Place(d)
        cur = p.roles_in_force()
        keys = (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()))
        pub = struct.pack(">III", 2, 6, 3) + hashlib.sha256(b"no such key").digest()[:16] + \
            hashlib.sha256(b"no such tree").digest()
        nobody = R.parse_pq({"key": R.PQKey(pub).entry()})
        before = F._rb(os.path.join(d, "logs", "lock.jsonl"))
        with self.assertRaisesRegex(place.DiscError, "PQ-7.*nothing was signed or written"):
            p.change_roles(*keys, F.OWNER, F.t(10 ** 9), pq=nobody)
        t = F.t(10 ** 9 + 1000)
        try:
            p.change_roles(*keys, R.Propose(t, F.t(10 ** 9 + 90000), "pq-possess-nonce-01"), t, pq=nobody)
        except place.Proposed as e:
            dec = e.decision
            self.assertEqual(e.pq_new_key, R.label(R.PQ_KIND, R.PQKey(pub).fingerprint))
        h = A.decision_hash(dec)
        classical = R.LocalKey("ed25519", F.OWNER).approve(h)
        with self.assertRaisesRegex(place.DiscError, "PQ-7"):
            p.change_roles(*keys, R.Given(dec, classical), t, pq=nobody)
        with self.assertRaisesRegex(place.DiscError, "PQ-7"):      # a signature by another key is no proof
            p.change_roles(*keys, R.Given(dec, classical, None, apq(KEY_A, h, 0)), t, pq=nobody)
        self.assertEqual(F._rb(os.path.join(d, "logs", "lock.jsonl")), before)


class NotBytes(unittest.TestCase):
    def test_hss_refuses_what_is_not_bytes(self):
        """L1: an int is never read as zero bytes. MUST: PQ-1, PQ-2"""
        pub, sig = KEY_A.public(), KEY_A.sign(MSG, 0)
        self.assertIsNone(hss.verify(pub, MSG, 5076))
        self.assertIsNone(hss.verify(pub, 32, sig))
        self.assertIsNone(hss.verify(60, MSG, sig))
        self.assertEqual(hss.check_h10x2(pub, MSG, 5076).code, "form")
        self.assertEqual(hss.check_h10x2(pub, 32, sig).code, "form")
        self.assertEqual(hss.check_h10x2(60, MSG, sig).code, "key")
        self.assertIsNone(hss.index_of(5076))
        self.assertIsNone(hss.top_part("x" * 5076))


if __name__ == "__main__":
    unittest.main()
