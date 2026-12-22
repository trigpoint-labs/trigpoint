# SPDX-License-Identifier: Apache-2.0
"""Review round 3 (rc9) fixes: decisions bind their place, a genesis nonce, and the other findings of the red team,
the reader and the stranger (review/n3). Each test fails on the code of v0.1-rc9.

The decisions of a disc are built here with the tree's own roles.expected and roles.make_decision, so that each test
asks the checker it runs against about a decision in that checker's own form.
"""
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from trigpoint_disc import approval as A
from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, note, place, witness
from trigpoint_disc import roles as R

from . import fixture as F
from . import sealed_run_fixture as B
from .test_roles import EX

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PLACED = "after_row" in R.DECISION_FIELDS          # this tree's decisions name their place
BINDING = {"APR-11", "APR-12", "APR-15", "ROLE-3", "ROLE-5", "ROLE-6", "ROLE-8", "GROW-2", "GROW-5", "LOCK-3",
           "SEAL-2", "CHG-1"}


def run_bin(name, *args, cwd=None):
    return subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", name)] + list(args), cwd=cwd,
                          capture_output=True, timeout=300)


def rows_of(d, log):
    data = F._rb(os.path.join(d, fmt.log_path(log)))
    return [jcs.loads(x) for x in data.split(b"\n") if x]


def digests(rows):
    return [fmt.digest(jcs.dumps(r)) for r in rows]


def write_rows(d, log, rows):
    """What the log key can do with rows it holds: put them in any order, re-chain them (seq, prev) and give them
    times that do not go back (ROW-5)."""
    prev, last, out = fmt.GENESIS, None, []
    for i, r in enumerate(rows):
        r = json.loads(json.dumps(r))
        r["seq"], r["prev"] = i, prev
        if last is not None and r["time"] < last:
            r["time"] = last
        last = r["time"]
        line = jcs.dumps(r)
        out.append(line)
        prev = fmt.digest(line)
    F._wb(os.path.join(d, fmt.log_path(log)), b"".join(x + b"\n" for x in out))


def resign(d, seed, logs):
    """The log key alone: drop the edited logs' checkpoints, sign one over each as it stands, sign the manifest."""
    for log in logs:
        shutil.rmtree(os.path.join(d, "witness", log), ignore_errors=True)
        F.holder(d).checkpoint(seed, logs=[log])
    return F.resign_place(d, seed)


def decide(row_type, data, seed, time, agent, after_row=fmt.GENESIS, lock_row=fmt.GENESIS, growth_row=fmt.GENESIS,
           previous=None, target=None, kind="ed25519"):
    """data with a decision and an approval by seed, in this tree's form of the decision object."""
    key = R.LocalKey(kind, seed)
    data = R.statement(data)
    if PLACED:
        want = R.expected(row_type, data, previous, target, after_row=after_row)
        d = R.make_decision(want, agent, time, R.later(time, 10), key=key, reason="declined", line="",
                            lock_row=lock_row if row_type in ("accept", "decline") else None,
                            growth_row=growth_row if row_type == "roles" else None)
    else:
        want = R.expected(row_type, data, previous, target)
        d = R.make_decision(want, agent, time, R.later(time, 10), key=key, reason="declined", line="")
    return dict(data, decision=d, approval=key.approve(A.decision_hash(d)))


def create(path, disc="example-disc", approvers=(), nonce=None):
    kw = {"approvers": list(approvers)}
    if PLACED:
        kw["genesis_nonce"] = nonce or F.genesis_nonce(disc)
    return place.Place.create(path, disc, F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS, F.BRAIN,
                              F.t(0), **kw)


class Work(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-n3-")
        cls.n = 0

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self):
        type(self).n += 1
        return os.path.join(self.tmp, "w%d" % self.n)


# ---------------------------------------------------------------- D14, round 3: drop, move, recombine

class DecisionsBindTheirPlace(Work):
    """PREREG D14 (round 3): with the log key alone, dropping any one decision row from the lock or growth log,
    moving one, or recombining rows from two histories, fails, for every decision row of both examples. The only
    change left is a cut back to an earlier prefix, which --known catches."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        d = os.path.join(cls.tmp, "agent")
        EX.build_place(d, cls.tmp)
        cls.examples = {"agent": (place.export_bytes(d), EX.LOG, EX.OWNER),
                        "sealed-run": (B.example(), B.OPERATOR, B.OWNER)}
        cls.other = {name: cls._other_history(name, data, seed, owner)
                     for name, (data, seed, owner) in cls.examples.items()}

    @classmethod
    def _other_history(cls, name, data, seed, owner):
        """Another history of the same disc, made by its own owner: the lock log cut back to the first changes and
        a different caps change approved after them; and, for the agent, the growth log cut back to its first
        proposal, which the owner declines there. Its rows share a prefix with the example's."""
        d = os.path.join(cls.tmp, "other-" + name)
        F.unpack(data, d)
        lock = rows_of(d, "lock")
        k = 3
        write_rows(d, "lock", lock[:k])
        p = F.holder(d)
        with mock.patch.object(place.Place, "_profile_rules", lambda *a: None):
            p.change_caps({"hosts": 1, "other_history": 1}, owner, lock[k - 1]["time"])
            if name == "agent":
                g = rows_of(d, "growth")
                write_rows(d, "growth", g[:1])
                q = F.holder(d)
                q.decide(g[0]["data"]["id"], False, owner, g[0]["time"], reason="not in this history")
        return {log: rows_of(d, log) for log in ("lock", "growth")}

    def cases(self, name):
        """(what, log, rows) for every decision row of the example: dropped, moved, and recombined with the other
        history."""
        data, _, _ = self.examples[name]
        d = os.path.join(self.tmp, "base-" + name)
        if not os.path.exists(d):
            F.unpack(data, d)
        out = []
        for log in ("lock", "growth"):
            rows = rows_of(d, log)
            other = self.other[name][log]
            for i, r in enumerate(rows):
                if r["type"] not in ("roles", "change", "accept", "decline"):
                    continue
                tag = "%s row %d (%s)" % (log, i, r["type"])
                out.append(("drop " + tag, log, rows[:i] + rows[i + 1:]))
                for j in sorted({0, 1, i - 1, i + 1, len(rows) - 1}):
                    if 0 <= j < len(rows) and j != i:
                        moved = rows[:i] + rows[i + 1:]
                        moved.insert(j, r)
                        out.append(("move %s to %d" % (tag, j), log, moved))
                if i < len(other) and other[i] != r:        # (where the two share the row, that is the other itself)
                    out.append(("%s into the other history at its place" % tag, log, other[:i] + [r] + other[i + 1:]))
                out.append(("%s after the other history" % tag, log, other + [r]))
                if i < len(other) and other[i] != r:
                    out.append(("the other history's row %d in place of %s" % (i, tag), log,
                                rows[:i] + [other[i]] + rows[i + 1:]))
        return d, out

    def test_every_decision_row_dropped_moved_or_recombined_fails(self):
        """D14's stricter pass line, generated over both examples. A result that is a prefix of a real history (a
        cut, the one change SPEC section 16 leaves to the log key) must be caught by --known instead.
        MUST: APR-12, ROLE-6, ROLE-8, GROW-2, GROW-5, LOCK-3, VER-3"""
        tried = cuts = 0
        cut_cases = []
        for name, (data, seed, _) in self.examples.items():
            base, cases = self.cases(name)
            honest = {log: rows_of(base, log) for log in ("lock", "growth")}
            for what, log, rows in cases:
                hist = [honest[log], self.other[name][log]]
                with self.subTest(disc=name, case=what):
                    d = self.fresh()
                    shutil.copytree(base, d)
                    write_rows(d, log, rows)
                    rep = F.run_check(resign(d, seed, [log]))
                    norm = [dict(r, seq=0, prev="") for r in rows_of(d, log)]
                    prefix = any(len(rows) <= len(h) and norm == [dict(x, seq=0, prev="") for x in h[:len(rows)]]
                                 for h in hist)
                    if prefix:
                        # a cut back to a prefix of a real history (the one change section 16 leaves to the log
                        # key): if it passes, --known with the honest checkpoint catches it
                        if rep.result != "fails":
                            known = F._rb(os.path.join(base, fmt.checkpoint_path(log, len(honest[log]))))
                            rep2 = F.run_check(resign(d, seed, []), known=[known])
                            self.assertEqual(rep2.result, "diverged", "%s: a cut --known does not catch" % what)
                        cuts += 1
                        cut_cases.append("%s: %s" % (name, what))
                        continue
                    self.assertEqual(rep.result, "fails", "%s %s passed: %s" % (name, what, rep.result))
                    self.assertTrue(BINDING & {f.must for f in rep.failures}, "%s %s: %s" % (
                        name, what, sorted({f.must for f in rep.failures})))
                    tried += 1
        self.assertGreater(tried, 60)
        self.assertLessEqual(cuts, 6, cut_cases)

    def test_a_dropped_middle_decision_breaks_the_next_one(self):
        """The binding itself: a middle lock decision dropped and the log re-chained, every later decision kept,
        fails at the next decision's after_row (a01's case a, a01b's dropped removal).
        MUST: APR-12"""
        data, seed, _ = self.examples["agent"]
        d = self.fresh()
        F.unpack(data, d)
        lock = rows_of(d, "lock")
        write_rows(d, "lock", lock[:2] + lock[3:])          # paper:reaches-for.md's first change dropped
        F._wb(os.path.join(d, "papers", "reaches-for.md"), b"")
        os.remove(os.path.join(d, "papers", "reaches-for.md"))
        rep = F.run_check(resign(d, seed, ["lock"]))
        self.assertTrue(any(f.must == "APR-12" and "after_row" in f.msg and "lock row 2" in f.msg
                            for f in rep.failures), [str(f) for f in rep.failures])


# ---------------------------------------------------------------- D14, round 3: a removed key

class RemovedKey(Work):
    """PREREG D14 (round 3): a key removed by a roles statement can approve nothing recorded after that statement, in
    either log, whatever time the writer gives the row (red team M2, a01b, a02)."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.K = F.test_seed("n3 approver K")
        cls.kkey = R.Key("ed25519", ed25519.public_key(cls.K))
        d = os.path.join(cls.tmp, "base")
        p = create(d, approvers=[cls.kkey])
        p.propose("first", b"first proposal\n", "caps", F.t(1000))
        cur = p.roles_in_force()
        owner = list(cur["owners"].values())
        p.change_roles(cur["log"], owner, owner, F.OWNER, F.t(5000))             # K removed
        p.change_caps({"hosts": 2}, F.OWNER, F.t(6000))                          # a later owner decision
        p.propose("second", b"second proposal\n", "caps", F.t(7000))
        p.propose("third", b"third proposal\n", "caps", F.t(8000))
        p.seal(F.HARNESS, F.BRAIN, F.t(9000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        cls.base = d
        cls.lock, cls.growth = rows_of(d, "lock"), rows_of(d, "growth")
        cls.agent = place.Place(d).agent()
        cls.removal = max(i for i, r in enumerate(cls.lock) if r["type"] == "roles")
        rep = checker.check(*checker.read_place(d))
        assert rep.failures == [], [str(f) for f in rep.failures]

    TIMES = (F.t(-10 ** 6), F.t(4999), F.t(5000), F.t(10 ** 9))

    def test_in_the_lock_log_wherever_and_whenever(self):
        """K's new change (the witnesses named), its decision naming the row before it, placed at every place after
        the removal (and before it, a02), with each time: every one fails.
        MUST: ROLE-6, APR-15, APR-12"""
        n = 0
        for at in range(1, len(self.lock) + 1):
            for t in self.TIMES:
                with self.subTest(at=at, time=t):
                    d = self.fresh()
                    shutil.copytree(self.base, d)
                    rows = [dict(r) for r in self.lock[:at]]
                    write_rows(d, "lock", rows)
                    prev = digests(rows_of(d, "lock"))[-1]
                    # the witnesses named: a target no later owner row changes, so only the binding can catch it
                    ws = [F.witness_vkey()]
                    row = {"type": "change", "time": t, "seq": 0, "prev": "",
                           "data": decide("change", {"target": "witnesses", "from": None, "to": R.value_digest(ws),
                                                     "value": ws}, self.K, t, self.agent, after_row=prev)}
                    write_rows(d, "lock", rows_of(d, "lock") + [row] + self.lock[at:])
                    rep = F.run_check(resign(d, F.LOG, ["lock"]))
                    self.assertEqual(rep.result, "fails")
                    if at > self.removal and at == len(self.lock):
                        # at the end, after the removal: its own approval fails, not only a later row
                        self.assertTrue(any(f.must == "APR-15" and "lock row %d" % at in f.msg
                                            for f in rep.failures), [str(f) for f in rep.failures])
                    n += 1
        self.assertGreater(n, 15)

    def test_in_the_growth_log_wherever_and_whenever(self):
        """K's new decision on a proposal, placed at every place of the growth log after the row the removal's
        growth_row names, naming each lock row as its lock_row, with each time: every one fails. (Before rc9's fix a
        growth row dated before the removal passed.)
        MUST: ROLE-6, ROLE-8, APR-15"""
        lock_digests = digests(self.lock)
        n = 0
        for at in range(1, len(self.growth) + 1):
            for li in range(len(self.lock)):
                for t in self.TIMES:
                    with self.subTest(at=at, lock_row=li, time=t):
                        d = self.fresh()
                        shutil.copytree(self.base, d)
                        rows = [dict(r) for r in self.growth[:at]]
                        props = [r for r in rows if r["type"] == "propose"]
                        target = props[-1]
                        write_rows(d, "growth", rows)
                        prev = digests(rows_of(d, "growth"))[-1]
                        data = {"id": target["data"]["id"], "sha256": target["data"]["sha256"]}
                        row = {"type": "accept", "time": t, "seq": 0, "prev": "",
                               "data": decide("accept", data, self.K, t, self.agent, after_row=prev,
                                              lock_row=lock_digests[li], target="caps")}
                        write_rows(d, "growth", rows_of(d, "growth") + [row] + self.growth[at:])
                        rep = F.run_check(resign(d, F.LOG, ["growth"]))
                        self.assertEqual(rep.result, "fails", "K's accept at growth row %d, lock_row %d, time %s"
                                         % (at, li, t))
                        n += 1
        self.assertGreater(n, 50)


# ---------------------------------------------------------------- D14, round 3: a disc begun again

class GenesisNonce(Work):
    def test_a_restarted_disc_has_another_agent_and_refuses_the_old_approvals(self):
        """PREREG D14 (round 3), reader M3: the first roles statement holds 128 random bits, so a disc begun again
        under the same id and keys has another agent value, and an approval from the first disc fails in the
        second.
        MUST: ROLE-3, APR-11"""
        d1, d2 = self.fresh(), self.fresh()
        p1 = place.Place.create(d1, "example-disc", F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS,
                                F.BRAIN, F.t(0))
        p2 = place.Place.create(d2, "example-disc", F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS,
                                F.BRAIN, F.t(0))
        self.assertNotEqual(p1.agent(), p2.agent())
        st = rows_of(d1, "lock")[0]["data"]
        self.assertRegex(st["genesis_nonce"], r"\A[0-9a-f]{32}\Z")
        p1.change_caps({"hosts": 1}, F.OWNER, F.t(1000))
        theirs = rows_of(d1, "lock")[-1]
        write_rows(d2, "lock", rows_of(d2, "lock") + [theirs])
        F._wb(os.path.join(d2, "lock", "caps.json"), jcs.dumps({"hosts": 1}))
        rep = F.run_check(resign(d2, F.LOG, ["lock"]))
        self.assertIn("APR-11", {f.must for f in rep.failures}, [str(f) for f in rep.failures])

    def test_the_nonce_is_in_the_first_statement_only_and_in_its_form(self):
        """ROLE-3: the first roles statement holds genesis_nonce, 32 lowercase hex digits; a later one holds none.
        MUST: ROLE-3"""
        d = self.fresh()
        create(d)
        lock = rows_of(d, "lock")
        for name, change, text in (("missing", lambda s: s.pop("genesis_nonce"), "no genesis_nonce"),
                                   ("upper case", lambda s: s.update(genesis_nonce=s["genesis_nonce"].upper()),
                                    "32 lowercase hex"),
                                   ("short", lambda s: s.update(genesis_nonce="ab" * 8), "32 lowercase hex")):
            with self.subTest(name):
                e = self.fresh()
                shutil.copytree(d, e)
                st = R.statement(lock[0]["data"])
                change(st)
                rows = [dict(lock[0], data=decide("roles", st, F.OWNER, lock[0]["time"], R.agent_of(st)))] + lock[1:]
                write_rows(e, "lock", rows)
                rep = F.run_check(resign(e, F.LOG, ["lock"]))
                self.assertTrue(any(f.must == "ROLE-3" and text in f.msg for f in rep.failures),
                                [str(f) for f in rep.failures])
        p = place.Place(d)
        cur = p.roles_in_force()
        p.change_roles(cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()), F.OWNER, F.t(10))
        self.assertNotIn("genesis_nonce", rows_of(d, "lock")[-1]["data"])
        lock = rows_of(d, "lock")
        st = dict(R.statement(lock[-1]["data"]), genesis_nonce="0" * 32)
        rows = lock[:-1] + [dict(lock[-1], data=decide("roles", st, F.OWNER, lock[-1]["time"], p.agent(),
                                                        after_row=lock[-1]["prev"], previous=lock[0]["data"]))]
        write_rows(d, "lock", rows)
        rep = F.run_check(resign(d, F.LOG, ["lock"]))
        self.assertTrue(any(f.must == "ROLE-3" and "only the first" in f.msg for f in rep.failures))


# ---------------------------------------------------------------- the decision object's new fields

class PlaceFields(Work):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.base = os.path.join(cls.tmp, "base")
        F.build(cls.base, record_rows=8, every=4, cosign=False)
        cls.agent = place.Place(cls.base).agent()

    def copy(self):
        d = self.fresh()
        shutil.copytree(self.base, d)
        return d

    def test_fields_by_row_type(self):
        """APR-10: after_row in every decision; lock_row in a growth decision's only; growth_row in a roles
        statement's only. A change whose decision holds lock_row fails.
        MUST: APR-10"""
        lock, growth = rows_of(self.base, "lock"), rows_of(self.base, "growth")
        self.assertIn("growth_row", lock[0]["data"]["decision"])
        self.assertNotIn("lock_row", lock[0]["data"]["decision"])
        for r in lock[1:]:
            self.assertEqual(r["data"]["decision"]["after_row"], r["prev"])
            self.assertNotIn("lock_row", r["data"]["decision"])
            self.assertNotIn("growth_row", r["data"]["decision"])
        for r in growth:
            if r["type"] in ("accept", "decline"):
                self.assertIn(r["data"]["decision"]["lock_row"], digests(lock))
        d = self.copy()
        rows = rows_of(d, "lock")
        r = rows[-1]
        key = R.LocalKey("ed25519", F.OWNER)
        dec = R.make_decision(R.expected("change", R.statement(r["data"]), after_row=r["prev"]), self.agent,
                              r["time"], R.later(r["time"], 10), key=key, lock_row=fmt.GENESIS)
        rows[-1] = dict(r, data=dict(R.statement(r["data"]), decision=dec, approval=key.approve(A.decision_hash(dec))))
        write_rows(d, "lock", rows)
        rep = F.run_check(resign(d, F.LOG, ["lock"]))
        self.assertTrue(any(f.must == "APR-10" and "lock_row" in f.msg for f in rep.failures))

    def test_growth_row_must_name_a_growth_row(self):
        """ROLE-8: a roles statement whose growth_row names no row of the growth log fails; so does one that names an
        earlier growth row than the statement before it; and a growth decision recorded after a roles statement was
        approved, but naming a lock row before it, fails.
        MUST: ROLE-8"""
        d = self.copy()
        p = place.Place(d)
        cur = p.roles_in_force()
        p.change_roles(cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()), F.OWNER,
                       F.t(10 ** 9))
        lock = rows_of(d, "lock")
        st = R.statement(lock[-1]["data"])
        for gr, text in ((fmt.digest(b"no growth row"), "names no row of the growth log"),):
            e = self.fresh()
            shutil.copytree(d, e)
            rows = lock[:-1] + [dict(lock[-1], data=decide("roles", st, F.OWNER, lock[-1]["time"], self.agent,
                                                            after_row=lock[-1]["prev"], growth_row=gr,
                                                            previous=lock[0]["data"]))]
            write_rows(e, "lock", rows)
            rep = F.run_check(resign(e, F.LOG, ["lock"]))
            self.assertTrue(any(f.must == "ROLE-8" and text in f.msg for f in rep.failures),
                            [str(f) for f in rep.failures])
        # a growth decision made before that roles statement (its lock_row before it) and recorded after it
        g = rows_of(d, "growth")
        q = place.Place(d)
        q.propose("late", b"late\n", "caps", F.t(10 ** 9 + 1))
        g = rows_of(d, "growth")
        before = digests(lock)[-2]
        row = {"type": "decline", "time": F.t(10 ** 9 + 2), "seq": 0, "prev": "",
               "data": decide("decline", {"id": "late", "sha256": g[-1]["data"]["sha256"]}, F.OWNER,
                              F.t(10 ** 9 + 2), self.agent, after_row=digests(g)[-1], lock_row=before,
                              target="caps")}
        write_rows(d, "growth", g + [row])
        rep = F.run_check(resign(d, F.LOG, ["growth", "lock"]))
        self.assertTrue(any(f.must == "ROLE-8" and "overtaken" in f.msg for f in rep.failures),
                        [str(f) for f in rep.failures])

    def test_the_writer_refuses_a_decision_overtaken_by_another_row(self):
        """APR-16, stranger and red team: trigpoint-disc decision prints a decision naming the log's last row; if
        another row is written to that log first, recording the approval is refused, saying to make the decision
        again, and nothing is written.
        MUST: APR-16, APR-12"""
        d = self.copy()
        caps = os.path.join(d, "..", "n3-caps-%d.json" % self.n)
        F._wt(caps, '{"hosts": 3}')
        r = run_bin("trigpoint-disc", "decision", "caps", d, "--file", caps, "--time", F.t(10 ** 9))
        self.assertEqual(r.returncode, 0, r.stderr)
        obj = json.loads(r.stdout)
        p = place.Place(d)
        p.change_paper("map.md", b"# Map\n\nanother\n", F.OWNER, F.t(10 ** 9))       # another row first
        key = R.LocalKey("ed25519", F.OWNER)
        obj["approval"] = key.approve(A.decision_hash(obj["decision"]))
        appr = os.path.join(d, "..", "n3-appr-%d.json" % self.n)
        F._wt(appr, json.dumps(obj))
        before = {k: F._rb(os.path.join(d, k)) for k in ("logs/lock.jsonl", "lock/caps.json")}
        r = run_bin("trigpoint-disc", "caps", d, "--file", caps, "--approval", appr, "--time", F.t(10 ** 9 + 1))
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"made again", r.stderr)
        self.assertEqual({k: F._rb(os.path.join(d, k)) for k in before}, before)


# ---------------------------------------------------------------- red team M3: trust --disc

class TrustNeedsARolesChain(Work):
    def test_a_disc_with_no_lock_log_is_not_trusted(self):
        """Red team M3 (a04): a disc whose lock log was removed, its other checkpoints and manifest signed with
        someone else's key: trust --disc refuses it, the checker citing ROLE-3; the honest disc is trusted.
        MUST: WTN-1, ROLE-3"""
        d = self.fresh()
        create(d)
        place.Place(d).checkpoint(F.LOG)
        place.Place(d).sign(F.LOG)
        evil = F.test_seed("n3 someone else's log key")
        e = self.fresh()
        shutil.copytree(d, e)
        p = F.holder(e)                          # its settings read while the lock log is there
        os.remove(os.path.join(e, "logs", "lock.jsonl"))
        shutil.rmtree(os.path.join(e, "witness", "lock"))
        p.settings["log"] = note.b64encode(ed25519.public_key(evil))
        for log in ("record", "growth"):
            shutil.rmtree(os.path.join(e, "witness", log), ignore_errors=True)
            p.checkpoint(evil, logs=[log])
        files = p.member_files()
        mb = jcs.dumps(p.build_manifest(False, files))
        sig = note.sign_note(fmt.manifest_sig_text(p.disc, mb), [note.Signer(fmt.manifest_key_name(p.disc), evil)])
        F._wb(os.path.join(e, "manifest.json"), mb)
        F._wb(os.path.join(e, "manifest.sig"), sig)
        rep = checker.check(*checker.read_place(e))
        self.assertIn("ROLE-3", {f.must for f in rep.failures})
        with self.assertRaises(ValueError) as cm:
            witness.disc_origins(e)
        self.assertIn("ROLE-3", str(cm.exception))
        self.assertEqual(len(witness.disc_origins(d)), 3)          # the honest disc: trusted


# ---------------------------------------------------------------- red team M4: approve

class ApproveRefuses(Work):
    def test_approve_never_signs_with_the_log_key_or_a_witness_key(self):
        """Red team M4 (a05): a log key made with keygen --role owner (named .../owner) and used as init's log key;
        approve refuses it, and a witness key, and a key that is not an approver at the decision's place, before it
        signs anything, judging by the key and the roles facts that decision prints beside the decision; a decision
        file without those facts is refused too.
        MUST: APR-16, ROLE-4, WTN-6"""
        t = self.fresh()
        os.makedirs(t)
        run = lambda *a: run_bin("trigpoint-disc", *a, cwd=t)       # noqa: E731
        self.assertEqual(run("keygen", "k", "--disc", "rt").returncode, 0)
        self.assertEqual(run("keygen", "--disc", "rt", "--out", "daemon", "--role", "owner").returncode, 0)
        self.assertEqual(run("keygen", "--disc", "rt", "--out", "stranger", "--role", "approver").returncode, 0)
        for n, c in (("c.md", "# c\n"), ("caps.json", '{"hosts":1}'), ("caps2.json", '{"hosts":2}'),
                     ("refl.json", '{"trigger":{"rows":1000},"min_gap_s":3600,"max_gap_s":604800,"budget":{"n":1},"lands_in":"growth"}')):
            F._wt(os.path.join(t, n), c)
        dig = fmt.digest(b"x")
        r = run("init", "p", "--disc", "rt", "--owner-key", "k/owner.key", "--log-key", "daemon.key", "--paper",
                "c.md=c.md", "--caps", "caps.json", "--reflection", "refl.json", "--harness", "h=" + dig,
                "--brain", "b=" + dig, "--time", "2026-11-26T00:00:00.000Z")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run("decision", "caps", "p", "--file", "caps2.json", "--time", "2026-11-26T00:01:00.000Z")
        self.assertEqual(r.returncode, 0, r.stderr)
        F._wb(os.path.join(t, "dec.json"), r.stdout)
        r = run_bin("trigpoint-witness", "keygen", "w.example.invalid", os.path.join(t, "w.key"))
        self.assertEqual(r.returncode, 0, r.stderr)
        for key, why in (("daemon.key", b"log key"), ("w.key", b"witness"), ("stranger.key", b"do not authorise")):
            with self.subTest(key=key):
                r = run("approve", "dec.json", "--key", key, "--out", "a-%s.json" % key)
                self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
                self.assertIn(why, r.stderr)
                self.assertFalse(os.path.exists(os.path.join(t, "a-%s.json" % key)))
        obj = json.loads(F._rb(os.path.join(t, "dec.json")))
        obj.pop("roles", None)
        F._wt(os.path.join(t, "bare.json"), json.dumps(obj))
        r = run("approve", "bare.json", "--key", "k/owner.key", "--out", "a-bare.json")
        self.assertEqual(r.returncode, 1)
        self.assertFalse(os.path.exists(os.path.join(t, "a-bare.json")))
        r = run("approve", "dec.json", "--key", "k/owner.key", "--out", "a-owner.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run("caps", "p", "--file", "caps2.json", "--approval", "a-owner.json", "--time", "2026-11-26T00:02:00.000Z")
        self.assertEqual(r.returncode, 0, r.stderr)


# ---------------------------------------------------------------- red team M5: linear roles lookup

class CountingList(list):
    """A list that counts how many of its items are read."""
    reads = 0

    def __iter__(self):
        for x in list.__iter__(self):
            CountingList.reads += 1
            yield x

    def __getitem__(self, i):
        CountingList.reads += 1
        return list.__getitem__(self, i)


class LinearRolesLookup(Work):
    def test_roles_in_force_for_growth_decisions_cost_linear_work(self):
        """Red team M5 (a11 part 2): with R roles rows and G growth decisions, finding the roles in force for every
        growth decision reads O(R + G) roles entries, not R x G. Counted, not timed.
        MUST: ROLE-6"""
        me = R.Key("ed25519", ed25519.public_key(F.OWNER)).entry()
        log = R.Key("ed25519", ed25519.public_key(F.LOG)).entry()

        def run(nr, ng):
            # usable roles statements (their approvals need not hold: a valid disc pays the same lookups)
            lock = [{"type": "roles", "time": F.t(i),
                     "data": dict({"disc": "example-disc", "profile": "agent", "seq": i, "log": log, "owners": [me],
                                   "approvers": [me], "decision": {}, "approval": {}},
                                  **({"genesis_nonce": "0" * 32} if i == 0 and PLACED else {}))}
                    for i in range(nr)]
            d = self.fresh()
            create(d)
            write_rows(d, "lock", lock)
            last = digests(rows_of(d, "lock"))[-1]
            growth = [{"type": "propose", "time": F.t(nr + 1), "data": {"id": "p", "sha256": fmt.digest(b"p"),
                                                                       "target": "caps"}}]
            growth += [{"type": "accept", "time": F.t(nr + 2 + j),
                        "data": {"id": "p", "sha256": fmt.digest(b"p"), "decision": {"lock_row": last},
                                 "approval": {}}} for j in range(ng)]
            write_rows(d, "growth", growth)
            orig = checker.Chain.__init__

            def init(chain):
                orig(chain)
                chain.entries = CountingList()
            CountingList.reads = 0
            with mock.patch.object(checker.Chain, "__init__", init), \
                    mock.patch.object(checker, "_approved", lambda *a, **k: False):
                checker.check(*checker.read_place(d))
            return CountingList.reads
        small, big = run(40, 40), run(160, 160)
        self.assertLess(big, small * 6, (small, big))       # four times the disc: at most about four times the reads


# ---------------------------------------------------------------- red team M6: refusal record caps

class RefusalCaps(Work):
    def test_a_strangers_flood_leaves_room_for_a_real_fork(self):
        """Red team M6 (a08b): a stranger holding only the public checkpoints can spend at most one `inconsistent`
        record per checkpoint the witness has held; and however many it spends, a real fork afterwards still leaves
        a `fork` record.
        MUST: WTN-7"""
        d = self.fresh()
        create(d)
        p = place.Place(d)
        for i in range(6):
            p.append("record", "step", {"i": i}, F.t(100 + i))
            p.checkpoint(F.LOG, logs=["record"])
        sizes = p.checkpoint_sizes("record")
        state = self.fresh()
        ticks = iter(range(1800000000, 1900000000))
        w = witness.Witness(state, note.Signer("w.example.invalid", F.test_seed("n3 witness")), lambda: next(ticks))
        origin = fmt.origin("example-disc", "record")
        w.trust(origin, fmt.log_verifier("example-disc", "record", ed25519.public_key(F.LOG)).vkey())
        junk = [b"\x00" * 32]
        cp = {s: F._rb(os.path.join(d, fmt.checkpoint_path("record", s))) for s in sizes}
        with mock.patch.object(witness, "MAX_REFUSALS", 3):
            w.add_checkpoint(witness.make_request(0, [], cp[sizes[0]]))
            for held, nxt in zip(sizes, sizes[1:]):
                for later in [s for s in sizes if s > held]:      # every later checkpoint, a junk proof each
                    with self.assertRaises(witness.Refused):
                        w.add_checkpoint(witness.make_request(held, junk, cp[later]))
                w.add_checkpoint(witness.request_for(d, "record", held, nxt))
            kept = w.refusals(origin)
            self.assertLessEqual(len(kept), 3)                      # one per held size, up to the bound
            held = sizes[-1]
            other = note.sign_note(note.format_checkpoint(origin, held, b"\x07" * 32), [note.Signer(origin, F.LOG)])
            with self.assertRaises(witness.Refused) as cm:
                w.add_checkpoint(witness.make_request(held, [], other))
            self.assertEqual(cm.exception.reason, "fork")
            self.assertIsNotNone(cm.exception.record, cm.exception.message)


# ---------------------------------------------------------------- reader M7: --owner names

class OwnerPinNames(Work):
    def test_an_owner_verifier_key_named_otherwise_is_not_a_pin(self):
        """Reader M7: an --owner verifier key whose name is not trigpoint/<id>/owner is not a pin (exit 2, VER-7);
        one of that form for another disc id is diverged (VER-2).
        MUST: VER-7, VER-2"""
        pub = ed25519.public_key(F.OWNER)
        with self.assertRaises(checker.UsageError):
            checker.Pins(owner=note.Verifier("alice", pub).vkey())
        with self.assertRaises(checker.UsageError):
            checker.Pins(owner=note.Verifier("trigpoint/Bad_Id/owner", pub).vkey())
        d = self.fresh()
        create(d)
        place.Place(d).checkpoint(F.LOG)
        place.Place(d).sign(F.LOG)
        rep = checker.check(*checker.read_place(d), owner=note.Verifier("trigpoint/another-disc/owner", pub).vkey())
        self.assertEqual(rep.result, "diverged")
        r = run_bin("trigpoint-verify", d, "--owner", note.Verifier("alice", pub).vkey())
        self.assertEqual(r.returncode, 2)


# ---------------------------------------------------------------- reader M4: the history line

class HistoryLine(Work):
    def test_the_history_line_is_given_whenever_a_log_is_not_witnessed(self):
        """Reader M4: VER-5's "History before anyone outside looked" line is given whenever a log with rows is not
        witnessed: with --owner alone (saying the pin binds which key signed it, not its history), and when some
        logs are witnessed and another is unanchored.
        MUST: VER-5"""
        d = self.fresh()
        F.build(d, record_rows=8, every=4, cosign=True)
        owner = note.Verifier(fmt.owner_key_name("example-disc"), ed25519.public_key(F.OWNER)).vkey()
        rep = checker.check(*checker.read_place(d), owner=owner)
        self.assertTrue(any("not its history" in c for c in rep.cannot), rep.cannot)
        e = self.fresh()
        shutil.copytree(d, e)
        p = place.Place(e)
        p.append("extra", "step", {"n": 1}, F.t(10 ** 8))      # a log of its own, which no witness has seen
        p.checkpoint(F.LOG, logs=["extra"])
        p.sign(F.LOG)
        rep = checker.check(*checker.read_place(e), witnesses=[F.witness_vkey()])
        un = sorted(n for n, i in rep.logs.items() if i.status == "unanchored")
        self.assertEqual(un, ["extra"], {n: i.status for n, i in rep.logs.items()})
        self.assertIn("witnessed", {i.status for i in rep.logs.values()})
        self.assertTrue(any(c.startswith("history") and "extra" in c for c in rep.cannot), rep.cannot)


# ---------------------------------------------------------------- stranger 6: a missing file

class MissingFiles(Work):
    def test_a_missing_file_gives_a_sentence_in_every_command(self):
        """Stranger 6: a path that does not exist gives a full sentence, never Python's raw [Errno 2] line, in every
        command."""
        t = self.fresh()
        os.makedirs(t)
        d = self.fresh()
        create(d)
        for name, args in (("trigpoint-disc", ["approve", "nothere.json", "--key", "nothere.key"]),
                           ("trigpoint-disc", ["caps", d, "--file", "nothere.json", "--owner-key", "k"]),
                           ("trigpoint-disc", ["import", "nothere.disc", "x"]),
                           ("trigpoint-witness", ["cosign", "nothere-state", "nothere.req", "--key", "nothere"]),
                           ("trigpoint-verify", ["nothere.disc"]),
                           ("trigpoint-leakprobe", ["--hosts", "nothere.txt", "--list-hosts"])):
            with self.subTest(cmd=name, args=args[0]):
                r = run_bin(name, *args, cwd=t)
                self.assertNotEqual(r.returncode, 0)
                self.assertNotIn(b"[Errno", r.stderr, r.stderr)
                self.assertNotIn(b"Traceback", r.stderr)


# ---------------------------------------------------------------- the words (reader H1, M1, M6; stranger 1 to 4)

class Words(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as f:
            cls.spec = f.read()
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            cls.readme = f.read()

    def flat(self, s):
        return re.sub(r"\s+", " ", s)

    def test_what_an_approval_shows(self):
        """Reader H1: no sentence says a passkey approval shows an authenticator, a page or a present person; section
        16 says no attestation is checked, for es256 too."""
        for text in (self.flat(self.spec), self.flat(self.readme)):
            self.assertNotIn("an authenticator registered for that domain signed for a page", text)
            self.assertNotIn("stands for a person who was present", text)
            self.assertIn("No attestation is checked", text)
            self.assertIn("does not show that its key lives in a Secure Enclave", text)

    def test_exit_1_is_the_word_fails(self):
        """Reader M1: no sentence says exit 1 always means that the disc fails a check."""
        for text in (self.flat(self.spec), self.flat(self.readme)):
            self.assertNotIn("exit 1 always means", text)
            self.assertNotIn("1 only when the export fails a check", text)
        self.assertIn("exit 1 means the word *fails*", self.flat(self.readme))

    def test_readme_intro_says_the_device_routes_were_not_used(self):
        """Reader M6."""
        intro = self.flat(self.readme.split("## Install")[0])
        # round 7 (reader L4): the README says what section 16 says, in the same terms
        self.assertIn("no Apple device, and no real passkey, was used with this release to make an approval of a "
                      "decision", intro)
        # the release's daemon has the page that registers a passkey and asks it to sign (a preview)
        self.assertIn("in this release that is the daemon's local page, a preview", intro)
        self.assertNotIn("this release includes neither", intro)

    def test_readme_says_what_the_stranger_asked(self):
        """Stranger 1 to 4: a decision's 10 minutes and --minutes, the approving commands decision takes, roles
        --add-approver, and a key entry for an extra approver's custody."""
        text = self.flat(self.readme)
        # round 4 (reader M3): the 10 minutes are an expiry the decision carries, which binds an honest writer only
        self.assertIn("A decision expires 10 minutes after it was made, unless", text)       # round 7 wording
        self.assertIn("`--minutes N`", text)
        self.assertIn("`change`, `caps`, `reflection`, `witnesses`, `roles` or `decide`", text)
        self.assertIn("roles mine --add-approver", text)
        self.assertIn("**key entry**", text)


if __name__ == "__main__":
    unittest.main()
