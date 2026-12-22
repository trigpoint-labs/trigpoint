# SPDX-License-Identifier: Apache-2.0
"""Review round 5 (rc11) red-team fixes (review/n5/REPORT_REDTEAM.md). Each test fails on the tree of v0.1-rc11
(main 3186935), unless its docstring says it records what both trees share.
"""
import contextlib
import importlib.util
import io
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from trigpoint_disc import approval as A
from trigpoint_disc import check as checker
from trigpoint_disc import cli, ed25519, fmt, jcs, note, place, witness
from trigpoint_disc import roles as R
from tests import fixture as F

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "examples")


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_bin(name, *args, cwd=None, stdin=None, timeout=120):
    return subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", name)] + list(args), cwd=cwd,
                          capture_output=True, timeout=timeout, input=stdin)


def run_cli(*args):
    """trigpoint-disc in this process: (exit status, standard output, standard error)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(args))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def run_witness(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = witness.main(list(args))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def cited(rep):
    return {f.must for f in rep.failures}


def check_place(d, **kw):
    disc, rep = checker.read_place(d)
    return checker.check(disc, rep, **kw)


def flat(s):
    return re.sub(r"\s+", " ", s)


def text_of(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as f:
        return f.read()


# ---------------------------------------------------------------- M1: ROLE-4 across the roles history

AGENT_EX = _load("make_example_agent_n5rt", "tools/make_example_agent.py")
SEALED_EX = _load("make_example_sealed_run_n5rt", "tools/make_example_sealed_run.py")
FRESH = F.test_seed("n5rt fresh key")


def _key(seed):
    return R.Key("ed25519", ed25519.public_key(seed))


def _by_hand(p, log_key, owners, approvers, owner_seed, time):
    """A roles statement written with the writer's ROLE-4 history check switched off: what a hostile writer can
    put in a lock log. The checker's own check is left on."""
    real = R.history_problems
    with mock.patch.object(R, "history_problems", lambda *a, **k: []):
        try:
            p.change_roles(log_key, owners, approvers, R.Propose(time, R.later(time, 10), R.random_nonce()), time)
        except place.Proposed as e:
            dec = e.decision
        appr = R.LocalKey("ed25519", owner_seed).approve(A.decision_hash(dec))
        place.Place(p.path).change_roles(log_key, owners, approvers, R.Given(dec, appr), time)
    assert R.history_problems is real


class RoleFourAcrossHistory(unittest.TestCase):
    """Red team M1: a key that is or ever was an owner or approver is never named the log key by a later roles
    statement, and a key that is or ever was the log key is never named an owner or approver (ROLE-4)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="n5rt-m1-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _handover(self):
        d = os.path.join(self.tmp, "d")
        p = place.Place.create(d, "handover", F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS, F.BRAIN,
                               F.t(0), genesis_nonce=F.genesis_nonce("handover"))
        return d, p, _key(F.OWNER), _key(FRESH)

    def test_writer_refuses_former_owner_as_log_key_every_route(self):
        """ROLE-4: the writer refuses, before anything is signed, a roles statement naming a former owner as the log
        key: given the key file, asked to print the decision (trigpoint-disc decision), and given an approval made
        elsewhere."""
        d, p, old, new = self._handover()
        before = F._rb(os.path.join(d, "logs", "lock.jsonl"))
        with self.assertRaisesRegex(place.DiscError, "ROLE-4"):
            p.change_roles(old, [new], [new], F.OWNER, F.t(1000))
        with self.assertRaisesRegex(place.DiscError, "ROLE-4"):
            p.change_roles(old, [new], [new], R.Propose(F.t(1000), F.t(1600), R.random_nonce()), F.t(1000))
        with mock.patch.object(R, "history_problems", lambda *a, **k: []):
            with self.assertRaises(place.Proposed) as cm:
                p.change_roles(old, [new], [new], R.Propose(F.t(1000), F.t(1600), R.random_nonce()), F.t(1000))
        dec = cm.exception.decision
        appr = R.LocalKey("ed25519", F.OWNER).approve(A.decision_hash(dec))
        with self.assertRaisesRegex(place.DiscError, "ROLE-4"):
            place.Place(d).change_roles(old, [new], [new], R.Given(dec, appr), F.t(1000))
        self.assertEqual(F._rb(os.path.join(d, "logs", "lock.jsonl")), before)

    def test_checker_fails_former_owner_as_log_key(self):
        """ROLE-4: a hand-written hand-over (the old owner key named the log key, approved by it as owner) fails,
        with --owner pinned too; trust --disc refuses it."""
        d, p, old, new = self._handover()
        _by_hand(p, old, [new], [new], F.OWNER, F.t(1000))
        p = place.Place(d)
        p.checkpoint(F.OWNER, former_log_key=ed25519.public_key(F.LOG))     # the key replaced (ROLE-7, round 13)
        p.sign(F.OWNER, former_log_key=ed25519.public_key(F.LOG))
        rep = check_place(d, owner="ed25519:" + old.fingerprint)
        self.assertEqual(rep.result, "fails")
        self.assertEqual(cited(rep), {"ROLE-4"})
        self.assertTrue(any("roles statement 0 names among its owners" in str(f) for f in rep.failures))
        with self.assertRaises(witness.TrustRefused) as cm:
            witness.disc_origins(d)
        self.assertIn("ROLE-4", str(cm.exception))
        state = os.path.join(self.tmp, "ws")
        witness.make_state(state)
        rc, _, err = run_witness("trust", state, "--disc", d)
        self.assertEqual(rc, 1, err)
        self.assertIn("ROLE-4", err)

    def test_checker_fails_former_log_key_as_approver(self):
        """ROLE-4, the other way: a later roles statement names the old log key among its approvers, or its owners,
        with a new log key; it fails, and the writer refuses it."""
        for field in ("owners", "approvers"):
            with self.subTest(field=field):
                d = os.path.join(self.tmp, field)
                p = place.Place.create(d, "back", F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS,
                                       F.BRAIN, F.t(0), genesis_nonce=F.genesis_nonce("back"))
                me, lk = _key(F.OWNER), _key(F.LOG)
                owners, approvers = ([me, lk], [me]) if field == "owners" else ([me], [me, lk])
                with self.assertRaisesRegex(place.DiscError, "ROLE-4"):
                    p.change_roles(_key(FRESH), owners, approvers, F.OWNER, F.t(1000))
                _by_hand(place.Place(d), _key(FRESH), owners, approvers, F.OWNER, F.t(1000))
                p = place.Place(d)
                p.checkpoint(FRESH, former_log_key=ed25519.public_key(F.LOG))   # the key replaced (ROLE-7)
                p.sign(FRESH, former_log_key=ed25519.public_key(F.LOG))
                rep = check_place(d)
                self.assertEqual(cited(rep), {"ROLE-4"}, [str(f) for f in rep.failures])
                self.assertTrue(any("names as the log key" in str(f) for f in rep.failures))

    def test_generated_every_example_key_in_the_other_role(self):
        """ROLE-4, generated: for every key of both examples' roles statements, a later roles statement naming it in
        the other role (an owner or approver as the log key; the log key as an owner, and as an approver) is refused
        by the writer and fails the checker. An es256 or webauthn-es256 key cannot be a log key at all (ROLE-2)."""
        cases = 0
        for name, export, mod in (("agent", "agent/example-agent.disc", AGENT_EX),
                                  ("sealed-run", "sealed-run/example-sealed-run.disc", SEALED_EX)):
            data = F._rb(os.path.join(EX, export))
            base = os.path.join(self.tmp, name)
            F.unpack(data, base)
            p0 = place.Place(base)
            marks_log, marks_auth = {}, {}
            keys = {}
            for r in p0.roles_rows():
                parsed, _ = R.read_roles(r["data"])
                keys[parsed["log"].id] = (parsed["log"], "log")
                for field in ("owners", "approvers"):
                    for k in parsed[field].values():
                        keys.setdefault(k.id, (k, "auth"))
            cur, _ = R.read_roles(p0.roles_rows()[-1]["data"])
            owners, approvers = list(cur["owners"].values()), list(cur["approvers"].values())
            owner_seed = mod.OWNER
            self.assertIn(_key(owner_seed).id, cur["owners"])
            for kid, (k, role) in sorted(keys.items()):
                tries = ([("log", k, [_key(FRESH)], [_key(FRESH)])] if role == "auth" else
                         [("owner", _key(FRESH), owners + [k], approvers),
                          ("approver", _key(FRESH), owners, approvers + [k])])
                for label, log_key, ow, ap in tries:
                    cases += 1
                    with self.subTest(example=name, key=k.label, as_=label):
                        d = os.path.join(self.tmp, "%s-%d" % (name, cases))
                        shutil.copytree(base, d)
                        before = F._rb(os.path.join(d, "logs", "lock.jsonl"))
                        rule = "ROLE-4" if log_key.kind == "ed25519" else "ROLE-2"
                        with self.assertRaisesRegex(place.DiscError, rule):
                            place.Place(d).change_roles(log_key, ow, ap, owner_seed, AGENT_EX.t(10 ** 6))
                        self.assertEqual(F._rb(os.path.join(d, "logs", "lock.jsonl")), before)
                        if log_key.kind != "ed25519":
                            continue
                        _by_hand(place.Place(d), log_key, ow, ap, owner_seed, AGENT_EX.t(10 ** 6))
                        rep = check_place(d)
                        self.assertEqual(rep.result, "fails")
                        self.assertIn("ROLE-4", cited(rep))
        self.assertGreaterEqual(cases, 7)

    def test_history_problems_unit(self):
        """ROLE-4's history check, by itself: the first statement that names a key is the one cited."""
        o, a_, l1, l2 = (_key(F.test_seed(s)) for s in ("o", "a", "l1", "l2"))
        st0 = {"log": l1, "owners": {o.id: o}, "approvers": {a_.id: a_}}
        st1 = {"log": l2, "owners": {o.id: o}, "approvers": {a_.id: a_}}
        logs, auth = R.history_marks([st0, st1])
        self.assertEqual(R.history_problems(logs, auth, {"log": l2, "owners": {o.id: o}, "approvers": {a_.id: a_}}),
                         [])
        bad = R.history_problems(logs, auth, {"log": a_, "owners": {o.id: o}, "approvers": {l1.id: l1}})
        self.assertEqual([m for m, _ in bad], ["ROLE-4", "ROLE-4"])
        self.assertIn("roles statement 0 names among its approvers", bad[0][1])
        self.assertIn("roles statement 0 names as the log key", bad[1][1])

    def test_spec_says_so(self):
        """SPEC §1, §1.1, ROLE-4 and §16 state the rule over the whole roles history."""
        spec = flat(text_of("SPEC.md"))
        for s in ("is or ever was an owner or an approver", "is or ever was the log key"):
            self.assertTrue(s in spec, s)
        m = re.search(r"\*\*\[ROLE-4\]\*\*(.*?)\*\*\[ROLE-5\]\*\*", spec)
        self.assertTrue("any roles statement of the disc" in m.group(1), m.group(1))


# ---------------------------------------------------------------- M2: what a stranger can spend of a witness's records

class StrangerSpendsNoRewriteRecord(unittest.TestCase):
    """Red team M2: `inconsistent` refusal records are kept once per (origin, log key, size held, size refused, root
    refused), so a stranger's bad proof for a genuine public checkpoint cannot block the record of another root at
    that size; one is dropped when the witness cosigns the checkpoint it refused (WTN-7)."""

    ORIGIN = "trigpoint/example-disc/record"

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="n5rt-m2-")
        self.d = os.path.join(self.tmp, "d")
        F.build(self.d, record_rows=30, every=10, cosign=False)
        self.clock = [1000]
        self.w = witness.Witness(os.path.join(self.tmp, "ws"), F.witness_signer(), clock=lambda: self.clock[0])
        for origin, vk in witness.disc_origins(self.d):
            self.w.trust(origin, vk)
        self.w.add_checkpoint(self.req(0, 10))
        self.w.add_checkpoint(self.req(10, 20))
        # the log key's rewrite of the rows above 20: another root at size 30
        self.d2 = os.path.join(self.tmp, "d2")
        shutil.copytree(self.d, self.d2)
        path = os.path.join(self.d2, "logs", "record.jsonl")
        lines = F._rb(path).split(b"\n")[:-1]
        rows = [jcs.loads(x) for x in lines]
        rows[25]["data"]["bytes"] = 4242
        F.write_log_lines(self.d2, "record", F.rechain([jcs.dumps(r) for r in rows]))
        shutil.rmtree(os.path.join(self.d2, "witness", "record"))
        F.holder(self.d2).checkpoint(F.LOG, logs=["record"])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def req(self, old, size, d=None):
        return witness.request_for(d or self.d, "record", old, size)

    def bad_proof(self, d=None):
        old, proof, signed = witness.parse_request(self.req(20, 30, d))
        return witness.make_request(20, [os.urandom(32) for _ in proof] or [os.urandom(32)], signed)

    def refuse(self, body):
        with self.assertRaises(witness.Refused) as cm:
            self.w.add_checkpoint(body)
        return cm.exception

    def test_stranger_first_then_real_rewrite_keeps_a_record(self):
        """WTN-7: the stranger's bad proofs for the public size-30 checkpoint keep one record; the log key's
        rewritten size-30 checkpoint, refused 422 after them, gets a record of its own (the w02 sequence)."""
        for _ in range(4):
            e = self.refuse(self.bad_proof())
            self.assertEqual((e.status, e.reason), (422, "inconsistent"))
            self.assertIsNotNone(e.record)
        self.assertEqual(len(self.w.refusals(self.ORIGIN)), 1)
        e = self.refuse(self.bad_proof(self.d2))
        self.assertEqual((e.status, e.reason), (422, "inconsistent"))
        self.assertIsNotNone(e.record, e.message)
        self.assertEqual(len(self.w.refusals(self.ORIGIN)), 2)
        rec = witness.read_refusal(F._rb(e.record))
        self.assertEqual(note.parse_checkpoint(note.parse_note(fmt.read_note_field(rec["offered"]))[0]).root,
                         note.parse_checkpoint(note.parse_note(F._rb(os.path.join(
                             self.d2, "witness", "record", "30.note")))[0]).root)

    def test_cosigning_the_refused_checkpoint_drops_its_record(self):
        """WTN-7: the honest 20 -> 30 is cosigned after the stranger's bad proof; the stranger's record is dropped,
        the rewrite's record stays, and the held checkpoint is the honest one."""
        self.refuse(self.bad_proof())
        rewrite = self.refuse(self.bad_proof(self.d2)).record
        self.w.add_checkpoint(self.req(20, 30))
        self.assertEqual(self.w.load(self.ORIGIN)["size"], 30)
        self.assertEqual(self.w.refusals(self.ORIGIN), [rewrite])

    def test_dropped_when_reached_through_a_middle_size(self):
        """WTN-7: a record refused at size held 10 for the public size-30 checkpoint is dropped when the witness
        reaches 30 by way of 20: both of its checkpoints lie on the one history the witness cosigned along."""
        w = witness.Witness(os.path.join(self.tmp, "ws2"), F.witness_signer(), clock=lambda: self.clock[0])
        for origin, vk in witness.disc_origins(self.d):
            w.trust(origin, vk)
        w.add_checkpoint(self.req(0, 10))
        old, proof, signed = witness.parse_request(self.req(10, 30))
        with self.assertRaises(witness.Refused):
            w.add_checkpoint(witness.make_request(10, [os.urandom(32) for _ in proof], signed))
        self.assertEqual(len(w.refusals(self.ORIGIN)), 1)
        w.add_checkpoint(self.req(10, 20))
        self.assertEqual(len(w.refusals(self.ORIGIN)), 1)
        w.add_checkpoint(self.req(20, 30))
        self.assertEqual(w.refusals(self.ORIGIN), [])

    def test_a_record_from_an_earlier_trust_is_kept(self):
        """WTN-7: a record kept under a log key before the witness replaced that key, and later took it again, is
        not dropped when the new history's cosignature reaches its refused checkpoint."""
        rec = self.refuse(self.bad_proof()).record
        other = note.Verifier(self.ORIGIN, ed25519.public_key(F.OTHER)).vkey()
        mine = witness.disc_origins(self.d)
        mine = dict(mine)[self.ORIGIN]
        self.w.trust(self.ORIGIN, other, replace=True)
        self.w.trust(self.ORIGIN, mine, replace=True)
        self.assertFalse(os.path.exists(rec))
        self.w.add_checkpoint(self.req(0, 10))
        self.w.add_checkpoint(self.req(10, 30))
        kept = self.w.refusals(self.ORIGIN)
        self.assertEqual(len(kept), 1)
        self.assertEqual(witness.read_refusal(F._rb(kept[0]))["reason"], "inconsistent")

    def test_cap_per_reason_still_holds(self):
        """WTN-7: past the cap of `inconsistent` records a refusal keeps none, and says so; a fork still gets its
        record (the two reasons are counted apart)."""
        with mock.patch.object(witness, "MAX_REFUSALS", 1):
            self.refuse(self.bad_proof())
            e = self.refuse(self.bad_proof(self.d2))
            self.assertIsNone(e.record)
            self.assertIn("1 inconsistent records", e.message)
            d3 = os.path.join(self.tmp, "d3")
            shutil.copytree(self.d, d3)
            path = os.path.join(d3, "logs", "record.jsonl")
            rows = [jcs.loads(x) for x in F._rb(path).split(b"\n")[:-1]][:20]
            rows[19]["data"]["bytes"] = 1
            F.write_log_lines(d3, "record", F.rechain([jcs.dumps(r) for r in rows]))
            shutil.rmtree(os.path.join(d3, "witness", "record"))
            F.holder(d3).checkpoint(F.LOG, logs=["record"])
            e = self.refuse(witness.make_request(20, [], F._rb(os.path.join(d3, "witness", "record", "20.note"))))
            self.assertEqual(e.reason, "fork")
            self.assertIsNotNone(e.record)

    def test_spec_and_readme_say_what_a_stranger_can_spend(self):
        """WTN-7 and section 16 say what a stranger can and cannot spend; the old one-per-size-held rule is gone."""
        spec, readme = flat(text_of("SPEC.md")), flat(text_of("README.md"))
        m = re.search(r"\*\*\[WTN-7\]\*\*(.*?)\*\*\[WTN-9\]\*\*", spec)
        wtn7 = m.group(1)
        for s in ("What a stranger can spend.", "It cannot spend the record of a checkpoint it does not hold",
                  "it MUST drop that record"):
            self.assertTrue(s in wtn7, s)
        for text in (spec, readme):
            self.assertFalse("at most one `inconsistent` record per origin, log key and size held" in text)
            self.assertFalse("at most one `inconsistent` record for each log, log key and size held" in text)


# ---------------------------------------------------------------- a small disc made with the commands, for the CLI tests

def snapshot(d):
    out = {}
    for top, dirs, files in os.walk(d):
        for f in files:
            full = os.path.join(top, f)
            out[os.path.relpath(full, d)] = F._rb(full)
    return out


class Sandbox(unittest.TestCase):
    """A folder with keys (keys/), a disc made with trigpoint-disc init (mine), its files, a witness key and state."""

    @classmethod
    def setUpClass(cls):
        cls.W = tempfile.mkdtemp(prefix="n5rt-cli-")
        w = cls.W
        j = lambda *x: os.path.join(w, *x)          # noqa: E731
        cls.j = staticmethod(j)
        rc, out, err = run_cli("keygen", j("keys"), "--disc", "d1")
        assert rc == 0, err
        for name, text in (("p.md", "# stands\n"), ("caps.json", '{"spend":5}\n'), ("h.txt", "h\n"),
                           ("b.txt", "b\n"), ("refl.json",
                                              '{"trigger":{"rows":100},"min_gap_s":60,"max_gap_s":0,'
                                              '"budget":{"tokens":10},"lands_in":"growth"}\n'),
                           ("caps2.json", '{"spend":6}\n'), ("refl2.json",
                                                             '{"trigger":{"rows":200},"min_gap_s":60,"max_gap_s":0,'
                                                             '"budget":{"tokens":10},"lands_in":"growth"}\n')):
            with open(j(name), "w") as f:
                f.write(text)
        rc, out, err = run_cli("init", j("mine"), "--disc", "d1", "--owner-key", j("keys", "owner.key"), "--log-key",
                               j("keys", "log.key"), "--caps", j("caps.json"), "--reflection", j("refl.json"),
                               "--harness", "h=" + j("h.txt"), "--brain", "b=" + j("b.txt"), "--paper",
                               "p.md=" + j("p.md"))
        assert rc == 0, err
        rc, out, err = run_witness("keygen", "w.example", j("w.key"))
        assert rc == 0, err
        with open(j("w.vkey"), "w") as f:
            f.write(out)
        rc, out, err = run_witness("init", j("ws"))
        assert rc == 0, err
        rc, out, err = run_cli("keygen", "--disc", "d1", "--out", j("appr"), "--role", "approver")
        assert rc == 0, err

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.W, ignore_errors=True)

    def fresh_mine(self, name):
        d = self.j(name)
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(self.j("mine"), d)
        return d


# ---------------------------------------------------------------- M3: a place imported from a public export is not written

class PublicPlaceIsNotWritten(Sandbox):
    """Red team M3: every writing command refuses a place whose manifest is public, before writing, exit 1, one line
    (PUB-2, MAN-4); trigpoint-witness attach too, and it does not say to sign."""

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        j = cls.j
        rc, out, err = run_cli("export", j("mine"), j("pub.disc"), "--public", "--log-key", j("keys", "log.key"))
        assert rc == 0, err
        rc, out, err = run_cli("import", j("pub.disc"), j("pubplace"))
        assert rc == 0, err
        rc, out, err = run_cli("propose", j("mine"), "--id", "x", "--file", j("p.md"), "--target", "caps")
        assert rc == 0, err

    def commands(self, d):
        j, ok, lk = self.j, self.j("keys", "owner.key"), self.j("keys", "log.key")
        return {
            "sign": ["sign", d, "--log-key", lk],
            "checkpoint": ["checkpoint", d, "--log-key", lk],
            "append": ["append", d, "--type", "note", "--data", "{}"],
            "change": ["change", d, "--paper", "q.md", "--file", j("p.md"), "--owner-key", ok],
            "caps": ["caps", d, "--file", j("caps2.json"), "--owner-key", ok],
            "decide": ["decide", d, "--id", "x", "--accept", "--owner-key", ok],
            "roles": ["roles", d, "--add-approver", j("appr.vkey"), "--owner-key", ok],
            "reflection": ["reflection", d, "--file", j("refl2.json"), "--owner-key", ok],
            "witnesses": ["witnesses", d, "--witness", j("w.vkey"), "--owner-key", ok],
            "seal": ["seal", d, "--harness", "h=" + j("h.txt"), "--brain", "b=" + j("b.txt")],
            "propose": ["propose", d, "--id", "y", "--file", j("p.md"), "--target", "caps"],
            "decision": ["decision", "caps", d, "--file", j("caps2.json")],
        }

    def test_every_writing_command_refuses(self):
        """PUB-2, MAN-4: exit 1, one line naming the rule, the place unchanged, and it still passes."""
        d = self.j("pubplace")
        before = snapshot(d)
        for name, args in self.commands(d).items():
            with self.subTest(command=name):
                rc, out, err = run_cli(*args)
                self.assertEqual(rc, 1, (out, err))
                self.assertEqual(len(err.strip().splitlines()), 1, err)
                self.assertIn("public export", err)
                self.assertIn("PUB-2", err)
                self.assertIn("nothing was written", err)
                self.assertEqual(snapshot(d), before)
        self.assertNotEqual(check_place(d).result, "fails")

    def test_attach_refuses_and_does_not_say_sign(self):
        """PUB-2: trigpoint-witness attach on such a place exits 1, one line, and does not tell the user to sign."""
        d = self.j("pubplace")
        rc, out, err = run_witness("trust", self.j("ws"), "--disc", self.j("mine"))
        req = witness.request_for(self.j("mine"), "lock")
        line = witness.Witness(self.j("ws"), witness._signer(self.j("w.key")), create=False).add_checkpoint(req)
        with open(self.j("l.line"), "wb") as f:
            f.write(line)
        before = snapshot(d)
        rc, out, err = run_witness("attach", d, self.j("l.line"), "--log", "lock", "--witness", self.j("w.vkey"))
        self.assertEqual(rc, 1, (out, err))
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertIn("public export", err)
        self.assertNotIn("sign the manifest again", out + err)
        self.assertEqual(snapshot(d), before)

    def test_export_of_the_public_place(self):
        """PUB-2: export of the public place writes it as it is (it passes); export --public of it is an argument it
        cannot use (exit 2, one line), never a manifest naming no paper."""
        d = self.j("pubplace")
        rc, out, err = run_cli("export", d, self.j("pub-again.disc"))
        self.assertEqual(rc, 0, err)
        self.assertEqual(F._rb(self.j("pub-again.disc")), F._rb(self.j("pub.disc")))
        rc, out, err = run_cli("export", d, self.j("pub-again2.disc"), "--public", "--log-key",
                               self.j("keys", "log.key"))
        self.assertEqual(rc, 2, err)
        self.assertEqual(len(err.strip().splitlines()), 1, err)
        self.assertIn("without --public", err)
        self.assertFalse(os.path.exists(self.j("pub-again2.disc")))

    def test_the_full_place_is_still_written(self):
        """A control: the same command on the full place works (both trees)."""
        d = self.fresh_mine("full")
        rc, out, err = run_cli("append", d, "--type", "note", "--data", "{}")
        self.assertEqual(rc, 0, err)

    def test_readme_says_so(self):
        """README: a place imported from a public export cannot be written."""
        self.assertIn("imported from a public export holds no instructions", flat(text_of("README.md")))  # words, 11 Dec


# ---------------------------------------------------------------- M4: attach on a path that is no place

class AttachOnNoPlace(Sandbox):
    """Red team M4: trigpoint-witness attach on a path that is not a place exits 2 with one line, as every other
    command does."""

    def test_attach_no_place_exit_2(self):
        with open(self.j("l.line"), "wb") as f:
            f.write(b"x\n")
        afile = self.j("p.md")
        for path in (self.j("nonexistent"), afile, self.j("keys")):
            with self.subTest(path=path):
                rc, out, err = run_witness("attach", path, self.j("l.line"), "--log", "lock", "--witness",
                                           self.j("w.vkey"))
                self.assertEqual(rc, 2, (out, err))
                self.assertEqual(len(err.strip().splitlines()), 1, err)
                self.assertNotIn("refused", err)
                self.assertIn("nothing was written", err)


# ---------------------------------------------------------------- L1: text from a request, note, disc or file is escaped

BAD = "\u009b‮"                 # C1 CSI and RIGHT-TO-LEFT OVERRIDE, which NOTE-1 allows in a key name


class EscapedEverywhere(Sandbox):
    """Red team L1: every tool escapes control, C1 and bidirectional characters in what it prints, as the checker
    does (VER-9's rule), and what it prints is read back where another command takes it."""

    def assertClean(self, text):
        self.assertNotIn("\u009b", text)
        self.assertNotIn("‮", text)

    def test_cosign_refusal_escapes_the_key_name(self):
        """WTN-3: a request with two lines under one key name holding U+009B and U+202E is refused 400, and the name
        reaches the terminal escaped."""
        rc, out, err = run_witness("trust", self.j("ws"), "--disc", self.j("mine"))
        req = witness.request_for(self.j("mine"), "lock")
        name = ("w" + BAD).encode("utf-8")
        line = "— ".encode("utf-8") + name + b" " + note.b64encode(b"\x00" * 68).encode() + b"\n"
        with open(self.j("dup.req"), "wb") as f:
            f.write(req + line + line)
        r = run_bin("trigpoint-witness", "cosign", self.j("ws"), self.j("dup.req"), "--key", self.j("w.key"))
        err = r.stderr.decode("utf-8", "replace")
        self.assertEqual(r.returncode, 1, err)
        self.assertIn("refused 400", err)
        self.assertClean(err)
        self.assertIn("\\x9b\\u202e", err)

    def test_trust_show_latest_escape_an_origin(self):
        """WTN-1: an origin given to trust, show and latest is printed escaped."""
        state = self.j("ws-esc")
        witness.make_state(state)
        origin = "trigpoint/x" + BAD + "/record"
        vk = note.Verifier(origin, ed25519.public_key(F.LOG)).vkey()
        for args in (("trust", state, origin, vk), ("show", state), ("latest", state, origin),
                     ("latest", state, "nothing" + BAD)):
            with self.subTest(args=args[0]):
                r = run_bin("trigpoint-witness", *args)
                text = (r.stdout + r.stderr).decode("utf-8", "replace")
                self.assertClean(text)
                if args[0] != "show":
                    # round 8 (red team L3): trust refuses such an origin, naming it escaped (section 15.1), so show
                    # holds no state for it to print
                    self.assertIn("\\x9b\\u202e", text)

    def test_witness_keygen_refuses_a_name_it_would_print_escaped(self):
        """A witness key name with such a character could not be given back as printed: refused, exit 2, no file."""
        r = run_bin("trigpoint-witness", "keygen", "w" + BAD, self.j("bad.key"))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertClean(r.stderr.decode("utf-8", "replace"))
        self.assertFalse(os.path.exists(self.j("bad.key")))

    def test_decision_json_escapes_and_reads_back(self):
        """APR-10: a decline's reason with U+009B and U+202E is printed by decision as JSON \\u escapes, approve reads
        that file and writes the same escapes, and decide --approval records the reason as it was given."""
        d = self.fresh_mine("esc-decide")
        rc, out, err = run_cli("propose", d, "--id", "z", "--file", self.j("p.md"), "--target", "caps")
        self.assertEqual(rc, 0, err)
        r = run_bin("trigpoint-disc", "decision", "decide", d, "--id", "z", "--decline", "--reason", "no" + BAD)
        out = r.stdout.decode("utf-8")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertClean(out)
        self.assertIn("\\u009b\\u202e", out)
        with open(self.j("dec.json"), "w") as f:
            f.write(out)
        r = run_bin("trigpoint-disc", "approve", self.j("dec.json"), "--key", self.j("keys", "owner.key"), "--out",
                    self.j("appr.json"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertClean(F._rb(self.j("appr.json")).decode("utf-8"))
        rc, out, err = run_cli("decide", d, "--id", "z", "--decline", "--approval", self.j("appr.json"))
        self.assertEqual(rc, 0, err)
        row = place.Place(d).rows("growth")[-1]
        self.assertEqual(row["data"]["decision"]["reason"], "no" + BAD)

    def test_paths_are_escaped(self):
        """A path the user gives (keygen --out, init PLACE, export OUT) is printed escaped."""
        r = run_bin("trigpoint-disc", "keygen", "--disc", "d1", "--out", self.j("k" + BAD))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertClean(r.stdout.decode("utf-8"))
        r = run_bin("trigpoint-disc", "export", self.j("mine"), self.j("e" + BAD + ".disc"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertClean(r.stdout.decode("utf-8"))

    def test_data_to_a_terminal_is_escaped(self):
        """request, cosign and latest write signed bytes byte for byte to a file or pipe, and escaped to a
        terminal."""
        out = io.StringIO()
        out.isatty = lambda: True
        with contextlib.redirect_stdout(out):
            witness._write_data(("x" + BAD + "\n— y\n").encode("utf-8"))
        self.assertClean(out.getvalue())
        self.assertEqual(out.getvalue(), "x\\x9b\\u202e\n— y\n")

    def test_leakprobe_escapes_as_the_checker_does(self):
        """The leak probe's own copy of the escape set is the checker's."""
        from trigpoint_disc import leakprobe, verify
        self.assertEqual(leakprobe._UNSAFE, verify._UNSAFE)
        self.assertEqual(leakprobe._safe("a" + BAD), "a\\x9b\\u202e")


# ---------------------------------------------------------------- L2, L3, L4: output paths, stray files, FIFOs

class OutputsAndStrays(Sandbox):
    """Red team L2, L3, L4: no command writes an output inside a place (exit 2); sign refuses a place holding a
    file the checker refuses, or a file that is not regular, at once (exit 1, naming the rule); export never writes
    over a file without --force (exit 2)."""

    def test_outputs_inside_a_place_refused(self):
        """MEM-2: keygen DIR and --out, export, approve --out, init, import, trigpoint-witness keygen and init, and
        the leak probe's --out, given a path inside a place: exit 2, one line, nothing written."""
        d = self.fresh_mine("outs")
        r = run_bin("trigpoint-disc", "decision", "caps", d, "--file", self.j("caps2.json"))
        with open(self.j("outs-dec.json"), "wb") as f:
            f.write(r.stdout)
        before = snapshot(d)
        j = lambda *x: os.path.join(d, *x)        # noqa: E731
        cases = [
            ("trigpoint-disc", "approve", self.j("outs-dec.json"), "--key", self.j("keys", "owner.key"), "--out",
             j("appr.json")),
            ("trigpoint-disc", "keygen", j("keys2"), "--disc", "d1"),
            ("trigpoint-disc", "keygen", d, "--disc", "d1"),
            ("trigpoint-disc", "keygen", "--disc", "d1", "--out", j("keys2", "a")),
            ("trigpoint-disc", "export", self.j("mine"), j("x.disc")),
            ("trigpoint-disc", "export", d, j("logs", "lock.jsonl"), "--force"),
            ("trigpoint-disc", "init", j("inner"), "--disc", "d2", "--owner-key", self.j("keys", "owner.key"),
             "--log-key", self.j("keys", "log.key"), "--caps", self.j("caps.json"), "--reflection",
             self.j("refl.json"), "--harness", "h=" + self.j("h.txt"), "--brain", "b=" + self.j("b.txt"), "--paper",
             "p.md=" + self.j("p.md")),
            ("trigpoint-disc", "import", os.path.join(EX, "agent", "example-agent.disc"), j("inner")),
            ("trigpoint-witness", "keygen", "w2.example", j("w2.key")),
            ("trigpoint-witness", "init", j("ws2")),
            ("trigpoint-leakprobe", "--user", "nobody", "--out", j("leak.json")),
        ]
        for args in cases:
            with self.subTest(args=args[:2]):
                r = run_bin(*args)
                err = r.stderr.decode()
                self.assertEqual(r.returncode, 2, err)
                self.assertEqual(len(err.strip().splitlines()), 1, err)
                self.assertIn("inside the place", err)
                self.assertEqual(snapshot(d), before)

    def test_sign_refuses_stray_files(self):
        """MEM-2, MEM-5, MEM-6: sign refuses, exit 1 naming the rule, a place holding a key file, a stray file or an
        empty folder, and signs nothing."""
        for name, make, rule in (
                ("key file", lambda d: shutil.copytree(self.j("keys"), os.path.join(d, "keys2")), "MEM-"),
                ("stray file", lambda d: open(os.path.join(d, "notes.txt"), "w").close(), "MEM-2"),
                ("empty folder", lambda d: os.mkdir(os.path.join(d, "empty")), "MEM-6")):
            with self.subTest(name):
                d = self.fresh_mine("stray")
                make(d)
                before = snapshot(d)
                rc, out, err = run_cli("sign", d, "--log-key", self.j("keys", "log.key"))
                self.assertEqual(rc, 1, (out, err))
                self.assertEqual(len(err.strip().splitlines()), 1, err)
                self.assertIn(rule, err)
                self.assertIn("nothing was signed", err)
                self.assertEqual(snapshot(d), before)

    @unittest.skipUnless(hasattr(os, "mkfifo"), "no FIFOs here")
    def test_fifo_refused_at_once(self):
        """MEM-6: sign, checkpoint (a new member) and export of a place holding a FIFO are refused at once, exit 1,
        naming MEM-6, and never block."""
        d = self.fresh_mine("fifo")
        rc, out, err = run_cli("append", d, "--type", "note", "--data", "{}")
        self.assertEqual(rc, 0, err)
        os.mkfifo(os.path.join(d, "papers", "pipe"))
        lk = self.j("keys", "log.key")
        for args in (("sign", d, "--log-key", lk), ("checkpoint", d, "--log-key", lk),
                     ("export", d, self.j("fifo.disc"))):
            with self.subTest(args[0]):
                r = run_bin("trigpoint-disc", *args, timeout=60)
                err = r.stderr.decode()
                self.assertEqual(r.returncode, 1, err)
                self.assertIn("MEM-6", err)
        self.assertFalse(os.path.exists(self.j("fifo.disc")))

    def test_export_never_writes_over_a_file(self):
        """EXP-3: export to a file that is there exits 2 and leaves it; --force replaces it; a missing folder is
        named by the path given, not a temporary file."""
        target = self.j("there.disc")
        with open(target, "wb") as f:
            f.write(b"keep me")
        rc, out, err = run_cli("export", self.j("mine"), target)
        self.assertEqual(rc, 2, err)
        self.assertIn("--force", err)
        self.assertEqual(F._rb(target), b"keep me")
        rc, out, err = run_cli("export", self.j("mine"), target, "--force")
        self.assertEqual(rc, 0, err)
        self.assertNotEqual(F._rb(target), b"keep me")
        rc, out, err = run_cli("export", self.j("mine"), self.j("no", "such", "x.disc"))
        self.assertEqual(rc, 2, err)
        self.assertIn(self.j("no", "such", "x.disc"), err)
        self.assertNotIn(".export-", err)
        self.assertFalse(os.path.exists(self.j("no")))

    def test_readme_says_force(self):
        """README: export never writes over a file without --force."""
        self.assertIn("unless you give `--force`", flat(text_of("README.md")))


# ---------------------------------------------------------------- L5, L6, L7, L8

class SmallOnes(Sandbox):

    def test_l5_unread_fields_named(self):
        """Red team L5, SRUN-10: SPEC 18.2.1 names the result-sheet and intake fields no check reads."""
        spec = flat(text_of("SPEC.md"))
        m = re.search(r"#### 18\.2\.1(.*?)#### 18\.2\.2", spec)
        for f in ("`run_id`", "`inputs.plan_commitment`", "`inputs.results`", "an intake record's own `candidate`",
                  "the operator's word"):
            self.assertTrue(f in m.group(1), f)

    def test_l6_trust_disc_with_origin_is_a_usage_error(self):
        """Red team L6, WTN-1: trust --disc with ORIGIN or VKEY too exits 2, one line, and trusts nothing."""
        state = self.j("ws-l6")
        witness.make_state(state)
        vk = note.Verifier("trigpoint/d1/record", ed25519.public_key(F.LOG)).vkey()
        for extra in (["trigpoint/d1/record"], ["trigpoint/d1/record", vk]):
            with self.subTest(n=len(extra)):
                rc, out, err = run_witness("trust", state, *extra, "--disc", self.j("mine"))
                self.assertEqual(rc, 2, err)
                self.assertEqual(len(err.strip().splitlines()), 1, err)
                self.assertEqual(os.listdir(os.path.join(state, "logs")) if os.path.isdir(
                    os.path.join(state, "logs")) else [], [])

    def test_l7_verify_says_what_it_writes(self):
        """Red team L7: verify's text says it writes nothing to the disc, the place or any file named."""
        from trigpoint_disc import verify
        self.assertIn("It writes nothing to the\ndisc, to the place or to any file you named", verify.__doc__)
        self.assertIn("bytecode cache", verify.__doc__)

    def test_l8_add_approver_witness_key_words(self):
        """Red team L8: a witness's key given to roles --add-approver is named as one, not as an owner pin."""
        rc, out, err = run_cli("roles", self.fresh_mine("l8a"), "--add-approver", self.j("w.vkey"), "--owner-key",
                               self.j("keys", "owner.key"))
        self.assertEqual(rc, 2, err)
        self.assertNotIn("owner pin", err)
        self.assertIn("witness's cosignature key", err)

    def test_l8_add_approver_twice_words(self):
        """Red team L8: the same key given twice is said to be given twice, not to be among the approvers."""
        rc, out, err = run_cli("roles", self.fresh_mine("l8b"), "--add-approver", self.j("appr.vkey"),
                               "--add-approver", self.j("appr.vkey"), "--owner-key", self.j("keys", "owner.key"))
        self.assertEqual(rc, 2, err)
        self.assertIn("twice", err)
        self.assertNotIn("already among", err)

    def test_l8_decide_reason_refusals_exit_1(self):
        """Red team L8, APR-10: decide --decline --reason "" and --accept --reason x are refusals by APR-10, exit 1,
        one line; --decline with no --reason at all is a missing argument, exit 2."""
        d = self.fresh_mine("l8c")
        rc, out, err = run_cli("propose", d, "--id", "q", "--file", self.j("p.md"), "--target", "caps")
        ok = self.j("keys", "owner.key")
        for args, want in ((("--decline", "--reason", ""), 1), (("--accept", "--reason", "x"), 1),
                           (("--accept", "--line", "x"), 1), (("--decline",), 2)):
            with self.subTest(args=args):
                rc, out, err = run_cli("decide", d, "--id", "q", *args, "--owner-key", ok)
                self.assertEqual(rc, want, err)
                self.assertEqual(len(err.strip().splitlines()), 1, err)
                self.assertIn("APR-10", err)

    def test_l8_attach_already_there(self):
        """Red team L8: attach of a line the checkpoint already holds says so and changes nothing."""
        d = self.fresh_mine("l8d")
        state = self.j("ws-l8")
        witness.make_state(state)
        run_witness("trust", state, "--disc", d)
        req = witness.request_for(d, "lock")
        line = witness.Witness(state, witness._signer(self.j("w.key")), create=False).add_checkpoint(req)
        with open(self.j("l8.line"), "wb") as f:
            f.write(line)
        args = ("attach", d, self.j("l8.line"), "--log", "lock", "--witness", self.j("w.vkey"))
        rc, out, err = run_witness(*args)
        self.assertEqual(rc, 0, err)
        self.assertIn("added 1 line", out)
        before = snapshot(d)
        rc, out, err = run_witness(*args)
        self.assertEqual(rc, 0, err)
        self.assertIn("already there, nothing changed", out)
        self.assertNotIn("added", out)
        self.assertEqual(snapshot(d), before)


if __name__ == "__main__":
    unittest.main()
