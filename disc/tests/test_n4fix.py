# SPDX-License-Identifier: Apache-2.0
"""Review round 4 (rc10) fixes: the findings of the reader, the stranger and the red team (review/n4), and the
sweep that followed them (key forms that go round, exit statuses by kind, sentences that must be literally true).
Each test fails on the tree of v0.1-rc10, unless its docstring says it records a limit both trees share.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from trigpoint_disc import approval as A
from trigpoint_disc import check as checker
from trigpoint_disc import cli, container, fmt, jcs, leakprobe, note, place, verify, witness
from trigpoint_disc import roles as R

from . import fixture as F
from .helpers import fs_ignores_case

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def run_bin(name, *args, cwd=None):
    return subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", name)] + list(args), cwd=cwd,
                          capture_output=True, timeout=300)


def run_cli(*args):
    """trigpoint-disc in this process: (exit status, standard output, standard error)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(args))
        except SystemExit as e:                 # argparse's own usage errors
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def create(path, disc="example-disc", approvers=(), papers=None):
    return place.Place.create(path, disc, F.OWNER, F.LOG, papers or F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS,
                              F.BRAIN, F.t(0), approvers=list(approvers), genesis_nonce=F.genesis_nonce(disc))


def snapshot(path):
    """A digest of every file under path, names included: equal before and after means nothing was written."""
    h = hashlib.sha256()
    for top, dirs, files in sorted(os.walk(path)):
        dirs.sort()
        for f in sorted(files):
            full = os.path.join(top, f)
            h.update(os.path.relpath(full, path).encode() + b"\0")
            with open(full, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()


def flat(s):
    return re.sub(r"\s+", " ", s)


class Work(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-n4-")
        cls.n = 0
        cls.keys = os.path.join(cls.tmp, "keys")
        os.makedirs(cls.keys)
        F._wt(cls.key("owner.key"), note.Signer("trigpoint/example-disc/owner", F.OWNER).skey() + "\n")
        F._wt(cls.key("log.key"), note.Signer("trigpoint/example-disc/log", F.LOG).skey() + "\n")
        F._wt(cls.key("witness.key"), note.Signer(F.WITNESS_NAME, F.WITNESS, note.ALG_COSIGNATURE_V1).skey() + "\n")
        F._wt(cls.key("garbage.key"), "this is not a key\n")

    @classmethod
    def key(cls, name):
        return os.path.join(cls.keys, name)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self):
        type(self).n += 1
        return os.path.join(self.tmp, "w%d" % self.n)


class Docs(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as f:
            cls.spec = f.read()
        with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
            cls.readme = f.read()
        cls.fspec, cls.freadme = flat(cls.spec), flat(cls.readme)

    def section16(self):
        return flat(self.spec.split("## 16. What this does not show")[1].split("## 17.")[0])

    def requirement(self, ident):
        m = re.search(r"- \*\*\[%s\]\*\*(.*?)(?=\n- \*\*\[|\n\n)" % re.escape(ident), self.spec, re.S)
        self.assertIsNotNone(m, ident)
        return flat(m.group(1))


# ---------------------------------------------------------------- reader M1, M2, M3 and the lows, in the words

class ReaderWords(Docs):
    def test_m1_seal2_says_decisions_bind_their_place(self):
        """Reader M1, red team L1: SEAL-2's note no longer says that decisions do not bind their place.
        MUST: SEAL-2, APR-12"""
        seal2 = self.requirement("SEAL-2")
        self.assertNotIn("bind neither their row's place", seal2)
        self.assertIn("A decision binds its place", seal2)
        self.assertIn("but not its row's `time`", seal2)

    def test_m2_collisions_that_break_mem1_or_man5_fail(self):
        """Reader M2: IMP-2 gives a path twice and a file where a member needs a folder to the check (fails, exit 1),
        and only paths that differ in case exit 2; IMP-1 and README step 3 say the same.
        MUST: IMP-1, IMP-2, MEM-1, MAN-5"""
        imp2 = self.requirement("IMP-2")
        self.assertIn("one path twice breaks MAN-5", imp2)
        self.assertIn("breaks MEM-1; the result is *fails*, and the importer writes nothing and exits 1", imp2)
        self.assertIn("two paths that differ only in case pass every check", imp2)
        self.assertNotIn("paths that collide, are not results about the disc", imp2)
        self.assertIn("paths that differ only in case (IMP-2)", self.requirement("IMP-1"))
        self.assertIn("so `trigpoint-disc import` refuses it, on every system, with exit 2", self.freadme)
        self.assertIn("one that holds a path twice, or a file where another member needs a folder", self.freadme)

    def test_m3_every_power_of_the_log_key_is_listed(self):
        """Reader M3: section 16 lists every power of the log key alone over the owner's decisions (cut, expiry,
        choice, re-time, rows of its own), says what catches which, and no longer says "that is all"; README says
        expiry binds an honest writer only, and no longer that a decision "is good for 10 minutes".
        MUST: APR-13, APR-12, VER-10"""
        s16 = self.section16()
        self.assertNotIn("That is all the log key alone can do", s16)
        for power in ("*cut a log back.*", "*record an approval after its expiry.*",
                      "*choose which approvals are recorded.*", "*choose the times.*",
                      "*append rows of its own.*"):
            self.assertIn(power, s16)
        self.assertIn("Expiry binds an honest writer only.", s16)
        self.assertIn("Nothing catches the others", s16)
        self.assertIn("expiry binds only a writer that keeps to this rule", self.requirement("APR-13"))
        self.assertNotIn("is good for 10 minutes", self.freadme)
        self.assertIn("Its expiry binds an honest writer only", self.freadme)
        self.assertIn("That limit binds an honest writer only", self.freadme)            # round 7 wording
        # section 1 and 9.4 no longer say that a cut is all the log key can do
        self.assertNotIn("What the log key alone can still do to the owner's decisions is cut", self.fspec)
        self.assertNotIn("What the log key can still do is cut a log back", self.fspec)

    def test_lows(self):
        """Reader L1 to L10, each in the words.
        MUST: ROLE-5, ROLE-6, ROLE-8, VER-4, WTN-3, WTN-1, LEAK-1, LEAK-4, SRUN-10, VER-1"""
        r, s = self.freadme, self.fspec
        # L1: a roles statement is approved by an owner
        self.assertIn("by an approver (or, for a roles statement, by an owner)", r)
        # L2: the removal sentence points to the cut
        self.assertIn("the holder of the log key can cut the lock log back to before the removal", r)   # round 7 wording
        # L3: the log key can rewrite a log that holds no owner decision
        self.assertIn("can be rewritten whole", self.requirement("VER-4"))
        self.assertIn("the record log, which holds no owner decision, can be rewritten whole", r)
        self.assertIn("it can rewrite whole a log that holds no owner decision, such as the record log", s)
        # L4: two names for the two readings
        self.assertIn("the **roles in force at** a row of the lock log", s)
        self.assertIn("the **roles as of** a lock row", s)
        self.assertIn("approved by an approver of the roles as of that lock row", self.requirement("ROLE-6"))
        # L5: the genesis growth_row
        self.assertIn("A `growth_row` that is the genesis value names the place before growth row 0",
                      self.requirement("ROLE-8"))
        # L6: WTN-3 is among the requirements with Trigpoint's own sentences; one order for its two refusals
        self.assertIn("Some sentences of WTN-1, WTN-2, WTN-3 and WTN-4", s)
        self.assertNotIn("before anything else", self.requirement("WTN-3"))
        # L7: one log key per origin
        self.assertNotIn("the log keys it trusts for that origin", s)
        self.assertIn("the log key it trusts for that origin", s)
        self.assertNotIn("1 key(s)", r)
        # L8: who made the lookup, and the probe's own failures
        self.assertIn("as the report's `resolved_by` says", r)
        self.assertIn("has the outcome `error`, or `unfinished` when the probe did not finish it", r)  # n5 L2
        self.assertNotIn("its name did not resolve for the agent's user", s)
        # L9: the sentence that was hard to parse
        self.assertNotIn("so a paper's shows that of the paper's text only", s)
        # L10: first sighting at size 0; conduct no check sees; one candidate; result and verdict; export's statuses
        self.assertNotIn("and no smaller one by it", r)
        self.assertIn("the `lock_row` a growth decision names being the lock log's last row when it was made", s)
        self.assertIn("so a sealed run with one candidate never passes", self.requirement("SRUN-10"))
        self.assertIn("**result** and **verdict:**", s)
        self.assertIn("a **verdict** is a result that is a finding about the disc", r)
        self.assertNotIn("verdict word", s)
        self.assertIn("`trigpoint-disc export` exits 0 when it wrote the file", r)


# ---------------------------------------------------------------- reader M2: collisions, by behaviour

class Collisions(Work):
    def test_import_exit_status_by_kind_of_collision(self):
        """Reader M2: an export with a path twice, or with a file where a member needs a folder, fails its check
        (trigpoint-verify and import both exit 1, nothing written); one whose papers differ only in case passes the
        check (exit 0) and import refuses it (exit 2), writing nothing. (The behaviour was already so in rc10; the
        documents now say it.)
        MUST: IMP-1, IMP-2, MEM-1, MAN-5, EXP-1"""
        base = self.fresh()
        F.build(base, record_rows=4)
        export = place.export_bytes(base)
        ents = F.entries_of(export)
        cases = {"twice": F.repack(ents + [ents[-1]], export),
                 "file-and-folder": F.repack(ents + [("papers/x", b"x\n"), ("papers/x/y", b"y\n")], export)}
        for name, data in cases.items():
            with self.subTest(case=name):
                d = self.fresh()
                os.makedirs(d)
                src = os.path.join(d, "x.disc")
                F._wb(src, data)
                self.assertEqual(run_bin("trigpoint-verify", "--quiet", src).returncode, 1)
                r = run_bin("trigpoint-disc", "import", src, os.path.join(d, "t"))
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(os.listdir(d), ["x.disc"])
        cased = self.fresh()
        if fs_ignores_case(os.path.dirname(cased)):
            # Charter.md and charter.md are one file here: the place can't hold both, and export refuses it (LOCK-3),
            # which fails closed (KNOWN_LIMITS.md)
            self.skipTest("this file system ignores case: a place can't hold two papers named alike but for case")
        create(cased, papers={"Charter.md": b"one\n", "charter.md": b"two\n"})
        d = self.fresh()
        os.makedirs(d)
        src = os.path.join(d, "cased.disc")
        place.export(cased, src)
        self.assertEqual(run_bin("trigpoint-verify", "--quiet", src).returncode, 0)
        r = run_bin("trigpoint-disc", "import", src, os.path.join(d, "t"))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(b"ignores case", r.stderr)
        self.assertEqual(os.listdir(d), ["cased.disc"])


# ---------------------------------------------------------------- reader M3: the limits, shown

class LogKeyPowers(Work):
    def test_an_approval_recorded_after_its_expiry_passes(self):
        """Reader M3 (a limit both trees share, now stated): the writer refuses an approval past its expires_at by
        the row's time, but the row's time is the writer's, so the holder of the log key records the same approval,
        at its place, with an earlier time, and the disc passes. Expiry binds an honest writer only.
        MUST: APR-13, ROW-5"""
        d = self.fresh()
        create(d)
        p = place.Place(d)
        late = F.t(3600 * 1000)                   # an hour after the decision was made
        prop = R.Propose(F.t(1000), F.t(1000 + 600 * 1000), R.random_nonce())
        with self.assertRaises(place.Proposed) as got:
            p.change_caps({"spend": 1}, prop, F.t(1000))
        dec = got.exception.decision
        given = R.Given(dec, R.LocalKey("ed25519", F.OWNER).approve(A.decision_hash(dec)))
        with self.assertRaises(place.DiscError) as no:
            place.Place(d).change_caps({"spend": 1}, given, late)
        self.assertIn("APR-13", str(no.exception))
        place.Place(d).change_caps({"spend": 1}, given, F.t(2000))      # the same approval, an earlier row time
        p = place.Place(d)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = checker.check(*checker.read_place(d))
        self.assertEqual(rep.failures, [])

    def test_a_replaced_log_key_can_still_cut_back(self):
        """Red team L5 (a limit both trees share, now stated plainly): after a roles statement names a new log key,
        the old key cuts the lock log back to before it, signs again, and the copy passes with --owner; a --known
        checkpoint signed after the replacement makes it diverged.
        MUST: ROLE-7, VER-2, VER-3, VER-10"""
        d = self.fresh()
        create(d)
        new_seed = F.test_seed("n4 new log key")
        p = place.Place(d)
        before = len(p.rows("lock"))
        p.change_roles(R.Key("ed25519", note.ed25519.public_key(new_seed)), [R.Key("ed25519", note.ed25519.public_key(
            F.OWNER))], [R.Key("ed25519", note.ed25519.public_key(F.OWNER))], F.OWNER, F.t(5000))
        p = place.Place(d)
        former = note.ed25519.public_key(F.LOG)          # the key the change replaced (ROLE-7, since round 13)
        p.checkpoint(new_seed, former_log_key=former)
        p.sign(new_seed, former_log_key=former)
        known = place.Place(d).read(fmt.checkpoint_path("lock", before + 1))
        self.assertIsNotNone(known)
        owner = note.b64encode(note.ed25519.public_key(F.OWNER))
        self.assertEqual(checker.check(*checker.read_place(d), owner=owner).failures, [])
        # the old key, alone: cut the lock log back to before the roles statement and sign again
        cut = self.fresh()
        shutil.copytree(d, cut)
        lines = F._rb(os.path.join(cut, fmt.log_path("lock"))).split(b"\n")[:before]
        F._wb(os.path.join(cut, fmt.log_path("lock")), b"".join(x + b"\n" for x in lines))
        shutil.rmtree(os.path.join(cut, "witness"))
        for log in ("lock", "growth", "record"):
            os.makedirs(os.path.join(cut, "witness", log))
        q = F.holder(cut)
        q.checkpoint(F.LOG)
        q.sign(F.LOG)
        rep = checker.check(*checker.read_place(cut), owner=owner)
        self.assertEqual((rep.failures, rep.diverged, rep.result), ([], [], "consistent-unwitnessed"))
        rep = checker.check(*checker.read_place(cut), owner=owner, known=[known])
        self.assertEqual(rep.result, "diverged")


# ---------------------------------------------------------------- stranger M1 and the sweep: key forms go round

class KeyForms(Work):
    def setUp(self):
        self.d = self.fresh()
        self.phone = R.LocalKey("es256", 12345)
        self.tablet = R.LocalKey("es256", 67890)
        create(self.d, approvers=[R.Key("es256", self.phone.public), R.Key("es256", self.tablet.public)])
        self.k = os.path.join(os.path.dirname(self.d), os.path.basename(self.d) + "-k")
        os.makedirs(self.k)
        F._wt(os.path.join(self.k, "phone.pub"), "es256:%s\n" % note.b64encode(self.phone.public))
        F._wt(os.path.join(self.k, "phone.key"), R.es256_key_text(12345))

    def removes(self, spec):
        d = self.fresh()
        shutil.copytree(self.d, d)
        rc, out, err = run_cli("roles", d, "--remove-approver", spec, "--owner-key", self.key("owner.key"))
        return rc, err, d

    def test_remove_approver_takes_every_form_the_tools_print(self):
        """Stranger M1: --remove-approver takes sha256:<hex>, <kind>:sha256:<hex>, the key, its public file and its
        key file; a fingerprint no approver in force has is refused with a message that names the approvers in
        force (not a false "not among the approvers").
        MUST: ROLE-4, ROLE-5"""
        label = self.phone.label
        for spec in (label, label.split(":", 1)[1], "es256:" + note.b64encode(self.phone.public),
                     os.path.join(self.k, "phone.pub"), os.path.join(self.k, "phone.key")):
            with self.subTest(spec=spec):
                rc, err, d = self.removes(spec)
                self.assertEqual(rc, 0, err)
                cur = place.Place(d).roles_in_force()
                self.assertNotIn(self.phone.id, cur["approvers"])
                self.assertIn(self.tablet.id, cur["approvers"])
        rc, err, _ = self.removes("sha256:" + "0" * 64)
        self.assertEqual(rc, 2)
        self.assertIn("no approver in force has the fingerprint sha256:" + "0" * 64, err)
        self.assertIn("approvers in force: ", err)
        self.assertIn(label, err)
        self.assertNotIn("is not among", err)

    def test_keygen_prints_each_fingerprint(self):
        """Stranger M1: keygen prints the fingerprint of every key it makes, in the form the key: lines use.
        MUST: APR-2"""
        out_dir = self.fresh()
        os.makedirs(out_dir)
        rc, out, err = run_cli("keygen", "--disc", "example-disc", "--out", os.path.join(out_dir, "tab"),
                               "--role", "approver", "--kind", "es256")
        self.assertEqual(rc, 0, err)
        pub = F._rb(os.path.join(out_dir, "tab.pub")).decode().strip()
        kind, raw, _ = R.parse_key_literal(pub)
        self.assertIn("fingerprint: %s" % R.label(kind, A.fingerprint(kind, raw)), out)
        rc, out, err = run_cli("keygen", os.path.join(out_dir, "keys"), "--disc", "example-disc")
        self.assertEqual(rc, 0, err)
        self.assertEqual(len(re.findall(r"fingerprint ed25519:sha256:[0-9a-f]{64}", out)), 2, out)

    def test_every_key_of_the_roles_in_force_has_a_key_line(self):
        """Stranger M1: trigpoint-verify prints a key: line for every key the roles in force name, owners and
        approvers, whether or not it approved anything, each as <kind>:sha256:<hex>; and each such label, given back
        as --owner (the root's) or --remove-approver, is taken.
        MUST: VER-5, KEY-2, VER-7, VER-2"""
        p = place.Place(self.d)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        r = run_bin("trigpoint-verify", "--detail", self.d)
        lines = [ln for ln in r.stdout.decode().splitlines() if ln.startswith("key: in the roles in force: ")]
        self.assertEqual(len(lines), 3, r.stdout)
        for k in (self.phone, self.tablet):
            self.assertTrue(any(("approver, the key %s;" % k.label) in ln for ln in lines), lines)
        root = R.label("ed25519", A.fingerprint("ed25519", note.ed25519.public_key(F.OWNER)))
        self.assertTrue(any(("owner and approver, the key %s;" % root) in ln for ln in lines), lines)
        for pin in (root, root.split(":", 1)[1]):
            with self.subTest(pin=pin):
                r = run_bin("trigpoint-verify", "--quiet", self.d, "--owner", pin)
                self.assertEqual(r.stdout.decode().strip(), "result: consistent-unwitnessed", r.stderr)
        r = run_bin("trigpoint-verify", "--quiet", self.d, "--owner", "sha256:" + "1" * 64)
        self.assertEqual(r.returncode, 3, r.stdout)
        for ln in lines:
            label = re.search(r"the key ((?:ed25519|es256|webauthn-es256):sha256:[0-9a-f]{64})", ln).group(1)
            if label == root:
                continue
            with self.subTest(label=label):
                self.assertEqual(self.removes(label)[0], 0)

    def test_approve_prints_the_label_and_the_decision_file_too(self):
        """The sweep (round-trip): approve names its key as <kind>:sha256:<hex>, the decision file's roles name the
        log key and the authorised keys in that form, and approve still refuses the log key named by a bare
        fingerprint in a decision file printed before.
        MUST: APR-16"""
        rc, out, err = run_cli("decision", "caps", self.d, "--file", self._caps({"spend": 7}))
        self.assertEqual(rc, 0, err)
        obj = json.loads(out)
        log_label = R.label("ed25519", A.fingerprint("ed25519", note.ed25519.public_key(F.LOG)))
        self.assertEqual(obj["roles"]["log_key"], [log_label])
        self.assertIn(self.phone.label, obj["roles"]["may_approve"])
        f = os.path.join(self.k, "caps.decision.json")
        F._wt(f, out)
        rc, out2, err = run_cli("approve", f, "--key", os.path.join(self.k, "phone.key"))
        self.assertEqual(rc, 0, err)
        old = dict(obj, roles={"log_key": [log_label.split(":", 1)[1]], "may_approve": obj["roles"]["may_approve"]})
        F._wt(f, json.dumps(old))
        rc, _, err = run_cli("approve", f, "--key", self.key("log.key"))
        self.assertEqual(rc, 1, err)
        self.assertIn("log key", err)

    def _caps(self, caps):
        f = os.path.join(self.k, "caps-%d.json" % len(os.listdir(self.k)))
        F._wt(f, json.dumps(caps))
        return f


# ---------------------------------------------------------------- stranger L5: plurals

class Plurals(Work):
    def test_one_row_is_one_row(self):
        """Stranger L5: a count of one is written in the singular (1 row, 1 signed checkpoint held, 1 consistency
        proof checked; 1 line; 1 log key, 0 refusal records).
        MUST: VER-9"""
        d = self.fresh()
        create(d)
        r = run_bin("trigpoint-verify", "--detail", d)
        out = r.stdout.decode()
        self.assertIn("log record: 1 row, 1 signed checkpoint held, 0 consistency proofs checked", out)
        self.assertNotIn(" 1 rows", out)
        self.assertNotIn(" 1 signed checkpoints", out)
        st = os.path.join(self.fresh())
        self.assertEqual(run_bin("trigpoint-witness", "init", st).returncode, 0)
        self.assertEqual(run_bin("trigpoint-witness", "trust", st, "--disc", d).returncode, 0)
        r = run_bin("trigpoint-witness", "show", st)
        self.assertIn(b"trigpoint/example-disc/record: size 0, 1 log key, 0 refusal records", r.stdout)
        req = run_bin("trigpoint-witness", "request", d, "--log", "record").stdout
        rq = os.path.join(self.tmp, "p.req")
        F._wb(rq, req)
        line = run_bin("trigpoint-witness", "cosign", st, rq, "--key", self.key("witness.key"))
        self.assertEqual(line.returncode, 0, line.stderr)
        ln = os.path.join(self.tmp, "p.line")
        F._wb(ln, line.stdout)
        r = run_bin("trigpoint-witness", "attach", d, ln, "--log", "record", "--size", "1", "--witness",
                    F.witness_vkey())
        self.assertIn(b"added 1 line to witness/record/1.note", r.stdout)


# ---------------------------------------------------------------- red team L3: a witness signs with a witness key

class WitnessKeyType(Work):
    def test_cosign_refuses_a_key_that_is_not_a_witness_key(self):
        """Red team L3: trigpoint-witness cosign refuses a log, owner or approver key file (type 0x01), exit 1, one
        line naming WTN-6, before anything is signed or written; a witness key (type 0x04) cosigns.
        MUST: WTN-6"""
        d = self.fresh()
        create(d)
        st = self.fresh()
        self.assertEqual(run_bin("trigpoint-witness", "init", st).returncode, 0)
        self.assertEqual(run_bin("trigpoint-witness", "trust", st, "--disc", d).returncode, 0)
        rq = os.path.join(self.tmp, "k.req")
        F._wb(rq, run_bin("trigpoint-witness", "request", d, "--log", "record").stdout)
        before = snapshot(st)
        for k in ("log.key", "owner.key"):
            with self.subTest(key=k):
                r = run_bin("trigpoint-witness", "cosign", st, rq, "--key", self.key(k))
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(r.stdout, b"")
                self.assertEqual(len(r.stderr.decode().strip().splitlines()), 1, r.stderr)
                self.assertIn(b"WTN-6", r.stderr)
                self.assertEqual(snapshot(st), before)
        r = run_bin("trigpoint-witness", "cosign", st, rq, "--key", self.key("garbage.key"))
        self.assertEqual(r.returncode, 2, r.stderr)
        r = run_bin("trigpoint-witness", "cosign", st, rq, "--key", self.key("witness.key"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertTrue(r.stdout.startswith("— ".encode()))


    def test_trust_refuses_by_rule_with_1(self):
        """The sweep (exit statuses): trust --disc on a disc whose manifest's log key the roles do not name, and
        trust of a second log key for an origin held, are refusals by a rule (WTN-1): exit 1, one line naming it,
        nothing trusted; a folder init did not make is exit 2.
        MUST: WTN-1, ROLE-7"""
        d = self.fresh()
        create(d)
        place.Place(d).checkpoint(F.LOG)
        place.Place(d).sign(F.LOG)
        bad = self.fresh()
        shutil.copytree(d, bad)
        F.unpack(F.resign_manifest(F.resign_place(bad), lambda m: m["keys"].update(
            log=note.b64encode(note.ed25519.public_key(F.OTHER))), F.OTHER), bad)
        st = self.fresh()
        self.assertEqual(run_bin("trigpoint-witness", "init", st).returncode, 0)
        before = snapshot(st)
        r = run_bin("trigpoint-witness", "trust", st, "--disc", bad)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(len(r.stderr.decode().strip().splitlines()), 1, r.stderr)
        self.assertIn(b"SPEC.md WTN-1", r.stderr)
        self.assertEqual(snapshot(st), before)
        self.assertEqual(run_bin("trigpoint-witness", "trust", st, "--disc", d).returncode, 0)
        origin = fmt.origin("example-disc", "record")
        other = fmt.log_verifier("example-disc", "record", note.ed25519.public_key(F.OTHER)).vkey()
        r = run_bin("trigpoint-witness", "trust", st, origin, other)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"SPEC.md WTN-1", r.stderr)
        r = run_bin("trigpoint-witness", "trust", self.fresh(), "--disc", d)
        self.assertEqual(r.returncode, 2, r.stderr)


# ---------------------------------------------------------------- red team L6: malformed approval files

DELETE = object()
VALUES = (None, True, 1, -1, "", "x", [], ["x"], {}, {"a": 1}, DELETE)


class ApprovalFuzz(Work):
    def test_every_malformed_approval_file_is_a_one_line_refusal(self):
        """Red team L6: every --approval file with a field of the wrong type, null, a list or an object in any field
        of the decision, the approval and the file itself (and every field taken away) is refused with exit 1 and
        one line naming the rule, never exit 2, never a traceback, and nothing is written; caps, decide and roles.
        MUST: APR-10, APR-15, APR-1, APR-8, APR-16"""
        d = self.fresh()
        create(d)
        prop = os.path.join(self.tmp, "fz-prop.txt")
        F._wt(prop, "a proposal\n")
        self.assertEqual(run_cli("propose", d, "--id", "p1", "--file", prop, "--target", "caps")[0], 0)
        caps = os.path.join(self.tmp, "fz-caps.json")
        F._wt(caps, '{"spend": 3}')
        cmds = {"caps": (["caps", d, "--file", caps], ["decision", "caps", d, "--file", caps]),
                "decide": (["decide", d, "--id", "p1", "--accept"], ["decision", "decide", d, "--id", "p1",
                                                                       "--accept"]),
                "roles": (["roles", d, "--add-approver", note.b64encode(note.ed25519.public_key(F.OTHER))],
                          ["decision", "roles", d, "--add-approver",
                           note.b64encode(note.ed25519.public_key(F.OTHER))])}
        owner = R.LocalKey("ed25519", F.OWNER)
        before = snapshot(d)
        seen = {}
        af = os.path.join(self.tmp, "fz-approval.json")
        for name, (record, make) in cmds.items():
            rc, out, err = run_cli(*make)
            self.assertEqual(rc, 0, err)
            good = json.loads(out)
            good["approval"] = owner.approve(A.decision_hash(good["decision"]))
            targets = [("decision", k) for k in sorted(set(R.DECISION_FIELDS) | set(good["decision"]))]
            targets += [("approval", k) for k in ("kind", "key", "sig")]
            targets += [("file", k) for k in ("decision", "approval", "h", "challenge", "roles")]
            for where, field in targets:
                for v in VALUES:
                    obj = json.loads(json.dumps(good))
                    holder = obj if where == "file" else obj[where]
                    if v is DELETE:
                        if field not in holder or (where == "file" and field in ("h", "challenge", "roles")):
                            continue                # nothing taken away, or a field the file may leave out
                        del holder[field]
                    else:
                        if field in holder and json.dumps(holder[field]) == json.dumps(v):
                            continue                # the value it holds already: not a malformed file
                        if where == "file" and field == "roles" and isinstance(v, dict):
                            continue                # any object is a roles field the file may hold
                        holder[field] = v
                    if where == "decision":         # an approval that holds over the malformed decision
                        obj["approval"] = owner.approve(A.decision_hash(obj["decision"]))
                        obj.pop("h", None)
                        obj.pop("challenge", None)
                    F._wt(af, json.dumps(obj))
                    rc, out, err = run_cli(*(record + ["--approval", af]))
                    key = (name, where, field, "delete" if v is DELETE else json.dumps(v))
                    seen[key] = rc
                    self.assertEqual(rc, 1, (key, err))
                    self.assertNotIn("Traceback", err)
                    self.assertNotIn("could not run", err)
                    lines = err.strip().splitlines()
                    self.assertEqual(len(lines), 1, (key, err))
                    self.assertRegex(lines[0], r"\(SPEC\.md [A-Z]+-[0-9]+", key)
            self.assertEqual(snapshot(d), before, name)
        self.assertGreater(len(seen), 300)


# ---------------------------------------------------------------- red team L7 and the sweep: exit statuses

class ExitStatuses(Work):
    def test_each_command_refuses_by_rule_with_1_and_cannot_run_with_2(self):
        """Red team L7 and the sweep: every refusal of a writing command by a rule of the format is exit 1 and one
        line naming the rule; arguments it cannot use and inputs it cannot read are exit 2; no traceback anywhere,
        and nothing is written in either case. --json --quiet is a usage error; import into a folder that does not
        exist, or into the folder it runs in, says so in a plain sentence.
        MUST: VER-8, IMP-1, APR-16, ROLE-4, ROLE-7, CHG-1, JCS-2, JCS-3, ROW-1, GROW-1, GROW-2, MEM-2, WTN-6"""
        d = self.fresh()
        create(d)
        w = self.fresh()
        os.makedirs(w)

        def f(name, text):
            path = os.path.join(w, name)
            F._wt(path, text)
            return path
        caps, same = f("caps.json", '{"spend": 9}'), f("same.json", jcs.dumps(F.CAPS).decode())
        notjson, frac = f("notjson.json", "{nope"), f("frac.json", '{"spend": 1.5}')
        prop, empty = f("prop.txt", "p\n"), os.path.join(w, "empty-folder")
        os.makedirs(empty)
        ok_key, log_key, wit_key, bad_key = (self.key(x) for x in ("owner.key", "log.key", "witness.key",
                                                                    "garbage.key"))
        missing = os.path.join(w, "not-there")
        digest = "sha256:" + "0" * 64
        cases = [
            (["caps", d, "--file", missing, "--owner-key", ok_key], 2),
            (["caps", d, "--file", notjson, "--owner-key", ok_key], 1),
            (["caps", d, "--file", frac, "--owner-key", ok_key], 1),
            (["caps", d, "--file", same, "--owner-key", ok_key], 1),
            (["caps", missing, "--file", caps, "--owner-key", ok_key], 2),
            (["caps", empty, "--file", caps, "--owner-key", ok_key], 2),
            (["caps", d, "--file", caps, "--owner-key", bad_key], 2),
            (["caps", d, "--file", caps, "--owner-key", missing], 2),
            (["caps", d, "--file", caps, "--owner-key", log_key], 1),
            (["caps", d, "--file", caps, "--owner-key", wit_key], 1),
            (["append", d, "--type", "Bad", "--data", "{}"], 1),
            (["append", d, "--type", "step", "--data", "nope"], 1),
            (["append", d, "--log", "lock", "--type", "step", "--data", "{}"], 1),
            (["append", missing, "--type", "step", "--data", "{}"], 2),
            (["seal", d, "--harness", "no-equals", "--brain", "b=" + digest], 2),
            (["seal", d, "--harness", "h=" + missing, "--brain", "b=" + digest], 2),
            (["keygen", "--disc", "Not A Disc", "--out", os.path.join(w, "k")], 2),
            (["keygen", "--disc", "example-disc"], 2),
            (["checkpoint", d, "--log-key", bad_key], 2),
            (["checkpoint", d, "--log-key", ok_key], 1),
            (["sign", d, "--log-key", wit_key], 2),
            (["export", missing, os.path.join(w, "x.disc")], 2),
            (["export", empty, os.path.join(w, "x.disc")], 2),
            (["export", d, os.path.join(w, "x.disc"), "--public"], 2),
            (["export", d, os.path.join(missing, "x.disc")], 2),
            (["propose", d, "--id", "Bad Id", "--file", prop, "--target", "caps"], 1),
            (["propose", d, "--id", "p2", "--file", prop, "--target", "nowhere"], 1),
            (["propose", d, "--id", "p3", "--file", missing, "--target", "caps"], 2),
            (["decide", d, "--id", "nosuch", "--accept", "--owner-key", ok_key], 1),
            (["change", d, "--paper", "bad/name", "--file", prop, "--owner-key", ok_key], 1),
            (["roles", d, "--remove-approver", digest, "--owner-key", ok_key], 2),
            (["roles", d, "--owner-key", ok_key], 2),
            (["roles", d, "--add-approver", digest, "--owner-key", ok_key], 2),
            (["witnesses", d, "--witness", "not-a-key", "--owner-key", ok_key], 2),
            (["approve", missing, "--key", ok_key], 2),
            (["approve", notjson, "--key", ok_key], 1),
            (["import", missing, os.path.join(w, "t")], 2),
            (["decision", "caps", missing, "--file", caps], 2),
        ]
        before = snapshot(d)
        for args, want in cases:
            with self.subTest(args=args):
                rc, out, err = run_cli(*args)
                self.assertEqual(rc, want, err)
                self.assertNotIn("Traceback", err)
                self.assertNotIn("[Errno", err)
                self.assertNotIn("could not run", err)
                if want == 1:
                    lines = err.strip().splitlines()
                    self.assertEqual(len(lines), 1, err)
                    self.assertIn("SPEC.md ", lines[0])
                self.assertEqual(snapshot(d), before)
        self.assertEqual(sorted(os.listdir(w)), sorted(["caps.json", "same.json", "notjson.json", "frac.json",
                                                        "prop.txt", "empty-folder"]))
        # --json and --quiet: one display at a time
        r = run_bin("trigpoint-verify", "--json", "--quiet", d)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(r.stdout, b"")
        # import into a folder that does not exist, and into the folder it runs in
        src = os.path.join(w, "good.disc")
        place.export(d, src)
        r = run_bin("trigpoint-disc", "import", src, os.path.join(w, "no", "such", "place"))
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"there is no folder", r.stderr)
        self.assertNotIn(b".import-", r.stderr)
        here = os.path.join(w, "here")
        os.makedirs(here)
        r = run_bin("trigpoint-disc", "import", src, ".", cwd=here)
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"cannot write into the folder you are in", r.stderr)
        self.assertNotIn(b"busy", r.stderr)
        self.assertEqual(os.listdir(here), [])
        r = run_bin("trigpoint-disc", "import", src, os.path.join(here, "disc"))
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_lock3_names_the_field_in_plain_words(self):
        """Red team L7: LOCK-3's message reads "the manifest's reflection slot" (and "sealed_run block"), not "the
        manifest's the reflection slot" or "the manifest's its sealed_run block".
        MUST: LOCK-3"""
        base = self.fresh()
        F.build(base, record_rows=4)
        data = F.resign_manifest(place.export_bytes(base), lambda m: m["parts"]["reflection"].update(
            min_gap_s=7200))
        rep = F.run_check(data)
        msgs = [f.msg for f in rep.failures if f.must == "LOCK-3"]
        self.assertTrue(any("the manifest's reflection slot (parts.reflection)" in m for m in msgs), msgs)
        self.assertFalse(any("manifest's the" in m or "manifest's its" in m for m in msgs), msgs)


# ---------------------------------------------------------------- red team: what the leak probe does not show

class LeakProbeLimits(Docs):
    def test_interference_by_the_agents_user_is_a_stated_limit(self):
        """Red team, could not test: another process of the agent's user can interfere with the process that tries
        the agent's routes; the report's not_shown says so, LEAK-6 asks it, and section 16 says it.
        MUST: LEAK-6"""
        self.assertTrue(any("Interference by another process of the agent's user" in x for x in leakprobe.NOT_SHOWN))
        self.assertIn("interference by another process of the agent's user", self.requirement("LEAK-6"))
        self.assertIn("so another process of that user (the agent itself, say) can interfere with it", self.fspec)


# ---------------------------------------------------------------- red team L2, L4, L5 and the ledger, in the words

class RedTeamWords(Docs):
    def test_l2_l4_l5_and_the_ledger(self):
        """Red team L2 (approve rests on the decision file's facts), L4 (a field no check reads is the operator's
        word), L5 (a replaced log key keeps its power to cut back), and the ledger's measured cost in section 14.2.
        MUST: APR-16, SRUN-9, ROLE-7, LOCK-2"""
        self.assertIn("refuses only as well as the facts are true", self.requirement("APR-16"))
        self.assertIn("operator alone can change such a field later", self.section16())
        self.assertIn("keeps, for good, the power to make copies cut back to before the replacement",
                      self.section16())
        s142 = flat(self.spec.split("### 14.2 Bounds")[1].split("## 15.")[0])
        self.assertNotIn("so a disc of modest size can still ask for that much", s142)
        self.assertIn("the fingerprints take about 1.1 seconds in this checker", s142)


class LedgerAtItsBound(unittest.TestCase):
    def test_the_fingerprints_at_the_bound_take_seconds_not_minutes(self):
        """The red team's note on LOCK-2's quadratic bound: at the bound (changes that each add a paper with a
        64-character name, and a seal naming no state, so that every state is fingerprinted) the fingerprints take
        a few seconds at most. (A measurement both trees share; section 14.2 now states it.)
        MUST: LOCK-2, SEAL-2"""
        n = 1
        while (n + 1) * (n + 2) // 2 <= fmt.MAX_LEDGER:
            n += 1
        self.assertLessEqual(n * (n + 1) // 2, fmt.MAX_LEDGER)
        ops = [("p%063d" % i, "sha256:" + "a" * 64, "2026-11-25T03:00:00.000Z") for i in range(n)]
        t0 = time.time()
        fps = checker._fingerprints(ops, {"sha256:" + "0" * 64})
        took = time.time() - t0
        self.assertEqual(len(fps), n)
        self.assertLess(took, 15, took)


# ---------------------------------------------------------------- stranger L3, L4: the README

class StrangerWords(Docs):
    def test_readme_says_why_log_lines_pass_beside_fails_and_words_is_short(self):
        """Stranger L3: README says the log lines' words judge each log's history, not the disc; L4: the words
        needed only in steps 4 and 5 (custody, gate, wall) are where they are used; L1, L2: adding and removing an
        approver is a checked block, and what to carry to a second device is said.
        MUST: VER-3, VER-4, KEY-2"""
        words = self.readme.split("## Words used below")[1].split("## A walk-through")[0]
        for gone in ("**custody:**", "**gate:**", "**wall:**"):
            self.assertNotIn(gone, words)
        self.assertLess(len(words.splitlines()), 70)
        self.assertIn("that word judges only what binds each log's history (VER-4), not the disc", self.freadme)
        walk = self.readme.split("<!-- walkthrough:begin -->")[1].split("<!-- walkthrough:end -->")[0]
        # round 6 (stranger L2): the walk-through adds tablet from the key entry keygen --custody writes
        self.assertIn("trigpoint-disc roles mine --add-approver tablet.entry.json --owner-key keys/owner.key", walk)
        self.assertIn("trigpoint-disc roles mine --remove-approver phone.pub --approval roles.approval.json", walk)
        self.assertIn("you need only the decision file there", self.freadme)
        self.assertIn("only the approval file (`caps2.approval.json`) comes back", self.freadme)


if __name__ == "__main__":
    unittest.main()
