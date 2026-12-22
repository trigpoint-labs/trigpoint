# SPDX-License-Identifier: Apache-2.0
"""Review round 10 of rc16: one test or more per finding of the three reports (review/n10). Each fails on rc16
(main f02fe10) unless its docstring says it records what both trees do."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, note, place
from trigpoint_disc.profiles import sealed_run as S

from . import fixture as F
from . import sealed_run_fixture as B

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "SPEC.md")
README = os.path.join(ROOT, "README.md")
AGENT = os.path.join(ROOT, "examples", "agent")
SEALED = os.path.join(ROOT, "examples", "sealed-run")


def _text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def flat(t):
    return " ".join(t.split())


def has(case, text, want):
    case.assertIn(flat(want), flat(text))


def hasnt(case, text, want):
    case.assertNotIn(flat(want), flat(text))


def req(spec, rid):
    """The text of requirement rid, up to the next bullet that starts a requirement."""
    i = spec.index("- **[%s]**" % rid)
    m = re.compile(r"\n- \*\*\[[A-Z]+-[0-9]+\]\*\*|\n#").search(spec, i + 5)
    return spec[i:m.start() if m else len(spec)]


def run_bin(name, *args, cwd=None, input=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, os.path.join(ROOT, "bin", name)] + [str(a) for a in args],
                          capture_output=True, cwd=cwd, input=input, env=env)


class Work(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="n10fix-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.n = 0

    def fresh(self, name=None):
        self.n += 1
        return os.path.join(self.tmp, name or "p%d" % self.n)


# ---------------------------------------------------------------- red team M1: SRUN-11's table, row by row

def _f(cls, must):
    return checker.Failure(cls, must, "x")


class RedM1AssignByTable(unittest.TestCase):
    """SRUN-11's table, one test per row. Classes that are not the sealed-run checks' own show that the identifier
    decides, as the table says, and that a class splits an identifier only where the table splits it."""

    def test_row_1_the_four_recomputations(self):
        """SRUN-5, SRUN-6, SRUN-7, SRUN-10 go to C2, C3, C4, C7, whatever the failure's class.
        MUST: SRUN-11"""
        for must, cid in (("SRUN-5", "C2"), ("SRUN-6", "C3"), ("SRUN-7", "C4"), ("SRUN-10", "C7")):
            for cls in (S.CLASS[cid], "bad-manifest", "row-changed"):
                self.assertEqual(S.assign(_f(cls, must)), cid, (cls, must))

    def test_row_2_chain(self):
        """SRUN-8; ROW-1 to ROW-5, LOG-1, TREE-1 to TREE-4; JCS-1 to JCS-3 for a row; WIT-3 for changed rows; WIT-4
        for a cut log: C5.
        MUST: SRUN-11"""
        ids = ["SRUN-8", "LOG-1"] + ["ROW-%d" % k for k in range(1, 6)] + ["TREE-%d" % k for k in range(1, 5)]
        for must in ids:
            self.assertEqual(S.assign(_f("row-changed", must)), "C5", must)
        for must in ("JCS-1", "JCS-2", "JCS-3"):
            self.assertEqual(S.assign(_f("row-changed", must)), "C5", must)
        self.assertEqual(S.assign(_f("row-changed", "WIT-3")), "C5")
        self.assertEqual(S.assign(_f("log-cut", "WIT-4")), "C5")

    def test_row_2_a_row_s_jcs_failure_in_a_disc(self):
        """The red team's case: a lone surrogate, and a row nested 70 deep, in record row 3, the manifest signed
        again by the operator's key. The row's JCS-2 failure is the chain's (C5), and nothing is assigned to C1.
        MUST: SRUN-11, JCS-2"""
        for label, edit in (("surrogate", lambda b: b.replace(b'"event":{', b'"event":{"x":"\\ud800",', 1)),
                            ("deep", lambda b: b.replace(b'"event":{', b'"event":{"x":' + b"[" * 70 + b"]" * 70
                                                         + b",", 1))):
            with self.subTest(case=label):
                m, mem = B.unpack(B.example())
                path = fmt.log_path("record")
                lines = mem[path].split(b"\n")[:-1]
                lines[3] = edit(lines[3])
                mem[path] = b"".join(x + b"\n" for x in lines)
                rep = B.run(B.pack(m, mem))
                self.assertEqual(rep.result, "fails")
                rows = [f for f in rep.failures if f.must == "JCS-2" and f.cls == "row-changed"]
                self.assertTrue(rows, "\n".join(map(str, rep.failures)))
                self.assertEqual({S.assign(f) for f in rows}, {"C5"})
                c1 = [c for c in rep.sealed_run["checks"] if c["id"] == "C1"][0]
                self.assertTrue(c1["ok"], c1["failures"])
                if label == "surrogate":
                    self.assertEqual(rep.sealed_run["first_failing"], "C5")

    def test_row_3_checkpoints(self):
        """SRUN-9; WIT-2, WIT-5, CKPT-1, COSIG-1, COSIG-2; NOTE-1 to NOTE-3 for a checkpoint member; every other
        failure of WIT-3 and WIT-4: C6.
        MUST: SRUN-11"""
        for must in ("SRUN-9", "WIT-2", "WIT-5", "CKPT-1", "COSIG-1", "COSIG-2"):
            for cls in ("bad-checkpoint", "wrong-key", "bad-manifest"):
                self.assertEqual(S.assign(_f(cls, must)), "C6", (cls, must))
        for must in ("NOTE-1", "NOTE-2", "NOTE-3"):
            self.assertEqual(S.assign(_f("bad-checkpoint", must)), "C6", must)
        self.assertEqual(S.assign(_f("bad-checkpoint", "WIT-3")), "C6")
        self.assertEqual(S.assign(_f("unsigned-rows", "WIT-4")), "C6")

    def test_row_4_by_the_document(self):
        """SRUN-3 and SRUN-13 go to the check that reads the document; a statement on a member the disc does not
        hold goes to C1 (the code sent it to the check of the missing member's path).
        MUST: SRUN-11, SRUN-3"""
        for cid in ("C1", "C2", "C6", "C7"):
            for must in ("SRUN-3", "SRUN-13"):
                self.assertEqual(S.assign(_f(S.CLASS[cid], must)), cid, (cid, must))
        m, mem = B.unpack(B.example())
        del mem[S.SHEET]
        rep = B.run(B.pack(m, mem))
        gone = [f for f in rep.failures if f.must == "SRUN-3" and "which the disc does not hold" in f.msg]
        self.assertTrue(gone, "\n".join(map(str, rep.failures)))
        self.assertEqual({S.assign(f) for f in gone}, {"C1"})

    def test_row_5_every_other_identifier(self):
        """Every other identifier goes to the envelopes (C1): JCS-1 to JCS-3 outside a row, NOTE-1 to NOTE-3
        outside a checkpoint member, WIT-1 (which the table does not list: the code sent every WIT- to C6), LOG-2,
        the lock's and the members' rules, SRUN-1, SRUN-2, SRUN-4, SRUN-12, and a fault of the checker.
        MUST: SRUN-11"""
        for cls, must in (("bad-manifest", "JCS-2"), ("bad-lock", "JCS-2"), ("bad-manifest", "JCS-3"),
                          ("manifest-edited", "NOTE-1"), ("bad-manifest", "NOTE-3"), ("bad-checkpoint", "WIT-1"),
                          ("removed-member", "LOG-2"), ("bad-lock", "LOCK-1"), ("bad-lock", "ROLE-5"),
                          ("changed-member", "MEM-4"), ("sealed-run-envelopes", "SRUN-1"),
                          ("bad-manifest", "SRUN-2"), ("sealed-run-envelopes", "SRUN-4"),
                          ("bad-reflection", "SRUN-12"), ("checker-error", None)):
            self.assertEqual(S.assign(_f(cls, must)), "C1", (cls, must))


# ---------------------------------------------------------------- red team M2: VER-5's history line

class RedM2HistoryLine(Work):
    def _hist(self, rep):
        return [c for c in rep.cannot if c.startswith("history") and "above the smaller checkpoint" not in c]

    def test_the_line_is_in_every_report_and_names_its_logs(self):
        """With no pins (unanchored), a wrong --owner (diverged), a --known the copy is behind (diverged) and a
        changed paper (fails), every log with rows is unanchored, and the full report says "history before anyone
        outside looked", naming each of them.
        MUST: VER-5"""
        d = self.fresh()
        F.build(d)
        other = note.Verifier(fmt.owner_key_name("example-disc"), ed25519.public_key(F.OTHER)).vkey()
        e = self.fresh()
        shutil.copytree(d, e)
        with open(os.path.join(e, "papers", "map.md"), "ab") as f:
            f.write(b"x")
        cases = [("no pins", d, {}, "unanchored"), ("wrong owner", d, {"owner": other}, "diverged"),
                 ("changed paper", e, {}, "fails")]
        for label, path, kw, word in cases:
            with self.subTest(case=label):
                rep = checker.check(*checker.read_place(path), **kw)
                self.assertEqual(rep.result, word)
                loose = sorted(n for n, i in rep.logs.items() if i.status == "unanchored")
                self.assertTrue(loose)
                hist = self._hist(rep)
                self.assertEqual(len(hist), 1, rep.cannot)
                self.assertTrue(hist[0].startswith("history before anyone outside looked: nothing outside the disc "
                                                   "vouches for logs " + ", ".join(loose) + " (unanchored)"), hist)

    def test_known_behind_gives_the_line(self):
        """A --known checkpoint above the copy: diverged, and the line is there.
        MUST: VER-5, VER-10"""
        d = self.fresh()
        F.build(d)
        e = self.fresh()
        shutil.copytree(d, e)
        p = place.Place(e)
        p.append("record", "step", {"n": 1}, F.t(10 ** 8))
        p.checkpoint(F.LOG, logs=["record"])
        size = max(int(x[:-5]) for x in os.listdir(os.path.join(e, "witness", "record")))
        with open(os.path.join(e, "witness", "record", "%d.note" % size), "rb") as f:
            known = f.read()
        rep = checker.check(*checker.read_place(d), known=[known])
        self.assertEqual(rep.result, "diverged")
        hist = self._hist(rep)
        self.assertTrue(hist and "record" in hist[0], rep.cannot)

    def test_readme_step_1_shows_the_named_line(self):
        """README step 1's shown output has the line as the checker prints it.
        MUST: VER-5"""
        r = run_bin("trigpoint-verify", "--detail", os.path.join(AGENT, "example-agent.disc"))
        line = [x for x in r.stdout.decode().splitlines() if x.startswith("cannot check: history")]
        self.assertEqual(len(line), 1)
        self.assertIn(line[0], _text(README))
        self.assertIn("logs growth, lock, record (unanchored)", line[0])

    def test_spec_says_every_result_word(self):
        """MUST: VER-5"""
        has(self, req(_text(SPEC), "VER-5"), "whatever the disc's result word")


# ---------------------------------------------------------------- red team L2: an output path through a link

from . import test_n5redteam as N5  # noqa: E402


class RedL2OutputsThroughLinks(N5.Sandbox):
    def test_every_writer_refuses_a_path_through_a_link(self):
        """Every command that writes a key, an export, a place or a report, given an output path that reaches a
        place through a symbolic link (to the place, and to a folder in it): exit 2, one line, nothing written.
        Before, each wrote inside the place.
        MUST: MEM-2"""
        d = self.fresh_mine("lnk")
        r = N5.run_bin("trigpoint-disc", "decision", "caps", d, "--file", self.j("caps2.json"))
        with open(self.j("lnk-dec.json"), "wb") as f:
            f.write(r.stdout)
        for name, target in (("to-place", d), ("to-papers", os.path.join(d, "papers"))):
            link = self.j(name)
            if os.path.lexists(link):
                os.unlink(link)
            os.symlink(target, link)
            before = N5.snapshot(d)
            j = lambda *x: os.path.join(link, *x)        # noqa: E731
            cases = [
                ("trigpoint-disc", "approve", self.j("lnk-dec.json"), "--key", self.j("keys", "owner.key"), "--out",
                 j("appr.json")),
                ("trigpoint-disc", "decision", "caps", d, "--file", self.j("caps2.json"), "--out", j("dec.json")),
                ("trigpoint-disc", "keygen", j("keys2"), "--disc", "d1"),
                ("trigpoint-disc", "keygen", "--disc", "d1", "--out", j("k")),
                ("trigpoint-disc", "export", self.j("mine"), j("x.disc")),
                ("trigpoint-disc", "init", j("inner"), "--disc", "d2", "--owner-key", self.j("keys", "owner.key"),
                 "--log-key", self.j("keys", "log.key"), "--caps", self.j("caps.json"), "--reflection",
                 self.j("refl.json"), "--harness", "h=" + self.j("h.txt"), "--brain", "b=" + self.j("b.txt"),
                 "--paper", "p.md=" + self.j("p.md")),
                ("trigpoint-disc", "import", os.path.join(N5.EX, "agent", "example-agent.disc"), j("inner")),
                ("trigpoint-witness", "keygen", "w2.example", j("wk")),
                ("trigpoint-witness", "init", j("wstate")),
                ("trigpoint-leakprobe", "--user", "nobody", "--out", j("leak.json")),
            ]
            for args in cases:
                with self.subTest(link=name, args=args[:2]):
                    r = N5.run_bin(*args)
                    err = r.stderr.decode()
                    self.assertEqual(r.returncode, 2, err)
                    self.assertEqual(len(err.strip().splitlines()), 1, err)
                    self.assertIn("inside the place", err)
                    self.assertEqual(N5.snapshot(d), before)
                    self.assertEqual(sorted(os.listdir(d)), sorted(os.listdir(self.j("mine"))))

    def test_sign_refuses_a_place_holding_a_env_file(self):
        """Red team L4: sign refuses a place holding papers/.env.local, exit 1, naming MEM-1, and signs nothing.
        MUST: MEM-1"""
        d = self.fresh_mine("envsign")
        with open(os.path.join(d, "papers", ".env.local"), "wb") as f:
            f.write(b"X=1\n")
        before = N5.snapshot(d)
        r = N5.run_bin("trigpoint-disc", "sign", d, "--log-key", self.j("keys", "log.key"))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"MEM-1", r.stderr)
        self.assertEqual(N5.snapshot(d), before)

    def test_a_link_named_as_the_output_file(self):
        """An output file that is itself a link into a place is refused too.
        MUST: MEM-2"""
        d = self.fresh_mine("lnk2")
        link = self.j("out-link.disc")
        if os.path.lexists(link):
            os.unlink(link)
        os.symlink(os.path.join(d, "papers", "new.disc"), link)
        r = N5.run_bin("trigpoint-disc", "export", self.j("mine"), link, "--force")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertFalse(os.path.lexists(os.path.join(d, "papers", "new.disc")))
        self.assertIsNotNone(place.inside_place(link))


# ---------------------------------------------------------------- red team L3: ROLE-5 judges the key only

from . import test_roles as TR  # noqa: E402
from trigpoint_disc import approval as A, roles as R  # noqa: E402


class RedL3Role5KeyOnly(TR.RolesCase):
    def _second_roles(self, edit):
        """A copy with a second roles statement at the end of the lock log, approved by the owner, then edited by
        edit(row, rows) with the chain, the checkpoints and the manifest signed again by the log key."""
        d = self.copy()
        p = place.Place(d)
        cur = R.read_roles(p.roles_rows()[-1]["data"])[0]
        p.change_roles(cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()), F.OWNER,
                       F.t(10 ** 9))
        self.edit_log(d, "lock", lambda rows: edit(rows[-1], rows) or rows, repair_chain=True)
        self.relog_checkpoints(d, "lock")
        F.resign_place(d)
        return d

    def _expired(self, row, rows):
        row["time"] = R.later(row["data"]["decision"]["expires_at"], 60)

    def _reused(self, row, rows):
        dec = dict(row["data"]["decision"], nonce=rows[1]["data"]["decision"]["nonce"])
        row["data"] = dict(row["data"], decision=dec,
                           approval=R.LocalKey("ed25519", F.OWNER).approve(A.decision_hash(dec)))

    def test_expired_or_reused_cites_only_what_it_breaks(self):
        """An expired roles decision cites APR-13, and one whose nonce was used before APR-14, and neither cites
        ROLE-5 or the class wrong-key: the approval is by an owner of the roles before it.
        MUST: ROLE-5, APR-13, APR-14, VER-1"""
        for name, edit, must in (("expired", self._expired, "APR-13"), ("reused", self._reused, "APR-14")):
            with self.subTest(case=name):
                d = self._second_roles(edit)
                rep = checker.check(*checker.read_place(d))
                self.assertEqual(rep.result, "fails")
                self.assertIn(must, TR.cited(rep), "\n".join(map(str, rep.failures)))
                self.assertNotIn("ROLE-5", TR.cited(rep), "\n".join(map(str, rep.failures)))
                self.assertNotIn("wrong-key", {f.cls for f in rep.failures})

    def test_trust_refuses_on_the_rule_broken(self):
        """trigpoint-witness trust --disc still refuses such a disc, exit 1, citing APR-13 or APR-14.
        MUST: WTN-1"""
        for name, edit, must in (("expired", self._expired, "APR-13"), ("reused", self._reused, "APR-14")):
            with self.subTest(case=name):
                d = self._second_roles(edit)
                ws = self.fresh()
                self.assertEqual(TR.run_bin("trigpoint-witness", "init", ws).returncode, 0)
                r = TR.run_bin("trigpoint-witness", "trust", ws, "--disc", d)
                err = r.stderr.decode()
                self.assertEqual(r.returncode, 1, err)
                self.assertIn("[%s]" % must, err)
                self.assertNotIn("ROLE-5", err)

    def test_an_approval_by_a_key_not_an_owner_still_cites_role_5(self):
        """The key is what ROLE-5 judges: a roles statement approved by a key that is no owner of the roles before
        it cites ROLE-5 (and APR-15). Records what both trees do.
        MUST: ROLE-5"""
        other = R.LocalKey("ed25519", F.OTHER)

        def by_other(row, rows):
            dec = row["data"]["decision"]
            row["data"] = dict(row["data"], approval=other.approve(A.decision_hash(dec)))
        d = self._second_roles(by_other)
        rep = checker.check(*checker.read_place(d))
        self.assertIn("ROLE-5", TR.cited(rep))
        self.assertIn("APR-15", TR.cited(rep))

    def test_role_5_says_it_judges_the_key(self):
        """MUST: ROLE-5"""
        has(self, req(_text(SPEC), "ROLE-5"), "What this rule judges of the approval is its key")

    def test_wtn_1_names_what_trust_checks(self):
        """MUST: WTN-1"""
        t = req(_text(SPEC), "WTN-1")
        has(self, t, "ROLE-1 to ROLE-5, ROLE-7 and ROLE-8")
        has(self, t, "APR-1 to APR-15")
        has(self, t, "an expired or reused roles decision is refused on APR-13 or APR-14")


# ---------------------------------------------------------------- red team L4: no .env member, in any profile

class RedL4NoEnvMember(Work):
    BAD = ("sealed-run/.env", "sealed-run/.ENV", "sealed-run/x/.env.local", "sealed-run/.Env.prod")

    def test_path_rule(self):
        """MUST: MEM-1"""
        for p in self.BAD + ("papers/.env", "growth/.env.x", ".env"):
            self.assertFalse(fmt.safe_path(p), p)
        for p in ("sealed-run/notes.env", "papers/x.env", "sealed-run/env", "sealed-run/.envelope"):
            self.assertTrue(fmt.safe_path(p), p)

    def test_checker_and_import_refuse_it_in_a_sealed_run_export(self):
        """A sealed-run export with a .env member under sealed-run/, signed by the operator's key: fails MEM-1
        (it passed before), and import refuses it, exit 1, writing nothing; notes.env is a member like any other.
        MUST: MEM-1, SRUN-2, IMP-1"""
        for path in self.BAD + ("sealed-run/notes.env",):
            with self.subTest(path=path):
                m, mem = B.unpack(B.example())
                mem[path] = b"X=1\n"
                data = B.pack(m, mem)
                rep = B.run(data)
                f = self.fresh("e.disc")
                with open(f, "wb") as out:
                    out.write(data)
                target = self.fresh()
                r = run_bin("trigpoint-disc", "import", f, target)
                if path.endswith("notes.env"):
                    self.assertEqual(rep.failures, [], "\n".join(map(str, rep.failures)))
                    self.assertEqual(r.returncode, 0, r.stderr)
                    continue
                self.assertEqual(rep.result, "fails")
                self.assertIn("MEM-1", {x.must for x in rep.failures})
                self.assertTrue(any(".env" in x.msg and x.must == "MEM-1" for x in rep.failures))
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertFalse(os.path.lexists(target))

    def test_a_place_holding_one_is_refused(self):
        """A .env file put into a place (sealed-run/ of a sealed-run place, papers/ of an agent place): the checker
        fails it under MEM-1, sign and export refuse it, exit 1.
        MUST: MEM-1"""
        for disc, rel in ((os.path.join(SEALED, "example-sealed-run.disc"), "sealed-run/.env"),
                          (os.path.join(AGENT, "example-agent.disc"), "papers/.env.local")):
            with self.subTest(rel=rel):
                d = self.fresh()
                self.assertEqual(run_bin("trigpoint-disc", "import", disc, d).returncode, 0)
                with open(os.path.join(d, *rel.split("/")), "wb") as f:
                    f.write(b"X=1\n")
                r = run_bin("trigpoint-verify", d)
                self.assertEqual(r.returncode, 1)
                self.assertIn(b"[MEM-1]", r.stdout)
                r = run_bin("trigpoint-disc", "export", d, self.fresh("o.disc"))
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn(b"MEM-1", r.stderr)

    def test_import_path_check(self):
        """IMP-2's path check refuses it before writing, naming MEM-1.
        MUST: MEM-1, IMP-2"""
        self.assertIn("MEM-1", place.path_conflicts(["manifest.json", "sealed-run/.env"]))

    def test_spec_text(self):
        """MUST: MEM-1, SRUN-2"""
        spec = _text(SPEC)
        has(self, req(spec, "MEM-1"), "It MUST NOT have a component named `.env`, or one that begins `.env.`, in any case")
        has(self, req(spec, "SRUN-2"), "meets MEM-1")
        has(self, spec, "MEM-1 keeps out a member named as an environment file (`.env`, `.env.local`), not a secret "
                        "under any other name")


# ---------------------------------------------------------------- red team L1: a stated size the tree does not have

class RedL1StatedSize(Work):
    def test_the_witness_behaviour_spec_states(self):
        """Records what both trees do (no witness behaviour changed): the witness cosigns a log-key-signed
        checkpoint saying size 4 over the root of 3 rows, with the honest proof from 2 to 3, and then refuses the
        honest 4-row checkpoint, 422, with a fork record. SPEC section 15.3 and section 16 now say so.
        MUST: WTN-4"""
        from trigpoint_disc import merkle, witness
        state = self.fresh()
        w = witness.Witness(state, note.Signer("w.example.invalid", F.WITNESS, note.ALG_COSIGNATURE_V1),
                            clock=lambda: 1800000000)
        origin = fmt.origin("victim", "record")
        logkey = note.Signer(origin, F.LOG)
        w.trust(origin, logkey.verifier().vkey())
        t = merkle.Tree()
        for i in range(4):
            t.append(b"row %d" % i)

        def cp(size, root):
            return note.sign_note(note.format_checkpoint(origin, size, root), [logkey])
        w.cosign(cp(2, t.root(2)), 0, [])
        w.cosign(cp(4, t.root(3)), 2, t.consistency_proof(2, 3))
        self.assertEqual(w.load(origin)["size"], 4)
        with self.assertRaises(witness.Refused) as cm:
            w.cosign(cp(4, t.root(4)), 4, [])
        self.assertEqual((cm.exception.status, cm.exception.reason), (422, "fork"))
        spec = _text(SPEC)
        s153 = spec[spec.index("### 15.3"):spec.index("### 15.4")]
        s16 = spec[spec.index("## 16. What this does not show"):spec.index("## 17.")]
        has(self, s153, "The consistency check (RFC 9162 section 2.1.4.2) does not tie a checkpoint's stated size to "
                        "its tree")
        has(self, s153, "fails WIT-3 or WIT-4")
        has(self, s16, "tie a checkpoint's stated size to its tree (section 15.3)")
        has(self, _text(README), "tie a checkpoint's stated size to its tree (section 15.3)")


# ---------------------------------------------------------------- reader L3: a refusal record's witness, pinned exactly

from . import test_rc2 as RC2  # noqa: E402
from .helpers import DiscCase  # noqa: E402


class ReaderL3RecordWitnessExact(DiscCase):
    _fork = RC2.RC2Disc._fork          # the round-2 fork record's checkpoints, without RC2Disc's own tests
    def test_only_the_exact_pin_counts(self):
        """A fork record by the test witness makes the result diverged only with the witness pinned exactly (its
        name and public key); its public key under another name, or its name with another key, leaves the record
        listed, not counted. Records what both trees do in code; VER-6's text is new.
        MUST: VER-6"""
        held, offered = self._fork()
        rec = RC2.refusal(held, offered)
        pub = ed25519.public_key(F.WITNESS)
        exact = F.witness_vkey()
        renamed = note.Verifier("another.example.invalid", pub, note.ALG_COSIGNATURE_V1).vkey()
        rekeyed = note.Verifier(F.WITNESS_NAME, ed25519.public_key(F.OTHER), note.ALG_COSIGNATURE_V1).vkey()
        rep = F.run_check(self.export, witnesses=[exact], refusals=[rec])
        self.assertEqual(rep.result, "diverged")
        for pins in ([renamed], [rekeyed], [renamed, rekeyed]):
            with self.subTest(pins=pins):
                rep = F.run_check(self.export, witnesses=pins, refusals=[rec])
                self.assertNotEqual(rep.result, "diverged")
                self.assertTrue(any("a witness you did not name with --witness" in x for x in rep.notes), rep.notes)

    def test_negative_old_and_time_are_in_form(self):
        """Reader L4: a record whose old and time are negative is in form and judged by its checkpoints (diverged
        with the witness pinned), never a usage error. Records what both trees do in code; VER-6's text is new.
        MUST: VER-6"""
        held, offered = self._fork()
        rec = jcs.loads(RC2.refusal(held, offered).strip())
        rec.update(old=-1, time=-5)
        del rec["sig"]
        from trigpoint_disc import fmt as fm
        rec["sig"] = note.b64encode(ed25519.sign(F.WITNESS, fm.refusal_message(rec)))
        rep = F.run_check(self.export, witnesses=[F.witness_vkey()], refusals=[jcs.dumps(rec) + b"\n"])
        self.assertEqual(rep.result, "diverged")
        has(self, req(_text(SPEC), "VER-6"), "a negative one is in form")

    def test_spec_text(self):
        """MUST: VER-6"""
        has(self, req(_text(SPEC), "VER-6"), "A record is by a **trusted witness** only when its `witness` is exactly "
                                             "a verifier key the user pinned with `--witness`: the same key name and "
                                             "the same public key")


# ---------------------------------------------------------------- reader lows in SPEC's text

class ReaderSpecLows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = _text(SPEC)

    def test_l2_the_c2sp_sentence_is_cited(self):
        """Reader L2: WTN-4 step 5's 422 is c2sp.org/tlog-witness's, quoted with where and when it was read; no
        status changed.
        MUST: WTN-4"""
        t = req(self.spec, "WTN-4")
        has(self, t, 'section "add-checkpoint" (read 27 November 2026): "If the old size matches the checkpoint '
                     'size, the witness MUST check that the root hashes are also identical.')
        has(self, t, "consistency proof (TREE-4) from the root it holds to the checkpoint's root (422)")

    def test_l5_ascending(self):
        """Reader L5: the margins are sorted ascending (the code sorts so: sealed_run.interval).
        MUST: SRUN-10"""
        has(self, self.spec, "Sort the margins in ascending order (smallest first)")

    def test_l6_the_white_space_list_is_the_code_s(self):
        """Reader L6: NOTE-1 lists the code points, and they are exactly the ones the code refuses.
        MUST: NOTE-1"""
        t = flat(req(self.spec, "NOTE-1"))
        m = re.search(r"which are exactly (.*?) \(this list is the rule", t)
        self.assertTrue(m, t)
        got = set()
        for part in re.split(r", | and ", m.group(1)):
            r = re.findall(r"U\+([0-9A-F]{4})", part)
            if " to " in part:
                got.update(range(int(r[0], 16), int(r[1], 16) + 1))
            else:
                got.update(int(x, 16) for x in r)
        self.assertEqual({chr(c) for c in got}, note._SPACES)

    def test_l7_l8_l16(self):
        """Reader L7 (a place's sameness), L8 (WTN-9's key), L16 (the event table's two levels, the older name of
        conformance_result, WTN-3 and ROLE-5 wrapped).
        MUST: WTN-9, VER-11"""
        has(self, self.spec, "for a place, the same disc means the same files as the file system reports them")
        has(self, req(self.spec, "WTN-9"), "under the same witness key (its own cosignature key, not the log key")
        has(self, self.spec, "| field of the row's data | type | meaning |")
        has(self, self.spec, "under the name earlier release candidates of v0.1 gave it, before `is_verdict` was added")
        for rid in ("WTN-3", "ROLE-5"):
            self.assertLessEqual(max(len(x) for x in req(self.spec, rid).splitlines()), 120, rid)

    def test_l15_external_sentences_carry_their_reading(self):
        """Reader L15: the c2sp.org/tlog-witness sentence is quoted with the day it was read; the Wycheproof counts
        are the shipped file's.
        MUST: COSIG-1"""
        has(self, self.spec, 'c2sp.org/tlog-witness says "Witnesses SHOULD use ML-DSA-44" (read 27 November 2026)')
        import collections
        with open(os.path.join(ROOT, "tests", "vectors", "wycheproof-ecdsa_secp256r1_sha256_test.json")) as f:
            d = json.load(f)
        c = collections.Counter(t["result"] for g in d["testGroups"] for t in g["tests"])
        self.assertEqual((sum(c.values()), c["valid"], c["invalid"], c["acceptable"]), (484, 174, 310, 0))


# ---------------------------------------------------------------- reader and stranger lows in README

class ReadmeLows(Work):
    @classmethod
    def setUpClass(cls):
        cls.readme = _text(README)

    def test_reader_l1_removing_a_log_can_lift_the_word(self):
        """MUST: VER-10"""
        row = [x for x in self.readme.splitlines() if x.startswith("| *witnessed* |")][0]
        # (round 11, reader L12: not any log can be emptied and pass; the row names those that can)
        self.assertIn("removing a log of your own, or emptying a log that may be empty (the growth log, or a log of "
                      "your own;", row)
        self.assertIn("can lift a copy's word to *witnessed*", row)
        self.assertIn("VER-10", row)

    def test_reader_l9_l10_l13_exit_rows(self):
        """Reader L9 (export's exit 1), L10 (--remove-approver of a key not in force: 2), L13 (a folder with no
        manifest: fails, exit 1), each checked against the commands first.
        MUST: VER-8, EXP-2"""
        rows = {x.split("|")[1].strip(): x for x in self.readme.splitlines() if x.startswith("| `trigpoint-")}
        self.assertIn("a member too large for an export (EXP-2), in a place that passes", rows["`trigpoint-disc export`"])
        self.assertIn("a log it cannot read as rows among them", rows["`trigpoint-disc export`"])
        self.assertIn("a `--remove-approver` key that is no approver in force (an argument it cannot use: 2, not 1)",
                      rows["`trigpoint-disc decision`"])
        self.assertIn("a folder with no `manifest.json`, an empty one included", rows["`trigpoint-verify`"])
        has(self, self.readme, "a log it cannot read as rows (but `export`, which checks the place, gives 1 for one)")
        d = self.fresh()
        os.makedirs(d)
        r = run_bin("trigpoint-verify", d)
        self.assertEqual(r.returncode, 1)
        self.assertTrue(r.stdout.decode().endswith("result: fails\n"))

    def test_reader_l11_l12_l16_and_stranger_l8_words(self):
        """Reader L11 (the eighth lock row), L12 (nothing at the place), L16 (polish), stranger L8 (the files for
        maintainers, and lines wrapped)."""
        has(self, self.readme, "Its lock log holds eight rows: the roles statement")
        has(self, self.readme, "It writes nothing at the place unless it exits 0")
        has(self, self.readme, "keys/newlog.key and keys/newlog.vkey")
        self.assertNotIn("roles facts", self.readme)
        self.assertEqual(len(re.findall(r"^Last,", self.readme, re.M)), 1)
        has(self, self.readme, "- **consistency proof:**")
        has(self, self.readme, "as are a null value and a name not of lowercase letters, digits and `_`")
        has(self, self.readme, "- for maintainers, not needed to use the four commands: `tests/`")
        for name in ("BUILD_NOTES.md", "SPEC_CHANGES_v0.1-rc1.md", "SPEC_CHANGES_v0.1-rc2.md", "`interop/`",
                     "MAPPING.md", "`tests/vectors/`"):
            self.assertIn(name, self.readme[:self.readme.index("## Install")], name)
        code, limits, long = False, False, []
        for n, line in enumerate(self.readme.splitlines(), 1):
            if line.startswith("```"):
                code = not code
                continue
            limits = (limits or "limits:begin" in line) and "limits:end" not in line
            if not code and not limits and not line.startswith("|") and len(line) > 120:
                long.append(n)
        self.assertEqual(long, [])

    def test_reader_l14_a_roles_decision_overtaken_by_a_growth_decision(self):
        """Reader L14: a roles decision made, then an accept recorded in the growth log, then the roles approval:
        refused (ROLE-8), saying to make it again; README says so.
        MUST: ROLE-8, APR-16"""
        from trigpoint_disc import approval as A, roles as R
        d = self.fresh()
        F.build(d)
        p = place.Place(d)
        p.propose("idea", b"x\n", "caps", F.t(10 ** 8))
        cur = R.read_roles(p.roles_rows()[-1]["data"])[0]
        args = (cur["log"], list(cur["owners"].values()), list(cur["approvers"].values()))
        with self.assertRaises(place.Proposed) as cm:
            p.change_roles(*args, R.Propose(F.t(10 ** 8 + 1), F.t(10 ** 8 + 600), R.random_nonce()), F.t(10 ** 8 + 1))
        dec = cm.exception.decision
        appr = R.LocalKey("ed25519", F.OWNER).approve(A.decision_hash(dec))
        p.decide("idea", True, F.OWNER, F.t(10 ** 8 + 2))
        with self.assertRaises(place.DiscError) as cm:
            p.change_roles(*args, R.Given(dec, appr), F.t(10 ** 8 + 3))
        self.assertIn("ROLE-8", str(cm.exception))
        self.assertIn("made again", str(cm.exception))
        has(self, self.readme, "and so is a roles decision, the other way round: when an accept or a decline is "
                               "recorded in the growth log after the roles decision was made")

    def test_stranger_l1_l2_place_words(self):
        """Stranger L1 (a sealed run's place), L2 (hard links fail the original too)."""
        has(self, self.readme, "a sealed run's disc also holds files under `sealed-run/`")
        has(self, self.readme, "That holds for the original as well as the copy")

    def test_stranger_l3_trust_is_not_a_pass(self):
        """Stranger L3: trust exits 0 for a disc trigpoint-verify says fails (a changed paper), as the README now
        says plainly. Records what both trees do in code.
        MUST: WTN-1"""
        d = self.fresh()
        self.assertEqual(run_bin("trigpoint-disc", "import", os.path.join(AGENT, "example-agent.disc"), d).returncode, 0)
        with open(os.path.join(d, "papers", "keeps.md"), "ab") as f:
            f.write(b"x\n")
        self.assertEqual(run_bin("trigpoint-verify", d).returncode, 1)
        ws = self.fresh()
        self.assertEqual(run_bin("trigpoint-witness", "init", ws).returncode, 0)
        r = run_bin("trigpoint-witness", "trust", ws, "--disc", d)
        self.assertEqual(r.returncode, 0, r.stderr)
        has(self, self.readme, "exit 0 from `trust` is not a pass. Run `trigpoint-verify` on the disc first.")

    def test_stranger_l4_sign_checks_files_not_the_ledger(self):
        """Stranger L4. Since round 12 (ROLE-7's checked state) `sign` refuses a place whose paper is not the one the
        last signed manifest lists; the README says so, and still says to run trigpoint-verify."""
        has(self, self.readme, "(`trigpoint-disc sign` refuses such a place, exit 1, naming SPEC.md ROLE-7, and signs "
                               "nothing")
        has(self, self.readme, "run `trigpoint-verify` before you export or share a disc")

    def test_stranger_l5_the_log_key_block_is_checked(self):
        """Stranger L5: the log key change block has shown output and sits in a walk-through region, which
        walkthrough_check runs after the walk-through."""
        regions = re.findall(r"<!-- walkthrough:begin -->\n(.*?)<!-- walkthrough:end -->", self.readme, re.S)
        self.assertEqual(len(regions), 2)
        self.assertIn("trigpoint-witness trust wstate --disc mine --replace", regions[1])
        self.assertIn("trigpoint/my-first-disc/lock: size 0, 1 log key, 0 refusal records", regions[1])
        self.assertIn("each such\n# region", _text(os.path.join(ROOT, "tools", "walkthrough_check.sh")))

    def test_stranger_l6_one_key_per_origin(self):
        """Stranger L6."""
        has(self, self.readme, "the same key, with a different key name and so a different key ID on each line")

    @unittest.skipUnless(hasattr(os, "geteuid") and os.geteuid() == 0, "needs root")
    def test_stranger_l7_root_with_no_user(self):
        """Stranger L7: as root, with neither AGENT nor --user, the probe stops, exit 2, and README says so.
        MUST: LEAK-1"""
        env = {k: v for k, v in os.environ.items() if k != "AGENT"}
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-leakprobe")], capture_output=True,
                           env=env, timeout=60)
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"as root the probe will not guess one", r.stderr)
        has(self, self.readme, "except as root, where it guesses no user and stops")


if __name__ == "__main__":
    unittest.main()
