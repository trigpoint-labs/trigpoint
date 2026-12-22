# SPDX-License-Identifier: Apache-2.0
"""Blind review n1's red-team fix wave (v0.1-rc7): one test (or a close group) per finding of that report, M1 to M7
and L1 to L8 (M8 and L5 are fixed elsewhere), and the leak probe's --out link, each naming the requirements it holds
the code to. Each fails on the code before the fix.

Every key here is a TEST KEY (tests/fixture.py), an EXAMPLE KEY made from a published string (the sealed-run
example), or made fresh and thrown away."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, merkle, note, place, verify, witness
from trigpoint_disc.profiles import sealed_run as S

from . import fixture as F
from . import sealed_run_fixture as B
from .test_sealed_run import SealedRunCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def run_bin(name, *args, stdin=b"", env=None, cwd=None):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + list(args), input=stdin,
                          capture_output=True, timeout=300, env=env, cwd=cwd)


# ---------------------------------------------------------------- M1: intake entries, each member hashed once

class M1IntakeIsBoundedAndHashedOnce(SealedRunCase):
    """M1: an open envelope naming one member many times in `intake` cost the checker a hash of that member per
    entry. Now the intake list is bounded (256 entries, refused before any is read) and each member is hashed once
    per check, so the work is linear in the disc."""

    def _with_entries(self, n, blob):
        m, mem = self.copy()
        mem["sealed-run/blob.bin"] = blob
        op = B.doc(mem, S.OPEN)
        op["intake"] = [{"candidate": "x%d" % i, "file": "blob.bin", "sha256": fmt.digest(blob)} for i in range(n)]
        mem[S.OPEN] = jcs.dumps(op)
        return m, mem

    def test_more_than_256_entries_fail_c1(self):
        """257 intake entries: C1 fails on the bound, before it reads any of them.
        MUST: SRUN-4"""
        m, mem = self._with_entries(257, b"\x00" * 64)
        rep = self.check(m, mem)
        self.assertFirst(rep, "C1", "SRUN-4", "at most 256")

    def test_each_member_hashed_once(self):
        """256 entries naming one 1 MiB member: the member is hashed once, not 256 times, and the check takes well
        under a second (it took about 0.2 s per 1,000 entries per MiB before).
        MUST: SRUN-4"""
        blob = b"\x00" * (1 << 20)
        m, mem = self._with_entries(256, blob)
        export = B.pack(m, mem)
        seen = []
        real = fmt.digest

        def counting(b):
            if len(b) == len(blob):
                seen.append(1)
            return real(b)
        disc, rep = checker.read_export(export)
        with mock.patch.object(S.fmt, "digest", counting):
            S.check(disc, rep, jcs.loads(disc.manifest), self.disc,
                    note.b64decode(self.m["keys"]["log"], canonical=True))
        self.assertLessEqual(len(seen), 1)
        t0 = time.time()
        B.run(export)
        self.assertLess(time.time() - t0, 5)


# ---------------------------------------------------------------- M2: typed comparisons

class M2IntakeComparesStrings(SealedRunCase):
    """M2: SRUN-6 compared Python values, so JSON true passed for 1, and 1 for 1.0. Now each value is a JSON string,
    compared as one, and anything else fails C3."""

    def _variant(self, image_digest, harness_digest, model, observed, raw=None):
        m, mem = self.copy()
        p = "sealed-run/intake/setup-a.json"
        w = B.doc(mem, p)
        w["harness"]["image_digest"] = image_digest
        w["model"]["name"] = model
        B.put_doc(mem, p, w)
        if raw:
            mem[p] = raw(mem[p])
        B.fix_pointer(mem, S.OPEN, "intake", p)
        B.sign_statement(mem, S.OPEN, B.ALL)
        evs = B.events(mem)
        for ev in evs:
            if ev["type"] == "setup" and ev.get("candidate") == "setup-a":
                ev["data"]["harness_digest"] = harness_digest
                ev["data"]["model_observed"] = observed
        B.relog(mem, evs)
        B.restate(mem)
        B.heads(mem)
        return self.check(m, mem)

    def test_true_is_not_one(self):
        """image_digest 1 and harness_digest true: C3 fails (the reviewer's first case passed).
        MUST: SRUN-6"""
        self.assertFirst(self._variant(1, True, "example-model/1", "example-model/1"), "C3", "SRUN-6", "not a string")

    def test_one_is_not_one_point_zero(self):
        """model name 1.0 at intake, model_observed 1 in the stream: C3 fails. (Since round 9 the intake record
        holding 1.0 cannot be read at all, SRUN-13: no number token with a fraction is read.)
        MUST: SRUN-6"""
        d = "sha256:" + "a" * 64
        rep = self._variant(d, d, 1.5, 1, raw=lambda b: b.replace(b"1.5", b"1.0"))
        self.assertFirst(rep, "C3", "SRUN-6", "a number written with a fraction or an exponent: 1.0")

    def test_zero_is_not_false(self):
        """image_digest 0 and harness_digest false: C3 fails.
        MUST: SRUN-6"""
        self.assertFirst(self._variant(0, False, "m", "m"), "C3", "SRUN-6", "not a string")

    def test_candidate_true_is_not_candidate_one(self):
        """A setup event naming candidate true, with an intake entry for candidate 1: a dict would find one by the
        other; now a candidate that is not a string fails.
        MUST: SRUN-6"""
        m, mem = self.copy()
        op = B.doc(mem, S.OPEN)
        op["intake"][0]["candidate"] = 1
        B.put_doc(mem, S.OPEN, op)
        B.sign_statement(mem, S.OPEN, B.ALL)
        rep = self.check(m, mem)
        self.assertIn("C3", [c["id"] for c in rep.sealed_run["checks"] if not c["ok"]])
        self.assertTrue(any(f.must == "SRUN-6" and "not a string" in f.msg for f in rep.failures),
                        "\n".join(map(str, rep.failures)))

    def test_run_ids_are_strings(self):
        """open.json and close.json run_id 1 and true: C1 fails on the type, not on a value comparison that true
        and 1 pass.
        MUST: SRUN-4"""
        m, mem = self.copy()
        for path, v in ((S.OPEN, 1), (S.CLOSE, True)):
            d = B.doc(mem, path)
            d["run_id"] = v
            B.put_doc(mem, path, d)
        B.fix_pointer(mem, S.CLOSE, "result_sheet", S.SHEET)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        B.sign_statement(mem, S.OPEN, B.ALL)
        rep = self.check(m, mem, mutate=lambda mm: mm["sealed_run"].update(id="1"))
        self.assertTrue(any(f.must == "SRUN-4" and "not a string" in f.msg for f in rep.failures),
                        "\n".join(map(str, rep.failures)))


# ---------------------------------------------------------------- M3: the leader and the trailer

def _third_candidate(case, pts_c_ones=5, lead="setup-a", trail="setup-c", force_decision=None):
    """The example with a third candidate, setup-c, and a result sheet naming `lead` and `trail` (the reviewer's
    20/28/5 case by default: setup-b, the best, is left out of the margin)."""
    m, mem = case.copy()
    intake_c = {"candidate": "setup-c", "harness": {"name": "h/0.3", "image_digest": fmt.digest(b"h3")},
                "model": {"name": "example-model/3"}}
    B.put_doc(mem, "sealed-run/intake/setup-c.json", intake_c)
    op = B.doc(mem, S.OPEN)
    op["intake"].append({"candidate": "setup-c", "file": "intake/setup-c.json",
                         "sha256": fmt.digest(mem["sealed-run/intake/setup-c.json"])})
    B.put_doc(mem, S.OPEN, op)
    B.sign_statement(mem, S.OPEN, B.ALL)
    evs = B.events(mem)
    evs.insert(3, {"seq": 3, "prev": "", "t_ms": evs[2]["t_ms"], "type": "setup", "candidate": "setup-c",
                   "data": {"harness_digest": intake_c["harness"]["image_digest"], "model_observed": "example-model/3"}})
    for name in S.checkpoint_statements(mem):
        cp = B.doc(mem, S.CHECKPOINTS + name)
        cp["at_seq"] += 1
        B.put_doc(mem, S.CHECKPOINTS + name, cp)
    B.relog(mem, evs)
    B.restate(mem)
    res = B.doc(mem, S.RESULTS)
    count = len(res["passing"]["setup-a"])
    res["passing"]["setup-c"] = "1" * pts_c_ones + "0" * (count - pts_c_ones)
    B.put_doc(mem, S.RESULTS, res)
    B.fix_pointer(mem, S.CLOSE, "results", S.RESULTS)
    iv = B.doc(mem, S.SEALED)["plan"]["scoring"]["interval"]
    sheet = B.doc(mem, S.SHEET)
    pen = {c: sheet["results"][c]["penalty_points"] for c in ("setup-a", "setup-b")}
    pen["setup-c"] = 0
    pts = {c: res["passing"][c].count("1") - pen[c] for c in pen}
    sheet["results"] = {c: {"tests_passed": res["passing"][c].count("1"), "penalty_points": pen[c], "points": pts[c]}
                        for c in pen}
    raw = S.bootstrap_interval(res["passing"][lead], res["passing"][trail], iv["seed"], iv["resamples"],
                               iv["level_permille"])
    shift = pen[trail] - pen[lead]
    interval = [raw[0] + shift, raw[1] + shift]
    sheet["margin"] = {"leader": lead, "trailer": trail, "points": pts[lead] - pts[trail], "interval": interval}
    sheet["decision"] = force_decision or ({"type": "points", "winner": lead} if interval[0] > 0
                                           else {"type": "tie", "winner": None})
    B.put_doc(mem, S.SHEET, sheet)
    B.heads(mem)
    return pts, case.check(m, mem)


class M3LeaderIsTheBest(SealedRunCase):
    """M3: with three candidates the sheet could name any pair as leader and trailer. Now the leader has the most
    points and the trailer the most of the rest; equal points at the top are a tie."""

    def test_second_best_named_leader_fails(self):
        """Points 20, 28 and 5; the sheet names setup-a (20) the leader over setup-c (5): C7 fails.
        MUST: SRUN-10"""
        pts, rep = _third_candidate(self)
        self.assertEqual(pts, {"setup-a": 20, "setup-b": 28, "setup-c": 5})
        self.assertFirst(rep, "C7", "SRUN-10", "wrong leader")

    def test_wrong_trailer_fails(self):
        """The best named leader, but the worst (5) named trailer over setup-a (20): C7 fails.
        MUST: SRUN-10"""
        _, rep = _third_candidate(self, lead="setup-b", trail="setup-c")
        self.assertFirst(rep, "C7", "SRUN-10", "wrong trailer")

    def test_the_two_best_pass(self):
        """The best (28) and the next (20) named: every check passes, three candidates and all.
        MUST: SRUN-10"""
        _, rep = _third_candidate(self, lead="setup-b", trail="setup-a")
        self.assertRunClean(rep)

    def test_equal_points_at_the_top_are_a_tie(self):
        """setup-c given 28 points too, equal to setup-b at the top: a points decision for either fails, and the
        sheet must say tie.
        MUST: SRUN-10"""
        pts, rep = _third_candidate(self, pts_c_ones=28, lead="setup-b", trail="setup-c",
                                    force_decision={"type": "points", "winner": "setup-b"})
        self.assertEqual(pts["setup-b"], pts["setup-c"])
        self.assertFirst(rep, "C7", "SRUN-10", "decision")
        _, rep = _third_candidate(self, pts_c_ones=28, lead="setup-b", trail="setup-c",
                                  force_decision={"type": "tie", "winner": None})
        self.assertRunClean(rep)


# ---------------------------------------------------------------- L4: 1e400

class L4NoInfinityByOverflow(SealedRunCase):
    """L4: 1e400 in a sealed-run document was read as Infinity and accepted. Now it is refused, as JCS-2 refuses
    Infinity, and the check that reads the document fails."""

    def test_parse_refuses_overflow(self):
        """The document parser refuses 1e400 and -1e400 (and, since round 9, 1e308 and 1.5 too: no number token
        with a fraction or an exponent is read).
        MUST: SRUN-13, JCS-2"""
        for t in (b"1e400", b'{"a": -1e400}', b"[1E999]", b"[1e308]", b"[1.5]"):
            with self.assertRaises(S.Stop):
                S.parse_document(t)

    def test_a_document_holding_1e400_fails(self):
        """A field nobody reads, in the result sheet, holding 1e400: C7 fails on the document.
        MUST: SRUN-13"""
        m, mem = self.copy()
        mem[S.SHEET] = mem[S.SHEET].replace(b'"does_not_show"', b'"extra": 1e400, "does_not_show"', 1)
        B.sign_statement(mem, S.SHEET, B.ENVELOPE_SIGNERS)
        B.fix_pointer(mem, S.CLOSE, "result_sheet", S.SHEET)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        rep = self.check(m, mem)
        self.assertIn("C7", [c["id"] for c in rep.sealed_run["checks"] if not c["ok"]])
        self.assertTrue(any("fraction or an exponent: 1e400" in f.msg for f in rep.failures),
                        "\n".join(map(str, rep.failures)))


# ---------------------------------------------------------------- M5: --owner given twice

class M5OwnerPinOnce(unittest.TestCase):
    """M5: `--owner WRONG --owner RIGHT` dropped the first in silence (argparse keeps the last). Now a second
    --owner is a usage error, exit 2, in trigpoint-verify and in trigpoint-disc import."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-n1-m5-")
        cls.place = os.path.join(cls.tmp, "p")
        F.build(cls.place, record_rows=4, every=2)
        cls.export = os.path.join(cls.tmp, "x.disc")
        place.export(cls.place, cls.export)
        cls.right = note.Verifier(fmt.owner_key_name("example-disc"), ed25519.public_key(F.OWNER)).vkey()
        cls.wrong = note.Verifier(fmt.owner_key_name("example-disc"),
                                  ed25519.public_key(F.test_seed("n1 m5 other owner"))).vkey()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_verify_refuses_two_owner_pins(self):
        """Both orders, and the same key twice, and a glued --owner=: exit 2 with no result line.
        MUST: VER-7, VER-8"""
        for a, b in ((self.wrong, self.right), (self.right, self.wrong), (self.right, self.right)):
            for args in (["--owner", a, "--owner", b], ["--owner=" + a, "--owner", b]):
                r = run_bin("trigpoint-verify", self.export, *args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertNotIn(b"result:", r.stdout)
                self.assertIn(b"more than once", r.stderr)
        self.assertEqual(run_bin("trigpoint-verify", self.export, "--owner", self.right).returncode, 0)

    def test_import_refuses_two_owner_pins(self):
        """import with two --owner pins: exit 2 and no place written.
        MUST: VER-7, IMP-1"""
        dest = os.path.join(self.tmp, "imported")
        r = run_bin("trigpoint-disc", "import", self.export, dest, "--owner", self.wrong, "--owner", self.right)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertFalse(os.path.exists(dest))
        r = run_bin("trigpoint-disc", "import", self.export, dest, "--owner", self.right)
        self.assertEqual(r.returncode, 0, r.stderr)


# ---------------------------------------------------------------- M6: the writer writes nothing the checker refuses

MARK = "see PRIVATE+KEY+ in a Go note key"            # a string anyone can make a harness log (a page heading)


def _snapshot(path):
    out = {}
    for top, _, files in os.walk(path):
        for f in files:
            with open(os.path.join(top, f), "rb") as fh:
                out[os.path.relpath(os.path.join(top, f), path)] = fh.read()
    return out


class M6WriterRefusesWhatTheCheckerRefuses(unittest.TestCase):
    """M6: `append` wrote a row holding a private key's mark, which the checker then refuses for ever (MEM-5), and
    the log is append-only. Now every writing method and command refuses such content before it writes anything
    (exit 1, one line naming the rule), and the checker's own rules are run on what each would have written."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-n1-m6-")
        cls.base = os.path.join(cls.tmp, "base")
        p = F.build(cls.base, record_rows=4, every=2)
        p.propose("open-one", b"An open proposal.\n", "caps", F.t(900000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self, name):
        d = os.path.join(self.tmp, name)
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(self.base, d)
        return d

    WRITES = {
        "append a record row": lambda p: p.append("record", "fetch", {"heading": MARK}, F.t(990000)),
        "append_many": lambda p: p.append_many("record", [("note", {"n": 1}, F.t(990000)),
                                                          ("note", {"t": MARK}, F.t(990001))]),
        "seal": lambda p: p.seal({"name": MARK, "sha256": F.HARNESS["sha256"]}, F.BRAIN, F.t(990000)),
        "change a paper's text": lambda p: p.change_paper("charter.md", b"-----BEGIN " + b"PRIVATE KEY-----\n", F.OWNER,
                                                          F.t(990000)),
        "change a paper with a note": lambda p: p.change_paper("charter.md", b"new\n", F.OWNER, F.t(990000),
                                                               note_text=MARK),
        "change the caps": lambda p: p.change_caps({"hosts": 4, "note": MARK}, F.OWNER, F.t(990000)),
        "propose": lambda p: p.propose("another", b"OPENSSH PRIVATE KEY\n", "caps", F.t(990000)),
        "decide with a note": lambda p: p.decide("open-one", False, F.OWNER, F.t(990000), note_text=MARK),
        "change the reflection slot": lambda p: p.change_reflection(dict(F.REFLECTION, note=MARK), F.OWNER,
                                                                    F.t(990000)),
    }

    def test_each_write_refuses_and_writes_nothing(self):
        """Each writing method refuses content with a key mark, naming MEM-5, and leaves the place byte for byte as
        it was; with the refusal switched off, the same write gives a place the checker refuses under MEM-5 (so the
        writer refuses exactly what the checker would).
        MUST: MEM-5"""
        for what, fn in self.WRITES.items():
            with self.subTest(what):
                d = self.fresh("w")
                before = _snapshot(d)
                with self.assertRaises(place.DiscError) as cm:
                    fn(place.Place(d))
                # a reflection slot with a field of its own is refused for that first (REFL-1, review n2 red team M3)
                self.assertIn("REFL-1" if "reflection" in what else "MEM-5", str(cm.exception))
                self.assertEqual(_snapshot(d), before)
                with mock.patch.object(place, "no_key_marks", lambda *a: None), \
                        mock.patch.object(place, "reflection_refusal", lambda *a: None), \
                        mock.patch.object(place, "value_refusal", lambda *a: None):    # round 8: CHG-1
                    p = place.Place(d)
                    fn(p)
                    p.checkpoint(F.LOG)
                    p.sign(F.LOG)
                disc, rep = checker.read_place(d)
                checker.check(disc, rep)
                self.assertIn("MEM-5", {f.must for f in rep.failures}, what)

    def test_create_refuses_marks(self):
        """init (Place.create) with a paper, caps or reflection holding a mark: refused, nothing left behind.
        MUST: MEM-5"""
        for papers, caps, refl in (({"c.md": b"PRIVATE KEY-----"}, F.CAPS, F.REFLECTION),
                                   (F.PAPERS, {"a": 1, "b": MARK}, F.REFLECTION),
                                   (F.PAPERS, F.CAPS, dict(F.REFLECTION, x=MARK))):
            d = os.path.join(self.tmp, "new")
            with self.assertRaises(place.DiscError) as cm:
                place.Place.create(d, "example-disc", F.OWNER, F.LOG, papers, caps, refl, F.HARNESS, F.BRAIN, F.t(0))
            # a reflection slot with a field of its own is refused for that first (REFL-1, review n2 red team M3)
            self.assertIn("REFL-1" if refl is not F.REFLECTION else "MEM-5", str(cm.exception))
            self.assertFalse(os.path.exists(d))
            self.assertEqual([n for n in os.listdir(self.tmp) if n.startswith(".init-")], [])

    def test_cli_append_refuses_with_one_line(self):
        """trigpoint-disc append with a heading holding a mark: exit 1, one line naming MEM-5, the log unchanged;
        the place still checks clean afterwards.
        MUST: MEM-5"""
        d = self.fresh("cli")
        log = F._rb(os.path.join(d, "logs", "record.jsonl"))
        r = run_bin("trigpoint-disc", "append", d, "--type", "fetch", "--data", json.dumps({"heading": MARK}))
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(len(r.stderr.strip().split(b"\n")), 1, r.stderr)
        self.assertIn(b"MEM-5", r.stderr)
        self.assertEqual(F._rb(os.path.join(d, "logs", "record.jsonl")), log)
        self.assertEqual(run_bin("trigpoint-verify", d, "--quiet").returncode, 0)

    def test_other_bounds(self):
        """Caps longer than LOCK-1's bound, a ledger past LOCK-2's, and a member past MEM-7's are refused before
        anything is written (each bound lowered here, for both the writer and the checker, so the test is quick).
        MUST: LOCK-1, LOCK-2, MEM-7"""
        d = self.fresh("bounds")
        before = _snapshot(d)
        with self.assertRaises(place.DiscError) as cm:
            place.Place(d).change_caps({"big": "x" * fmt.MAX_CAPS}, F.OWNER, F.t(990000))
        self.assertIn("LOCK-1", str(cm.exception))
        p = place.Place(d)
        members = len(p.member_files(read=False))
        with mock.patch.object(fmt, "MAX_MEMBERS", members):
            with self.assertRaises(place.DiscError) as cm:
                p.change_paper("new.md", b"new\n", F.OWNER, F.t(990000))
            self.assertIn("MEM-7", str(cm.exception))
            with self.assertRaises(place.DiscError):
                place.Place(d).propose("again", b"text\n", "caps", F.t(990000))
        with mock.patch.object(fmt, "MAX_LEDGER", 0):
            with self.assertRaises(place.DiscError) as cm:
                place.Place(d).change_paper("charter.md", b"new\n", F.OWNER, F.t(990000))
            self.assertIn("LOCK-2", str(cm.exception))
        self.assertEqual(_snapshot(d), before)


# ---------------------------------------------------------------- L1: newest line with two trusted witnesses

class L1NewestLineFromTheWitnessThatWitnessed(unittest.TestCase):
    """L1: witness A cosigned sizes 10, 20 and 30; B cosigned 30 only, later. The log is witnessed through A, but
    the newest line named B and said "a first sighting", and JSON since was null. Now it gives A's pair."""

    def test_newest_names_the_pair(self):
        """The newest line and JSON since give size 20 and both of A's times.
        MUST: VER-4, VER-10"""
        d = tempfile.mkdtemp(prefix="tp-n1-l1-")
        try:
            shutil.rmtree(d)
            p = F.build(d, record_rows=30, every=10)
            wb = note.Signer("zz-second-witness.example", F.test_seed("n1 l1 second witness"))
            for log in p.logs():
                top = max(p.checkpoint_sizes(log))
                text, _ = note.parse_note(p.read(fmt.checkpoint_path(log, top)))
                p.add_cosignature(log, top, note.cosign(text, wb, 1790000000))
            p.sign(F.LOG)
            vb = note.Verifier(wb.name, wb.public, note.ALG_COSIGNATURE_V1).vkey()
            for order in ([F.witness_vkey(), vb], [vb, F.witness_vkey()]):
                disc, rep = checker.read_place(d)
                checker.check(disc, rep, witnesses=order)
                self.assertEqual(rep.logs["record"].status, "witnessed")
                j = rep.to_json()["logs"]["record"]["newest_cosigned"]
                self.assertEqual((j["size"], j["witness"]), (30, F.WITNESS_NAME))
                self.assertEqual(j["since"], {"size": 20, "time": 1764500020})
                line = [x for x in verify.newest_lines(rep) if x.startswith("newest: log record")][0]
                self.assertIn("cosigned size 20 earlier", line)
                self.assertNotIn("first sighting", line)
        finally:
            shutil.rmtree(d, ignore_errors=True)


# ---------------------------------------------------------------- M4 and M7: the witness

W_ORIGIN = "trigpoint/example-disc/record"
W_LOG = note.Signer(W_ORIGIN, F.LOG)
W_SIGNER = note.Signer("witness.n1.example.invalid", F.test_seed("n1 witness"))
NOW = 1800000000


def _cp(size, leaves, ext=()):
    t = merkle.Tree()
    for x in leaves[:size]:
        t.append(x)
    return note.sign_note(note.format_checkpoint(W_ORIGIN, size, t.root(), ext), [W_LOG]), t


class WitnessN1Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n1-w-")
        self.state = os.path.join(self.tmp, "state")
        self.w = witness.Witness(self.state, W_SIGNER, clock=lambda: NOW)
        self.w.trust(W_ORIGIN, W_LOG.verifier().vkey())
        self.key = os.path.join(self.tmp, "w.key")
        with open(self.key, "w", encoding="ascii") as f:
            # a witness key file is of type 0x04, as trigpoint-witness keygen writes it: cosign refuses any other (WTN-6)
            f.write(note.Signer(W_SIGNER.name, W_SIGNER.seed, note.ALG_COSIGNATURE_V1).skey() + "\n")
        self.leaves = [b"row %d" % i for i in range(40)]

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def wbin(self, *args, stdin=b""):
        return run_bin("trigpoint-witness", *args, stdin=stdin)


class M4WitnessReadsBackWhatItWrites(WitnessN1Case):
    """M4: the log key could sign a checkpoint with U+FEFF in an extension line (a valid C2SP checkpoint); the
    witness cosigned and saved it, and could then never read its state again, and a fork holding U+FEFF gave a
    record no checker could read. The notes are now the base64 of their bytes, in the state file and in records."""

    def test_bom_in_a_cosigned_checkpoint(self):
        """Cosigned with U+FEFF in an extension line: cosign (on to a larger size), latest and show all work, and
        latest gives the note's bytes unchanged.
        MUST: WTN-3, WTN-2, WTN-5"""
        signed, _ = _cp(5, self.leaves, ext=["note \ufeff"])
        self.w.cosign(signed, 0, [])
        st = self.w.load(W_ORIGIN)
        self.assertEqual(self.w.held_note(st), signed)
        signed10, t10 = _cp(10, self.leaves)
        req = os.path.join(self.tmp, "req")
        with open(req, "wb") as f:
            f.write(witness.make_request(5, t10.consistency_proof(5, 10), signed10))
        r = self.wbin("cosign", self.state, "--key", self.key, req)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.w.cosign(_cp(12, self.leaves, ext=["\ufeff"])[0], 10, merkle_proof(self.leaves, 10, 12))
        r = self.wbin("latest", self.state, W_ORIGIN)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, _cp(12, self.leaves, ext=["\ufeff"])[0])
        r = self.wbin("show", self.state)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"size 12", r.stdout)

    def test_bom_in_a_fork_record(self):
        """A fork holding U+FEFF is refused 422 with a record that the witness's reader and the checker both read,
        and trigpoint-verify --refusal takes it (no exit 2).
        MUST: WTN-3, WTN-7, WTN-8, VER-6"""
        signed5, _ = _cp(5, self.leaves)
        self.w.cosign(signed5, 0, [])
        fork, _ = _cp(5, [b"other %d" % i for i in range(10)], ext=["\ufeff"])
        with self.assertRaises(witness.Refused) as cm:
            self.w.cosign(fork, 5, [])
        self.assertEqual((cm.exception.status, cm.exception.reason), (422, "fork"))
        rec = F._rb(cm.exception.record)
        self.assertEqual(witness.read_refusal(rec)["reason"], "fork")
        checker._parse_refusal(rec, 0)                     # in the form of section 15.4
        self.assertEqual(fmt.read_note_field(jcs.loads(rec.strip())["offered"]), fork)
        # the checker, as a pin, on a disc of this origin: the record is read (listed or diverged), never exit 2
        d = os.path.join(self.tmp, "disc")
        F.build(d, record_rows=6, every=6, cosign=False)
        export = os.path.join(self.tmp, "d.disc")
        place.export(d, export)
        rf = os.path.join(self.tmp, "rec.json")
        with open(rf, "wb") as f:
            f.write(rec)
        vk = note.Verifier(W_SIGNER.name, W_SIGNER.public, note.ALG_COSIGNATURE_V1).vkey()
        r = run_bin("trigpoint-verify", export, "--witness", vk, "--refusal", rf)
        self.assertIn(r.returncode, (0, 3), r.stderr)
        self.assertIn(b"result:", r.stdout)

    def test_a_note_stored_as_text_is_not_read(self):
        """A record whose held is the note as text (the earlier form) is not in the form of section 15.4: a usage
        error, never read as a note it does not hold.
        MUST: VER-6, VER-7"""
        signed5, _ = _cp(5, self.leaves)
        self.w.cosign(signed5, 0, [])
        with self.assertRaises(witness.Refused) as cm:
            self.w.cosign(_cp(5, [b"x%d" % i for i in range(5)])[0], 5, [])
        rec = jcs.loads(F._rb(cm.exception.record).strip())
        rec["held"] = fmt.read_note_field(rec["held"]).decode()
        with self.assertRaises(checker.UsageError):
            checker._parse_refusal(jcs.dumps(rec) + b"\n", 0)


def merkle_proof(leaves, a, b):
    t = merkle.Tree()
    for x in leaves[:b]:
        t.append(x)
    return t.consistency_proof(a, b)


class M7RecordsAndClock(WitnessN1Case):
    """M7: a stranger replaying a log's own older public checkpoints spent the witness's 1,000 refusal records
    (each a rollback record) and, asking for the checkpoint held again and again, pushed its clock ahead. Now a
    smaller checkpoint is refused with no record, and a request for the checkpoint held gets the cosignature it
    already made, with no new timestamp."""

    def _public(self, n):
        out, t = {}, merkle.Tree()
        for i in range(n):
            t.append(b"row %d" % i)
            out[i + 1] = note.sign_note(note.format_checkpoint(W_ORIGIN, i + 1, t.root()), [W_LOG])
        return out

    def test_replays_spend_no_record_and_no_clock(self):
        """1,000 replayed older checkpoints, with every old size: refused, no record, the state unchanged; then a
        real fork by the log key still gets its record.
        MUST: WTN-7, WTN-10"""
        public = self._public(1101)
        self.w.cosign(public[1101], 0, [])
        before = self.w.load(W_ORIGIN)
        for size in range(1, 1001):
            for old in (0, size, 1101):
                with self.assertRaises(witness.Refused) as cm:
                    self.w.cosign(public[size], old, [])
                self.assertIsNone(cm.exception.record)
        self.assertEqual(self.w.load(W_ORIGIN), before)
        self.assertEqual(self.w.refusals(W_ORIGIN), [])
        other = merkle.Tree()
        for i in range(1101):
            other.append(b"rewritten %d" % i)
        fork = note.sign_note(note.format_checkpoint(W_ORIGIN, 1101, other.root()), [W_LOG])
        with self.assertRaises(witness.Refused) as cm:
            self.w.cosign(fork, 1101, [])
        self.assertEqual(cm.exception.reason, "fork")
        self.assertTrue(cm.exception.record and os.path.isfile(cm.exception.record))

    def test_identical_records_kept_once(self):
        """The same fork asked again with other old sizes and proofs: one record, and the clock moves once.
        MUST: WTN-7, WTN-8"""
        public = self._public(20)
        self.w.cosign(public[20], 0, [])
        fork = note.sign_note(note.format_checkpoint(W_ORIGIN, 20, bytes([3]) * 32), [W_LOG])
        paths = set()
        for old, proof in ((20, []), (0, []), (30, []), (20, [bytes(32)])):
            with self.assertRaises(witness.Refused) as cm:
                self.w.cosign(fork, old, proof)
            paths.add(cm.exception.record)
        self.assertEqual(len(paths), 1)
        self.assertEqual(len(self.w.refusals(W_ORIGIN)), 1)
        self.assertEqual(self.w.load(W_ORIGIN)["time"], NOW + 1)

    def test_the_same_checkpoint_again_gets_the_same_line(self):
        """3,000 requests for the checkpoint held: each gets the cosignature it made first, byte for byte, and the
        timestamp in the state does not move; the next real checkpoint is cosigned later than it.
        MUST: WTN-10, WTN-5"""
        public = self._public(30)
        first = self.w.cosign(public[20], 0, [])
        st = self.w.load(W_ORIGIN)
        for _ in range(3000):
            self.assertEqual(self.w.cosign(public[20], 20, []), first)
        self.assertEqual(self.w.load(W_ORIGIN), st)
        text = note.parse_note(public[20])[0]
        _, sigs = note.parse_note(text + b"\n" + first)
        self.assertEqual(note.check_cosignature(text, sigs[0], self.w.verifier), NOW)
        nxt = self.w.cosign(public[30], 20, merkle_proof([b"row %d" % i for i in range(30)], 20, 30))
        _, sigs = note.parse_note(note.parse_note(public[30])[0] + b"\n" + nxt)
        self.assertEqual(note.check_cosignature(note.parse_note(public[30])[0], sigs[0], self.w.verifier), NOW + 1)


# ---------------------------------------------------------------- L2, L3 and --out: the leak probe

class LeakProbeOutput(unittest.TestCase):
    """L2: --list-hosts, --version and --help exit 0 with no verdict; SPEC LEAK-5 and README now say that exit 0
    is not walled. L3: with stderr closed the sentence went to stdout after the JSON. --out followed a planted
    symbolic link."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n1-lp-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.hosts = os.path.join(self.tmp, "hosts")
        with open(self.hosts, "w", encoding="utf-8") as f:
            f.write("localhost\n")
        self.doh = os.path.join(self.tmp, "doh")
        with open(self.doh, "w", encoding="utf-8") as f:
            f.write("# none\n")
        s = __import__("socket").socket()
        s.bind(("127.0.0.1", 0))
        self.closed = s.getsockname()[1]
        s.close()
        self.me = __import__("pwd").getpwuid(os.geteuid()).pw_name
        self.args = ["--hosts", self.hosts, "--doh", self.doh, "--ports", "", "--no-ipv6", "--timeout", "2",
                     "--user", self.me, "--port", str(self.closed)]

    def test_no_verdict_options_are_said_not_to_be_walled(self):
        """--list-hosts, --version and --help exit 0 and print no report; LEAK-5 and README say so.
        MUST: LEAK-5"""
        for opt in ("--list-hosts", "--version", "--help"):
            r = run_bin("trigpoint-leakprobe", opt)
            self.assertEqual(r.returncode, 0, opt)
            self.assertNotIn(b'"result"', r.stdout)
        spec = " ".join(F._rb(os.path.join(ROOT, "SPEC.md")).decode().split())
        readme = " ".join(F._rb(os.path.join(ROOT, "README.md")).decode().split())
        self.assertIn("`--version` and `--help` exit 0, as such options do by convention, and that exit 0 is not "
                      "*walled*", spec)
        self.assertIn("that exit 0 is not *walled* (SPEC.md LEAK-5)", readme)

    def test_stderr_closed_leaves_one_json_object(self):
        """Run with fd 2 closed: stdout is exactly one JSON object, and the exit status is the verdict's.
        MUST: LEAK-5"""
        cmd = " ".join(["exec", sys.executable, "-I", os.path.join(BIN, "trigpoint-leakprobe")]
                       + ["'%s'" % a for a in self.args]) + " 2>&-"
        r = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
        rep = json.loads(r.stdout)
        self.assertEqual(r.returncode, {"closed-uncontrolled": 4, "could not run": 2}[rep["result"]])
        self.assertEqual(r.stdout.strip(), json.dumps(rep, indent=2))

    def test_out_refuses_a_symbolic_link(self):
        """--out naming a planted symbolic link: no verdict (exit 2) before any route, and the file it points at is
        unchanged.
        MUST: LEAK-8"""
        target = os.path.join(self.tmp, "target")
        with open(target, "wb") as f:
            f.write(b"keep me\n")
        link = os.path.join(self.tmp, "report.json")
        os.symlink(target, link)
        r = run_bin("trigpoint-leakprobe", *(self.args + ["--out", link]))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(b"symbolic link", r.stderr)
        self.assertEqual(F._rb(target), b"keep me\n")
        self.assertTrue(os.path.islink(link))


# ---------------------------------------------------------------- L6, L7, L8: what the documents say

def _text(rel):
    return " ".join(F._rb(os.path.join(ROOT, rel)).decode("utf-8").split())


class L6FailuresPastTheCap(unittest.TestCase):
    """L6: past five failures per log the checker gave a count, where VER-1 said every failure is reported. VER-1
    now allows a stated cap with a count line per rule (the simpler fix), and the checker's count line cites it."""

    def test_count_line_and_ver1(self):
        """Eight rows with a bad time: five listed, then one line giving the count of the rest, citing ROW-1; VER-1
        allows that.
        MUST: VER-1, ROW-1"""
        self.assertIn("Past a number of failures it states, a checker MAY report the further failures of one "
                      "requirement on one log's rows as a single line that gives their count", _text("SPEC.md"))
        d = tempfile.mkdtemp(prefix="tp-n1-l6-")
        try:
            shutil.rmtree(d)
            F.build(d, record_rows=12, every=12)
            path = os.path.join(d, "logs", "record.jsonl")
            lines = F._rb(path).split(b"\n")[:-1]
            out = []
            for i, ln in enumerate(lines):
                row = jcs.loads(ln)
                if i >= 4:
                    row["time"] = "not a time"
                out.append(jcs.dumps(row))
            with open(path, "wb") as f:
                f.write(b"".join(x + b"\n" for x in F.rechain(out)))
            disc, rep = checker.read_place(d)
            checker.check(disc, rep)
            row1 = [str(f) for f in rep.failures if f.must == "ROW-1"]
            self.assertEqual(len(row1), checker.MAX_PER_LOG + 1, row1)
            self.assertIn("3 more failures of this rule", row1[-1])
        finally:
            shutil.rmtree(d, ignore_errors=True)


class L7BuildNotesHead(unittest.TestCase):
    """L7: BUILD_NOTES.md's head said 128 tests and pointed at files outside the tree."""

    def test_head(self):
        """The head names no file outside the tree and no longer says 128 tests.
        MUST: VER-1"""
        head = "\n".join(F._rb(os.path.join(ROOT, "BUILD_NOTES.md")).decode().split("\n")[:8])
        self.assertNotIn("PREREG_DISC_V01.md", head)
        self.assertNotIn("(128 tests", head)
        n = int(head.split("(", 2)[-1].split(" tests")[0]) if " tests, about" in head else 0
        self.assertGreaterEqual(n, 398)
        self.assertNotIn("scan/filter.py", _text("BUILD_NOTES.md"))


class L8ReflectionSlotHasNoHistory(unittest.TestCase):
    """L8: nothing said that witnessed covers the logs and not the reflection slot, which lived only in the
    manifest. Since the key roles split (D14) the slot is the value of approved change rows, so its history is in
    the lock log, which checkpoints and cosignatures cover."""

    def test_section_16_says_so(self):
        """SPEC section 16, and the README's copy of it, say where the reflection slot's history is now.
        MUST: VER-4, LOCK-3"""
        for rel in ("SPEC.md", "README.md"):
            self.assertIn("so its history is in the lock log, and checkpoints and cosignatures cover it", _text(rel),
                          rel)
