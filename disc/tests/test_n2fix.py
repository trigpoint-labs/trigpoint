# SPDX-License-Identifier: Apache-2.0
"""Review n2 (rc8): the fixes for the reader report (README and SPEC) and the stranger report (the release used from
its README alone) that are code, one test (or a close group) per finding, each naming the requirements it holds the
code to. Each test here fails on the code before the fix, unless its docstring says it pins behaviour that a
wording fix now states.

Every key here is a TEST KEY (tests/fixture.py) or an EXAMPLE KEY (tools/make_example_sealed_run.py), or made fresh
in a temporary folder and thrown away."""
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from trigpoint_disc import check as checker
from trigpoint_disc import cli, ed25519, fmt, jcs, merkle, note, place, witness
from trigpoint_disc.profiles import sealed_run as S

from . import fixture as F
from . import sealed_run_fixture as B
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
DISC = "example-disc"


def run_bin(name, *args, cwd=None):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + list(args), capture_output=True,
                          timeout=300, cwd=cwd)


def last_line(out):
    return out.decode("utf-8").rstrip("\n").split("\n")[-1]


def snapshot(path):
    out = {}
    for top, _, files in os.walk(path):
        for f in files:
            with open(os.path.join(top, f), "rb") as fh:
                out[os.path.relpath(os.path.join(top, f), path)] = fh.read()
    return out


# ---------------------------------------------------------------- reader M2: asking again for the checkpoint held

W_ORIGIN = "trigpoint/example-disc/record"
W_LOG = note.Signer(W_ORIGIN, F.LOG)
W_SIGNER = note.Signer("witness.n2.example.invalid", F.test_seed("n2 witness"))
NOW = 1800000000


class WitnessCase(unittest.TestCase):
    """A witness that trusts the record log of the test disc, and that log's checkpoints at sizes 1 to 8."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n2-w-")
        self.w = witness.Witness(os.path.join(self.tmp, "state"), W_SIGNER, clock=lambda: NOW)
        self.w.trust(W_ORIGIN, W_LOG.verifier().vkey())
        self.leaves = [b"row %d" % i for i in range(8)]
        self.cps = {}
        t = merkle.Tree()
        for i, x in enumerate(self.leaves):
            t.append(x)
            self.cps[i + 1] = note.sign_note(note.format_checkpoint(W_ORIGIN, i + 1, t.root()), [W_LOG])
        self.tree = t

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class AskAgain(WitnessCase):
    """Reader M2: WTN-10 said a request for the checkpoint held "passes every check of WTN-4" and gets the stored
    cosignature, but WTN-4 step 4 refused it (409) unless its old size was the size held, and the README's
    `request` defaults to old size 0. Now the check for the checkpoint held comes first: the same origin, size and
    root, with a valid log-key signature, gets the stored cosignature, whatever old size or proof it names."""

    def test_any_old_size_or_proof_gets_the_stored_line(self):
        """The witness holds size 4 (cosigned after size 2). A request for that checkpoint again with old size 0
        (the README's default), 2, 4 with a proof, or 9 (larger than the checkpoint), gets the line it made, byte for
        byte, and its state, clock included, does not move. Before, old 0 and 2 got 409, old 4 with a proof 422,
        and old 9 got 400.
        MUST: WTN-4, WTN-10"""
        self.w.cosign(self.cps[2], 0, [])
        line = self.w.cosign(self.cps[4], 2, self.tree.consistency_proof(2, 4))
        st = self.w.load(W_ORIGIN)
        for old, proof in ((0, []), (2, []), (2, [bytes(32)]), (4, [bytes(32)]), (9, []), (4, [])):
            with self.subTest(old=old, proof=len(proof)):
                self.assertEqual(self.w.cosign(self.cps[4], old, proof), line)
                self.assertEqual(self.w.load(W_ORIGIN), st)
        # the request as `trigpoint-witness request` writes it with no --old: old 0
        self.assertEqual(self.w.add_checkpoint(witness.make_request(0, [], self.cps[4])), line)
        # a note whose signature lines are not the held one's bytes (a line by a key the witness does not know
        # beside the log key's): the same checkpoint, the same line
        stranger = note.Signer("someone.example.invalid", F.test_seed("n2 stranger"))
        both = note.sign_note(note.parse_note(self.cps[4])[0], [W_LOG, stranger])
        self.assertNotEqual(both, self.cps[4])
        self.assertEqual(self.w.cosign(both, 0, []), line)
        self.assertEqual(self.w.load(W_ORIGIN), st)
        # the next checkpoint is still cosigned, strictly later, from the size held
        nxt = self.w.cosign(self.cps[6], 4, self.tree.consistency_proof(4, 6))
        text = note.parse_note(self.cps[6])[0]
        _, sigs = note.parse_note(text + b"\n" + nxt)
        self.assertEqual(note.check_cosignature(text, sigs[0], self.w.verifier), NOW + 2)

    def test_the_first_check_still_needs_the_log_key(self):
        """The same size and root without a valid log-key signature is not the checkpoint held: WTN-4 step 2
        refuses it (403), whatever its old size; a smaller or other checkpoint is refused as before (409).
        MUST: WTN-4"""
        line = self.w.cosign(self.cps[4], 0, [])
        text = note.parse_note(self.cps[4])[0]
        other = note.Signer(W_ORIGIN, F.OTHER)
        with self.assertRaises(witness.Refused) as cm:
            self.w.cosign(note.sign_note(text, [other]), 4, [])
        self.assertEqual(cm.exception.status, 403)
        bad = note.sign_note(text, [W_LOG])
        sig = note.parse_note(bad)[1][0]
        forged = text + b"\n" + sig.raw.replace(sig.raw[-6:-1], b"AAAAA")
        with self.assertRaises(witness.Refused) as cm:
            self.w.cosign(forged, 0, [])
        self.assertEqual(cm.exception.status, 403)
        with self.assertRaises(witness.Refused) as cm:
            self.w.cosign(self.cps[3], 0, [])
        self.assertEqual(cm.exception.status, 409)
        self.assertEqual(self.w.cosign(self.cps[4], 0, []), line)


# ---------------------------------------------------------------- reader M1: import's exit statuses

class ImportExits(DiscCase):
    """Reader M1: import exited 1 both for an export that fails a check and for a place it could not write (a
    target that is not empty, a disk that fills), so a script read a full disk as a bad export. Now 1 means only
    fails; anything that is not a result about the disc exits 2, as VER-8 says."""
    record_rows = 4
    every = 4

    def setUp(self):
        self.src = os.path.join(self.tmp, "n2-import-%d.disc" % id(self))
        F._wb(self.src, self.export)

    def test_a_target_that_is_not_empty_exits_2(self):
        """A target folder that holds a file: exit 2, nothing written, the file left as it was.
        MUST: IMP-1, IMP-2, VER-8"""
        dst = self.fresh()
        os.makedirs(dst)
        F._wb(os.path.join(dst, "keep.txt"), b"mine\n")
        r = run_bin("trigpoint-disc", "import", self.src, dst)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(b"empty", r.stderr)
        self.assertEqual(os.listdir(dst), ["keep.txt"])

    def test_a_place_it_cannot_write_exits_2(self):
        """A target under a regular file (no folder can be made there), and an export that is not there: exit 2.
        MUST: IMP-1, VER-8"""
        afile = os.path.join(self.tmp, "n2-a-file")
        F._wb(afile, b"x")
        r = run_bin("trigpoint-disc", "import", self.src, os.path.join(afile, "place"))
        self.assertEqual(r.returncode, 2, r.stderr)
        r = run_bin("trigpoint-disc", "import", os.path.join(self.tmp, "n2-no-such.disc"), self.fresh())
        self.assertEqual(r.returncode, 2, r.stderr)

    def test_a_disk_that_fills_exits_2(self):
        """A write that fails part way (ENOSPC on the third file): exit 2, nothing at the place, nothing beside it.
        MUST: IMP-1, IMP-3, VER-8"""
        import errno
        from trigpoint_disc import safeio
        dst = self.fresh()
        real, seen = safeio.Root.write, []

        def full(root, rel, *a, **k):          # every file of an import is written through safeio.Root.write
            if os.path.basename(root.path).startswith(".import-"):
                seen.append(rel)
                if len(seen) == 3:
                    raise OSError(errno.ENOSPC, "No space left on device", os.path.join(root.path, rel))
            return real(root, rel, *a, **k)
        err = io.StringIO()
        import signal
        if hasattr(signal, "SIGPIPE"):          # cli.main sets SIGPIPE as a command does: put it back after
            self.addCleanup(signal.signal, signal.SIGPIPE, signal.getsignal(signal.SIGPIPE))
        with mock.patch.object(safeio.Root, "write", full), mock.patch("sys.stderr", err):
            code = cli.main(["import", self.src, dst])
        self.assertEqual(code, 2, err.getvalue())
        self.assertIn("No space left", err.getvalue())
        self.assertGreaterEqual(len(seen), 3)
        self.assertFalse(os.path.exists(dst))
        self.assertEqual([n for n in os.listdir(os.path.dirname(dst)) if n.startswith(".import-")], [])

    def test_fails_is_still_1_and_diverged_3(self):
        """The two results about the disc keep their statuses: 1 for fails, 3 for diverged.
        MUST: IMP-1, VER-8"""
        bad = os.path.join(self.tmp, "n2-bad.disc")
        F._wb(bad, self.export.replace(b"Raise the daily spend cap.", b"Raise the daily spend cop.", 1))
        self.assertNotEqual(F._rb(bad), self.export)
        self.assertEqual(run_bin("trigpoint-disc", "import", bad, self.fresh()).returncode, 1)
        wrong = note.b64encode(ed25519.public_key(F.OTHER))
        self.assertEqual(run_bin("trigpoint-disc", "import", self.src, self.fresh(), "--owner", wrong).returncode, 3)
        r = run_bin("trigpoint-disc", "import", self.src, self.fresh(), "--owner",
                    note.b64encode(ed25519.public_key(F.OWNER)))
        self.assertEqual(r.returncode, 0, r.stderr)


# ---------------------------------------------------------------- reader M7: no seal row in a sealed-run disc

class SealedRunHasNoSealRow(unittest.TestCase):
    """Reader M7: SEAL-1 was scoped to the agent profile, SPEC section 16 said that a sealed-run disc "has no seal
    row", and no MUST said so: an event of type seal (a record row of type seal, whose data is {event}) passed. Now
    SEAL-1 and SEAL-2 apply to the agent profile only, and in a sealed-run disc a row of type seal fails SRUN-8."""

    def test_a_seal_event_fails_c5(self):
        """A step event renamed seal, with the chain, the checkpoint statements, the close envelope and the result
        sheet all made to agree (every signer going along): fails SRUN-8, first failing check C5, and cites no
        SEAL-1 or SEAL-2. Before, the disc passed.
        MUST: SRUN-8, SRUN-11"""
        m, mem = B.unpack(B.example())
        evs = B.events(mem)
        k = next(i for i, ev in enumerate(evs) if ev["type"] == "step")
        evs[k]["type"] = "seal"
        B.relog(mem, evs)
        B.restate(mem)
        B.heads(mem)
        rows = [jcs.loads(x) for x in mem["logs/record.jsonl"].split(b"\n") if x]
        self.assertEqual((rows[k]["type"], set(rows[k]["data"])), ("seal", {"event"}))
        rep = B.run(B.pack(m, mem))
        self.assertEqual(rep.result, "fails")
        self.assertEqual(rep.sealed_run["first_failing"], "C5", [str(f) for f in rep.failures])
        self.assertTrue(any(f.must == "SRUN-8" and "of type seal" in f.msg for f in rep.failures),
                        [str(f) for f in rep.failures])
        self.assertFalse({"SEAL-1", "SEAL-2"} & {f.must for f in rep.failures})

    def test_the_example_still_passes(self):
        """The example sealed run, which has no seal row, still passes.
        MUST: SRUN-8"""
        rep = B.run(B.example())
        self.assertEqual(rep.failures, [], [str(f) for f in rep.failures])


# ---------------------------------------------------------------- stranger M1: the writer runs the checker's row rules

MARK = "see PRIVATE+KEY+ in a Go note key"


def raw_row(d, log, type_, data, time):
    """Append one row's line to a log as a writer that checks nothing would: data is an object (written in JCS) or
    the bytes of its JSON (for what JCS cannot write, a lone surrogate)."""
    path = os.path.join(d, "logs", log + ".jsonl")
    with open(path, "rb") as f:
        lines = [x for x in f.read().split(b"\n") if x]
    prev = fmt.digest(lines[-1]) if lines else fmt.GENESIS
    body = data if isinstance(data, bytes) else jcs.dumps(data)
    line = (b'{"data":' + body + b',"prev":"' + prev.encode() + b'","seq":' + str(len(lines)).encode()
            + b',"time":"' + time.encode() + b'","type":' + json.dumps(type_).encode() + b"}")
    with open(path, "ab") as f:
        f.write(line + b"\n")


class WriterRunsTheCheckersRowRules(unittest.TestCase):
    """Stranger M1, extending round 1's writer test (test_n1redteam M6, which covered MEM-5): `append --type seal`
    wrote a row that fails SEAL-1 for ever, with exit 0. Now every writing method runs, before it writes, every
    rule the checker applies to a row's type, data and time, and refuses (DiscError naming the rule) what breaks
    one, leaving the place byte for byte as it was. Each case also writes the same row past the writer and shows
    that the checker refuses it, so the writer refuses what the checker would."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-n2-writer-")
        cls.base = os.path.join(cls.tmp, "base")
        p = F.build(cls.base, record_rows=4, every=2)
        p.change_paper("map.md", F.PAPERS["map.md"] + b"- later: a later line\n", F.OWNER, F.t(800000))
        p.propose("later", b"A later line for the map.\n", "paper:map.md", F.t(900000))
        p.decide("later", True, F.OWNER, F.t(950000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        disc, rep = checker.read_place(cls.base)
        checker.check(disc, rep)
        assert not rep.failures, [str(f) for f in rep.failures]
        cls.rec_time = place.Place(cls.base)._tail("record")[2]
        assert cls.rec_time < F.t(700000)
        cls.seal_data = {"harness": dict(F.HARNESS), "brain": dict(F.BRAIN),
                         "papers": fmt.papers_fingerprint(place.Place(cls.base).papers_state())}

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self):
        d = os.path.join(self.tmp, "w")
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(self.base, d)
        return d

    def deep(self, n):
        v = 1
        for _ in range(n):
            v = [v]
        return v

    def cases(self):
        """(what, the write, the rule the writer names, a row written past it as (log, type, data, time) or a
        function of the place, the rules the checker may cite for it)."""
        late = F.t(990000)
        seal = self.seal_data
        return [
            ("a row type the format does not allow", lambda p: p.append("record", "Step", {"i": 1}, late),
             "ROW-1", ("record", "Step", {"i": 1}, late), {"ROW-1"}),
            ("data that is not an object", lambda p: p.append("record", "step", [1], late),
             "ROW-1", ("record", "step", b"[1]", late), {"ROW-1"}),
            ("a time before the log's last row", lambda p: p.append("record", "step", {"i": 1}, F.t(0)),
             "ROW-5", ("record", "step", {"i": 1}, F.t(0)), {"ROW-5"}),
            ("a time an export cannot carry", lambda p: p.append("record", "step", {"i": 1},
                                                                  "2300-01-01T00:00:00.000Z"),
             "MAN-3", ("record", "step", {"i": 1}, "2300-01-01T00:00:00.000Z"), {"MAN-3"}),
            ("U+FEFF in the data", lambda p: p.append("record", "step", {"a": "\ufeff"}, late),
             "JCS-2", ("record", "step", {"a": "\ufeff"}, late), {"JCS-2", "ROW-2"}),
            ("a lone surrogate in the data", lambda p: p.append("record", "step", {"a": "\ud800"}, late),
             "JCS-2", ("record", "step", b'{"a":"\\ud800"}', late), {"JCS-2"}),
            ("data nested 70 deep", lambda p: p.append("record", "step", {"a": self.deep(70)}, late),
             "JCS-2", ("record", "step", {"a": self.deep(70)}, late), {"JCS-2"}),
            ("a number with a fraction", lambda p: p.append("record", "step", {"a": 1.5}, late),
             "JCS-3", ("record", "step", b'{"a":1.5}', late), {"ROW-2", "JCS-3"}),
            ("an integer past 2^53 - 1", lambda p: p.append("record", "step", {"a": 2 ** 60}, late),
             "JCS-3", ("record", "step", {"a": 2 ** 60}, late), {"ROW-2", "JCS-3"}),
            ("a row longer than 1 MiB", lambda p: p.append("record", "step", {"a": "x" * (1 << 20)}, late),
             "ROW-2", ("record", "step", {"a": "x" * (1 << 20)}, late), {"ROW-2"}),
            ("a private key's mark", lambda p: p.append("record", "step", {"a": MARK}, late),
             "MEM-5", ("record", "step", {"a": MARK}, late), {"MEM-5"}),
            ("append --type seal, data not a seal's", lambda p: p.append("record", "seal", {}, late),
             "SEAL-1", ("record", "seal", {}, late), {"SEAL-1"}),
            ("append --type seal, a seal's data", lambda p: p.append("record", "seal", seal, late),
             "SEAL-1", None, None),
            ("append_many with a seal row", lambda p: p.append_many("record", [("step", {"i": 1}, late),
                                                                               ("seal", seal, late)]),
             "SEAL-1", None, None),
            ("seal with a harness name that is not a string",
             lambda p: p.seal({"name": 7, "sha256": F.HARNESS["sha256"]}, F.BRAIN, late),
             "SEAL-1", ("record", "seal", dict(seal, harness={"name": 7, "sha256": F.HARNESS["sha256"]}), late),
             {"SEAL-1"}),
            ("seal before the change that reached its papers", lambda p: p.seal(F.HARNESS, F.BRAIN, F.t(700000)),
             "SEAL-2", ("record", "seal", seal, F.t(700000)), {"SEAL-2"}),
            ("a change that carries out a proposal before it was accepted",
             lambda p: p.change_paper("map.md", b"# Map\n", F.OWNER, F.t(920000), growth="later"),
             "GROW-5", lambda p: p.change_paper("map.md", b"# Map\n", F.OWNER, F.t(920000), growth="later"),
             {"GROW-5"}),
            ("a change for another target than its proposal's",
             lambda p: p.change_paper("charter.md", b"# C\n", F.OWNER, F.t(960000), growth="later"),
             "GROW-5", lambda p: p.change_paper("charter.md", b"# C\n", F.OWNER, F.t(960000), growth="later"),
             {"GROW-5"}),
            ("append to the lock log", lambda p: p.append("lock", "change", {}, late),
             "LOCK-2", ("lock", "change", {}, late), {"CHG-1", "LOCK-2", "LOCK-3", "OWN-1"}),
            ("append to the growth log", lambda p: p.append("growth", "propose",
                                                            {"id": "x", "sha256": fmt.digest(b"x"), "target": "caps"},
                                                            late),
             "GROW-1", ("growth", "propose", {"id": "x", "sha256": fmt.digest(b"x"), "target": "caps"}, late),
             {"GROW-4", "MEM-3"}),
        ]

    def test_each_rule_refused_before_writing(self):
        """Every case: the writer refuses, naming the rule, and writes nothing; the same row written past the
        writer, then checkpointed and signed, is refused by the checker under the rule given.
        MUST: ROW-1, ROW-2, ROW-5, MAN-3, JCS-2, JCS-3, MEM-5, SEAL-1, SEAL-2, GROW-1, GROW-5, LOCK-2, CHG-1"""
        for what, write, rule, past, cites in self.cases():
            with self.subTest(what):
                d = self.fresh()
                before = snapshot(d)
                with self.assertRaises(place.DiscError) as cm:
                    write(place.Place(d))
                self.assertIn("SPEC.md", str(cm.exception))
                self.assertIn(rule, str(cm.exception))
                self.assertIn("nothing was written", str(cm.exception))
                self.assertEqual(snapshot(d), before)
                if past is None:
                    continue
                if callable(past):
                    from .helpers import unguarded
                    with unguarded():
                        past(place.Place(d))
                else:
                    raw_row(d, *past)
                p = place.Place(d)
                # checkpointed and signed past the writer's own refusals of a place holding such a file (round 5 red
                # team L2) and of a log it cannot read (round 6 red team L3), as the log key's holder can
                with mock.patch.object(place.Place, "member_problems", lambda self, files: None), \
                        mock.patch.object(place.Place, "writable", lambda self, **kw: None):
                    p.checkpoint(F.LOG)
                    p.sign(F.LOG)
                disc, rep = checker.read_place(d)
                checker.check(disc, rep)
                self.assertEqual(rep.result, "fails", what)
                self.assertTrue({f.must for f in rep.failures} & cites, (what, [str(f) for f in rep.failures]))

    def test_good_rows_still_written(self):
        """A free row type with free data, a seal by seal, and a change that carries out an accepted proposal at
        or after its acceptance: written, and the place checks clean once checkpointed and signed.
        MUST: ROW-1, SEAL-1, SEAL-2, GROW-5"""
        d = self.fresh()
        p = place.Place(d)
        p.append("record", "note.v2", {"kind": "tool-call", "results": 3, "nested": {"a": [1, 2]}}, F.t(990000))
        p.append("notes", "step", {"i": 1}, F.t(990000))
        p.seal(F.HARNESS, F.BRAIN, F.t(990001))
        p.change_paper("map.md", b"# Map\n", F.OWNER, F.t(990002), growth="later")
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        disc, rep = checker.read_place(d)
        checker.check(disc, rep)
        self.assertEqual(rep.failures, [], [str(f) for f in rep.failures])

    def test_cli(self):
        """trigpoint-disc append --type seal: exit 1, one line pointing to trigpoint-disc seal, nothing written,
        no next: line; --log lock and --log growth point to their own commands; --data with a fraction names
        JCS-3. The place still checks clean.
        MUST: SEAL-1, JCS-3, GROW-1, LOCK-2"""
        d = self.fresh()
        before = snapshot(d)
        h = json.dumps(self.seal_data)
        for args, want in ((("--type", "seal", "--data", h), b"trigpoint-disc seal"),
                           (("--type", "seal", "--data", "{}"), b"trigpoint-disc seal"),
                           (("--log", "lock", "--type", "change", "--data", "{}"), b"trigpoint-disc change, caps"),
                           (("--log", "growth", "--type", "propose", "--data", "{}"), b"trigpoint-disc propose"),
                           (("--type", "step", "--data", '{"a": 1.5}'), b"JCS-3")):
            with self.subTest(args):
                r = run_bin("trigpoint-disc", "append", d, *args)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(len(r.stderr.strip().split(b"\n")), 1, r.stderr)
                self.assertIn(want, r.stderr)
                self.assertNotIn(b"next:", r.stderr)
                self.assertEqual(r.stdout, b"")
        self.assertEqual(snapshot(d), before)
        self.assertEqual(last_line(run_bin("trigpoint-verify", "--quiet", d).stdout), "result: unanchored")


class WriterRunsTheSealedRunRules(unittest.TestCase):
    """Stranger M1 for a sealed-run place: a record row must be the next event of the run's chain (SRUN-8), never
    a seal row, and the growth log stays empty (SRUN-12). Before, the writer wrote any of these."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-n2-sr-")
        src = os.path.join(cls.tmp, "sr.disc")
        F._wb(src, B.example())
        cls.base = os.path.join(cls.tmp, "base")
        place.import_disc(src, cls.base)
        p = place.Place(cls.base)
        cls.last = p.rows("record")[-1]
        cls.start = B.doc(p.member_files(), S.OPEN)["schedule"]["start"]

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def next_event(self, **over):
        prev = self.last["data"]["event"]
        ev = {"seq": prev["seq"] + 1, "prev": S.event_digest(prev), "t_ms": prev["t_ms"] + 1000, "type": "note",
              "data": {}}
        ev.update(over)
        return ev

    def test_refused_before_writing(self):
        """A seal row, a seal event, data that is not one event, a type, seq, prev or t_ms that does not follow, a
        row time that is not the start plus t_ms, and any growth row: each refused, naming its rule, with nothing
        written.
        MUST: SRUN-8, SRUN-12"""
        d = os.path.join(self.tmp, "w")
        good = self.next_event()
        t = S.row_time(self.start, good["t_ms"])
        cases = [
            ("seal()", lambda p: p.seal(F.HARNESS, F.BRAIN, t), "SRUN-8"),
            ("a seal event", lambda p: p.append("record", "seal", {"event": self.next_event(type="seal")}, t),
             "SRUN-8"),
            ("not one event", lambda p: p.append("record", "note", {"x": 1}, t), "SRUN-8"),
            ("another type", lambda p: p.append("record", "step", {"event": good}, t), "SRUN-8"),
            ("another seq", lambda p: p.append("record", "note", {"event": self.next_event(seq=0)}, t), "SRUN-8"),
            ("another prev", lambda p: p.append("record", "note", {"event": self.next_event(prev=fmt.GENESIS)}, t),
             "SRUN-8"),
            ("t_ms going back", lambda p: p.append("record", "note", {"event": self.next_event(t_ms=0)}, t),
             "SRUN-8"),
            ("a row time off the start", lambda p: p.append("record", "note", {"event": good},
                                                            S.row_time(self.start, good["t_ms"] + 1)), "SRUN-8"),
            ("propose", lambda p: p.propose("grow", b"Grow.\n", "caps", t), "SRUN-12"),
        ]
        for what, write, rule in cases:
            with self.subTest(what):
                shutil.rmtree(d, ignore_errors=True)
                shutil.copytree(self.base, d)
                before = snapshot(d)
                with self.assertRaises(place.DiscError) as cm:
                    write(place.Place(d))
                self.assertIn("SPEC.md " + rule, str(cm.exception))
                self.assertEqual(snapshot(d), before)
        shutil.rmtree(d, ignore_errors=True)
        shutil.copytree(self.base, d)
        self.assertEqual(place.Place(d).append("record", "note", {"event": good}, t), good["seq"])


# ---------------------------------------------------------------- stranger L2, reader M5, reader L1: cannot check

def cannot(path, *pins):
    out = run_bin("trigpoint-verify", "--detail", path, *pins).stdout.decode("utf-8").split("\n")
    return [x[len("cannot check: "):] for x in out if x.startswith("cannot check: ")]


AGENT = os.path.join(ROOT, "examples", "agent")
SEALED = os.path.join(ROOT, "examples", "sealed-run")


class CannotCheckLines(unittest.TestCase):
    def test_l2_the_history_line_names_its_logs(self):
        """Stranger L2: beside a witnessed record log, the line said "no trusted witness cosigned these logs with
        continuity" without saying which. It now names the logs that are consistent-unwitnessed, and only those.
        MUST: VER-5"""
        sr = cannot(os.path.join(SEALED, "example-sealed-run.disc"), "--owner", os.path.join(SEALED, "owner.vkey"),
                    "--witness", os.path.join(SEALED, "observer.vkey"))
        line = [x for x in sr if x.startswith("history before a trusted witness")]
        self.assertEqual(len(line), 1, sr)
        self.assertIn("cosigned log lock with continuity (it is consistent-unwitnessed)", line[0])
        self.assertNotIn("record", line[0])
        ag = cannot(os.path.join(AGENT, "example-agent.disc"), "--owner", os.path.join(AGENT, "owner.vkey"))
        line = [x for x in ag if x.startswith("history before a trusted witness")]
        self.assertIn("cosigned logs growth, lock, record with continuity (they are consistent-unwitnessed)",
                      line[0])

    def test_m5_which_tests_passed_is_the_operators_word(self):
        """Reader M5: the per-test results (results/tests.json) are the operator's word, checked by nothing; the
        full report now says so on a sealed-run disc, and not on an agent disc.
        MUST: VER-5, SRUN-10"""
        sr = cannot(os.path.join(SEALED, "example-sealed-run.disc"))
        self.assertTrue(any(x.startswith("which tests passed: ") and "results/tests.json" in x
                            and "operator's word" in x for x in sr), sr)
        ag = cannot(os.path.join(AGENT, "example-agent.disc"))
        self.assertFalse(any(x.startswith("which tests passed") for x in ag))

    def test_l1_the_items_ver5_lists(self):
        """Reader L1: VER-5 now lists the items of section 16 a full report must say, each with when it applies.
        This pins that the checker says each (no code changed for it): always, that nothing else happened, that
        the rows are true, that the lock was kept, that the reflection slot was kept to, and that this is the newest
        copy; with no --owner, whose key the owner key is; with an untrusted cosignature, those cosignatures by key
        name; and with every log unanchored, the history line.
        MUST: VER-5, VER-10"""
        bare = cannot(os.path.join(AGENT, "example-agent.disc"))
        for start in ("that nothing else happened", "that the rows are true", "that the lock was kept",
                      "that the reflection slot was kept to", "that this is the newest copy",
                      "whose key the root is", "cosignatures by keys you did not name with --witness: ",
                      "history before anyone outside looked: nothing outside the disc vouches for logs"):
            self.assertTrue(any(x.startswith(start) for x in bare), (start, bare))
        pinned = cannot(os.path.join(AGENT, "example-agent.disc"), "--owner", os.path.join(AGENT, "owner.vkey"),
                        "--witness", os.path.join(AGENT, "witness.vkey"))
        for start in ("whose key the root is", "cosignatures by keys you did not name",
                      "history before anyone outside looked: nothing outside the disc vouches for logs"):
            self.assertFalse(any(x.startswith(start) for x in pinned), (start, pinned))


# ---------------------------------------------------------------- red team H1: a doubled log-key line

class DoubledLineMovesNoClock(WitnessCase):
    """Red team H1: a stranger re-sent the public checkpoint with its log-key line written twice, then once, and so
    on; each request was a new note, got a new cosignature and moved the clock a second. Now a note with two lines
    under one key name and key ID is refused (400), and the checkpoint held, asked for again in any form, gets the
    line it already has."""

    def test_doubled_line_refused(self):
        """A note holding the log key's line twice: 400, before anything else, nothing changed.
        MUST: WTN-3"""
        self.w.cosign(self.cps[4], 0, [])
        st = self.w.load(W_ORIGIN)
        dup = self.cps[4] + note.parse_note(self.cps[4])[1][0].raw
        for old in (0, 4, 9):
            with self.assertRaises(witness.Refused) as cm:
                self.w.cosign(dup, old, [])
            self.assertEqual(cm.exception.status, 400)
            self.assertIsNone(cm.exception.record)
        self.assertEqual(self.w.load(W_ORIGIN), st)
        # also for an origin it does not witness, and for a checkpoint it does not hold: form comes first
        dup6 = self.cps[6] + note.parse_note(self.cps[6])[1][0].raw
        with self.assertRaises(witness.Refused) as cm:
            self.w.cosign(dup6, 4, self.tree.consistency_proof(4, 6))
        self.assertEqual(cm.exception.status, 400)

    def test_a_thousand_requests_one_line_no_time(self):
        """1,000 requests built from the public checkpoint (doubled and plain, a stranger's line beside the log
        key's, old sizes 0, 4 and 1): the witness gives out one cosignature, its clock moves 0 s, and the checkpoint
        it holds keeps one line.
        MUST: WTN-3, WTN-10"""
        line = self.w.cosign(self.cps[4], 0, [])
        st = self.w.load(W_ORIGIN)
        text, sigs = note.parse_note(self.cps[4])
        stranger = note.Signer("someone.example.invalid", F.test_seed("n2 stranger"))
        forms = [self.cps[4] + sigs[0].raw, self.cps[4], note.sign_note(text, [stranger, W_LOG])]
        given, refused = set(), 0
        for i in range(1000):
            try:
                given.add(self.w.cosign(forms[i % 3], (0, 4, 1)[i % 3], []))
            except witness.Refused as e:
                self.assertEqual(e.status, 400)
                refused += 1
        self.assertEqual(given, {line})
        self.assertGreater(refused, 0)
        self.assertEqual(self.w.load(W_ORIGIN), st)
        self.assertEqual(len(note.parse_note(self.w.held_note(st))[1]), 1)


# ---------------------------------------------------------------- red team M1: attach, two lines by one witness

class AttachOneLinePerWitness(DiscCase):
    """Red team M1: attach compared each new line only with the lines held, so a LINES file of two cosignatures by
    one witness on one checkpoint was written, and the place then failed WIT-5. Now such a file is refused whole,
    and nothing is written."""
    record_rows = 4
    every = 4

    def test_two_lines_refused(self):
        """Two valid cosignatures by one witness on one checkpoint (two timestamps) in one file: exit 1, the
        checkpoint unchanged, the place still checks clean; one of them alone is attached.
        MUST: WIT-5"""
        d = self.copy()
        p = place.Place(d)
        size = p.checkpoint_sizes("record")[-1]
        rel = fmt.checkpoint_path("record", size)
        text = note.parse_note(p.read(rel))[0]
        w = note.Signer("witness.n2m1.example.invalid", F.test_seed("n2 m1 witness"))
        vkey = os.path.join(self.tmp, "n2m1.vkey")
        F._wb(vkey, (note.Verifier(w.name, w.public, note.ALG_COSIGNATURE_V1).vkey() + "\n").encode())
        lines = os.path.join(self.tmp, "n2m1.lines")
        F._wb(lines, note.cosign(text, w, NOW) + note.cosign(text, w, NOW + 1))
        before = snapshot(d)
        r = run_bin("trigpoint-witness", "attach", d, lines, "--log", "record", "--size", str(size), "--witness", vkey)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"WIT-5", r.stderr)
        self.assertEqual(snapshot(d), before)
        one = os.path.join(self.tmp, "n2m1.one")
        F._wb(one, note.cosign(text, w, NOW))
        r = run_bin("trigpoint-witness", "attach", d, one, "--log", "record", "--size", str(size), "--witness", vkey)
        self.assertEqual(r.returncode, 0, r.stderr)
        place.Place(d).sign(F.LOG)
        disc, rep = checker.read_place(d)
        checker.check(disc, rep)
        self.assertEqual(rep.failures, [], [str(f) for f in rep.failures])


# ---------------------------------------------------------------- red team M2, L4: the leak probe's exit statuses

class ProbeNoVerdictExits(unittest.TestCase):
    """Red team M2: with standard output closed, the probe died with a traceback and exit 1, the status of open,
    even when --out held the report. L4: --child with no job on standard input: a traceback, exit 1. Now both give
    one line and exit 2."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n2-lp-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.hosts = os.path.join(self.tmp, "hosts")
        F._wb(self.hosts, b"localhost\n")
        self.doh = os.path.join(self.tmp, "doh")
        F._wb(self.doh, b"# none\n")
        s = __import__("socket").socket()
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
        s.close()
        me = __import__("pwd").getpwuid(os.geteuid()).pw_name
        self.args = ["--hosts", self.hosts, "--doh", self.doh, "--ports", "", "--no-ipv6", "--timeout", "2",
                     "--user", me, "--port", str(closed)]

    def shell(self, extra, redirect):
        cmd = " ".join(["exec", sys.executable, "-I", os.path.join(BIN, "trigpoint-leakprobe")]
                       + ["'%s'" % a for a in self.args + extra]) + " " + redirect
        return subprocess.run(cmd, shell=True, capture_output=True, timeout=120)

    def test_m2_stdout_closed_exits_2(self):
        """>&- with and without --out: exit 2, one line on stderr, no traceback, and no --out file left.
        MUST: LEAK-8, LEAK-5"""
        out = os.path.join(self.tmp, "out.json")
        for extra in ([], ["--out", out]):
            with self.subTest(extra=extra):
                r = self.shell(extra, ">&-")
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertNotIn(b"Traceback", r.stderr)
                self.assertEqual(len(r.stderr.strip().split(b"\n")), 1, r.stderr)
                self.assertIn(b"no verdict", r.stderr)
                self.assertFalse(os.path.exists(out))

    def test_l4_child_with_no_job(self):
        """--child with empty or non-job standard input: one line, exit 2.
        MUST: LEAK-5"""
        for stdin in (b"", b"[]", b"{}", b"not json"):
            r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "trigpoint-leakprobe"), "--child"],
                               input=stdin, capture_output=True, timeout=60)
            self.assertEqual(r.returncode, 2, (stdin, r.stderr))
            self.assertEqual(len(r.stderr.strip().split(b"\n")), 1, r.stderr)
            self.assertNotIn(b"Traceback", r.stderr)


# ---------------------------------------------------------------- red team M3: every writing command, refused input

def T(h, m=0):
    return "2026-01-01T%02d:%02d:00.000Z" % (h, m)


class EveryWritingCommandRefuses(unittest.TestCase):
    """Red team M3 (with stranger M1): each writing command of trigpoint-disc, given an input whose result the
    checker would refuse, exits 1 with one line naming the rule, writes nothing, and leaves the place checking
    clean, so place.py's claim holds: a place it writes checks clean once checkpointed and signed."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-n2-every-")
        t = cls.tmp

        def w(name, data):
            F._wb(os.path.join(t, name), data)
            return os.path.join(t, name)
        cls.f = {
            "paper": w("paper.md", b"# What it stands for\n"),
            "paper2": w("paper2.md", b"# Second\n"),
            "caps": w("caps.json", b'{"calls": 60}'),
            "caps_null": w("caps-null.json", b'{"calls": null}'),
            "caps_name": w("caps-name.json", b'{"Calls": 1}'),
            "caps_mark": w("caps-mark.json", json.dumps({"n": MARK}).encode()),
            "caps_up": w("caps-up.json", b'{"calls": 90}'),
            "refl": w("refl.json", b'{"trigger": {"rows": 1000}, "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"proposals": 1}, "lands_in": "growth"}'),
            "refl_daily": w("refl-daily.json", b'{"schedule": "@daily", "budget": {"p": 1}, "lands_in": "growth"}'),
            "refl_nobudget": w("refl-nobudget.json", b'{"trigger": {"rows": 1}, "min_gap_s": 0, "max_gap_s": 0, '
                                                     b'"lands_in": "growth"}'),
            "refl_where": w("refl-where.json", b'{"trigger": {"rows": 1}, "min_gap_s": 0, "max_gap_s": 0, '
                                               b'"budget": {"p": 1}, "lands_in": "x"}'),
            "text": w("text.txt", b"A proposal.\n"),
            "text_mark": w("text-mark.txt", b"-----BEGIN " + b"PRIVATE KEY-----\n"),
            "h": "h=" + fmt.digest(b"harness"),
        }
        r = run_bin("trigpoint-disc", "keygen", os.path.join(t, "keys"), "--disc", "every")
        assert r.returncode == 0, r.stderr
        cls.owner, cls.log = os.path.join(t, "keys", "owner.key"), os.path.join(t, "keys", "log.key")
        cls.base = os.path.join(t, "base")
        cls.init = ["--disc", "every", "--owner-key", cls.owner, "--log-key", cls.log, "--caps", cls.f["caps"],
                    "--harness", cls.f["h"], "--brain", cls.f["h"]]
        for args in (["init", cls.base, "--paper", "stands-for.md=" + cls.f["paper"], "--reflection", cls.f["refl"],
                      "--time", T(0)] + cls.init,
                     ["propose", cls.base, "--id", "more", "--file", cls.f["text"], "--target", "paper:stands-for.md",
                      "--time", T(1)],
                     ["decide", cls.base, "--id", "more", "--accept", "--owner-key", cls.owner, "--time", T(3)],
                     ["propose", cls.base, "--id", "caps-up", "--file", cls.f["text"], "--target", "caps",
                      "--time", T(4)],
                     ["append", cls.base, "--type", "step", "--data", '{"i": 1}', "--time", T(5)],
                     ["checkpoint", cls.base, "--log-key", cls.log], ["sign", cls.base, "--log-key", cls.log]):
            r = run_bin("trigpoint-disc", *args)
            assert r.returncode == 0, (args[0], r.stderr)
        assert last_line(run_bin("trigpoint-verify", "--quiet", cls.base).stdout) == "result: unanchored"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def cases(self, d):
        f, o, lg = self.f, self.owner, self.log
        other = os.path.join(self.tmp, "keys", "log.key")       # the log key is not the owner key
        new = os.path.join(self.tmp, "new-disc")
        return [
            # init: what the checker refuses in the disc it would make
            ("init, the old cron form", ["init", new, "--paper", "p.md=" + f["paper"], "--reflection",
                                       f["refl_daily"]] + self.init, "REFL-1"),
            ("init, no budget", ["init", new, "--paper", "p.md=" + f["paper"], "--reflection", f["refl_nobudget"]]
             + self.init, "PART-1"),
            ("init, lands_in not growth", ["init", new, "--paper", "p.md=" + f["paper"], "--reflection",
                                           f["refl_where"]] + self.init, "REFL-1"),
            ("init, caps with null", ["init", new, "--paper", "p.md=" + f["paper"], "--reflection", f["refl"],
                                      "--disc", "every", "--owner-key", o, "--log-key", lg, "--caps", f["caps_null"],
                                      "--harness", f["h"], "--brain", f["h"]], "LOCK-1"),
            ("init, a paper with a key mark", ["init", new, "--paper", "p.md=" + f["text_mark"], "--reflection",
                                               f["refl"]] + self.init, "MEM-5"),
            # append
            ("append, a time past 2242", ["append", d, "--type", "step", "--data", "{}", "--time",
                                          "2300-01-01T00:00:00.000Z"], "MAN-3"),
            ("append, a time before the last row", ["append", d, "--type", "step", "--data", "{}", "--time", T(0)],
             "ROW-5"),
            ("append --type seal", ["append", d, "--type", "seal", "--data", "{}"], "SEAL-1"),
            ("append --log lock", ["append", d, "--log", "lock", "--type", "change", "--data", "{}"], "LOCK-2"),
            ("append --log growth propose", ["append", d, "--log", "growth", "--type", "propose", "--data", "{}"],
             "GROW-1"),
            ("append --log growth accept", ["append", d, "--log", "growth", "--type", "accept", "--data", "{}"],
             "GROW-1"),
            ("append --log growth decline", ["append", d, "--log", "growth", "--type", "decline", "--data", "{}"],
             "GROW-1"),
            ("append, a fraction", ["append", d, "--type", "step", "--data", '{"a": 0.5}'], "JCS-3"),
            ("append, a type the format refuses", ["append", d, "--type", "Step", "--data", "{}"], "ROW-1"),
            ("append, data not an object", ["append", d, "--type", "step", "--data", "[1]"], "ROW-1"),
            ("append, a key mark", ["append", d, "--type", "step", "--data", json.dumps({"a": MARK})], "MEM-5"),
            # seal
            ("seal before its papers were reached", ["seal", d, "--harness", f["h"], "--brain", f["h"], "--time",
                                                     "2025-12-31T23:00:00.000Z"], "ROW-5"),
            ("seal, a key mark in a name", ["seal", d, "--harness", MARK.replace(" ", "-") + "=" + fmt.digest(b"h"),
                                            "--brain", f["h"]], "MEM-5"),
            # change
            ("change --remove of the only paper", ["change", d, "--paper", "stands-for.md", "--remove",
                                                   "--owner-key", o], "MAN-4"),
            ("change for a proposal not accepted", ["change", d, "--paper", "stands-for.md", "--file", f["paper2"],
                                                    "--growth", "caps-up", "--owner-key", o], "GROW-5"),
            ("change for another target", ["change", d, "--paper", "second.md", "--file", f["paper2"], "--growth",
                                           "more", "--owner-key", o], "GROW-5"),
            ("change before the acceptance", ["change", d, "--paper", "stands-for.md", "--file", f["paper2"],
                                              "--growth", "more", "--owner-key", o, "--time", T(2)], "GROW-5"),
            ("change with a key mark", ["change", d, "--paper", "stands-for.md", "--file", f["text_mark"],
                                        "--owner-key", o], "MEM-5"),
            ("change with the log key", ["change", d, "--paper", "stands-for.md", "--file", f["paper2"],
                                         "--owner-key", other], "APR-16"),
            # caps
            ("caps with null", ["caps", d, "--file", f["caps_null"], "--owner-key", o], "LOCK-1"),
            ("caps with a name the format refuses", ["caps", d, "--file", f["caps_name"], "--owner-key", o],
             "LOCK-1"),
            ("caps with a key mark", ["caps", d, "--file", f["caps_mark"], "--owner-key", o], "MEM-5"),
            # propose and decide
            ("propose, an id twice", ["propose", d, "--id", "more", "--file", f["text"], "--target", "caps"],
             "exists"),
            ("propose, a do-not-name id", ["propose", d, "--id", "do-not-name", "--file", f["text"], "--target",
                                           "caps"], "proposal id"),
            ("propose, a target the format refuses", ["propose", d, "--id", "x", "--file", f["text"], "--target",
                                                      "paper:bad name"], "target"),
            ("propose, a key mark", ["propose", d, "--id", "x", "--file", f["text_mark"], "--target", "caps"],
             "MEM-5"),
            ("decide, no such proposal", ["decide", d, "--id", "nope", "--accept", "--owner-key", o], "no proposal"),
            ("decide, decided before", ["decide", d, "--id", "more", "--decline", "--reason", "no", "--owner-key", o],
             "decided"),
            ("decide with the log key", ["decide", d, "--id", "caps-up", "--accept", "--owner-key", lg], "APR-16"),
            ("caps with the log key", ["caps", d, "--file", f["caps_up"],
                                       "--owner-key", lg], "APR-16"),
            # checkpoint and sign with the wrong key: only the log key signs them
            ("checkpoint with the owner key", ["checkpoint", d, "--log-key", o], "log key"),
            ("sign with the owner key", ["sign", d, "--log-key", o], "log key"),
        ]

    def test_each_refused_input(self):
        """Each case: exit 1, one line on stderr naming the rule (or what is wrong), no next: line, nothing written
        anywhere in the work folder, and the place still checks clean.
        MUST: ROW-1, ROW-5, MAN-3, MAN-4, JCS-3, MEM-5, SEAL-1, LOCK-1, LOCK-2, GROW-1, GROW-5, REFL-1, PART-1"""
        d = os.path.join(self.tmp, "place")
        for what, args, rule in self.cases(d):
            with self.subTest(what):
                shutil.rmtree(d, ignore_errors=True)
                shutil.rmtree(os.path.join(self.tmp, "new-disc"), ignore_errors=True)
                shutil.copytree(self.base, d)
                before = snapshot(self.tmp)
                r = run_bin("trigpoint-disc", *args)
                self.assertEqual(r.returncode, 1, (what, r.stderr))
                self.assertEqual(len(r.stderr.strip().split(b"\n")), 1, (what, r.stderr))
                self.assertIn(rule.encode(), r.stderr, what)
                self.assertNotIn(b"next:", r.stderr, what)
                self.assertEqual(snapshot(self.tmp), before, what)
                self.assertEqual(last_line(run_bin("trigpoint-verify", "--quiet", d).stdout), "result: unanchored",
                                 what)


# ---------------------------------------------------------------- red team M4: import with no disc to read

class ImportOfNothing(DiscCase):
    """Red team M4: import of a file that is not there, of a folder given as the file, and into a place whose
    parent folder is missing exited 1, the status of fails. Now each exits 2 (reader M1's rule), writing nothing."""
    record_rows = 4
    every = 4

    def test_each_exits_2(self):
        """MUST: IMP-1, VER-8"""
        src = os.path.join(self.tmp, "n2m4.disc")
        F._wb(src, self.export)
        for what, args in (("a missing file", [os.path.join(self.tmp, "n2m4-nope.disc"), self.fresh()]),
                           ("a folder as the file", [self.tmp, self.fresh()]),
                           ("a missing parent", [src, os.path.join(self.tmp, "n2m4-no", "such", "place")])):
            with self.subTest(what):
                before = sorted(os.listdir(self.tmp))
                r = run_bin("trigpoint-disc", "import", *args)
                self.assertEqual(r.returncode, 2, (what, r.stderr))
                self.assertEqual(len(r.stderr.strip().split(b"\n")), 1, r.stderr)
                self.assertEqual(sorted(os.listdir(self.tmp)), before)


# ---------------------------------------------------------------- red team L3: an option that keeps one value, twice

class RepeatedOptions(unittest.TestCase):
    """Red team L3: init --paper with one name twice kept the second file, --custody for one key twice kept the
    second word, attach --witness twice used the second key, and every other one-value option kept its last value,
    all without a word. Each is now a usage error, exit 2."""

    def test_usage_errors(self):
        """MUST: VER-7"""
        for tool, args, want in (
                ("trigpoint-disc", ["init", "x", "--paper", "p.md=a", "--paper", "p.md=b", "--disc", "d",
                                    "--owner-key", "k", "--log-key", "k", "--caps", "c", "--reflection", "r",
                                    "--harness", "h=" + fmt.digest(b""), "--brain", "b=" + fmt.digest(b"")],
                 b"--paper p.md was given more than once"),
                ("trigpoint-disc", ["init", "x", "--paper", "p.md=a", "--custody", "owner=hsm", "--custody",
                                    "owner=kms", "--disc", "d", "--owner-key", "k", "--log-key", "k", "--caps", "c",
                                    "--reflection", "r", "--harness", "h=" + fmt.digest(b""), "--brain",
                                    "b=" + fmt.digest(b"")], b"--custody owner was given more than once"),
                ("trigpoint-disc", ["append", "x", "--type", "a", "--type", "b", "--data", "{}"],
                 b"--type was given more than once"),
                ("trigpoint-disc", ["init", "x", "--disc", "a", "--disc", "b"], b"--disc was given more than once"),
                ("trigpoint-witness", ["attach", "x", "l", "--log", "record", "--size", "1", "--witness", "A",
                                       "--witness", "B"], b"--witness was given more than once"),
                ("trigpoint-witness", ["request", "x", "--log", "a", "--log", "b"], b"--log was given more than once"),
                ("trigpoint-leakprobe", ["--user", "a", "--user", "b"], b"--user was given more than once")):
            with self.subTest(tool=tool, args=args[:2]):
                with tempfile.TemporaryDirectory() as d:
                    r = run_bin(tool, *args, cwd=d)
                    self.assertEqual(r.returncode, 2, r.stderr)
                    self.assertIn(want, r.stderr)
                    self.assertEqual(os.listdir(d), [])


# ---------------------------------------------------------------- red team L1: each signature checked once

class EachSignatureCheckedOnce(unittest.TestCase):
    """Red team L1: SPEC 14.2 says each checkpoint's cosignatures are checked once; on the example sealed run the
    checker ran 31 Ed25519 checks for 20 signatures (cosignatures twice, three times with --witness, statements twice).
    Now a check checks each signature once."""

    def count(self, export, **pins):
        import collections
        calls = collections.Counter()
        real = ed25519.verify

        def counting(pub, msg, sig):
            calls[(bytes(pub), bytes(msg), bytes(sig))] += 1
            return real(pub, msg, sig)
        with mock.patch.object(ed25519, "verify", counting):
            rep = B.run(export, **pins)
        return rep, calls

    def test_once_each(self):
        """The example sealed run, bare and with the observer pinned as a witness, and the example agent: every
        signature checked exactly once, and the results unchanged.
        MUST: SRUN-9, SRUN-3, WIT-5"""
        observer = F._rb(os.path.join(SEALED, "observer.vkey")).decode().strip()
        for pins in ({}, {"witnesses": [observer]}):
            with self.subTest(pins=bool(pins)):
                rep, calls = self.count(B.example(), **pins)
                self.assertEqual(rep.failures, [])
                self.assertEqual(set(calls.values()), {1}, sorted(calls.values()))
                self.assertGreaterEqual(len(calls), 20)
        rep, calls = self.count(F._rb(os.path.join(AGENT, "example-agent.disc")))
        self.assertEqual(rep.failures, [])
        self.assertEqual(set(calls.values()), {1})
