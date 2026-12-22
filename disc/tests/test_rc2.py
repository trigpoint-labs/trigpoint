# SPDX-License-Identifier: Apache-2.0
"""SPEC.md v0.1-rc2: the blind second implementation's list against rc1 (R1 to R26), and how a checker cites the
rules a disc breaks (SPEC_CHANGES_v0.1-rc2.md). Each test names the items it settles and the requirements it
exercises."""
import base64
import contextlib
import io
import json
import os

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, merkle, note, place, verify

from . import fixture as F
from .helpers import DiscCase

DISC = "example-disc"
T = 1800000000


def run_place(path, **kw):
    disc, rep = checker.read_place(path)
    return checker.check(disc, rep, **kw)


def cited(rep):
    return {f.must for f in rep.failures}


def verify_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = verify.main(args)
    return code, out.getvalue()


def signed_checkpoint(origin, size, root, seed=F.LOG):
    return note.sign_note(note.format_checkpoint(origin, size, root), [note.Signer(origin, seed)])


def refusal(held, offered, reason="fork", status=422, tail=b"\n"):
    """A refusal record by the test witness (SPEC 15.4), as bytes followed by `tail`."""
    rec = {"format": fmt.REFUSAL_FORMAT, "witness": F.witness_vkey(), "origin": fmt.origin(DISC, "record"),
           "time": T, "status": status, "reason": reason, "held": fmt.note_field(held), "offered": fmt.note_field(offered),
           "old": 30, "proof": [], "log_key": fmt.log_verifier(DISC, "record", ed25519.public_key(F.LOG)).vkey()}
    rec["sig"] = note.b64encode(ed25519.sign(F.WITNESS, fmt.refusal_message(rec)))
    return jcs.dumps(rec) + tail


class RC2Disc(DiscCase):
    def _file(self, name, data):
        path = os.path.join(self.tmp, name)
        F._wb(path, data)
        return path

    def test_r01_exit_status(self):
        """R1. Exit 0 for the three passing words, 1 for fails, 3 for diverged, 2 for no result.
        MUST: VER-8, VER-7"""
        good = self._file("r01.disc", self.export)
        owner = note.Verifier(fmt.owner_key_name(DISC), ed25519.public_key(F.OWNER)).vkey()
        other = note.Verifier(fmt.owner_key_name(DISC), ed25519.public_key(F.OTHER)).vkey()
        d = self.copy()
        with open(os.path.join(d, "papers", "map.md"), "ab") as f:
            f.write(b"one more line\n")
        bad = self._file("r01-bad.disc", F.resign_place(d))
        garbage = self._file("r01.note", b"garbage\n")
        for args, word, code in (([good], "unanchored", 0), ([good, "--owner", owner], "consistent-unwitnessed", 0),
                                 ([good, "--witness", F.witness_vkey()], "witnessed", 0), ([bad], "fails", 1),
                                 ([good, "--owner", other], "diverged", 3)):
            with self.subTest(args=args[1:]):
                got, out = verify_cli(args)
                self.assertEqual((got, out.splitlines()[-1]), (code, "result: " + word))
        for args in ([good, "--known", garbage], [os.path.join(self.tmp, "no-such.disc")], [good, "--owner", "x"]):
            with self.subTest(args=args):
                got, out = verify_cli(args)
                self.assertEqual((got, out), (2, ""))

    def test_r02_owner_pin_binds_every_log(self):
        """R2. A matching --owner lifts every log, an empty one no witness has seen included, because the owner signed
        the manifest that names the log key; without it the same logs are unanchored. The report says the log key is
        bound by the pin, and that the pin binds no history.
        MUST: VER-4, VER-5, VER-2, MSIG-2"""
        d = self.copy()
        p = place.Place(d)
        open(os.path.join(d, fmt.log_path("quiet")), "wb").close()
        p.checkpoint(F.LOG, logs=["quiet"])
        p.sign(F.LOG)
        owner = note.Verifier(fmt.owner_key_name(DISC), ed25519.public_key(F.OWNER)).vkey()
        rep = run_place(d)
        self.assertClean(rep)
        self.assertEqual({i.status for n, i in rep.logs.items() if n != "quiet"}, {"unanchored"})
        self.assertEqual(rep.logs["quiet"].status, checker.EMPTY)      # no result of its own (round 4, reader M1)
        rep = run_place(d, owner=owner)
        self.assertClean(rep)
        self.assertEqual({n: i.status for n, i in rep.logs.items()},
                         dict({n: "consistent-unwitnessed" for n in ("record", "lock", "growth")}, quiet=checker.EMPTY))
        self.assertEqual(rep.result, "consistent-unwitnessed")
        self.assertTrue(any("bound by the key you pinned with --owner" in k for k in rep.keys), rep.keys)
        self.assertTrue(any("not its history" in c for c in rep.cannot), rep.cannot)

    def test_r03_one_result_line(self):
        """R3. The plain-text report holds exactly one line that begins "result:", whatever the file is called.
        MUST: VER-9"""
        for name in ("plain.disc", "x\nresult: witnessed\n.disc"):
            with self.subTest(name=name):
                path = self._file(name, self.export)
                code, out = verify_cli([path])
                lines = [x for x in out.splitlines() if x.startswith("result:")]
                self.assertEqual(lines, ["result: unanchored"])
                self.assertEqual(code, 0)
        code, out = verify_cli([path, "--quiet"])
        self.assertEqual(out, "result: unanchored\n")

    def test_attribution_member_faults_cite_every_rule_they_break(self):
        """Reason attribution, D4's member cases: a member removed, added, renamed or refused cites every rule it
        breaks that the second implementation cited too (EXP-1, MEM-2, MEM-3, MAN-4, PWIT-1).
        MUST: VER-1, EXP-1, EXP-2, MEM-1, MEM-2, MEM-3, MAN-4, PWIT-1"""
        want = {
            "papers/map.md removed": {"MEM-3", "EXP-1", "MAN-4"},
            "a checkpoint removed": {"MEM-3", "EXP-1", "PWIT-1"},
            "papers/extra.md added": {"MEM-3", "MAN-4", "EXP-1"},
            "a file outside the format added": {"MEM-3", "MEM-2", "EXP-1"},
            "papers/map.md renamed to papers/map2.md": {"MEM-3", "MAN-4", "EXP-1"},
            "an entry named ../escape": {"MEM-1", "MEM-2", "MEM-3", "EXP-1"},
            "an entry with an absolute path": {"MEM-1", "MEM-2", "MEM-3", "EXP-1"},
            "a symbolic link entry": {"EXP-2", "MEM-3", "MAN-4", "EXP-1"},
            "a hard link entry": {"EXP-2", "MEM-3", "MAN-4", "EXP-1"},
        }
        for case, sub, data, cls in F.d4_cases(self.export, self.base, self.fresh()):
            if sub in want:
                with self.subTest(case=sub):
                    rep = F.run_check(data)
                    self.assertEqual(rep.result, "fails")
                    self.assertLessEqual(want[sub], cited(rep), "\n".join(map(str, rep.failures)))
        # an honest export cites nothing, and a place has no EXP-1: a missing manifest there is MAN-1 and MSIG-1
        self.assertClean(F.run_check(self.export))
        d = self.copy()
        os.remove(os.path.join(d, "manifest.sig"))
        self.assertFails(run_place(d), "MSIG-1", text="manifest.sig is missing")
        os.remove(os.path.join(d, "manifest.json"))
        rep = run_place(d)
        self.assertFails(rep, "MAN-1", text="manifest.json is missing")
        self.assertNotIn("EXP-1", cited(rep))

    def test_attribution_no_false_citation_for_rows_past_the_first_five(self):
        """Reason attribution, D2's kept edits: past the first five problems in a log, the summary cites the rules
        those problems break (ROW-3 here), never ROW-1, which every row still meets.
        MUST: VER-1, ROW-1, ROW-3, ROW-4"""
        d = self.copy()
        path = os.path.join(d, "logs", "record.jsonl")
        lines = F._rb(path).split(b"\n")[:-1]
        extra = jcs.loads(lines[5])
        lines.insert(5, jcs.dumps(extra))
        F._wb(path, b"".join(x + b"\n" for x in lines))
        rep = F.run_check(F.resign_place(d))
        self.assertIn("ROW-3", cited(rep))
        self.assertNotIn("ROW-1", cited(rep))
        summary = [f for f in rep.failures if "more failures of this rule" in f.msg]
        self.assertTrue(summary and all(f.must in ("ROW-3", "ROW-4") for f in summary), summary)

    def test_attribution_witness_logs(self):
        """Reason attribution, emptied witness logs: PART-1's one sentence, and PWIT-1 for each log not named. And a
        checkpoints list that is not the disc's checkpoint members fails PWIT-1 even when the manifest lists them.
        MUST: VER-1, PWIT-1, PART-1"""
        rep = F.run_check(F.resign_manifest(self.export, lambda m: m["parts"]["witness"].update(logs={})))
        msgs = [f.msg for f in rep.failures if f.must == "PART-1"]
        self.assertEqual(msgs, ["not a Trigpoint disc: witness lacks logs"])
        self.assertEqual(len([f for f in rep.failures if f.must == "PWIT-1"]), 3)

        def drop(m):
            m["parts"]["witness"]["logs"]["record"]["checkpoints"].remove(10)
        rep = F.run_check(F.resign_manifest(self.export, drop))
        self.assertFails(rep, "PWIT-1", text="checkpoint members of that log are at sizes [1, 10, 20, 30]")

    def test_r12_unknown_part(self):
        """R12. An unknown name in parts is refused under MAN-1 (FIELD-1 names it); unknown fields inside a part
        under that part's requirement.
        MUST: FIELD-1, MAN-1, PWIT-1, LOCK-1, REFL-1"""
        rep = F.run_check(F.resign_manifest(self.export, lambda m: m["parts"].update(extra={"a": 1})))
        self.assertFails(rep, "MAN-1", text="'extra'")
        for part, must in (("witness", "PWIT-1"), ("lock", "LOCK-1"), ("reflection", "REFL-1")):
            with self.subTest(part=part):
                rep = F.run_check(F.resign_manifest(self.export, lambda m, part=part: m["parts"][part].update(x=1)))
                self.assertFails(rep, must, text="'x'")

    def test_r13_known_at_zero_never_lifts_an_empty_log(self):
        """R13. A --known checkpoint at size 0 lifts no log, empty or not; nor, since round 4 (reader M1), does a
        trusted cosignature at 0: an empty log has no result of its own either way.
        MUST: VER-4"""
        d = self.copy()
        p = place.Place(d)
        open(os.path.join(d, fmt.log_path("quiet")), "wb").close()
        p.checkpoint(F.LOG, logs=["quiet"])
        p.sign(F.LOG)
        zero = signed_checkpoint(fmt.origin(DISC, "quiet"), 0, merkle.EMPTY_ROOT)
        rep = run_place(d, known=[zero])
        self.assertClean(rep)
        self.assertEqual(rep.logs["quiet"].status, checker.EMPTY)
        F._cosign(p, "quiet", 0, T)
        p.sign(F.LOG)
        rep = run_place(d, witnesses=[F.witness_vkey()])
        self.assertEqual(rep.logs["quiet"].status, checker.EMPTY)

    def _fork(self):
        held = self.read(self.base, "witness/record/30.note")
        text, _ = note.parse_note(held)
        held = text + b"\n" + b"".join(s.raw for s in note.parse_note(held)[1] if s.name == fmt.origin(DISC, "record"))
        offered = signed_checkpoint(fmt.origin(DISC, "record"), 30, bytes(32))
        return held, offered

    def test_r08_r20_r21_refusal_records(self):
        """R8, R20, R21. A refusal record is read for its form; its checkpoints' signatures are judged against
        keys.log (since round 5's red team, M7: a checkpoint by another key is not judged, and the record is listed,
        never diverged, as section 15.4 says of a record anyone can cause). Its bytes may end in one newline or none, not
        two (since round 4, two is a usage error, VER-7). A label that does not fit its checkpoints does not stop the
        checkpoints counting.
        MUST: VER-6, WTN-8, VER-7"""
        held, offered = self._fork()
        w = [F.witness_vkey()]
        for tail in (b"\n", b""):
            with self.subTest(tail=tail):
                rep = F.run_check(self.export, witnesses=w, refusals=[refusal(held, offered, tail=tail)])
                self.assertEqual(rep.result, "diverged", rep.notes)
                self.assertTrue(any("two different roots" in x and x.endswith("[VER-6]") for x in rep.diverged))
        # two newlines: not in the form of section 15.4, so a pin that is not well formed (round 4: VER-7, never
        # ignored)
        with self.assertRaises(checker.UsageError):
            F.run_check(self.export, witnesses=w, refusals=[refusal(held, offered, tail=b"\n\n")])
        # (since round 7, M1: the pairing of reason and status is part of the form, so the label that does not fit is
        # `inconsistent` with 422, a pair the table gives, over two checkpoints of one size)
        rep = F.run_check(self.export, witnesses=w, refusals=[refusal(held, offered, reason="inconsistent", status=422)])
        self.assertEqual(rep.result, "diverged")                      # the label does not fit; the roots still differ
        other = signed_checkpoint(fmt.origin(DISC, "record"), 20,
                                  note.parse_checkpoint(note.parse_note(held)[0]).root, F.OTHER)
        rep = F.run_check(self.export, witnesses=w, refusals=[refusal(held, other, reason="inconsistent", status=422)])
        self.assertEqual(rep.diverged, [])
        self.assertNotEqual(rep.result, "diverged")
        self.assertTrue(any("no valid signature by this disc's log key" in x for x in rep.notes), rep.notes)

    def test_r22_hard_links_in_a_place(self):
        """R22. A regular file in a place whose link count is above 1 is a hard link, and refused.
        MUST: MEM-6"""
        d = self.copy()
        os.link(os.path.join(d, "papers", "map.md"), os.path.join(self.tmp, "r22-outside-%d" % self.n))
        self.assertFails(run_place(d), "MEM-6", text="hard link")
