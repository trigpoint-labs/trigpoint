# SPDX-License-Identifier: Apache-2.0
"""Review round 7 (rc13) fixes (review/n7/REPORT_READER.md, REPORT_STRANGER.md, REPORT_REDTEAM.md). Each test fails
on the tree of v0.1-rc13 (main ded770e), unless its docstring says it records what both trees share.
"""
import contextlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import unittest.mock

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, note, place, verify

from . import fixture as F
from .helpers import DiscCase
from .test_n1redteam import _third_candidate           # the three-candidate example of round 1
from .test_sealed_run import SealedRunCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "SPEC.md")
README = os.path.join(ROOT, "README.md")
DISC = "example-disc"


def _text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _flat(text):
    return " ".join(text.split())


def has(case, text, piece):
    """A document holds piece, however its lines are wrapped (and a failure prints the piece, not the document)."""
    case.assertTrue(_flat(piece) in _flat(text), "not found: %r" % piece)


def hasnt(case, text, piece):
    case.assertFalse(_flat(piece) in _flat(text), "still there: %r" % piece)


def verify_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = verify.main(args)
    return code, out.getvalue(), err.getvalue()


def signed_checkpoint(origin, size, root, seed=F.LOG):
    return note.sign_note(note.format_checkpoint(origin, size, root), [note.Signer(origin, seed)])


def refusal(held, offered, reason, status):
    """A refusal record by the test witness (SPEC 15.4), validly signed, as bytes and a newline."""
    rec = {"format": fmt.REFUSAL_FORMAT, "witness": F.witness_vkey(), "origin": fmt.origin(DISC, "record"),
           "time": 1800000000, "status": status, "reason": reason, "held": fmt.note_field(held),
           "offered": fmt.note_field(offered), "old": 30, "proof": [],
           "log_key": fmt.log_verifier(DISC, "record", ed25519.public_key(F.LOG)).vkey()}
    rec["sig"] = note.b64encode(ed25519.sign(F.WITNESS, fmt.refusal_message(rec)))
    return jcs.dumps(rec) + b"\n"


# ---------------------------------------------------------------- reader M1: the reason and status pairing

class M1RefusalPairing(DiscCase):
    def _fork(self):
        with open(os.path.join(self.base, "witness", "record", "30.note"), "rb") as f:
            held = f.read()
        text, sigs = note.parse_note(held)
        held = text + b"\n" + b"".join(s.raw for s in sigs if s.name == fmt.origin(DISC, "record"))
        return held, signed_checkpoint(fmt.origin(DISC, "record"), 30, bytes(32))

    def test_every_pair_the_table_gives_is_in_form_and_no_other(self):
        """M1: reason `inconsistent` takes 422 only; `fork` takes 400, 409 or 422. A record that breaks the pairing
        is not in the form of section 15.4, so it is a pin that is not well formed: no result, exit 2. A pair the
        table gives is read (here, two roots at one size: diverged).
        MUST: VER-6, VER-7, WTN-8"""
        held, offered = self._fork()
        w = [F.witness_vkey()]
        for reason, status in (("fork", 400), ("fork", 409), ("fork", 422), ("inconsistent", 422)):
            with self.subTest(reason=reason, status=status):
                checker._parse_refusal(refusal(held, offered, reason, status), 0)
                rep = F.run_check(self.export, witnesses=w, refusals=[refusal(held, offered, reason, status)])
                self.assertEqual(rep.result, "diverged")
        path = os.path.join(self.tmp, "disc.disc")
        F._wb(path, self.export)
        for status in (400, 409):
            with self.subTest(reason="inconsistent", status=status):
                rec = refusal(held, offered, "inconsistent", status)
                with self.assertRaises(checker.UsageError) as e:
                    checker._parse_refusal(rec, 0)
                self.assertIn("does not pair", str(e.exception))
                rf = os.path.join(self.tmp, "rec-%d.json" % status)
                F._wb(rf, rec)
                code, out, err = verify_cli([path, "--witness", F.witness_vkey(), "--refusal", rf])
                self.assertEqual(code, 2, out + err)
                self.assertNotIn("result:", out)

    def test_spec_states_the_pairing_as_form(self):
        """M1: VER-6, WTN-8 and the table say the pairing is part of the form.
        MUST: VER-6, WTN-8"""
        spec = _text(SPEC)
        has(self, spec, "and `status` one that its `reason` takes there (`fork` takes 400, 409 or 422; "
                        "`inconsistent` takes 422 only")
        has(self, spec, "its `status` MUST be one its `reason` takes in the table (422 only for `inconsistent`)")
        has(self, spec, "The pairing is part of the record's form (WTN-8, VER-6)")


# ---------------------------------------------------------------- reader M2: which seal rows SEAL-1 reads

def run_place(path, **kw):
    disc, rep = checker.read_place(path)
    return checker.check(disc, rep, **kw)


class M2SealRowsInTheRecordOnly(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n7-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.d = os.path.join(self.tmp, "p")
        F.build(self.d, record_rows=4, every=4, cosign=False)

    def test_a_seal_row_in_a_log_of_ones_own_is_free(self):
        """M2: in a log of the user's own, `seal` is an ordinary row type with free data: the writer writes it and
        the checker passes it (SEAL-1 and SEAL-2 read the record log's seal rows only). Both trees agree on this; the
        SPEC test below is what fails on rc13.
        MUST: SEAL-1, SEAL-2, FIELD-1"""
        p = place.Place(self.d)
        p.append("visits", "seal", {"anything": [1, 2], "note": "not a fingerprint"}, F.t(5000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = run_place(self.d)
        self.assertEqual(rep.failures, [])
        self.assertEqual(rep.result, "unanchored")

    def test_a_seal_row_in_the_record_is_held_to_seal_1(self):
        """M2: in an agent disc's record log, a seal row with other data fails SEAL-1, and the writer refuses to
        append one there (it writes seal rows only through `seal`).
        MUST: SEAL-1"""
        p = place.Place(self.d)
        with self.assertRaises(place.DiscError) as e:
            p.append("record", "seal", {"anything": 1}, F.t(5000))
        self.assertIn("SEAL-1", str(e.exception))
        p._profile_rules = lambda *a: None          # what a writer that skips the rule would write
        p._generic = lambda *a: None
        p.append("record", "seal", {"anything": 1}, F.t(5000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = run_place(self.d)
        self.assertTrue(any(f.must == "SEAL-1" for f in rep.failures), [str(f) for f in rep.failures])
        self.assertEqual(rep.result, "fails")

    def test_spec_says_it_in_one_wording(self):
        """M2: SEAL-1, SEAL-2, FIELD-1 and section 12 all scope the rules to an agent disc's record log.
        MUST: SEAL-1, SEAL-2, FIELD-1"""
        spec = _text(SPEC)
        has(self, spec, "SEAL-1 and SEAL-2 apply to `seal` rows in an agent disc's `record` log only. In any other "
                        "log, of either profile")
        has(self, spec, "every `seal` row of that log MUST have exactly these data fields")
        has(self, spec, "the `papers` of each `seal` row of the `record` log MUST be")
        has(self, spec, "the data of `seal` rows in an agent disc's `record` log")
        has(self, spec, "A `seal` row in an agent disc's `record` log fixes the digests")
        hasnt(self, spec, "in an agent disc, `seal` rows")


# ---------------------------------------------------------------- reader M3: a tie for second

class M3TieForSecond(SealedRunCase):
    def test_a_three_candidate_tie_for_second_names_one_trailer(self):
        """M3: points 20, 28 and 20: setup-a and setup-c tie for second. The trailer is the one whose id's UTF-8
        bytes sort first (setup-a); a sheet naming setup-c fails C7, so only one sheet passes. On rc13 both passed.
        MUST: SRUN-10"""
        pts, rep = _third_candidate(self, pts_c_ones=20, lead="setup-b", trail="setup-a")
        self.assertEqual(pts, {"setup-a": 20, "setup-b": 28, "setup-c": 20})
        self.assertRunClean(rep)
        _, rep = _third_candidate(self, pts_c_ones=20, lead="setup-b", trail="setup-c")
        self.assertFirst(rep, "C7", "SRUN-10", "wrong trailer")

    def test_a_tie_at_the_top_names_one_leader(self):
        """M3: setup-b and setup-c both on 28: the decision is a tie either way, and the leader is setup-b (its id
        sorts first), the trailer setup-c; the sheet that swaps them fails C7.
        MUST: SRUN-10"""
        tie = {"type": "tie", "winner": None}
        _, rep = _third_candidate(self, pts_c_ones=28, lead="setup-b", trail="setup-c", force_decision=tie)
        self.assertRunClean(rep)
        _, rep = _third_candidate(self, pts_c_ones=28, lead="setup-c", trail="setup-b", force_decision=tie)
        self.assertFirst(rep, "C7", "SRUN-10", "wrong leader")

    def test_spec_states_the_order(self):
        """M3: SRUN-10 gives the order and no longer lets the sheet choose among equals.
        MUST: SRUN-10"""
        spec = _text(SPEC)
        has(self, spec, "candidates with equal points by the UTF-8 bytes of their ids, lowest first: the leader MUST "
                        "be the first in that order and the trailer the second")
        hasnt(self, spec, "any of them may be the leader and another of them the trailer")


# ---------------------------------------------------------------- reader lows and stranger lows: the documents

def requirement(spec, ident):
    """The text of one requirement: from its bullet to the next bullet at the same depth."""
    i = spec.index("- **[%s]**" % ident)
    j = spec.find("\n- **", i + 1)
    return spec[i:j if j > 0 else len(spec)]


def section16(spec):
    i = spec.index("## 16. What this does not show")
    return spec[i:spec.index("## 17. ", i)]


class ReaderLows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec, cls.readme = _text(SPEC), _text(README)
        cls.s16 = section16(cls.spec)

    def test_l1_a_dropped_log_only_by_known(self):
        """L1: the closing paragraph of "Rolling back" no longer reads as if a refusal record caught a dropped log."""
        has(self, self.s16, "A dropped log is caught only by a `--known` checkpoint of that log (VER-3); a refusal "
                            "record for a dropped log is only listed (VER-6).")
        hasnt(self, self.s16, "and a dropped log that it is a checkpoint of")

    def test_l2_at_most_and_at_least_say_what_they_bound(self):
        """L2: WTN-7 bounds the lead over the clock, WTN-10 the step from the last timestamp.
        MUST: WTN-7, WTN-10"""
        w7, w10 = requirement(self.spec, "WTN-7"), requirement(self.spec, "WTN-10")
        # round 8 (reader L2, red team M1): "once" became exact, per distinct checkpoint not yet cosigned
        has(self, w7, "add at most one second to how far the witness's timestamps run ahead of its clock")
        has(self, w10, "gets one at least one second after the last timestamp the witness gave (the step from the "
                       "last timestamp is at least one second; the lead over the witness's clock grows by at most "
                       "one second each)")
        hasnt(self, self.spec, "moves the witness's last timestamp on by at most one second")
        hasnt(self, self.spec, "moves the last timestamp on by at least one second")

    def test_l3_section_9_4_points_to_16(self):
        """L3: section 9.4 names two of the log key's powers and points to section 16 for all that is known."""
        has(self, self.spec, "is listed in section 16, \"Rolling back the owner's decisions, or a decision never "
                             "recorded\", and only there; that "
                             "list says what is known, not that nothing else can be done.")
        hasnt(self, self.spec, "and write rows of its own at the end of a log) is listed in section 16")

    def test_l4_readme_intro_as_section_16(self):
        """L4: the README's opening says what section 16 says about real devices."""
        intro = _flat(self.readme.split("## Install")[0])
        has(self, intro, "no Apple device, and no real passkey, was used with this release to make an approval of a "
                         "decision")
        has(self, intro, "Those vectors include published assertions that their sources say real devices made.")
        hasnt(self, intro, "no real passkey has been used with this release")

    def test_l5_cosignature_timestamp_unsigned(self):
        """L5: COSIG-1's timestamp is unsigned 64-bit, and WTN-3 sets it no bound.
        MUST: COSIG-1"""
        has(self, requirement(self.spec, "COSIG-1"), "unsigned, from 0 to 2^64 - 1, as c2sp.org/tlog-cosignature "
                                                     "gives")
        has(self, requirement(self.spec, "COSIG-1"), "WTN-3 bounds sizes, not timestamps")
        # the checker reads it unsigned: the largest 8-byte value is a timestamp, not a negative number
        text = note.format_checkpoint("trigpoint/x/record", 1, bytes(32))
        signer = note.Signer("w.example", F.WITNESS, note.ALG_COSIGNATURE_V1)
        line = note.parse_note(text + b"\n" + note.cosign(text, signer, 2 ** 64 - 1))[1][0]
        v = note.Verifier("w.example", ed25519.public_key(F.WITNESS), note.ALG_COSIGNATURE_V1)
        self.assertEqual(note.check_cosignature(text, line, v), 2 ** 64 - 1)

    def test_l6_lock_row_roles_as_of(self):
        """L6: the decision table's lock_row, section 11's intro and the README use the exact phrase."""
        has(self, self.spec, "the digest of a lock row, the lock log's last row when it was made; the decision is "
                             "judged by the roles as of that row (section 9.4, ROLE-6)")
        hasnt(self, self.spec, "the digest of the lock row whose roles are in force for it")
        has(self, self.spec, "the approval is by a key that the roles judging its row authorise for it")
        has(self, self.readme, "each approved by a key that the roles judging its row authorise")

    def test_l7_readme_place_exit_2_is_an_unreadable_log(self):
        """L7: the README says what "a log it cannot read" covers, and that a row that reads but breaks a rule is
        exit 1."""
        has(self, self.readme, "A log it cannot read as rows (a line that is not a JSON object with a type, a time "
                               "and data, or no newline at the end) stops it: exit 2, naming the row; a row that reads "
                               "but breaks a rule is a check the disc fails instead")   # round 8 (reader L10)

    def test_l8_null_inside_a_cap(self):
        """L8: LOCK-1's null rule is on each cap's value: a null nested inside one is allowed, and the checker agrees
        (both trees: the code already read it so).
        MUST: LOCK-1"""
        has(self, requirement(self.spec, "LOCK-1"), "a null inside a value, as in `[null]` or `{\"a\": null}`, is "
                                                    "allowed")
        tmp = tempfile.mkdtemp(prefix="tp-n7-")
        self.addCleanup(shutil.rmtree, tmp, True)
        d = os.path.join(tmp, "p")
        F.build(d, record_rows=4, every=4, cosign=False)
        p = place.Place(d)
        p.change_caps({"tool_calls_per_hour": [None], "notes": {"a": None}}, F.OWNER, F.t(4000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = run_place(d)
        self.assertEqual(rep.failures, [], [str(f) for f in rep.failures])

    def test_l9_terms_defined(self):
        """L9: gate, reflection pass and the `witness` part are defined in SPEC section 1.1."""
        words = self.spec[self.spec.index("### 1.1 Words"):self.spec.index("### 1.2 Conventions")]
        has(self, words, "- **reflection pass:** one run of a reflection runner")
        has(self, words, "- **gate:** the one program an agent is meant to reach models through")
        has(self, words, "so \"all three standard parts are present\" (PART-1) says nothing about a witness's "
                         "signature")

    def test_l10_time_forms(self):
        """L10: the README says the two forms --expires takes, and that the second-precision one is how the checker
        prints a cosignature's time; the command takes both (both trees)."""
        has(self, self.readme, "TIME takes either of two forms: to the second, as `trigpoint-verify` prints a "
                               "cosignature's time (`2026-12-01T09:00:00Z`, read as `.000Z`), or with milliseconds")
        from trigpoint_disc import cli
        self.assertEqual(cli._time("2026-12-01T09:00:00Z"), "2026-12-01T09:00:00.000Z")
        self.assertEqual(cli._time("2026-12-01T09:00:00.000Z"), "2026-12-01T09:00:00.000Z")

    def test_l11_long_passages_split(self):
        """L11: the README's opening, the consistent-unwitnessed cell, step 4's paragraph, WTN-7 and section 16's
        "Key changes" are split into short parts."""
        has(self, self.readme, "Each disc has three standard parts:")
        has(self, self.readme, "At least one log is not *witnessed*. The `--owner` key binds every log's key, and "
                               "no log's history.")
        for label in ("*The reason.*", "*A smaller checkpoint.*", "*How many are kept.*",
                      "*When a record is dropped.*", "*What a stranger can spend.*", "*The clock lead.*",
                      "*What a stranger cannot spend.*"):
            self.assertIn(label, requirement(self.spec, "WTN-7"))
        for label in ("*A removed key's past approvals stand.*", "*A new log key.*",
                      "*A replaced log key keeps the power to cut back.*", "*A witness not yet told.*",
                      "*A removed owner key keeps the power to cut back.*", "*What no roles statement can do.*"):
            self.assertIn(label, self.s16)
        # no sentence of the README's opening runs past 60 words
        intro = _flat(self.readme.split("## Install")[0].split("A **disc** is")[1])
        for sentence in re.split(r"(?<=[.:;])\s", intro):
            self.assertLessEqual(len(sentence.split()), 60, sentence)


class StrangerLows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.readme = _text(README)

    def test_l1_test_time(self):
        """L1: the test time gives a range that fits slower machines."""
        has(self, self.readme, "They take about 5 to 20 minutes, depending on the machine")    # timed again, 10 Dec

    def test_l2_init_approver_forms(self):
        """L2: one clause says init --approver takes the forms roles --add-approver takes."""
        has(self, self.readme, "`--approver` takes the same forms as `roles --add-approver` (below): the key itself, "
                               "a file holding it (a `.pub` or a `.vkey` file, as `keygen` writes them), or a key entry")

    def test_l3_step_4_what_you_do_then_details(self):
        """L3: step 4's long paragraph is a short "what you do" list and a "details" list."""
        has(self, self.readme, "What you do, in the block below:")
        has(self, self.readme, "The details:")

    def test_l4_walkthrough_pins_your_own_disc(self):
        """L4: the walk-through pins the user's own disc with --owner, and walkthrough_check checks its output."""
        body = self.readme.split("<!-- walkthrough:begin -->")[1].split("<!-- walkthrough:end -->")[0]
        self.assertIn("```sh\ntrigpoint-verify --quiet mine --owner keys/owner.vkey\n```\n\n```text\nresult: "
                      "consistent-unwitnessed\n```", body)


# ---------------------------------------------------------------- red team L1: the leak probe's --out

BIN = os.path.join(ROOT, "bin")


def run_bin(name, *args):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + list(args), capture_output=True,
                          timeout=300)


class RedL1ProbeOut(unittest.TestCase):
    """--out keeps the rule of every other output: an existing file is refused (exit 2, before any route) unless
    --force; a hard link is refused even with --force; the report is written to a temporary file and renamed in the
    same folder, so nothing is written through another name. Loopback only."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n7-lp-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        hosts, doh = os.path.join(self.tmp, "hosts"), os.path.join(self.tmp, "doh")
        F._wb(hosts, b"localhost\n")
        F._wb(doh, b"# none\n")
        s = __import__("socket").socket()
        s.bind(("127.0.0.1", 0))
        closed = s.getsockname()[1]
        s.close()
        me = __import__("pwd").getpwuid(os.geteuid()).pw_name
        self.args = ["--hosts", hosts, "--doh", doh, "--ports", "", "--no-ipv6", "--timeout", "2", "--user", me,
                     "--port", str(closed)]

    def leftovers(self):
        return [n for n in os.listdir(self.tmp) if n.startswith("~tmp-")]

    def test_an_existing_file_is_refused_unless_force(self):
        """An existing --out: exit 2, no route tried, the file unchanged. With --force: replaced by the report.
        MUST: LEAK-8"""
        out = os.path.join(self.tmp, "leak.json")
        F._wb(out, b"keep me\n")
        r = run_bin("trigpoint-leakprobe", *(self.args + ["--out", out]))
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(b"already there", r.stderr)
        self.assertEqual(r.stdout, b"")                                  # no route tried, no report
        self.assertEqual(F._rb(out), b"keep me\n")
        r = run_bin("trigpoint-leakprobe", *(self.args + ["--out", out, "--force"]))
        self.assertIn(r.returncode, (4, 1), r.stderr)
        self.assertEqual(json.loads(F._rb(out))["probe"], "trigpoint-leakprobe")
        self.assertEqual(self.leftovers(), [])

    def test_a_hard_link_is_refused_even_with_force(self):
        """--out naming a second hard link to another file: exit 2 with and without --force, and the other file is
        unchanged (on rc13 the report was written into it).
        MUST: LEAK-8"""
        other = os.path.join(self.tmp, "other-file")
        F._wb(other, b"precious\n")
        out = os.path.join(self.tmp, "leak.json")
        os.link(other, out)
        for extra in ([], ["--force"]):
            with self.subTest(extra=extra):
                r = run_bin("trigpoint-leakprobe", *(self.args + ["--out", out] + extra))
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertIn(b"hard link", r.stderr)
                self.assertEqual(F._rb(other), b"precious\n")
                self.assertEqual(os.stat(out).st_nlink, 2)
        self.assertEqual(self.leftovers(), [])

    def test_a_new_file_is_written_by_rename(self):
        """A new --out is made whole at the end of the run: the report, mode 0644, no temporary file left (both
        trees give this; the two tests above are what fail on rc13).
        MUST: LEAK-8"""
        out = os.path.join(self.tmp, "new.json")
        r = run_bin("trigpoint-leakprobe", *(self.args + ["--out", out]))
        self.assertIn(r.returncode, (4, 1), r.stderr)
        self.assertEqual(json.loads(F._rb(out)), json.loads(r.stdout))
        self.assertEqual(os.stat(out).st_mode & 0o777, 0o644)
        self.assertEqual(self.leftovers(), [])

    def test_spec_and_readme_say_the_rule(self):
        """LEAK-8 and README step 5 state the rule.
        MUST: LEAK-8"""
        has(self, requirement(_text(SPEC), "LEAK-8"), "A probe MUST NOT write its report over a file already at "
                                                      "the `--out` path unless it is told to")
        has(self, _text(README), "`--out` never writes over a file that is already there")


# ---------------------------------------------------------------- red team L2: route ids as the code makes them

class RedL2RouteIds(unittest.TestCase):
    def test_spec_and_readme_give_the_forms_the_code_makes(self):
        """The id forms SPEC and README give are the ones _route makes: by name, by address, and IPv6 in brackets.
        MUST: LEAK-4"""
        from trigpoint_disc import leakprobe as L
        spec, readme = _flat(_text(SPEC)), _flat(_text(README))
        for host, doc in (("api.example.com", spec), ("api.anthropic.com", readme)):
            for kind, proto, addr, port in (("name", "tls", "", 443), ("ip", "tls", "192.0.2.1", 443),
                                            ("port", "tcp", "192.0.2.1", 80), ("ipv6", "tls", "2001:db8::1", 443)):
                rid = L._route(kind, "model", proto, host, addr, port)["id"]
                with self.subTest(rid=rid):
                    self.assertIn("`%s`" % rid, doc)
        self.assertNotIn("[<address>:]<port>", spec)
        self.assertNotIn("[<addr>:]<port>", readme)


# ---------------------------------------------------------------- sweep: every output keeps one rule

class SweepOutputs(unittest.TestCase):
    def test_export_force_refuses_a_hard_link(self):
        """export --force replaced a hard-linked OUT on rc13 (by rename, so the other name kept its bytes, but against
        the rule every other output keeps). Now refused, exit 2, nothing changed; a plain file is still replaced.
        MUST: EXP-3"""
        tmp = tempfile.mkdtemp(prefix="tp-n7-out-")
        self.addCleanup(shutil.rmtree, tmp, True)
        d = os.path.join(tmp, "p")
        F.build(d, record_rows=4, every=4, cosign=False)
        other, out = os.path.join(tmp, "other"), os.path.join(tmp, "out.disc")
        F._wb(other, b"precious\n")
        os.link(other, out)
        r = run_bin("trigpoint-disc", "export", d, out, "--force")
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(b"hard link", r.stderr)
        self.assertEqual(os.stat(out).st_nlink, 2)
        self.assertEqual(F._rb(out), b"precious\n")
        os.remove(other)                                     # one name now: --force replaces it
        r = run_bin("trigpoint-disc", "export", d, out, "--force")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotEqual(F._rb(out), b"precious\n")
        self.assertEqual([n for n in os.listdir(tmp) if n.startswith("~tmp-")], [])

    def test_make_fixture_takes_a_new_or_empty_folder(self):
        """tools/make_fixture.py wrote into any folder, over files and through links planted there; now it takes a
        new or empty folder only (exit 2 otherwise, nothing written)."""
        tmp = tempfile.mkdtemp(prefix="tp-n7-fx-")
        self.addCleanup(shutil.rmtree, tmp, True)
        F._wb(os.path.join(tmp, "example.disc"), b"someone's file\n")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "make_fixture.py"), tmp, "--small-only"],
                           capture_output=True, timeout=300)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertEqual(os.listdir(tmp), ["example.disc"])
        self.assertEqual(F._rb(os.path.join(tmp, "example.disc")), b"someone's file\n")

    def test_walkthrough_transcript_is_a_new_file(self):
        """tools/walkthrough_check.sh --transcript wrote over a file, and through a link; now a path already there
        is refused (exit 2) before any block runs."""
        tmp = tempfile.mkdtemp(prefix="tp-n7-wt-")
        self.addCleanup(shutil.rmtree, tmp, True)
        readme = os.path.join(tmp, "README.md")
        F._wb(readme, b"<!-- walkthrough:begin -->\n\n```sh\necho hi\n```\n\n```text\nhi\n```\n\n"
                      b"<!-- walkthrough:end -->\n")
        target = os.path.join(tmp, "keep")
        F._wb(target, b"keep me\n")
        link = os.path.join(tmp, "t.txt")
        os.symlink(target, link)
        for path in (target, link):
            r = subprocess.run(["bash", os.path.join(ROOT, "tools", "walkthrough_check.sh"), "--no-network",
                                "--readme", readme, "--transcript", path], capture_output=True, timeout=300)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertEqual(F._rb(target), b"keep me\n")
        new = os.path.join(tmp, "new.txt")
        r = subprocess.run(["bash", os.path.join(ROOT, "tools", "walkthrough_check.sh"), "--no-network",
                            "--readme", readme, "--transcript", new], capture_output=True, timeout=300)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(b"hi", F._rb(new))


# ---------------------------------------------------------------- red team L3: temporary folders go

class RedL3TempFolders(unittest.TestCase):
    def test_interop_go_removes_its_work_folder(self):
        """tools/interop_go.py removes the folder it made, even when the check stops early (here: a fixtures folder
        with no example.disc, and a --bin that is never run). On rc13 the folder stayed in the temporary folder."""
        import importlib.util
        spec = importlib.util.spec_from_file_location("interop_go_n7", os.path.join(ROOT, "tools", "interop_go.py"))
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        tmp = tempfile.mkdtemp(prefix="tp-n7-go-")
        self.addCleanup(shutil.rmtree, tmp, True)
        made = []
        real = tempfile.mkdtemp

        def mkdtemp(*a, **k):
            made.append(real(*a, dir=tmp, **{x: y for x, y in k.items() if x != "dir"}))
            return made[-1]
        argv = sys.argv
        sys.argv = ["interop_go.py", os.path.join(tmp, "no-fixtures"), "--bin", os.path.join(tmp, "never-run")]
        try:
            with unittest.mock.patch.object(mod.tempfile, "mkdtemp", mkdtemp):
                with self.assertRaises(OSError):
                    mod.main()
        finally:
            sys.argv = argv
        self.assertEqual(len(made), 1)
        self.assertFalse(os.path.exists(made[0]))

    def test_every_mkdtemp_in_tools_and_tests_is_removed(self):
        """Every tempfile.mkdtemp in tools/ and tests/ is removed by the function or class that makes it (or is
        made inside a folder that is): a search of the source, as the sweep made it by hand."""
        bad = []
        for folder in ("tools", "tests"):
            for name in sorted(os.listdir(os.path.join(ROOT, folder))):
                path = os.path.join(ROOT, folder, name)
                if not os.path.isfile(path):
                    continue
                lines = _text(path).split("\n")
                for i, line in enumerate(lines):
                    if "mkdtemp(" not in line or "dir=" in line or line.lstrip().startswith(("def ", "#")):
                        continue
                    if name == "test_n7fix.py" and "real(" in line:
                        continue
                    here = len(line) - len(line.lstrip())
                    j = i
                    while j >= 0 and not (re.match(r"\s*def ", lines[j])
                                          and len(lines[j]) - len(lines[j].lstrip()) < here):
                        j -= 1
                    if j < 0:                          # top-level code (a script): the whole file is its body
                        body = "\n".join(lines)
                    else:
                        ind = len(lines[j]) - len(lines[j].lstrip())
                        k = j + 1
                        while k < len(lines) and (not lines[k].strip()
                                                  or len(lines[k]) - len(lines[k].lstrip()) > ind):
                            k += 1
                        body = "\n".join(lines[j:k])
                    c = i
                    while c > 0 and not lines[c].startswith("class "):
                        c -= 1
                    n = c + 1
                    while n < len(lines) and not lines[n].startswith("class "):
                        n += 1
                    cls = "\n".join(lines[c:n])
                    removed = ("rmtree" in body or "addCleanup" in body or ("tearDown" in cls and "rmtree" in cls)
                               or "def close" in cls or "(DiscCase)" in lines[c])
                    if not removed:
                        bad.append("%s/%s:%d" % (folder, name, i + 1))
        self.assertEqual(bad, [])


class SweepDocuments(unittest.TestCase):
    """The sweep: a value a table's meaning column gave that the code enforces is now named by a MUST; a choice among
    equals is stated; long sentences in section 16 and README step 4 that held a limit are split."""

    @classmethod
    def setUpClass(cls):
        cls.spec, cls.readme = _text(SPEC), _text(README)

    def test_table_values_the_code_enforces_are_rules(self):
        """MUST: MAN-1, REFL-1, ROLE-2, SRUN-7"""
        has(self, requirement(self.spec, "MAN-1"), "and `growth.log` MUST be the string `growth`")
        has(self, requirement(self.spec, "REFL-1"), "each named as the table gives (`^[a-z][a-z0-9_]{0,63}$`)")
        has(self, requirement(self.spec, "ROLE-2"), "`credential_id` the canonical base64 of 1 to 1,023 bytes")
        has(self, requirement(self.spec, "SRUN-7"), "whose labels are distinct strings, each matching the role-name "
                                                    "pattern")
        has(self, self.spec, "The form is this description, not a requirement")

    def test_a_choice_among_witnesses_is_stated(self):
        """MUST: VER-10"""
        has(self, requirement(self.spec, "VER-10"), "When more than one trusted witness cosigned that checkpoint, "
                                                    "naming any one of them, with its time, meets this")

    def test_section_16_opens_with_a_list(self):
        s16 = section16(self.spec)
        has(self, s16, "shows that: - its members are the ones its manifest lists")
        has(self, s16, "Whoever holds the log key alone can cut a log back to an earlier checkpoint, drop the later "
                       "ones, and write rows of its own after the cut, so it can rewrite whole a log that holds no "
                       "owner decision, such as the record log.")

    def test_readme_step_4_limits_stand_alone(self):
        has(self, self.readme, "A log you give no `--known` for is not compared: a copy behind the witness on that log "
                               "still passes.")
        has(self, self.readme, "One limit: the holder of the log key can cut the lock log back to before the removal, "
                               "and in that copy the key approves again")


if __name__ == "__main__":
    unittest.main()
