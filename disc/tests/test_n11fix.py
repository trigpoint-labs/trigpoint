# SPDX-License-Identifier: Apache-2.0
"""Review round 11 of rc17: one test or more per finding of the three reports (review/n11), and one per path on
which a tool of this repository signs with a key it holds. Each fails on rc17 (main 1f6d5bc) unless its docstring
says it records what both trees do."""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import approval as A
from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, merkle, note, place, witness
from trigpoint_disc import roles as R
from trigpoint_disc.profiles import sealed_run as S

from . import fixture as F
from . import test_rc2 as RC2
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "SPEC.md")
README = os.path.join(ROOT, "README.md")
SEALED = os.path.join(ROOT, "examples", "sealed-run")
DISC = "example-disc"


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


def snapshot(d):
    """{path: bytes} of every file under folder d."""
    out = {}
    for top, _, files in os.walk(d):
        for n in files:
            p = os.path.join(top, n)
            with open(p, "rb") as f:
                out[os.path.relpath(p, d)] = f.read()
    return out


def log_lines(d, log):
    with open(os.path.join(d, "logs", log + ".jsonl"), "rb") as f:
        return f.read().split(b"\n")[:-1]


def tree_of(lines):
    t = merkle.Tree()
    for ln in lines:
        t.append(ln)
    return t


def line_by(name, seed, text, alg=note.ALG_ED25519):
    """A signature line by an Ed25519 key under a name (the key ID that name and key give)."""
    pub = ed25519.public_key(seed)
    return ("— %s %s\n" % (name, note.b64encode(note.key_id(name, alg, pub) + ed25519.sign(seed, text)))).encode()


def bad_line(name, seed, length=64):
    """A line under the name and key ID of seed's key that is not a valid signature by it."""
    pub = ed25519.public_key(seed)
    return ("— %s %s\n" % (name, note.b64encode(note.key_id(name, note.ALG_ED25519, pub) + b"\x07" * length))) \
        .encode()


def key_file(d, seed, name):
    path = os.path.join(d, "log.key")
    with open(path, "w") as f:
        f.write(note.Signer(name, seed).skey() + "\n")
    return path


# ---------------------------------------------------------------- red team H1: checkpoint signs only what it computed

class RedH1CheckpointSignsOnlyItsOwn(DiscCase):
    """trigpoint-disc checkpoint signs a checkpoint member again only when it is the checkpoint the place's rows give
    at its size; any other member it would sign refuses the whole command, with nothing signed or written."""
    record_rows = 12
    every = 6

    def setUp(self):
        self.d = self.copy()
        self.key = key_file(os.path.dirname(self.d), F.LOG, fmt.manifest_key_name(DISC))
        self.origin = fmt.origin(DISC, "record")
        self.lines = log_lines(self.d, "record")

    def plant(self, size, text, extra=b""):
        """A note at witness/record/<size>.note holding text, with a line that is not by the log key."""
        p = os.path.join(self.d, "witness", "record", "%d.note" % size)
        data = text + b"\n" + (extra or line_by("planted", F.OTHER, text))
        F._wb(p, data)
        return p

    def checkpoint_cli(self):
        return run_bin("trigpoint-disc", "checkpoint", self.d, "--log-key", self.key)

    def signed_by_log_key(self, text):
        """Whether any file of the place now holds a valid log key line over text."""
        lv = note.Verifier(self.origin, ed25519.public_key(F.LOG))
        mv = note.Verifier(fmt.manifest_key_name(DISC), ed25519.public_key(F.LOG))
        for rel, data in snapshot(self.d).items():
            try:
                got, sigs = note.parse_note(data)
            except note.NoteError:
                continue
            if got == text and any(v.check(text, s.sig) for s in sigs for v in (lv, mv)
                                   if s.name == v.name and s.kid == v.note_key_id):
                return True
        return False

    def assertRefusedNothingSigned(self, text, *, rule="ROLE-7"):
        before = snapshot(self.d)
        r = self.checkpoint_cli()
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(rule, r.stderr.decode())
        self.assertIn("nothing was signed or written", r.stderr.decode())
        self.assertEqual(snapshot(self.d), before)
        self.assertFalse(self.signed_by_log_key(text))

    def test_the_red_team_attack_end_to_end(self):
        """The red team's attack: a party that can write in the place plants the checkpoint text of a rewritten record
        log, then a manifest.sig text, as notes for the key's holder to sign. Both runs are now refused, exit 1,
        naming ROLE-7, the place is unchanged, and no file holds the log key's signature on either text; so no
        forged copy can be put together.
        MUST: ROLE-7"""
        rows = [jcs.loads(x) for x in self.lines]
        prev, out = fmt.GENESIS, []
        for i, r in enumerate(rows):
            if r["type"] == "step":
                r["data"]["tool"] = "rewritten"
            r["seq"], r["prev"] = i, prev
            b = jcs.dumps(r)
            prev = fmt.digest(b)
            out.append(b)
        t = tree_of(out)
        cp_text = note.format_checkpoint(self.origin, len(t), t.root())
        self.plant(900001, cp_text, extra=("— planted %s\n" % note.b64encode(b"\0" * 8)).encode())
        self.assertRefusedNothingSigned(cp_text)
        os.remove(os.path.join(self.d, "witness", "record", "900001.note"))
        man_text = fmt.manifest_sig_text(DISC, b"the bytes of a manifest the holder never assembled")
        self.plant(900002, man_text)
        self.assertRefusedNothingSigned(man_text)
        os.remove(os.path.join(self.d, "witness", "record", "900002.note"))
        self.assertEqual(self.checkpoint_cli().returncode, 0)        # the place, the files removed, is the holder's

    def test_every_rule_of_the_check(self):
        """Each way a planted member's text can differ from the checkpoint the rows give is refused, naming ROLE-7 or
        NOTE-1, with nothing signed: free text, another disc's origin, a size line that is not the file name's, a size
        larger than the row count, extension lines, another root at an honest size, and bytes that are no signed
        note.
        MUST: ROLE-7"""
        t = tree_of(self.lines)
        cases = [
            ("free text", 5, b"sign me, please\n"),
            ("another origin", 5, note.format_checkpoint(fmt.origin("other-disc", "record"), 5, t.root(5))),
            ("size line", 5, note.format_checkpoint(self.origin, 4, t.root(4))),
            ("past the rows", 13, note.format_checkpoint(self.origin, 13, t.root(12))),
            ("extension", 5, note.format_checkpoint(self.origin, 5, t.root(5), ["more"])),
            ("another root", 5, note.format_checkpoint(self.origin, 5, bytes(32))),
        ]
        for what, size, text in cases:
            with self.subTest(what):
                p = self.plant(size, text)
                self.assertRefusedNothingSigned(text)
                os.remove(p)
        with self.subTest("not a note"):
            F._wb(os.path.join(self.d, "witness", "record", "5.note"), b"no blank line, no signatures\n")
            before = snapshot(self.d)
            r = self.checkpoint_cli()
            self.assertEqual(r.returncode, 1, r.stderr)
            self.assertIn("NOTE-1", r.stderr.decode())
            self.assertEqual(snapshot(self.d), before)

    def test_the_rows_checkpoint_is_signed_again_and_a_bad_one_beside_it_stops_both(self):
        """A member that is the rows' checkpoint at its size, under a line by another key, is signed again: what is
        written is the checkpoint formatted from the rows, with the log key's line, and the old line under the
        log's name gives way. With a bad member beside it, the whole command is refused, and the good one is not
        signed either (all or nothing).
        MUST: ROLE-7"""
        t = tree_of(self.lines)
        good = note.format_checkpoint(self.origin, 5, t.root(5))
        self.plant(5, good, extra=line_by(self.origin, F.OTHER, good))
        self.plant(7, b"something else\n")
        self.assertRefusedNothingSigned(good)
        os.remove(os.path.join(self.d, "witness", "record", "7.note"))
        r = self.checkpoint_cli()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"witness/record/5.note", r.stdout)
        text, sigs = note.parse_note(F._rb(os.path.join(self.d, "witness", "record", "5.note")))
        self.assertEqual(text, good)
        self.assertEqual(len(sigs), 1)
        lv = note.Verifier(self.origin, ed25519.public_key(F.LOG))
        self.assertTrue(lv.check(text, sigs[0].sig))

    def test_spec_text(self):
        """MUST: ROLE-7"""
        t = req(_text(SPEC), "ROLE-7")
        has(self, t, "A writer MUST sign with the log key only bytes it computed itself from state it has checked, "
                     "never a text it read from the place or from a file as it was given")
        has(self, t, "it MUST NOT pass such a member over")
        has(self, _text(SPEC), "**What the log key signs in a place others can write.**")
        has(self, _text(README), "**What the log key signs in a place others can write.**")


# ---------------------------------------------------------------- every path that signs with a key the tools hold

class SigningPaths(DiscCase):
    """One test per path on which a tool of this repository signs: each signs bytes it computed itself from state it
    checked. (The approve paths are in ApproveChecks; the witness's in WitnessSignsChecked.)"""
    record_rows = 12
    every = 6

    def test_a_new_checkpoint_is_formatted_from_the_rows(self):
        """checkpoint, a new log size: the note's text is the checkpoint formatted from the place's rows, and it
        carries one line, by the log key. Records what both trees do.
        MUST: ROLE-7"""
        d = self.copy()
        p = place.Place(d)
        p.append("record", "note", {"n": 1}, F.t(10 ** 8))
        out = p.checkpoint(F.LOG)
        self.assertEqual(out, ["witness/record/13.note"])
        text, sigs = note.parse_note(F._rb(os.path.join(d, "witness", "record", "13.note")))
        t = tree_of(log_lines(d, "record"))
        self.assertEqual(text, note.format_checkpoint(fmt.origin(DISC, "record"), 13, t.root()))
        self.assertEqual(len(sigs), 1)
        self.assertTrue(note.Verifier(fmt.origin(DISC, "record"), ed25519.public_key(F.LOG)).check(text, sigs[0].sig))

    def test_sign_signs_the_manifest_it_builds(self):
        """sign: manifest.sig's text is MSIG-1's three lines over the manifest sign built from the place's files,
        and it refuses a place holding a file the checker refuses, signing nothing. Records what both trees do.
        MUST: ROLE-7, MSIG-1"""
        d = self.copy()
        p = place.Place(d)
        p.sign(F.LOG)
        mb = F._rb(os.path.join(d, "manifest.json"))
        self.assertEqual(mb, jcs.dumps(p.build_manifest()))
        text, sigs = note.parse_note(F._rb(os.path.join(d, "manifest.sig")))
        self.assertEqual(text, fmt.manifest_sig_text(DISC, mb))
        F._wb(os.path.join(d, "stray.txt"), b"x\n")
        before = snapshot(d)
        with self.assertRaises(place.DiscError):
            place.Place(d).sign(F.LOG)
        self.assertEqual(snapshot(d), before)

    def test_a_public_export_checks_the_place_before_it_signs(self):
        """export --public: the place's files are checked as sign checks them before the log key signs the public
        manifest; a place holding a stray file is refused, naming the rule, and nothing is signed or written.
        MUST: ROLE-7"""
        d = self.copy()
        F._wb(os.path.join(d, "stray.txt"), b"x\n")
        with self.assertRaises(place.DiscError) as cm:
            place.export_bytes(d, public=True, log_seed=F.LOG)
        self.assertIn("MEM-2", str(cm.exception))
        self.assertIn("nothing was signed", str(cm.exception))

    def test_an_approval_made_here_is_over_the_decision_it_records(self):
        """An approval made with a key file (change, caps, ...): the writer builds the decision from the place, and
        signs H of that decision, which the row records. Records what both trees do.
        MUST: APR-1, APR-16"""
        d = self.copy()
        p = place.Place(d)
        p.change_caps({"hosts": 5}, F.OWNER, F.t(10 ** 8))
        row = jcs.loads(log_lines(d, "lock")[-1])
        h = A.decision_hash(row["data"]["decision"])
        self.assertEqual(row["data"]["decision"]["after_row"], fmt.digest(log_lines(d, "lock")[-2]))
        self.assertTrue(A.check_ed25519(h, ed25519.public_key(F.OWNER), note.b64decode(row["data"]["approval"]["sig"]),
                                        A.fingerprint("ed25519", ed25519.public_key(F.OWNER))).ok)

    def test_a_seal_row_holds_what_seal_computed(self):
        """seal: the row's papers fingerprint is computed from the papers the ledger sets, never given; the row is
        signed only through the checkpoint over the rows. Records what both trees do.
        MUST: SEAL-2"""
        d = self.copy()
        p = place.Place(d)
        p.seal(F.HARNESS, F.BRAIN, F.t(10 ** 8))
        row = jcs.loads(log_lines(d, "record")[-1])
        self.assertEqual(row["data"]["papers"], fmt.papers_fingerprint(p.papers_state()))

    def test_the_example_statements_sign_their_members(self):
        """The sealed-run example's builder signs each statement over the text SRUN-3 gives for the member's bytes as
        the disc holds them, by the published example keys only. Records what both trees do.
        MUST: SRUN-3"""
        data = F._rb(os.path.join(SEALED, "example-sealed-run.disc"))
        disc, _ = checker.read_export(data)
        m = jcs.loads(disc.manifest)
        notes = [p for p in disc.members if p.startswith("sealed-run/") and p.endswith(".note")]
        self.assertTrue(notes)
        for p in notes:
            text, _ = note.parse_note(disc.members[p])
            self.assertEqual(text, S.statement_text(m["disc"], p[:-5], disc.members[p[:-5]]), p)


# ---------------------------------------------------------------- approve: H computed here, shown, checked against a place

class ApproveChecks(unittest.TestCase):
    """trigpoint-disc approve signs H computed from the decision object; refuses a file out of form or whose h or
    challenge is not H; shows what it approves; and with --place checks the decision against the place."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="n11fix-approve-")
        cls.n = 0
        w = cls.tmp

        def ok(*args):
            r = run_bin("trigpoint-disc", *args, cwd=w)
            assert r.returncode == 0, r.stderr
            return r
        ok("keygen", "keys", "--disc", "ap")
        ok("keygen", "--disc", "ap", "--out", "phone", "--role", "approver", "--kind", "es256")
        for name, text in (("p.md", "x\n"), ("caps.json", '{"a": 1}'), ("c2.json", '{"a": 2}'), ("h.txt", "h\n"),
                           ("r.json", '{"trigger": {"rows": 1000}, "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"proposals": 1}, "lands_in": "growth"}')):
            F._wt(os.path.join(w, name), text)
        ok("init", "base", "--disc", "ap", "--owner-key", "keys/owner.key", "--log-key", "keys/log.key", "--paper",
           "p.md=p.md", "--caps", "caps.json", "--reflection", "r.json", "--harness", "h=h.txt", "--brain", "b=h.txt",
           "--approver", "phone.pub")

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def fresh(self):
        type(self).n += 1
        d = os.path.join(self.tmp, "m%d" % self.n)
        shutil.copytree(os.path.join(self.tmp, "base"), d)
        return os.path.basename(d)

    def run_(self, *args):
        return run_bin("trigpoint-disc", *args, cwd=self.tmp)

    def decision(self, mine, *extra):
        type(self).n += 1
        out = "d%d.json" % self.n
        r = self.run_("decision", "caps", mine, "--file", "c2.json", "--out", out, *extra)
        self.assertEqual(r.returncode, 0, r.stderr)
        return out

    def edit(self, name, fn):
        p = os.path.join(self.tmp, name)
        obj = json.loads(_text(p))
        fn(obj)
        type(self).n += 1
        out = "e%d.json" % self.n
        F._wt(os.path.join(self.tmp, out), json.dumps(obj))
        return out

    def assertRefused(self, r, rule):
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(rule, r.stderr.decode())
        self.assertIn("nothing was signed", r.stderr.decode())
        self.assertNotIn(b'"approval"', r.stdout)

    def test_h_and_challenge_must_be_the_decisions(self):
        """A file whose h, or challenge, is not the hash of its decision is refused before anything is signed; H is
        always computed from the decision object.
        MUST: APR-1, APR-16"""
        mine = self.fresh()
        d = self.decision(mine)
        self.assertRefused(self.run_("approve", self.edit(d, lambda o: o.update(h="00" * 32)), "--key", "phone.key"),
                           "APR-1")
        self.assertRefused(self.run_("approve", self.edit(d, lambda o: o.update(challenge="AAAA")), "--key",
                                     "phone.key"), "APR-8")
        r = self.run_("approve", self.edit(d, lambda o: o.pop("h")), "--key", "phone.key")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(json.loads(r.stdout)["h"], A.decision_hash(json.loads(_text(os.path.join(self.tmp, d)))
                                                                    ["decision"]).hex())

    def test_a_decision_out_of_form_is_refused(self):
        """A decision without its nonce, or with a field of the wrong type, is refused (APR-10), nothing signed.
        MUST: APR-10, APR-16"""
        mine = self.fresh()
        d = self.decision(mine)
        for fn in (lambda o: (o["decision"].pop("nonce"), o.pop("h"), o.pop("challenge")),
                   lambda o: (o["decision"].update(after_row=7), o.pop("h"), o.pop("challenge"))):
            self.assertRefused(self.run_("approve", self.edit(d, fn), "--key", "phone.key"), "APR-10")

    def test_it_shows_what_it_approves(self):
        """Before it signs, approve prints on standard error the decision's item, action, target, digests, agent,
        place, times, H and the key, and whether it was checked against a place.
        MUST: APR-16"""
        mine = self.fresh()
        d = self.decision(mine)
        r = self.run_("approve", d, "--key", "phone.key")
        self.assertEqual(r.returncode, 0, r.stderr)
        err = r.stderr.decode()
        dec = json.loads(_text(os.path.join(self.tmp, d)))["decision"]
        for want in ("approving: change approve, target caps", dec["before_sha256"], dec["after_sha256"],
                     dec["agent"], dec["after_row"], dec["issued_at"], dec["expires_at"],
                     A.decision_hash(dec).hex(), "not checked against a place"):
            self.assertIn(want, err)

    def test_with_place_the_decision_is_checked_against_it(self):
        """With --place: an honest decision is signed, and the approval records; one overtaken by another lock row
        (APR-12), one whose before_sha256 is not what the place holds (APR-12), one for another disc (APR-11),
        one expired by this machine's clock (APR-13), one whose nonce the disc used (APR-14), and a file whose roles
        facts are not the place's (an edited may_approve naming the log key: APR-16) are refused before anything is
        signed. Without --place, the edited file still misleads approve, as APR-16 says.
        MUST: APR-16, APR-11, APR-12, APR-13, APR-14"""
        mine = self.fresh()
        d = self.decision(mine)
        r = self.run_("approve", d, "--key", "phone.key", "--place", mine, "--out", d + ".ok")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn(b"checked against the place", r.stderr)
        # the log key named an approver in an edited file: refused with --place, whatever the file says
        logkey = R.LocalKey.from_text(_text(os.path.join(self.tmp, "keys", "log.key")))
        forged = self.edit(d, lambda o: o["roles"]["may_approve"].append(logkey.label) or
                           o["roles"].update(log_key=[]))
        self.assertRefused(self.run_("approve", forged, "--key", "keys/log.key", "--place", mine), "APR-16")
        self.assertEqual(self.run_("approve", forged, "--key", "keys/log.key").returncode, 0)   # as APR-16 says
        # another disc: the agent differs
        other = self.edit(d, lambda o: (o["decision"].update(agent="sha256:" + "1" * 64), o.pop("h"),
                                        o.pop("challenge")))
        self.assertRefused(self.run_("approve", other, "--key", "phone.key", "--place", mine), "APR-11")
        # expired by this machine's clock
        old = self.decision(mine, "--issued", "2026-01-01T00:00:00.000Z", "--expires", "2026-01-01T00:10:00.000Z")
        self.assertRefused(self.run_("approve", old, "--key", "phone.key", "--place", mine), "APR-13")
        # record the honest one; then the same decision again is overtaken (its after_row, its before_sha256)
        r = self.run_("caps", mine, "--file", "c2.json", "--approval", d + ".ok")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertRefused(self.run_("approve", d, "--key", "phone.key", "--place", mine), "APR-12")
        # a decision whose nonce the disc used: made for the place as it now stands, with the recorded nonce
        nonce = json.loads(_text(os.path.join(self.tmp, d)))["decision"]["nonce"]
        F._wt(os.path.join(self.tmp, "c3.json"), '{"a": 3}')
        type(self).n += 1
        again = "d%d.json" % self.n
        r = self.run_("decision", "caps", mine, "--file", "c3.json", "--out", again, "--nonce=" + nonce)   # a nonce may start with - (round 17 reader L4)
        self.assertEqual(r.returncode, 1)                  # decision refuses a used nonce (APR-14); approve must too
        self.assertIn(b"APR-14", r.stderr)
        r = self.run_("decision", "caps", mine, "--file", "c3.json", "--out", again)
        self.assertEqual(r.returncode, 0, r.stderr)
        fresh = self.edit(again, lambda o: (o["decision"].update(nonce=nonce), o.pop("h"), o.pop("challenge")))
        self.assertRefused(self.run_("approve", fresh, "--key", "phone.key", "--place", mine), "APR-14")
        self.assertEqual(self.run_("approve", again, "--key", "phone.key", "--place", mine).returncode, 0)

    def test_spec_and_readme_text(self):
        """MUST: APR-16, APR-1"""
        t = req(_text(SPEC), "APR-16")
        has(self, t, "MUST sign only H, computed by itself from the file's decision object (APR-1), never an `h` the "
                     "file gives")
        has(self, t, "MUST also check the decision against that place before it signs")
        has(self, _text(README), "Where the disc is at hand, give it `--place mine`")


# ---------------------------------------------------------------- the witness signs only what it has checked

class WitnessSignsChecked(DiscCase):
    record_rows = 12
    every = 6

    def test_a_held_checkpoint_changed_outside_the_witness_is_refused(self):
        """The witness signs refusal records holding the checkpoint it holds, and cosigns against its root: a state
        whose checkpoint is not one of the origin, at the size held, signed by the log key it trusts, is refused
        before anything is signed (no cosignature, no refusal record, the state unchanged).
        MUST: WTN-2, WTN-8"""
        st = os.path.join(self.tmp, "wstate-%d" % id(self))
        w = witness.Witness(st, F.witness_signer(), clock=lambda: 1_800_000_000, create=True)
        for origin, vkey in witness.disc_origins(self.base):
            w.trust(origin, vkey)
        lines = log_lines(self.base, "record")
        signed = note.sign_note(note.format_checkpoint(fmt.origin(DISC, "record"), 6, tree_of(lines[:6]).root()),
                                [note.Signer(fmt.origin(DISC, "record"), F.LOG)])
        w.cosign(signed, 0)
        path = os.path.join(st, w._rel(fmt.origin(DISC, "record")))
        state = jcs.loads(F._rb(path))
        forged = note.format_checkpoint(fmt.origin(DISC, "record"), 6, bytes(32))
        state["checkpoint"] = fmt.note_field(forged + b"\n" + bad_line(fmt.origin(DISC, "record"), F.LOG))
        F._wb(path, jcs.dumps(state) + b"\n")
        before = snapshot(st)
        twelve = note.sign_note(note.format_checkpoint(fmt.origin(DISC, "record"), 12, tree_of(lines).root()),
                                [note.Signer(fmt.origin(DISC, "record"), F.LOG)])
        with self.assertRaises(ValueError):
            w.cosign(twelve, 6, [])
        self.assertEqual(snapshot(st), before)


# ---------------------------------------------------------------- reader L2: a pin with more than one line by the log key

class ReaderL2PinLines(DiscCase):
    """A --known checkpoint, and a refusal record's held or offered, is signed by keys.log when at least one line
    under its name and key ID is valid; an invalid line beside it, or the same line twice, does not spoil it."""

    def known(self, lines):
        held = self.read(self.base, "witness/record/30.note")
        text, _ = note.parse_note(held)
        return text + b"\n" + b"".join(lines)

    def lines(self):
        held = self.read(self.base, "witness/record/30.note")
        text, sigs = note.parse_note(held)
        good = next(s.raw for s in sigs if s.name == fmt.origin(DISC, "record"))
        return good, bad_line(fmt.origin(DISC, "record"), F.LOG), bad_line(fmt.origin(DISC, "record"), F.LOG, 63)

    def test_known(self):
        """One valid and one invalid (either order, 64 or 63 bytes): consistent, so the log is bound; one valid line
        twice: the same; only invalid lines: diverged, the disc not signed by keys.log. Records what both trees do
        in code (the checker already read pins so); NOTE-3's text is new.
        MUST: NOTE-3, VER-3"""
        good, bad, short = self.lines()
        for name, lines in (("valid, invalid", [good, bad]), ("invalid, valid", [bad, good]),
                            ("short, valid", [short, good]), ("valid twice", [good, good])):
            with self.subTest(name):
                rep = F.run_check(self.export, known=[self.known(lines)])
                self.assertNotEqual(rep.result, "diverged", rep.diverged)
                self.assertEqual(rep.logs["record"].known, "consistent")
        for name, lines in (("invalid only", [bad]), ("two invalid", [bad, short])):
            with self.subTest(name):
                rep = F.run_check(self.export, known=[self.known(lines)])
                self.assertEqual(rep.result, "diverged")
                self.assertTrue(any("not signed by this disc's log key" in x for x in rep.diverged), rep.diverged)

    def test_refusal_record(self):
        """A fork record whose held and offered each carry a valid log key line beside an invalid one (or twice) is
        judged: diverged. With only invalid lines, neither is judged: listed, not diverged. Records what both trees
        do in code; NOTE-3's text is new.
        MUST: NOTE-3, VER-6"""
        held, offered = RC2.RC2Disc._fork(self)
        good, bad, _ = self.lines()

        def with_lines(n, extra, keep=True):
            text, sigs = note.parse_note(n)
            mine = [s.raw for s in sigs if s.name == fmt.origin(DISC, "record")]
            return text + b"\n" + b"".join((mine if keep else []) + extra)
        w = [F.witness_vkey()]
        for name, h, o in (("valid, invalid", with_lines(held, [bad]), with_lines(offered, [bad])),
                           ("valid twice", with_lines(held, with_lines(held, [], True)[-len(good):].splitlines(True)),
                            with_lines(offered, []))):
            with self.subTest(name):
                rep = F.run_check(self.export, witnesses=w, refusals=[RC2.refusal(h, o)])
                self.assertEqual(rep.result, "diverged", rep.notes)
        rep = F.run_check(self.export, witnesses=w,
                          refusals=[RC2.refusal(with_lines(held, [bad], False), with_lines(offered, [bad], False))])
        self.assertNotEqual(rep.result, "diverged")
        self.assertTrue(any("carries no valid signature by this disc's log key" in x for x in rep.notes), rep.notes)

    def test_spec_text(self):
        """MUST: NOTE-3"""
        t = req(_text(SPEC), "NOTE-3")
        has(self, t, "MUST be taken as signed by `keys.log` when at least one of its lines under the log key's name "
                     "and key ID is a valid signature by it")
        has(self, t, "An implementer MUST NOT use it unchanged to read these pins")


# ---------------------------------------------------------------- stranger L1: init and an owner key for another disc

class StrangerL1InitOwnerKeyName(unittest.TestCase):
    def test_init_refuses_an_owner_key_named_for_another_disc(self):
        """init with an owner key that keygen made for another disc id is refused, exit 1, naming VER-2, with no
        file written; with the same id it makes the disc.
        MUST: VER-2"""
        w = tempfile.mkdtemp(prefix="n11fix-init-")
        self.addCleanup(shutil.rmtree, w, True)
        for name, text in (("p.md", "x\n"), ("caps.json", '{"a": 1}'), ("h.txt", "h\n"),
                           ("r.json", '{"trigger": {"rows": 1000}, "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"proposals": 1}, "lands_in": "growth"}')):
            F._wt(os.path.join(w, name), text)
        self.assertEqual(run_bin("trigpoint-disc", "keygen", "k2", "--disc", "my-second-disc", cwd=w).returncode, 0)
        before = sorted(os.listdir(w))
        args = ["--owner-key", "k2/owner.key", "--log-key", "k2/log.key", "--paper", "p.md=p.md", "--caps",
                "caps.json", "--reflection", "r.json", "--harness", "h=h.txt", "--brain", "b=h.txt"]
        r = run_bin("trigpoint-disc", "init", "third", "--disc", "my-first-disc", *args, cwd=w)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn(b"VER-2", r.stderr)
        self.assertIn(b"trigpoint/my-second-disc/owner", r.stderr)
        self.assertEqual(sorted(os.listdir(w)), before)
        r = run_bin("trigpoint-disc", "init", "third", "--disc", "my-second-disc", *args, cwd=w)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = run_bin("trigpoint-verify", "--quiet", "third", "--owner", "k2/owner.vkey", cwd=w)
        self.assertEqual(r.returncode, 0, r.stdout)
        has(self, _text(README), "`keygen --disc` and `init --disc` must name the same disc id")


# ---------------------------------------------------------------- the other lows, in SPEC's and the README's text

class ReaderSpecLows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.spec = _text(SPEC)
        cls.readme = _text(README)

    def test_l1_export_size(self):
        """MUST: EXP-2"""
        has(self, self.spec, "so a member of that size can be put in an export, and a larger one cannot")
        hasnt(self, self.spec, "so a member that large or larger cannot be put in an export")

    def test_l3_signer_list(self):
        """MUST: SRUN-13"""
        has(self, req(self.spec, "SRUN-13"), "The signer list is read for its digest only")

    def test_l4_as_of_bound(self):
        """The bound is a 24-character time, and the code compares whole seconds: .999 at the last second passes,
        the next second does not.
        MUST: MAN-3"""
        has(self, req(self.spec, "MAN-3"), "MUST NOT be later than `2242-03-16T12:56:31.999Z`")
        self.assertLessEqual(fmt.time_seconds("2242-03-16T12:56:31.999Z"), fmt.MAX_MTIME)
        self.assertGreater(fmt.time_seconds("2242-03-16T12:56:32.000Z"), fmt.MAX_MTIME)

    def test_l5_tests_passed(self):
        """MUST: SRUN-10"""
        has(self, req(self.spec, "SRUN-10"), "its tests passed are the number of `1` characters in its string")

    def test_l6_apr_1(self):
        """MUST: APR-1"""
        t = req(self.spec, "APR-1")
        hasnt(self, t, "refuse an approval whose H is not 32 bytes")
        has(self, t, "an approval carries no H of its own")

    def test_l11_status(self):
        """MUST: VER-1"""
        hasnt(self, self.spec, "the first release of the code in this repository (its commands print `0.1.0`)")
        has(self, self.spec, "Status: v0.1, a release candidate, 28 November 2026")

    def test_l12_smaller_points(self):
        """MUST: JCS-2, APR-8, WTN-4"""
        has(self, self.spec, "the sealed-run documents, a `webauthn-es256` approval's clientDataJSON) | 64 levels")
        has(self, self.spec, "with a `fork` record: 422 (step 5) when the request's old size is the size held, and "
                             "409 or 400 when it is not")
        has(self, self.spec, "the writer's sentences of REFL-2, ROLE-3 (its random genesis nonce), ROLE-4")
        has(self, self.readme, "JCS is RFC 8785's canonical JSON")
        has(self, self.readme, "The observer is a run signer (one of the keys the disc's `sealed_run.signers` names")
        has(self, self.readme, "emptying a log that may be empty (the growth log, or a log of your own")

    def test_readme_lows(self):
        """Reader L7, L8, L9, L10; stranger L2, L4, L5, L6.
        MUST: WTN-1, WTN-6, KEY-2"""
        r = self.readme
        has(self, r, "is expected, and so, in the cases \"What this does NOT show\" names, is one that passes as "
                     "*witnessed*")
        has(self, r, "differ from the lines this section shows")
        has(self, r, "It checks the new disc only against itself")
        has(self, r, "So run it only on a disc you got from its owner")
        has(self, r, "most name the rule of SPEC.md they apply")
        has(self, r, "a key file that is not a witness key, of type 0x04 (SPEC.md section 15.1, WTN-6)")
        has(self, self.spec, "`trigpoint-witness cosign` refuses a key file of any other type (exit 1, citing WTN-6)")
        has(self, r, "a machine busy with other work can take a few minutes more")
        has(self, r, "One mistake can get a different status from two commands")
        has(self, r, "An Ed25519 entry's `public` is not the base64 at the end of a `.vkey`")
        has(self, r, '{"kind": "webauthn-es256", "public":')
        self.assertNotIn("```text\nexport PATH=", r)
        self.assertIn("TPBIN=venv/bin", r)

    def test_stranger_l3_next_line(self):
        """The decision command's next: line says "to its log", as the README's prose does.
        MUST: APR-12"""
        from trigpoint_disc import cli
        src = _text(cli.__file__)
        self.assertIn("before any other row is written to its log (a decision binds its place", flat(src.replace(
            '"\n              "', "")))
        has(self, self.readme, "before any other row is written to its log (a decision binds its place")


class StrangerL5KeyEntryFromVkey(unittest.TestCase):
    def test_public_is_the_vkey_less_its_type_byte(self):
        """What the README says of an Ed25519 key entry's public: the .vkey's base64 less its first byte (0x01),
        and keygen --entry-for writes the same. Records what both trees do in code.
        MUST: ROLE-2"""
        w = tempfile.mkdtemp(prefix="n11fix-entry-")
        self.addCleanup(shutil.rmtree, w, True)
        self.assertEqual(run_bin("trigpoint-disc", "keygen", "--disc", "e", "--out", "k", cwd=w).returncode, 0)
        vkey = _text(os.path.join(w, "k.vkey")).strip()
        raw = note.b64decode(vkey.split("+", 2)[2])
        self.assertEqual(raw[0], 1)
        r = run_bin("trigpoint-disc", "keygen", "--entry-for", "k.vkey", "--custody", "self_held", "--out", "k",
                    cwd=w)
        self.assertEqual(r.returncode, 0, r.stderr)
        entry = json.loads(_text(os.path.join(w, "k.entry.json")))
        self.assertEqual(entry["public"], note.b64encode(raw[1:]))


if __name__ == "__main__":
    unittest.main()
