# SPDX-License-Identifier: Apache-2.0
"""Review round 12 of rc18: one test or more per finding of the three reports (review/n12). The red team's and the
reader's medium (a party with no key, writing in the place, has the holder's routine commands sign a rewritten or
cut log) is tested end to end and rule by rule; every writer path is tested on a place changed under it, and the
honest sequences (growth between signs, a cosignature attached, a change of log key) still run."""
import importlib.util
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, note, p256_sign, place, safeio
from trigpoint_disc import roles as R

from . import fixture as F
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "SPEC.md")
README = os.path.join(ROOT, "README.md")
DISC = "example-disc"
SECOND_WITNESS = note.Signer("second.witness.invalid", F.test_seed("n12 a second witness"))


def _load(name, rel):
    spec = importlib.util.spec_from_file_location(name, os.path.join(ROOT, rel))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


EX = _load("make_example_agent_n12", "tools/make_example_agent.py")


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
    i = spec.index("- **[%s]**" % rid)
    m = re.compile(r"\n- \*\*\[[A-Z]+-[0-9]+\]\*\*|\n#").search(spec, i + 5)
    return spec[i:m.start() if m else len(spec)]


def run_bin(name, *args, cwd=None):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run([sys.executable, os.path.join(ROOT, "bin", name)] + [str(a) for a in args],
                          capture_output=True, cwd=cwd, env=env, timeout=600)


def snapshot(d):
    out = {}
    for top, dirs, files in os.walk(d):
        for n in dirs:
            out[os.path.relpath(os.path.join(top, n), d) + "/"] = None
        for n in files:
            p = os.path.join(top, n)
            with open(p, "rb") as f:
                out[os.path.relpath(p, d)] = f.read()
    return out


def rows_of(d, log):
    return [jcs.loads(x) for x in F._rb(os.path.join(d, fmt.log_path(log))).split(b"\n") if x]


def write_rows(d, log, rows, chain=True):
    prev, out = fmt.GENESIS, b""
    for i, r in enumerate(rows):
        if chain:
            r["seq"], r["prev"] = i, prev
        line = jcs.dumps(r)
        prev = fmt.digest(line)
        out += line + b"\n"
    F._wb(os.path.join(d, fmt.log_path(log)), out)


def key_file(d, seed, name="trigpoint/example/log"):
    path = os.path.join(d, "k-%s.key" % fmt.digest(seed)[7:15])
    with open(path, "w") as f:
        f.write(note.Signer(name, seed).skey() + "\n")
    return path


def result(d, *pins):
    r = run_bin("trigpoint-verify", d, *pins)
    words = [ln[8:] for ln in r.stdout.decode().splitlines() if ln.startswith("result: ")]
    return r.returncode, words[0] if words else None


# ---------------------------------------------------------------- red team M1, reader M1: the state the writer checked

class KeylessWriterEndToEnd(unittest.TestCase):
    """The red team's a03 and a04, end to end through the commands: a party who can write files in the place, but
    holds no key, changes or cuts rows the log key signed and deletes checkpoint members; the holder's routine
    append, checkpoint and sign now each refuse, exit 1, naming ROLE-7, and nothing is signed or written."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n12-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.p = os.path.join(self.tmp, "place")
        EX.build_place(self.p, self.tmp)
        self.key = key_file(self.tmp, EX.LOG, "trigpoint/%s/log" % EX.DISC)
        self.owner = F._rb(os.path.join(ROOT, "examples", "agent", "owner.vkey")).decode().strip()

    def assertRefusedUnchanged(self, *cmds):
        before = snapshot(self.p)
        for cmd in cmds:
            r = run_bin("trigpoint-disc", *cmd)
            err = r.stderr.decode()
            self.assertEqual(r.returncode, 1, (cmd, err))
            self.assertIn("ROLE-7", err)
            self.assertIn("nothing was signed or written", err)
            self.assertEqual(snapshot(self.p), before, cmd)
        rc, word = result(self.p, "--owner", self.owner)
        self.assertEqual((rc, word), (1, "fails"))

    def test_a03_rows_under_a_checkpoint_rewritten_and_checkpoints_deleted(self):
        """MUST: ROLE-7, WIT-3"""
        rs = rows_of(self.p, "record")
        rs[1]["data"] = {"kind": "tool-call", "tool": "rewritten by a party with no key", "results": 0}
        write_rows(self.p, "record", rs)
        shutil.rmtree(os.path.join(self.p, "witness", "record"))
        self.assertRefusedUnchanged(
            ("append", self.p, "--log", "record", "--type", "step", "--data", '{"n":1}', "--time",
             "2026-11-20T00:00:00.000Z"),
            ("checkpoint", self.p, "--log-key", self.key),
            ("sign", self.p, "--log-key", self.key))

    def test_a04_owner_decisions_rolled_back(self):
        """MUST: ROLE-7, WIT-3"""
        lock = rows_of(self.p, "lock")
        kept = lock[:-2]
        write_rows(self.p, "lock", kept, chain=False)
        F._wb(os.path.join(self.p, "papers", "keeps.md"), EX.PAPERS["keeps.md"])
        for name in os.listdir(os.path.join(self.p, "witness", "lock")):
            if int(name[:-5]) > len(kept):
                os.remove(os.path.join(self.p, "witness", "lock", name))
        rec = rows_of(self.p, "record")
        cut = next(i for i, r in enumerate(rec) if r["type"] == "seal" and i > 0)
        write_rows(self.p, "record", rec[:cut], chain=False)
        for name in os.listdir(os.path.join(self.p, "witness", "record")):
            if int(name[:-5]) > cut:
                os.remove(os.path.join(self.p, "witness", "record", name))
        self.assertRefusedUnchanged(("checkpoint", self.p, "--log-key", self.key),
                                    ("sign", self.p, "--log-key", self.key))

    def test_the_honest_routine_still_runs(self):
        """append, checkpoint and sign on the untouched place: exit 0 each, and the place passes.
        MUST: ROLE-7"""
        for cmd in (("append", self.p, "--log", "record", "--type", "step", "--data", '{"n":1}', "--time",
                     "2026-11-20T00:00:00.000Z"),
                    ("checkpoint", self.p, "--log-key", self.key), ("sign", self.p, "--log-key", self.key)):
            r = run_bin("trigpoint-disc", *cmd)
            self.assertEqual(r.returncode, 0, r.stderr)
        rc, word = result(self.p, "--owner", self.owner)
        self.assertEqual(rc, 0)


class SignedStateRules(DiscCase):
    """One test per rule of the check (Place.signed_state), each on a place changed by a party with no key: the
    command is refused, naming ROLE-7 and the rule, and the place is left as it was."""
    record_rows = 12
    every = 6

    def setUp(self):
        self.d = self.copy()

    def refused(self, rule, fn=None, text=None):
        before = snapshot(self.d)
        fn = fn or (lambda: place.Place(self.d).checkpoint(F.LOG))
        with self.assertRaises(place.DiscError) as cm:
            fn()
        msg = str(cm.exception)
        self.assertIn("ROLE-7", msg)
        self.assertIn(rule, msg)
        if text:
            self.assertIn(text, msg)
        self.assertIn("nothing was signed or written", msg)
        self.assertEqual(snapshot(self.d), before)
        return msg

    def ok(self, fn=None):
        (fn or (lambda: place.Place(self.d).checkpoint(F.LOG)))()

    # (1) the manifest and its signature
    def test_rule_1_no_manifest(self):
        """MUST: ROLE-7, MSIG-1"""
        os.remove(os.path.join(self.d, "manifest.json"))
        self.refused("MSIG-1", text="no manifest.json")
        d2 = self.copy()
        os.remove(os.path.join(d2, "manifest.sig"))
        self.d = d2
        self.refused("MSIG-1", text="no manifest.sig")

    def test_rule_1_manifest_edited_or_signed_by_another_key(self):
        """MUST: ROLE-7, MSIG-2"""
        m = jcs.loads(F._rb(os.path.join(self.d, "manifest.json")))
        m["as_of"] = F.t(10 ** 9)
        F._wb(os.path.join(self.d, "manifest.json"), jcs.dumps(m))
        self.refused("MSIG-2")
        self.d = self.copy()
        mb = F._rb(os.path.join(self.d, "manifest.json"))
        F._wb(os.path.join(self.d, "manifest.sig"), note.sign_note(fmt.manifest_sig_text(DISC, mb), [
            note.Signer(fmt.manifest_key_name(DISC), F.OTHER)]))
        self.refused("MSIG-2")

    # (2) every log listed extends its signed bytes
    def test_rule_2_a_signed_row_changed_or_cut(self):
        """MUST: ROLE-7, WIT-3"""
        rs = rows_of(self.d, "record")
        rs[2]["data"]["bytes"] = 4242
        write_rows(self.d, "record", rs)
        self.refused("WIT-3", text="logs/record.jsonl does not begin with")
        self.d = self.copy()
        write_rows(self.d, "record", rows_of(self.d, "record")[:-3], chain=False)
        self.refused("WIT-3")
        self.d = self.copy()
        os.remove(os.path.join(self.d, "logs", "growth.jsonl"))
        self.refused("WIT-3", text="is gone")

    # (3) every checkpoint listed, and the rows under it
    def test_rule_3_a_listed_checkpoint_deleted_or_replaced(self):
        """MUST: ROLE-7, WIT-3"""
        os.remove(os.path.join(self.d, "witness", "record", "6.note"))
        self.refused("WIT-3", text="witness/record/6.note, a checkpoint the signed manifest lists, is gone")
        self.d = self.copy()
        shutil.rmtree(os.path.join(self.d, "witness", "record"))
        self.refused("WIT-3")
        # the same text with no line by the log key (one by another key in its place)
        self.d = self.copy()
        p = os.path.join(self.d, "witness", "record", "6.note")
        text, _ = note.parse_note(F._rb(p))
        F._wb(p, note.sign_note(text, [note.Signer(fmt.origin(DISC, "record"), F.OTHER)]))
        self.refused("WIT-3", text="carries no valid line by the log key")

    def test_rule_3_rows_under_a_listed_checkpoint(self):
        """The log's first n rows must give the root of the checkpoint listed at n, even where the log's signed
        bytes are kept (a place whose manifest lists fewer bytes than its checkpoints cover).
        MUST: ROLE-7, WIT-3"""
        path = os.path.join(self.d, fmt.log_path("record"))
        twelve = F._rb(path)
        pl = F.holder(self.d)
        pl.append_many("record", [("step", {"i": 99}, F.t(10 ** 8))])
        pl.checkpoint(F.LOG)                    # a checkpoint at 13
        # the holder signs a manifest that lists the checkpoint at 13 but the record log's first 12 rows' bytes
        m = pl.build_manifest()
        for e in m["members"]:
            if e["path"] == "logs/record.jsonl":
                e["sha256"], e["size"] = fmt.digest(twelve), len(twelve)
        mb = jcs.dumps(m)
        F._wb(os.path.join(self.d, "manifest.json"), mb)
        F._wb(os.path.join(self.d, "manifest.sig"), note.sign_note(fmt.manifest_sig_text(DISC, mb), [
            note.Signer(fmt.manifest_key_name(DISC), F.LOG)]))
        # a party with no key changes row 12, which only the checkpoint at 13 covers
        rs = rows_of(self.d, "record")
        rs[12]["data"]["i"] = 98
        write_rows(self.d, "record", rs)
        self.refused("WIT-3", text="witness/record/13.note is not the checkpoint the first 13 rows of log record "
                                   "give")

    def test_rule_3_a_cosignature_attached_since_is_fine(self):
        """MUST: ROLE-7"""
        pl = place.Place(self.d)
        text, _ = note.parse_note(pl.read("witness/record/12.note"))
        pl.add_cosignature("record", 12, note.cosign(text, SECOND_WITNESS, 1764600000))
        self.ok()
        self.ok(lambda: place.Place(self.d).sign(F.LOG))

    # (4) every other member listed
    def test_rule_4_a_paper_caps_or_proposal_changed_or_gone(self):
        """MUST: ROLE-7, MEM-4"""
        F._wb(os.path.join(self.d, "papers", "charter.md"), b"# Charter\n\nSomething else.\n")
        self.refused("MEM-4", text="papers/charter.md is not the one the signed manifest lists")
        self.d = self.copy()
        os.remove(os.path.join(self.d, "papers", "boundaries.md"))
        self.refused("MEM-4", text="is gone")
        self.d = self.copy()
        F._wb(os.path.join(self.d, "lock", "caps.json"), jcs.dumps({"hosts": 400}))
        self.refused("MEM-4")
        self.d = self.copy()
        F._wb(os.path.join(self.d, "growth", "tidy-map"), b"Something else.\n")
        self.refused("MEM-4")

    def test_rule_4_a_change_row_since_changes_a_member(self):
        """An approved change recorded since the manifest was signed changes its member, which must then hold what
        the ledger gives.
        MUST: ROLE-7, LOCK-3"""
        pl = place.Place(self.d)
        pl.change_paper("charter.md", b"# Charter\n\nv2\n", F.OWNER, F.t(10 ** 9))
        self.ok()
        pl.change_caps({"hosts": 3}, F.OWNER, F.t(10 ** 9 + 1))
        self.ok()
        F._wb(os.path.join(self.d, "papers", "charter.md"), b"# Charter\n\nv3, by hand\n")
        self.refused("LOCK-3", text="is not what the lock log's change rows give it")

    # (5) lock rows recorded since, each approved
    def test_rule_5_a_lock_row_since_whose_approval_does_not_hold(self):
        """MUST: ROLE-7, APR-15"""
        lock = rows_of(self.d, "lock")
        prev = fmt.digest(jcs.dumps(lock[-1]))
        data = {"target": "caps", "from": place.Place(self.d).caps_state(), "to": fmt.digest(jcs.dumps({"x": 1}))}
        key = R.LocalKey("ed25519", F.OTHER)               # no approver of this disc
        dec = R.make_decision(R.expected("change", data, after_row=prev), place.Place(self.d).agent(),
                              F.t(10 ** 9), F.t(10 ** 9 + 60000), key=key)
        from trigpoint_disc import approval as A
        row = {"data": dict(data, decision=dec, approval=key.approve(A.decision_hash(dec))), "prev": prev,
               "seq": len(lock), "time": F.t(10 ** 9), "type": "change"}
        with open(os.path.join(self.d, fmt.log_path("lock")), "ab") as f:
            f.write(jcs.dumps(row) + b"\n")
        F._wb(os.path.join(self.d, "lock", "caps.json"), jcs.dumps({"x": 1}))
        self.refused("APR-15", text="lock row %d, recorded since the manifest was signed" % len(lock))

    def test_unsigned_rows_above_the_signed_ones_are_signed(self):
        """What the check does not cover, as section 16 says: rows no approval governs, added above a log's last
        signed rows by anyone who can write in the place, are signed by the holder's next checkpoint and sign.
        MUST: ROLE-7"""
        with open(os.path.join(self.d, fmt.log_path("record")), "ab") as f:
            f.write(jcs.dumps({"data": {"by": "someone"}, "prev": fmt.digest(
                F._rb(os.path.join(self.d, fmt.log_path("record"))).split(b"\n")[-2]), "seq": 12,
                "time": F.t(10 ** 9), "type": "step"}) + b"\n")
        self.ok()
        self.ok(lambda: place.Place(self.d).sign(F.LOG))
        self.assertEqual(F.run_check(place.export_bytes(self.d)).failures, [])


class EveryWriterPath(DiscCase):
    """Every method that writes in a place, and export --public, refuses a place whose signed rows a party with no
    key changed; each still runs on the place as it was signed."""
    record_rows = 8
    every = 4

    def paths(self, d):
        p = place.Place(d)
        return {
            "append": lambda: p.append("record", "step", {"n": 1}, F.t(10 ** 9)),
            "append_many": lambda: p.append_many("record", [("step", {"n": 1}, F.t(10 ** 9))]),
            "seal": lambda: p.seal(F.HARNESS, F.BRAIN, F.t(10 ** 9)),
            "change_paper": lambda: p.change_paper("charter.md", b"c2\n", F.OWNER, F.t(10 ** 9)),
            "change_caps": lambda: p.change_caps({"hosts": 2}, F.OWNER, F.t(10 ** 9)),
            "change_reflection": lambda: p.change_reflection(dict(F.REFLECTION, min_gap_s=7200), F.OWNER,
                                                             F.t(10 ** 9)),
            "change_witnesses": lambda: p.change_witnesses([F.witness_vkey()], F.OWNER, F.t(10 ** 9)),
            "change_roles": lambda: p.change_roles(R.Key("ed25519", ed25519.public_key(F.LOG)),
                                                   [R.Key("ed25519", ed25519.public_key(F.OWNER))],
                                                   [R.Key("ed25519", ed25519.public_key(F.OWNER)),
                                                    R.Key("ed25519", ed25519.public_key(F.OTHER))],
                                                   F.OWNER, F.t(10 ** 9)),
            "propose": lambda: p.propose("new-one", b"text\n", "caps", F.t(10 ** 9)),
            "decide": lambda: p.decide("new-one", True, F.OWNER, F.t(10 ** 9)),
            "checkpoint": lambda: p.checkpoint(F.LOG),
            "add_cosignature (attach)": lambda: p.add_cosignature("record", 8, note.cosign(
                note.parse_note(p.read("witness/record/8.note"))[0], SECOND_WITNESS, 1764600000)),
            "sign": lambda: p.sign(F.LOG),
            "export --public": lambda: place.export_bytes(d, public=True, log_seed=F.LOG),
        }

    def test_each_path_refuses_a_changed_place(self):
        """MUST: ROLE-7"""
        names = list(self.paths(self.copy()))
        for name in names:
            with self.subTest(path=name):
                d = self.copy()
                if name == "decide":
                    place.Place(d).propose("new-one", b"text\n", "caps", F.t(10 ** 8))
                rs = rows_of(d, "record")
                rs[1]["data"]["bytes"] = 1
                write_rows(d, "record", rs)
                before = snapshot(d)
                with self.assertRaises(place.DiscError) as cm:
                    self.paths(d)[name]()
                self.assertIn("ROLE-7", str(cm.exception))
                self.assertEqual(snapshot(d), before)

    def test_each_path_runs_on_the_signed_place(self):
        """MUST: ROLE-7"""
        for name in self.paths(self.copy()):
            with self.subTest(path=name):
                d = self.copy()
                if name == "decide":
                    place.Place(d).propose("new-one", b"text\n", "caps", F.t(10 ** 8))
                self.paths(d)[name]()

    def test_init_and_import_need_no_manifest(self):
        """init builds a place before its first manifest; import writes one whole; the next command runs.
        MUST: ROLE-7"""
        d = self.fresh()
        F.build(d, record_rows=4, every=2)
        place.Place(d).append("record", "step", {"n": 1}, F.t(10 ** 9))
        e = self.fresh()
        path = e + ".disc"
        F._wb(path, self.export)
        place.import_disc(path, e)
        place.Place(e).append("record", "step", {"n": 1}, F.t(10 ** 9))


class HonestSequences(DiscCase):
    """The walk-through's and the tests' honest sequences run: growth between signs, a cosignature attached, and a
    change of log key (the old key's manifest is the state checked until the new key signs one)."""
    record_rows = 8
    every = 4

    def test_growth_between_signs(self):
        """MUST: ROLE-7"""
        d = self.copy()
        p = place.Place(d)
        for i in range(3):
            p.append_many("record", [("step", {"i": i}, F.t(10 ** 9 + i))])
            p.checkpoint(F.LOG)
        p.append("record", "step", {"i": 9}, F.t(10 ** 9 + 9))
        p.sign(F.LOG)                              # signed with rows above its largest checkpoint
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertEqual(F.run_check(place.export_bytes(d)).failures, [])

    def test_a_change_of_log_key(self):
        """roles --log, then checkpoint and sign with the new key, then grow: each step runs. Since round 13 the
        first checkpoint and sign name the key the change replaced, and no row is added until the new key has signed
        a manifest (ROLE-7): an append in between is refused, with nothing written.
        MUST: ROLE-7, MSIG-2"""
        d = self.copy()
        new = F.test_seed("n12 new log key")
        former = ed25519.public_key(F.LOG)
        p = place.Place(d)
        cur = p.roles_in_force()
        p.change_roles(R.Key("ed25519", ed25519.public_key(new)), list(cur["owners"].values()),
                       list(cur["approvers"].values()), F.OWNER, F.t(10 ** 9))
        p = place.Place(d)
        p.checkpoint(new, former_log_key=former)   # every checkpoint signed again; the manifest is the old key's
        p = place.Place(d)
        before = F._rb(os.path.join(d, "logs", "record.jsonl"))
        with self.assertRaises(place.DiscError) as cm:
            p.append("record", "step", {"n": 1}, F.t(10 ** 9 + 1))
        self.assertIn("ROLE-7", str(cm.exception))
        self.assertEqual(F._rb(os.path.join(d, "logs", "record.jsonl")), before)
        p.sign(new, former_log_key=former)
        p = place.Place(d)
        p.append("record", "step", {"n": 1}, F.t(10 ** 9 + 1))
        p.checkpoint(new)
        p.sign(new)
        p = place.Place(d)
        p.append("record", "step", {"n": 2}, F.t(10 ** 9 + 2))
        p.checkpoint(new)
        p.sign(new)
        self.assertEqual(F.run_check(place.export_bytes(d)).failures, [])
        # the old key is no longer the state's key once the new one signed: a manifest signed again by the old
        # key is refused
        mb = F._rb(os.path.join(d, "manifest.json"))
        F._wb(os.path.join(d, "manifest.sig"), note.sign_note(fmt.manifest_sig_text(DISC, mb), [
            note.Signer(fmt.manifest_key_name(DISC), F.LOG)]))
        with self.assertRaises(place.DiscError) as cm:
            place.Place(d).checkpoint(new)
        self.assertIn("MSIG-2", str(cm.exception))

    def test_the_walkthrough_key_change_by_the_commands(self):
        """The README's block "When the owner changes the log key", by the commands.
        MUST: ROLE-7"""
        work = self.fresh()
        os.makedirs(work)
        d = os.path.join(work, "mine")
        shutil.copytree(self.base, d)
        keys = os.path.join(work, "keys")
        os.makedirs(keys)
        r = run_bin("trigpoint-disc", "keygen", "--disc", DISC, "--out", os.path.join(keys, "newlog"), "--role", "log")
        self.assertEqual(r.returncode, 0, r.stderr)
        owner = key_file(keys, F.OWNER, fmt.owner_key_name(DISC))
        former = key_file(keys, F.LOG, fmt.manifest_key_name(DISC))
        for cmd in (("roles", d, "--log", os.path.join(keys, "newlog.vkey"), "--owner-key", owner),
                    ("checkpoint", d, "--log-key", os.path.join(keys, "newlog.key"), "--former-log-key", former),
                    ("sign", d, "--log-key", os.path.join(keys, "newlog.key"), "--former-log-key", former),
                    ("append", d, "--log", "record", "--type", "step", "--data", "{}"),
                    ("checkpoint", d, "--log-key", os.path.join(keys, "newlog.key")),
                    ("sign", d, "--log-key", os.path.join(keys, "newlog.key"))):
            r = run_bin("trigpoint-disc", *cmd)
            self.assertEqual(r.returncode, 0, (cmd, r.stderr))
        self.assertEqual(result(d)[0], 0)


class SignedStateText(unittest.TestCase):
    """ROLE-7 defines the state a writer has checked; section 16 says what a party with no key can and cannot do;
    the README's limits block is regenerated."""

    @classmethod
    def setUpClass(cls):
        cls.spec, cls.readme = _text(SPEC), _text(README)

    def test_role_7(self):
        """MUST: ROLE-7"""
        t = req(self.spec, "ROLE-7")
        has(self, t, "The state a writer has checked is the place judged against the manifest the log key last "
                     "signed.")
        for want in ("(1) `manifest.json` and `manifest.sig` are there", "(2) every log the manifest lists is there",
                     "(3) every checkpoint member the manifest lists is there",
                     "(4) every other member the manifest lists is there with its listed digest",
                     "(5) every `roles` and `change` row recorded after the manifest's lock rows",
                     "MUST make it refuse the command, naming the rule, with nothing signed and nothing written"):
            has(self, t, want)

    def test_section_16(self):
        """MUST: ROLE-7"""
        for t in (self.spec, self.readme):
            has(self, t, "cannot have the holder's routine commands sign a place in which it changed or cut rows that "
                         "manifest covers")
            has(self, t, "It can delete the whole place, or any part of it")
            has(self, t, "It can put back the whole place as an earlier signed state")
            # round 13 (rc19): the whole-place replacement is no longer open (ROLE-7, --former-log-key)
            has(self, t, "It cannot have the holder's commands sign a disc of its own making put in the place")
            hasnt(self, t, "Rows under a checkpoint cannot be changed so without the place failing")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "gen_limits.py"), "--check"],
                           capture_output=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_readme_sign_refuses_a_changed_paper(self):
        """MUST: ROLE-7"""
        has(self, self.readme, "(`trigpoint-disc sign` refuses such a place, exit 1, naming SPEC.md ROLE-7, and signs "
                               "nothing")
        hasnt(self, self.readme, "`trigpoint-disc sign` itself signs such a place, exit 0")
        has(self, self.readme, "a place that is not the one the log key last signed (ROLE-7")


# ---------------------------------------------------------------- red team M2: a deep tree

class DeepTree(unittest.TestCase):
    """A place with folders nested 989, 990 and 5000 deep gives fails, exit 1, naming MEM-1, and never no result;
    the walk is a loop, so it needs no recursion per level and holds at most about 50 folders open."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-n12-deep-")
        cls.base = os.path.join(cls.tmp, "base")
        F.build(cls.base, record_rows=4, every=2)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def deep(self, depth):
        d = os.path.join(self.tmp, "d%d" % depth)
        shutil.copytree(self.base, d)
        fd = os.open(os.path.join(d, "papers"), os.O_RDONLY)
        try:
            for _ in range(depth):
                os.mkdir("d", dir_fd=fd)
                nfd = os.open("d", os.O_RDONLY, dir_fd=fd)
                os.close(fd)
                fd = nfd
            f = os.open("leaf.md", os.O_WRONLY | os.O_CREAT, 0o644, dir_fd=fd)
            os.write(f, b"x\n")
            os.close(f)
        finally:
            os.close(fd)
        self.addCleanup(subprocess.run, ["rm", "-rf", d])
        return d

    def test_deep_folders_fail(self):
        """MUST: MEM-6, MEM-1, VER-1"""
        for depth in (989, 990, 5000):
            with self.subTest(depth=depth):
                d = self.deep(depth)
                r = run_bin("trigpoint-verify", d)
                out = r.stdout.decode()
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertIn("result: fails", out)
                self.assertRegex(out, r"is a folder whose path is longer than 100 bytes.*\[MEM-1\]")
                self.assertNotIn("could not run", r.stderr.decode())

    def test_walk_needs_no_recursion_and_bounds_open_folders(self):
        """MUST: MEM-6"""
        d = self.deep(3000)
        most = [0]
        real_open, real_close = os.open, os.close
        live = set()

        def counting_open(*a, **k):
            fd = real_open(*a, **k)
            live.add(fd)
            most[0] = max(most[0], len(live))
            return fd

        def counting_close(fd):
            live.discard(fd)
            return real_close(fd)
        old = sys.getrecursionlimit()
        sys.setrecursionlimit(200)
        try:
            with mock.patch.object(safeio.os, "open", counting_open), \
                    mock.patch.object(safeio.os, "close", counting_close):
                walked = safeio.Root(d).walk()
        finally:
            sys.setrecursionlimit(old)
        self.assertLessEqual(most[0], 60)
        self.assertTrue(any(kind == safeio.DEEP for _, kind, _ in walked))

    def test_writers_refuse_a_deep_folder(self):
        """MUST: MEM-1"""
        d = self.deep(990)
        with self.assertRaises(safeio.Unsafe) as cm:
            place.Place(d).append("record", "step", {}, F.t(10 ** 9))
        self.assertEqual(cm.exception.rule, "MEM-1")


# ---------------------------------------------------------------- red team L1: MEM-7 before any file is read

class MemberBoundBeforeReading(unittest.TestCase):
    """A place over MEM-7's bound is refused with none of its files read, and quickly."""

    def test_over_the_bound_reads_nothing(self):
        """MUST: MEM-7"""
        tmp = tempfile.mkdtemp(prefix="tp-n12-mem7-")
        self.addCleanup(shutil.rmtree, tmp, True)
        os.makedirs(os.path.join(tmp, "papers"))
        for i in range(61):
            F._wb(os.path.join(tmp, "papers", "p%03d.md" % i), b"x" * 2048)
        reads = []
        real, real_open = safeio.Root.read, safeio.Root.open_read

        def counting(self, rel):
            reads.append(rel)
            return real(self, rel)

        def counting_open(self, rel):          # the checker reads a member in parts (L-2): opened, then read
            reads.append(rel)
            return real_open(self, rel)
        with mock.patch.object(fmt, "MAX_MEMBERS", 60), mock.patch.object(safeio.Root, "read", counting), \
                mock.patch.object(safeio.Root, "open_read", counting_open):
            disc, rep = checker.read_place(tmp)
            rep = checker.check(disc, rep)
        self.assertEqual(reads, [])
        self.assertEqual(rep.result, "fails")
        self.assertEqual([f.must for f in rep.failures], ["MEM-7"])
        # at the bound itself, the files are read as before
        os.remove(os.path.join(tmp, "papers", "p000.md"))
        with mock.patch.object(fmt, "MAX_MEMBERS", 60), mock.patch.object(safeio.Root, "read", counting), \
                mock.patch.object(safeio.Root, "open_read", counting_open):
            disc, rep = checker.read_place(tmp)
        self.assertEqual(len(reads), 60)

    def test_the_walk_stops_past_the_bound(self):
        """MUST: MEM-7"""
        tmp = tempfile.mkdtemp(prefix="tp-n12-mem7-")
        self.addCleanup(shutil.rmtree, tmp, True)
        os.makedirs(os.path.join(tmp, "a"))
        for i in range(500):
            F._wb(os.path.join(tmp, "a", "f%03d" % i), b"")
        self.assertEqual(len(safeio.Root(tmp).walk(limit=10)), 1 + 11)


# ---------------------------------------------------------------- red team L2: make_fixture --rows

class MakeFixtureRows(unittest.TestCase):
    def test_too_few_rows_refused(self):
        """make_fixture --rows refuses a count too small for its D2 cut case, and its help says the minimum."""
        tmp = tempfile.mkdtemp(prefix="tp-n12-mf-")
        self.addCleanup(shutil.rmtree, tmp, True)
        script = os.path.join(ROOT, "tools", "make_fixture.py")
        r = subprocess.run([sys.executable, script, os.path.join(tmp, "out"), "--rows", "21999"], capture_output=True)
        self.assertEqual(r.returncode, 2)
        self.assertIn("at least 22000", r.stderr.decode())
        self.assertFalse(os.path.exists(os.path.join(tmp, "out")))
        r = subprocess.run([sys.executable, script, "--help"], capture_output=True)
        self.assertIn("at least 22000", " ".join(r.stdout.decode().split()))


# ---------------------------------------------------------------- reader L8: custody under two kinds

class CustodyByKindAndFingerprint(unittest.TestCase):
    def test_one_p256_key_under_two_kinds(self):
        """One P-256 key named as es256 and as webauthn-es256, each with its own custody word: the --json custody
        object holds both, keyed by kind and fingerprint.
        MUST: KEY-2, APR-2"""
        tmp = tempfile.mkdtemp(prefix="tp-n12-cust-")
        self.addCleanup(shutil.rmtree, tmp, True)
        priv = int.from_bytes(F.test_seed("n12 one P-256 key"), "big") % (p256_sign._n - 1) + 1
        pub = p256_sign.public_key(priv)
        a = R.Key("es256", pub, custody="self_held")
        b = R.Key("webauthn-es256", pub, b"cred-n12", "example.invalid", "https://example.invalid",
                  custody="platform_held")
        d = os.path.join(tmp, "p")
        place.Place.create(d, DISC, F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS, F.BRAIN, F.t(0),
                           approvers=[a, b], genesis_nonce=F.genesis_nonce(DISC))
        rep = checker.check(*checker.read_place(d))
        self.assertEqual(rep.failures, [])
        custody = rep.to_json()["custody"]
        self.assertEqual(custody[a.label], "self_held")
        self.assertEqual(custody[b.label], "platform_held")
        self.assertEqual(a.fingerprint, b.fingerprint)
        has(self, _text(SPEC), "its kind and fingerprint, as `<kind>:sha256:<64 hex digits>`")


# ---------------------------------------------------------------- reader and stranger lows, in the text

class ReaderStrangerLows(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.spec, cls.readme = _text(SPEC), _text(README)

    def test_reader_l1_removed_owner(self):
        """MUST: VER-3"""
        for t in (self.spec, self.readme):
            hasnt(self, t, "Only a checkpoint brought from outside the copy, at a size above the cut, catches it")
            has(self, t, "so any checkpoint the disc's log key signed, of any size, the cut's included, makes it "
                         "*diverged*")

    def test_reader_l2_witness_not_yet_told(self):
        for t in (self.spec, self.readme):
            has(self, t, "Such a copy can read *witnessed* with `--owner` and `--witness` (its lock log can be grown "
                         "only by approved rows")

    def test_reader_l3_l4_l7_readme(self):
        has(self, self.readme, "`export` and `import`, which check the whole disc, say it in a `refused:` line "
                               "followed by the checker's `fails:` lines")
        has(self, self.readme, "no rule of SPEC.md binds a key file's name, so this is the tool's own refusal")
        has(self, self.readme, "The second does not stop `append`, `checkpoint` or `sign`: they write and sign after "
                               "such a row, and the disc still fails")

    def test_reader_l5_l6_readme(self):
        has(self, self.readme, "Nothing in this release asks a Secure Enclave key to sign either: `trigpoint-disc "
                               "approve` signs only with a key file.")
        has(self, self.readme, "An instructions file may not quote the mark of a private key")   # the words of 11 Dec

    def test_reader_l5_code_asks_no_enclave(self):
        """Checked against the code: no module of the release calls a Secure Enclave (or any platform signer)."""
        for name in os.listdir(os.path.join(ROOT, "trigpoint_disc")):
            if name.endswith(".py"):
                t = _text(os.path.join(ROOT, "trigpoint_disc", name))
                self.assertNotIn("SecKeyCreateSignature(", t)
                self.assertNotIn("import ctypes", t)

    def test_reader_l9_l10_l11_spec(self):
        """MUST: ROW-4, WTN-4"""
        has(self, self.readme, "the second file holds rc2's and, dated, every later candidate's")
        has(self, self.spec, "`SPEC_CHANGES_v0.1-rc2.md` for rc2 and, dated, every later candidate's")
        has(self, self.spec, "(Read again on 28 November 2026, the page's version 1.1.0 of 7 October 2026: both "
                             "quotes from it in this section are as given.)")
        has(self, self.spec, "| `prev` | digest | SHA-256 of the previous row's line, without its newline (ROW-4)")

    def test_stranger_lows(self):
        has(self, self.readme, "a new venv on Python 3.12 or later holds `pip` only, so install `setuptools` into it "
                               "first")
        # the repository is named, and the private route is SECURITY.md's
        has(self, self.readme, "This folder is the `disc/` of the repository github.com/trigpoint-labs/trigpoint.")
        has(self, self.readme, "e-mail security@trigpoint.xyz, or use the repository's private security advisory form")
        hasnt(self, self.readme, "Placeholder")
        has(self, self.readme, "`--harness NAME=FILE` and `--brain NAME=FILE`")
        has(self, self.readme, "`addr`, which is `null` for a route by name")
        has(self, self.readme, "an `--old` size larger than the checkpoint's")
        self.assertNotRegex(self.readme, r"https?://github\.com/")


if __name__ == "__main__":
    unittest.main()
