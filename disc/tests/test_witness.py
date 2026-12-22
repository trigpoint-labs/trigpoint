# SPDX-License-Identifier: Apache-2.0
"""PREREG D3 and the witness half of D9: the witness client (SPEC.md section 15) and how the checker reads what it
signs (VER-4, VER-6).

Every key here is a TEST KEY (tests/fixture.py), or made fresh in a temporary directory and thrown away."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, merkle, note, place, witness

from . import fixture as F
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")

W_NAME = "witness-b.example.invalid"
W_SEED = F.test_seed("witness b")
STRANGER = F.test_seed("a stranger's log key")


class Clock:
    """Seconds that move on by one at each call (or stand still, or go back, when told)."""

    def __init__(self, t=1800000000):
        self.t = t

    def __call__(self):
        self.t += 1
        return self.t


def new_witness(state, clock=None):
    return witness.Witness(state, note.Signer(W_NAME, W_SEED), clock or Clock())


def walk(w, path, logs=None, upto=None, sign=True):
    """Offer each checkpoint of each log to w in order, from the size w holds, and add each cosignature line to the
    place, as the disc's keeper would. upto: {log: largest size to offer}."""
    p = place.Place(path)
    for log in logs or p.logs():
        st = w.load(fmt.origin(p.disc, log))
        held = st["size"] if st["checkpoint"] is not None else None
        for s in p.checkpoint_sizes(log):
            if (held is not None and s <= held) or (upto and log in upto and s > upto[log]):
                continue
            line = w.add_checkpoint(witness.request_for(path, log, held or 0, s))
            p.add_cosignature(log, s, line)
            held = s
    if sign:
        p.sign(F.LOG)


def signed_checkpoint(disc, log, size, root, seed=F.LOG):
    return note.sign_note(note.format_checkpoint(fmt.origin(disc, log), size, root),
                          [note.Signer(fmt.origin(disc, log), seed)])


def tree_of(path, log):
    t = merkle.Tree()
    with open(os.path.join(path, "logs", log + ".jsonl"), "rb") as f:
        for ln in f.read().split(b"\n")[:-1]:
            t.append(ln)
    return t


class WitnessCase(DiscCase):
    """A disc with no cosignatures, and a witness that trusts its logs."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp(prefix="tp-wit-")
        cls.base = os.path.join(cls.tmp, "base")
        F.build(cls.base, record_rows=30, every=10, cosign=False)
        cls.export = place.export_bytes(cls.base)
        cls.n = 0

    def setUp(self):
        self.state = self.fresh()
        self.w = new_witness(self.state)
        for origin, vkey in witness.disc_origins(self.base):
            self.w.trust(origin, vkey)
        self.wv = self.w.vkey()

    def refusal(self, body, status, reason):
        with self.assertRaises(witness.Refused) as cm:
            self.w.add_checkpoint(body)
        e = cm.exception
        self.assertEqual((e.status, e.reason), (status, reason), str(e))
        if reason:
            self.assertTrue(e.record and os.path.isfile(e.record))
            return F._rb(e.record)
        self.assertIsNone(e.record)
        return None


class Cosign(WitnessCase):
    def test_cosigns_across_growth(self):
        """D3, D9: the witness cosigns each checkpoint after the last; the disc is then witnessed. It grows, and the
        witness follows it from the size it holds.
        MUST: WTN-1, WTN-4, WTN-5, VER-4"""
        d = self.copy()
        walk(self.w, d)
        rep = F.run_check(place.export_bytes(d), witnesses=[self.wv])
        self.assertClean(rep)
        self.assertEqual(rep.result, "witnessed")
        self.assertEqual(F.run_check(place.export_bytes(d)).result, "unanchored")      # no pin: unanchored
        p = place.Place(d)
        p.append_many("record", [("step", {"i": 30 + i}, F.t(10 ** 7 + i)) for i in range(7)])
        p.checkpoint(F.LOG, logs=["record"])
        walk(self.w, d)
        rep = F.run_check(place.export_bytes(d), witnesses=[self.wv])
        self.assertClean(rep)
        self.assertEqual(rep.result, "witnessed")
        self.assertEqual(self.w.load(fmt.origin("example-disc", "record"))["size"], 37)

    def test_holds_only_checkpoints(self):
        """D9: a witness holds checkpoints, never rows: one small file per origin.
        MUST: WTN-1"""
        d = self.copy()
        walk(self.w, d)
        rows = place.Place(d).read("logs/record.jsonl").split(b"\n")[:-1]
        for top, dirs, files in os.walk(self.state):
            for f in files:
                b = F._rb(os.path.join(top, f))
                self.assertLess(len(b), 2048, f)
                for r in rows:
                    self.assertNotIn(r, b)
        st = self.w.load(fmt.origin("example-disc", "record"))
        self.assertEqual(sorted(st), ["checkpoint", "cosignature", "keys", "origin", "size", "time"])
        held = self.w.held_note(st)
        self.assertEqual(held, place.Place(d).read("witness/record/30.note")[:len(held)])

    def test_first_sighting_is_not_witnessed(self):
        """D3: a first sighting is cosigned, and reported as consistent-unwitnessed, never witnessed, with or without
        the owner pinned.
        MUST: VER-4, WTN-5"""
        d = self.copy()
        p = place.Place(d)
        for log in p.logs():
            s = p.checkpoint_sizes(log)[-1]
            p.add_cosignature(log, s, self.w.add_checkpoint(witness.request_for(d, log, 0, s)))
        p.sign(F.LOG)
        data = place.export_bytes(d)
        rep = F.run_check(data, witnesses=[self.wv])
        self.assertClean(rep)
        self.assertEqual(rep.logs["record"].status, "consistent-unwitnessed")
        self.assertEqual(rep.result, "consistent-unwitnessed")
        owner = note.Verifier(fmt.owner_key_name("example-disc"), ed25519.public_key(F.OWNER)).vkey()
        self.assertEqual(F.run_check(data, witnesses=[self.wv], owner=owner).result, "consistent-unwitnessed")

    def test_continuity_needs_the_earlier_cosignature_first(self):
        """Two cosignatures by one witness count as continuity only if the smaller is no later than the larger.
        MUST: VER-4"""
        d = self.copy()
        p = place.Place(d)
        signer = note.Signer(W_NAME, W_SEED)
        for size, ts in ((10, 1800000500), (30, 1800000100)):          # the larger cosigned first
            text, _ = note.parse_note(p.read("witness/record/%d.note" % size))
            p.add_cosignature("record", size, note.cosign(text, signer, ts))
        p.sign(F.LOG)
        rep = F.run_check(place.export_bytes(d), witnesses=[self.wv])
        self.assertClean(rep)
        self.assertEqual(rep.logs["record"].status, "consistent-unwitnessed")

    def test_state_survives_and_is_written_first(self):
        """The checkpoint is in the state before the line leaves; a new process on the same state refuses a rollback;
        a cosignature is never returned if the state cannot be written.
        MUST: WTN-2"""
        d = self.copy()
        walk(self.w, d, logs=["record"], upto={"record": 20})
        w2 = new_witness(self.state)
        self.assertEqual(w2.load(fmt.origin("example-disc", "record"))["size"], 20)
        with self.assertRaises(witness.Refused) as cm:
            w2.add_checkpoint(witness.request_for(d, "record", 10, 10))
        self.assertEqual(cm.exception.status, 409)
        before = F._rb(w2._path(fmt.origin("example-disc", "record")))

        def broken(st):
            raise OSError("disk full")
        w2._save = broken
        with self.assertRaises(OSError):
            w2.add_checkpoint(witness.request_for(d, "record", 20, 30))
        self.assertEqual(F._rb(w2._path(fmt.origin("example-disc", "record"))), before)

    def test_timestamps_never_go_back(self):
        """MUST: WTN-5, WTN-10"""
        d = self.copy()
        clock = Clock(1900000000)
        w = new_witness(self.state, clock)
        walk(w, d, logs=["record"], upto={"record": 10}, sign=False)
        clock.t = 1700000000                                          # the clock is set back
        line = w.add_checkpoint(witness.request_for(d, "record", 10, 20))
        _, sigs = note.parse_note(b"x\n\n" + line)
        self.assertGreaterEqual(int.from_bytes(sigs[0].sig[:8], "big"), 1900000001)

    def test_signs_only_cosignatures_and_refusals(self):
        """MUST: WTN-6"""
        seen = []
        real = ed25519.sign

        def spy(seed, msg):
            seen.append(msg)
            return real(seed, msg)
        ed25519.sign = spy
        try:
            d = self.copy()
            walk(self.w, d, sign=False)
            text = signed_checkpoint("example-disc", "record", 30, bytes([7]) * 32)        # a fork: a record
            with self.assertRaises(witness.Refused):
                self.w.add_checkpoint(witness.make_request(30, [], text))
        finally:
            ed25519.sign = real
        mine = [m for m in seen if not m.startswith(b"trigpoint/")]       # the log key's checkpoints aside
        self.assertTrue(mine)
        for m in mine:
            self.assertTrue(m.startswith(b"cosignature/v1\ntime ") or m.startswith(fmt.REFUSAL_HEADER), m[:40])
        self.assertTrue(any(m.startswith(fmt.REFUSAL_HEADER) for m in mine))


class Refusals(WitnessCase):
    def test_request_form(self):
        """MUST: WTN-3"""
        good = witness.request_for(self.base, "record", 0, 10)
        _, cp = good.split(b"\n\n", 1)
        h = note.b64encode(bytes(32)).encode()
        for body in (b"", b"old 01\n\n" + cp, b"old x\n\n" + cp, b"new 0\n\n" + cp,
                     b"old 0\n" + cp.replace(b"\n\n", b"\n"),
                     b"old 0\n" + h[:-2] + b"B=\n\n" + cp, b"old 10\n" + (h + b"\n") * 64 + b"\n" + cp,
                     b"old 0\n\nnot a note\n"):
            with self.subTest(body=body[:30]):
                with self.assertRaises(witness.Refused) as cm:
                    self.w.add_checkpoint(body)
                self.assertEqual(cm.exception.status, 400)
        self.assertTrue(self.w.add_checkpoint(good).startswith(b"\xe2\x80\x94 " + W_NAME.encode()))

    def test_keys_from_its_own_state_only(self):
        """An unknown origin is refused; a checkpoint signed by another key under the log's name is refused, and
        so is one whose trusted signature is broken. None of these leaves a record.
        MUST: WTN-1, WTN-4, WTN-7"""
        t = tree_of(self.base, "record")
        stranger = signed_checkpoint("someone-else", "record", 10, t.root(10))
        self.refusal(witness.make_request(0, [], stranger), 404, None)
        forged = signed_checkpoint("example-disc", "record", 10, t.root(10), seed=STRANGER)
        self.refusal(witness.make_request(0, [], forged), 403, None)
        good = signed_checkpoint("example-disc", "record", 10, t.root(10))
        text, sigs = note.parse_note(good)
        bad = text + b"\n" + sigs[0].raw.replace(sigs[0].raw[-6:-1], b"AAAAA")
        self.refusal(witness.make_request(0, [], bad), 403, None)
        self.assertEqual(self.w.refusals(), [])

    def test_statuses(self):
        """The c2sp.org/tlog-witness statuses, in order.
        MUST: WTN-4"""
        t = tree_of(self.base, "record")
        cp10, cp20 = (signed_checkpoint("example-disc", "record", n, t.root(n)) for n in (10, 20))
        self.refusal(witness.make_request(20, [], cp10), 400, None)                  # old > size
        self.refusal(witness.make_request(0, [bytes(32)], cp10), 422, None)          # a proof from size 0
        self.w.add_checkpoint(witness.make_request(0, [], cp10))
        with self.assertRaises(witness.Refused) as cm:
            self.w.add_checkpoint(witness.make_request(0, [], cp20))                 # old is not what it holds
        self.assertEqual((cm.exception.status, cm.exception.size), (409, 10))
        line = self.w.add_checkpoint(witness.make_request(10, [], cp10))            # the same one again: its line
        # the checkpoint held, asked for with a proof: its line again, before any step that reads the proof (WTN-10)
        self.assertEqual(self.w.add_checkpoint(witness.make_request(10, [bytes(32)], cp10)), line)
        self.w.add_checkpoint(witness.make_request(10, t.consistency_proof(10, 20), cp20))
        empty = signed_checkpoint("example-disc", "growth", 0, bytes(32))
        self.refusal(witness.make_request(0, [], empty), 422, None)                  # size 0, root not empty
        empty = signed_checkpoint("example-disc", "growth", 0, merkle.EMPTY_ROOT)
        self.refusal(witness.make_request(0, [bytes(32)], empty), 422, None)         # equal sizes, non-empty proof

    def rewritten(self, extra_rows=0):
        """What a holder of both keys can do: change record row 5, repair the chain, sign new checkpoints, re-sign
        the manifest. Returns the place."""
        d = self.copy()

        def fn(rows):
            rows[5]["data"]["bytes"] += 1
            return rows
        self.edit_log(d, "record", fn, repair_chain=True)
        self.relog_checkpoints(d, "record")
        if extra_rows:
            p = F.holder(d)
            p.append_many("record", [("step", {"i": 30 + i}, F.t(10 ** 7 + i)) for i in range(extra_rows)])
            p.checkpoint(F.LOG, logs=["record"])
        F.holder(d).sign(F.LOG)
        return d

    def test_refuses_a_rewritten_log(self):
        """D3, D9: a log rewritten under the size the witness holds is refused, with a signed record, and the
        checker reads the record as diverged. Same size: a fork; larger: the proof fails.
        MUST: WTN-7, WTN-8, VER-6"""
        honest = self.copy()
        walk(self.w, honest)
        held = self.w.load(fmt.origin("example-disc", "record"))
        d = self.rewritten()
        rec_fork = self.refusal(witness.request_for(d, "record", 30, 30), 422, "fork")
        with self.assertRaises(witness.Refused) as cm:                        # the caller names another old size
            self.w.add_checkpoint(witness.request_for(d, "record", 0, 30))
        self.assertEqual((cm.exception.status, cm.exception.reason), (409, "fork"))
        d2 = self.rewritten(extra_rows=5)
        rec_inc = self.refusal(witness.make_request(30, tree_of(d2, "record").consistency_proof(30, 35),
                                                    place.Place(d2).read("witness/record/35.note")), 422,
                               "inconsistent")
        self.assertEqual(self.w.load(fmt.origin("example-disc", "record")), dict(held, time=self.w.load(
            fmt.origin("example-disc", "record"))["time"]))                   # the checkpoint held is unchanged
        for rec, disc in ((rec_fork, d), (rec_inc, d2)):
            r = json.loads(rec)
            self.assertEqual(jcs.dumps(r) + b"\n", rec)
            self.assertEqual(sorted(r), sorted(["format", "witness", "origin", "time", "status", "reason", "held",
                                                "offered", "old", "proof", "log_key", "sig"]))
            self.assertEqual(r["witness"], self.wv)
            self.assertTrue(ed25519.verify(ed25519.public_key(W_SEED), fmt.refusal_message(r),
                                           note.b64decode(r["sig"])))
            self.assertEqual(witness.read_refusal(rec)["reason"], r["reason"])
            data = F.resign_place(disc)
            self.assertClean(F.run_check(data))                              # internally it holds
            rep = F.run_check(data, witnesses=[self.wv], refusals=[rec])
            self.assertEqual(rep.failures, [])
            self.assertEqual(rep.result, "diverged", rep.notes)
            self.assertTrue(any("another root at that size" in x for x in rep.diverged), rep.diverged)
        # the fork record is evidence against the honest disc too: the log key signed two roots at size 30
        rep = F.run_check(F.resign_place(honest), witnesses=[self.wv], refusals=[rec_fork])
        self.assertEqual(rep.result, "diverged")
        self.assertTrue(any("two different roots at size 30" in x for x in rep.diverged))

    def test_refuses_a_cut_log_and_a_rollback(self):
        """D3: a log cut back below what the witness holds, and an older checkpoint offered again, are refused,
        with no refusal record and no new timestamp: a smaller checkpoint may lie on the history held (every export
        carries the older ones), which is no evidence against the log (WTN-7). The cut copy shows against the
        witness's latest checkpoint, given with --known: diverged; the honest disc with it is not.
        MUST: WTN-4, WTN-7, VER-3, VER-10"""
        honest = self.copy()
        walk(self.w, honest)
        origin = fmt.origin("example-disc", "record")
        before = self.w.load(origin)
        cut = self.copy()
        self.edit_log(cut, "record", lambda rows: rows[:20])
        self.relog_checkpoints(cut, "record")
        F.holder(cut).sign(F.LOG)
        note20 = place.Place(cut).read("witness/record/20.note")
        self.refusal(witness.make_request(30, [], note20), 400, None)
        self.refusal(witness.make_request(20, [], note20), 409, None)
        self.refusal(witness.make_request(30, [], place.Place(honest).read("witness/record/10.note")), 400, None)
        self.assertEqual(self.w.load(origin), before)                     # no record, and no clock moved
        self.assertEqual(self.w.refusals(origin), [])
        latest = self.w.held_note(before)
        rep = F.run_check(F.resign_place(cut), witnesses=[self.wv], known=[latest])
        self.assertEqual(rep.failures, [])
        self.assertEqual(rep.result, "diverged")
        self.assertTrue(any("the copy is behind this checkpoint" in x for x in rep.diverged), rep.diverged)
        rep = F.run_check(F.resign_place(honest), witnesses=[self.wv], known=[latest])
        self.assertClean(rep)
        self.assertEqual(rep.result, "witnessed")

    def test_refusal_of_the_head_over_a_bad_proof(self):
        """r1 M2: a refusal of the log's head over a bad proof, whose two checkpoints both lie on the disc's rows, is
        listed and never makes the honest disc diverged (anyone holding the public head can provoke one); before and
        after the same witness cosigns that head.
        MUST: VER-6, WTN-8"""
        d = self.copy()
        walk(self.w, d, upto={"record": 10})
        head = place.Place(d).read("witness/record/30.note")
        rec = self.refusal(witness.make_request(10, [bytes(32)] * 3, head), 422, "inconsistent")
        rep = F.run_check(F.resign_place(d), witnesses=[self.wv], refusals=[rec])
        self.assertEqual(rep.failures, [])
        self.assertEqual(rep.diverged, [])
        self.assertNotEqual(rep.result, "diverged")
        self.assertTrue(any("shows no second history" in x for x in rep.notes), rep.notes)
        walk(self.w, d)
        rep = F.run_check(F.resign_place(d), witnesses=[self.wv], refusals=[rec])
        self.assertClean(rep)
        self.assertEqual(rep.result, "witnessed")

    def test_records_the_checker_does_not_trust(self):
        """A record that is altered, by a witness the user did not name, or for another disc, is listed and does
        not move the result; a file that is not a record is a usage error.
        MUST: VER-6, WTN-8, VER-7"""
        d = self.copy()
        walk(self.w, d)
        rec = self.refusal(witness.request_for(self.rewritten(), "record", 30, 30), 422, "fork")
        data = F.resign_place(d)
        altered = rec.replace(b'"status":422', b'"status":409')
        other = F.witness_vkey()
        moved = jcs.loads(rec.strip())        # the same record moved to another disc (its log key left as it was)
        moved["origin"] = moved["origin"].replace("example-disc", "other-disc")
        for k in ("held", "offered"):
            moved[k] = fmt.note_field(fmt.read_note_field(moved[k]).replace(b"example-disc", b"other-disc"))
        moved = jcs.dumps(moved) + b"\n"
        for r, extra, want in ((altered, [self.wv], "not validly signed"), (rec, [other], "did not name"),
                               (moved, [self.wv], "not validly signed")):
            with self.subTest(want=want):
                rep = F.run_check(data, witnesses=extra, refusals=[r])
                self.assertEqual(rep.diverged, [])
                self.assertTrue(any(want in x for x in rep.notes), rep.notes)
        with self.assertRaises(checker.UsageError):       # not a record at all: VER-7, never ignored (round 4)
            F.run_check(data, witnesses=[self.wv], refusals=[b"{}\n"])


class Interop(WitnessCase):
    def test_go_reads_the_witness_line(self):
        """D3: code we did not write (github.com/transparency-dev/formats log.ParseCheckpoint with
        note.NewVerifierForCosignatureV1) accepts each cosignature/v1 line the witness client makes. Build-time:
        skipped where Go or its module cache is not on the machine.
        MUST: WTN-5, COSIG-1, COSIG-2"""
        if not shutil.which("go"):
            self.skipTest("Go is not on this machine")
        exe = os.path.join(self.tmp, "c2sp-interop")
        env = dict(os.environ, GOTOOLCHAIN="local", GOFLAGS="-mod=mod", GOPROXY="off")
        r = subprocess.run(["go", "build", "-o", exe, "."], cwd=os.path.join(ROOT, "interop", "c2sp-go"), env=env,
                           capture_output=True, text=True)
        if r.returncode != 0:
            self.skipTest("the Go interop program does not build here: " + r.stderr[-200:])
        d = self.copy()
        walk(self.w, d)
        log_pub = ed25519.public_key(F.LOG)
        n = 0
        for log in ("record", "lock", "growth"):
            for s in place.Place(d).checkpoint_sizes(log):
                path = os.path.join(d, "witness", log, "%d.note" % s)
                lv = note.Verifier(fmt.origin("example-disc", log), log_pub).vkey()
                r = subprocess.run([exe, "checkpoint", fmt.origin("example-disc", log), lv, path, self.wv],
                                   capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn("OK cosignature/v1 by " + W_NAME, r.stdout)
                n += 1
        self.assertGreaterEqual(n, 5)


def run(*args, stdin=None):
    env = {"PATH": os.path.dirname(sys.executable), "LANG": "C.UTF-8"}
    return subprocess.run([sys.executable, "-I"] + list(args), capture_output=True, env=env, input=stdin)


class Stranger(unittest.TestCase):
    def test_a_strangers_disc_and_key(self):
        """D9: a witness given a stranger's disc and keys, made here from nothing with the commands alone (fresh
        throwaway keys, another disc id), cosigns it across growth, and the disc checks as witnessed.
        MUST: WTN-1, WTN-4, WTN-5, VER-4"""
        tmp = tempfile.mkdtemp(prefix="tp-stranger-")
        try:
            disc_cmd, wit_cmd, ver_cmd = (os.path.join(BIN, x) for x in ("trigpoint-disc", "trigpoint-witness",
                                                                          "trigpoint-verify"))
            keys, pl, state = (os.path.join(tmp, x) for x in ("keys", "place", "state"))

            def ok(*a, stdin=None):
                r = run(*a, stdin=stdin)
                self.assertEqual(r.returncode, 0, (a, r.stdout, r.stderr))
                return r.stdout

            ok(disc_cmd, "keygen", keys, "--disc", "field-notes")
            files = {"charter.md": b"# Charter\n\nKeep the field notes.\n",
                     "caps.json": b'{"tool_calls_per_hour":60}', "refl.json":
                     b'{"budget":{"proposals":1},"lands_in":"growth","max_gap_s":0,"min_gap_s":0,'
                     b'"trigger":{"rows":10}}'}
            for k, v in files.items():
                F._wb(os.path.join(tmp, k), v)
            okey, lkey = os.path.join(keys, "owner.key"), os.path.join(keys, "log.key")
            ok(disc_cmd, "init", pl, "--disc", "field-notes", "--owner-key", okey, "--log-key", lkey,
               "--paper", "charter.md=" + os.path.join(tmp, "charter.md"), "--caps", os.path.join(tmp, "caps.json"),
               "--reflection", os.path.join(tmp, "refl.json"), "--harness", "h=" + fmt.digest(b"h"),
               "--brain", "b=" + fmt.digest(b"b"))
            F._wb(os.path.join(tmp, "p.txt"), b"Add a weather column.\n")
            ok(disc_cmd, "propose", pl, "--id", "weather", "--file", os.path.join(tmp, "p.txt"), "--target",
               "paper:charter.md")
            ok(disc_cmd, "checkpoint", pl, "--log-key", lkey)
            vkey = ok(wit_cmd, "keygen", "witness.stranger.example.invalid", os.path.join(tmp, "w.key")).decode()
            ok(wit_cmd, "init", state)
            ok(wit_cmd, "trust", state, "--disc", pl)

            def cosign_round(old):
                for log in ("growth", "lock", "record"):
                    size = place.Place(pl).checkpoint_sizes(log)[-1]
                    req = ok(wit_cmd, "request", pl, "--log", log, "--old", str(old.get(log, 0)))
                    r = run(wit_cmd, "cosign", state, "--key", os.path.join(tmp, "w.key"), stdin=req)
                    if r.returncode == 1 and b"refused 409" in r.stderr:     # ask again from the size it holds
                        held = int(r.stderr.split(b"size: ")[1].split()[0])
                        req = ok(wit_cmd, "request", pl, "--log", log, "--old", str(held))
                        r = run(wit_cmd, "cosign", state, "--key", os.path.join(tmp, "w.key"), stdin=req)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    F._wb(os.path.join(tmp, "line"), r.stdout)
                    ok(wit_cmd, "attach", pl, "--log", log, "--size", str(size), "--witness", vkey.strip(),
                       os.path.join(tmp, "line"))
                    old[log] = size

            sizes = {}
            cosign_round(sizes)
            ok(disc_cmd, "sign", pl, "--log-key", lkey)
            out = os.path.join(tmp, "one.disc")
            ok(disc_cmd, "export", pl, out)
            r = run(ver_cmd, out, "--witness", vkey.strip())
            self.assertEqual(r.stdout.decode().splitlines()[-1], "result: consistent-unwitnessed", r.stdout)
            # it grows: rows, a paper changed, a proposal; checkpoints; the witness follows (record from a stale
            # old size, to show the 409 answer)
            for i in range(5):
                ok(disc_cmd, "append", pl, "--type", "note", "--data", '{"n":%d}' % i)
            F._wb(os.path.join(tmp, "charter2.md"), b"# Charter\n\nKeep the field notes, daily.\n")
            ok(disc_cmd, "change", pl, "--paper", "charter.md", "--file", os.path.join(tmp, "charter2.md"),
               "--owner-key", okey)
            F._wb(os.path.join(tmp, "p2.txt"), b"Add a tides column.\n")
            ok(disc_cmd, "propose", pl, "--id", "tides", "--file", os.path.join(tmp, "p2.txt"), "--target",
               "paper:charter.md")
            ok(disc_cmd, "checkpoint", pl, "--log-key", lkey)
            sizes["record"] = 0
            cosign_round(sizes)
            ok(disc_cmd, "sign", pl, "--log-key", lkey)
            ok(disc_cmd, "export", pl, os.path.join(tmp, "two.disc"))
            r = run(ver_cmd, os.path.join(tmp, "two.disc"), "--witness", vkey.strip())
            self.assertEqual(r.stdout.decode().splitlines()[-1], "result: witnessed", r.stdout)
            show = ok(wit_cmd, "show", state).decode()
            self.assertIn("trigpoint/field-notes/record: size 6", show)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
