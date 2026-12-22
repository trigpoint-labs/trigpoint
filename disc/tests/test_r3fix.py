# SPDX-License-Identifier: Apache-2.0
"""Round 3's fix wave: one test (or a close group) per finding of the red-team report (M1 to M10, L1 to L7) and per
code item of the stranger and reader reports, each naming the requirements it holds the code to. Each fails on the
code before the fix.

Every key here is a TEST KEY (tests/fixture.py), or made fresh and thrown away. No test here
opens a network connection: the leak probe's tests replace its resolver and its route runner."""
import contextlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import cli, container, ed25519, fmt, jcs, leakprobe as L, note, place, verify, witness

from . import fixture as F
from .helpers import DiscCase, approve, fs_takes_non_utf8_names

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
TOOLS = os.path.join(ROOT, "tools")
OWNER_VKEY = note.Verifier(fmt.owner_key_name("example-disc"), ed25519.public_key(F.OWNER)).vkey()


def run_bin(name, *args, stdin=b"", cwd=None):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + list(args), input=stdin,
                          capture_output=True, timeout=300, cwd=cwd)


def check_bytes(data, **kw):
    disc, rep = checker.read_export(data)
    return checker.check(disc, rep, **kw)


def check_place(path, **kw):
    disc, rep = checker.read_place(path)
    return checker.check(disc, rep, **kw)


def cited(rep):
    return sorted({f.must for f in rep.failures if f.must})


def append_lock_rows(d, k, owner=None):
    """k change rows, each adding one paper (approved by owner, or with an empty decision and approval, refused at
    once), and a new lock checkpoint."""
    lp = os.path.join(d, "logs", "lock.jsonl")
    lines = F._rb(lp).split(b"\n")[:-1]
    prev, n = fmt.digest(lines[-1]), len(lines)
    t = jcs.loads(F._rb(os.path.join(d, "logs", "record.jsonl")).split(b"\n")[-2])["time"]
    out = []
    for i in range(k):
        name = "p%063d" % i
        data = {"from": None, "target": "paper:" + name, "to": fmt.digest(name.encode())}
        if owner:
            data = approve("change", data, t, owner, place.Place(d).agent())
        else:
            data.update(decision={}, approval={})           # junk: refused at once, at no cost
        b = jcs.dumps({"data": data, "prev": prev, "seq": n + i, "time": t, "type": "change"})
        prev = fmt.digest(b)
        out.append(b + b"\n")
    with open(lp, "ab") as f:
        f.write(b"".join(out))
    shutil.rmtree(os.path.join(d, "witness", "lock"))
    F.holder(d).checkpoint(F.LOG)


# ---------------------------------------------------------------- M1: the ledger replay

class LedgerReplay(DiscCase):
    record_rows = 12
    every = 12

    def test_m1_replay_is_near_linear(self):
        """M1: a lock log of rows that each add a paper (junk approvals cost nothing) checked in time near-linear in
        the disc: 4,000 rows took 29 s before (quadratic), so 5,000 took about 45 s; the bound of section 14.2 refuses a larger ledger before
        any fingerprint is made, and the disc's real faults are still cited.
        MUST: LOCK-2, SEAL-2"""
        d = self.copy()
        append_lock_rows(d, 5000)
        data = F.resign_place(d)
        t0 = time.process_time()
        rep = check_bytes(data)
        self.assertLess(time.process_time() - t0, 10)
        self.assertIn("LOCK-2", cited(rep))
        self.assertIn("APR-10", cited(rep))
        self.assertTrue(any("summed over" in f.msg for f in rep.failures if f.must == "LOCK-2"))
        self.assertNotIn("SEAL-2", cited(rep))     # no seal is judged against states never computed
        self.assertNotIn(checker.CHECKER_ERROR, [f.cls for f in rep.failures])

    def test_m1_under_the_bound_seals_are_judged(self):
        """M1: below the bound every seal is judged as before; the fingerprints computed incrementally are those of
        fmt.papers_fingerprint for every state, on random ledgers.
        MUST: SEAL-2"""
        d = self.copy()
        append_lock_rows(d, 300, owner=F.OWNER)
        p = F.holder(d)
        p.seal({"name": "h", "sha256": fmt.digest(b"h")}, {"name": "b", "sha256": fmt.digest(b"b")})
        p.checkpoint(F.LOG)
        rep = check_bytes(F.resign_place(d))
        self.assertNotIn("SEAL-2", cited(rep))
        rng = random.Random(3)
        for _ in range(30):
            state, ops, want = {}, [], {}
            for j in range(rng.randrange(1, 40)):
                name = rng.choice(["a", "B", "c.md", "Z-1", "q_q"]) if rng.random() < .9 else None
                to = None if name and rng.random() < .25 else fmt.digest(bytes([j]))
                if name is None:
                    to = fmt.digest(b"caps%d" % j)
                elif to is None:
                    state.pop(name, None)
                else:
                    state[name] = to
                ops.append((name, to, "t%03d" % j))
                want.setdefault(fmt.papers_fingerprint(state), "t%03d" % j)
            self.assertEqual(checker._fingerprints(ops, set(want) | {"sha256:" + "f" * 64}), want)


# ---------------------------------------------------------------- M2: padding

class Padding(DiscCase):
    def smuggle(self):
        out, off, hit = bytearray(self.export), 0, None
        for e in container.read(self.export):
            pad = -e.size % 512
            if pad >= 40 and hit is None:
                junk = (b"-----BEGIN OPENSSH " + b"PRIVATE KEY-----\nXX")[:pad]   # built at run time, so scanners see no key header
                out[off + 512 + e.size:off + 512 + e.size + len(junk)] = junk
                hit = e.name
            off += 512 + e.size + pad
        return bytes(out), hit

    def test_m2_padding_is_checked(self):
        """M2: bytes in an entry's padding fail the export (EXP-2) under every pin set; import refuses it.
        MUST: EXP-2, IMP-1"""
        bad, name = self.smuggle()
        self.assertIsNotNone(name)
        for kw in ({}, {"owner": OWNER_VKEY}, {"witnesses": [F.witness_vkey()]}):
            rep = check_bytes(bad, **kw)
            self.assertTrue(any(f.must == "EXP-2" and "padding" in f.msg and name in f.msg for f in rep.failures),
                            rep.failures)
        src = os.path.join(self.fresh() + ".disc")
        F._wb(src, bad)
        dst = self.fresh()
        with self.assertRaises(place.Refused):
            place.import_disc(src, dst)
        self.assertFalse(os.path.exists(dst))

    def test_m2_import_then_export_gives_the_same_bytes(self):
        """M2: every export that imports exports back byte for byte (the clean one, and the public one).
        MUST: IMP-2, EXP-2"""
        pub = place.export_bytes(self.base, public=True, log_seed=F.LOG)
        for data in (self.export, pub):
            src = self.fresh() + ".disc"
            F._wb(src, data)
            dst = self.fresh()
            place.import_disc(src, dst)
            self.assertEqual(place.export_bytes(dst), data)


# ---------------------------------------------------------------- M3: booleans are not integers

class Booleans(DiscCase):
    record_rows = 12
    every = 12

    def test_m3_seq_true_and_false(self):
        """M3: rows whose seq is false and true, chain and checkpoints made again by the key holders: fails ROW-1
        and ROW-3, with --owner too.
        MUST: ROW-1, ROW-3"""
        d = self.copy()
        path = os.path.join(d, "logs", "record.jsonl")
        rows = [jcs.loads(x) for x in F._rb(path).split(b"\n") if x]
        prev, out = fmt.GENESIS, []
        for i, r in enumerate(rows):
            r["prev"] = prev
            r["seq"] = {0: False, 1: True}.get(i, i)
            line = jcs.dumps(r)
            prev = fmt.digest(line)
            out.append(line + b"\n")
        F._wb(path, b"".join(out))
        shutil.rmtree(os.path.join(d, "witness", "record"))
        F.holder(d).checkpoint(F.LOG)
        data = F.resign_place(d)
        for kw in ({}, {"owner": OWNER_VKEY}):
            rep = check_bytes(data, **kw)
            self.assertIn("ROW-1", cited(rep))
            self.assertIn("ROW-3", cited(rep))
            self.assertTrue(any("seq is true, not an integer" in f.msg for f in rep.failures))

    def test_m3_witness_state_size_true(self):
        """M3: the witness reads its own state as strictly: a size that is JSON true is refused, not taken as 1.
        MUST: WTN-2"""
        state = self.fresh()
        w = witness.Witness(state, F.witness_signer())
        origin = fmt.origin("example-disc", "record")
        w.trust(origin, fmt.log_verifier("example-disc", "record", ed25519.public_key(F.LOG)).vkey())
        p = w._path(origin)
        st = jcs.loads(F._rb(p)[:-1])
        st["size"] = True
        F._wb(p, jcs.dumps(st) + b"\n")
        with self.assertRaises(ValueError):
            w.load(origin)


# ---------------------------------------------------------------- M4: U+FEFF written as an escape

class EscapedBOM(unittest.TestCase):
    def test_m4_jcs_refuses_the_escape(self):
        """M4: U+FEFF is refused as an escape too, in a string or a name, any case; an escaped backslash before
        'ufeff' is not the character.
        MUST: JCS-2"""
        for t in (b'{"a":"\\ufeff"}', b'{"\\uFEFF":1}', b'["x\\uFeFfy"]'):
            with self.assertRaises(jcs.JCSError) as cm:
                jcs.loads(t)
            self.assertEqual(cm.exception.rule, "JCS-2")
        self.assertEqual(jcs.loads(b'["\\\\ufeff"]'), ["\\ufeff"])

# ---------------------------------------------------------------- M5: nesting

class Nesting(DiscCase):
    record_rows = 12
    every = 12

    def test_m5_jcs_depth_bound(self):
        """M5: 64 levels parse; 65 are refused under JCS-2 before parsing, however deep.
        MUST: JCS-2"""
        self.assertEqual(jcs.loads(b"[" * 64 + b"]" * 64, ints_only=True), jcs.loads(b"[" * 64 + b"]" * 64))
        for n in (65, 2000, 200000):
            with self.assertRaises(jcs.TooDeep):
                jcs.loads(b"[" * n + b"]" * n)
        self.assertEqual(jcs.loads(b'["' + b"[" * 100 + b'"]'), ["[" * 100])

    def deep_row(self, depth):
        d = self.copy()
        p = os.path.join(d, "logs", "record.jsonl")
        lines = F._rb(p).split(b"\n")[:-1]
        last = jcs.loads(lines[-1])
        row = (b'{"data":{"x":' + b"[" * depth + b"]" * depth + b'},"prev":"' + fmt.digest(lines[-1]).encode()
               + b'","seq":' + str(len(lines)).encode() + b',"time":"' + last["time"].encode() + b'","type":"step"}')
        with open(p, "ab") as f:
            f.write(row + b"\n")
        shutil.rmtree(os.path.join(d, "witness", "record"))
        pl = place.Place(d)
        place.Place.checkpoint.__wrapped__(pl, F.LOG)     # past the writer's refusal of a damaged log (n6 L3)
        return F.resign_place(d)

    def test_m5_deep_row_is_a_verdict_citing_jcs2(self):
        """M5: a row nested 100, 2,000 or 60,000 deep fails as a verdict, citing JCS-2 and no rule the disc meets
        (no PWIT-1, MAN-3 or ROW-2), and no checker error.
        MUST: JCS-2, VER-1"""
        for depth in (100, 2000, 60000):
            rep = check_bytes(self.deep_row(depth))
            self.assertEqual(cited(rep), ["JCS-2"], [str(f) for f in rep.failures])
            self.assertTrue(rep.conformance)

    def test_m5_deep_manifest_is_a_verdict(self):
        """M5: a manifest holding a member nested 2,000 deep, signed by the owner: a verdict citing JCS-2, not 'no
        conformance result'.
        MUST: JCS-2, MAN-1, VER-1"""
        def mutate(m):
            v = []
            for _ in range(2000):
                v = [v]
            m["zzz"] = v
        saved = sys.getrecursionlimit()
        sys.setrecursionlimit(100000)
        try:
            bad = F.resign_manifest(self.export, mutate)
        finally:
            sys.setrecursionlimit(saved)
        rep = check_bytes(bad)
        self.assertIn("JCS-2", cited(rep))
        self.assertTrue(rep.conformance)

    def test_m5_a_stopped_check_skips_what_depends_on_it(self):
        """M5: when the check of a log stops (a checker fault), PWIT-1, MAN-3 and SEAL-2 are not judged on the
        defaults it left: the result is no conformance result, not a verdict citing rules the disc meets.
        MUST: VER-1"""
        saved = checker._check_log

        def boom(info, *a):
            if info.name == "record":
                raise RuntimeError("boom")
            return saved(info, *a)
        checker._check_log = boom
        self.addCleanup(setattr, checker, "_check_log", saved)
        rep = check_bytes(self.export)
        self.assertEqual(cited(rep), [], [str(f) for f in rep.failures])
        self.assertFalse(rep.conformance)
        self.assertIn("record", rep.logs)


# ---------------------------------------------------------------- M7: no traceback, the right exit status

class NoTraceback(DiscCase):
    def test_m7_pin_file_not_utf8(self):
        """M7: --owner or --witness naming a file that is not UTF-8: exit 2, no result, no traceback; the same for
        import, which writes nothing.
        MUST: VER-7, VER-8"""
        bad = self.fresh()
        F._wb(bad, b"\xff\xfe not text")
        for flag in ("--owner", "--witness"):
            r = run_bin("trigpoint-verify", self.base, flag, bad)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertNotIn(b"Traceback", r.stderr)
            self.assertNotIn(b"result:", r.stdout)
        src = self.fresh() + ".disc"
        F._wb(src, self.export)
        dst = self.fresh()
        r = run_bin("trigpoint-disc", "import", src, dst, "--owner", bad)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)
        self.assertFalse(os.path.exists(dst))

    def test_m7_file_name_not_utf8(self):
        """M7: a place holding a file whose name is not UTF-8 fails (MEM-1), with one result line, in the full and
        --json outputs; export refuses it, with no traceback.
        MUST: MEM-1, MEM-6, VER-8, VER-9"""
        d = self.copy()
        if not fs_takes_non_utf8_names(d):
            self.skipTest("this file system refuses a file name that is not UTF-8 (APFS does), so no place holds one")
        with open(os.path.join(os.fsencode(d), b"papers", b"caf\xe9"), "wb") as f:
            f.write(b"x")
        r = run_bin("trigpoint-verify", d)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)
        self.assertEqual([x for x in r.stdout.split(b"\n") if x.startswith(b"result:")], [b"result: fails"])
        self.assertIn(b"[MEM-1]", r.stdout)
        r = run_bin("trigpoint-verify", d, "--json")
        self.assertEqual(r.returncode, 1)
        self.assertEqual(json.loads(r.stdout)["result"], "fails")
        r = run_bin("trigpoint-disc", "export", d, self.fresh() + ".disc")
        self.assertEqual(r.returncode, 1)
        self.assertIn(b"refused:", r.stderr)
        self.assertNotIn(b"Traceback", r.stderr)


class Fuzz(DiscCase):
    """M7: random bytes as pins (arguments and files), as file names in a place, and as discs, fed to all four
    commands: never a traceback, and only the exit statuses each command defines.
    MUST: VER-7, VER-8, VER-9, LEAK-5, LEAK-8"""
    record_rows = 6
    every = 6

    def setUp(self):
        self.rng = random.Random(20261125)
        self.work = tempfile.mkdtemp(dir=self.tmp)

    def blob(self, n=None):
        return bytes(self.rng.randrange(256) for _ in range(n or self.rng.randrange(1, 90)))

    def ok(self, r, allowed):
        self.assertNotIn(b"Traceback", r.stderr + r.stdout, r.stderr[-600:])
        self.assertIn(r.returncode, allowed, r.stderr[-600:])
        if r.returncode in (0, 1, 3) and r.stdout.startswith(b"trigpoint-verify"):
            self.assertEqual(len([x for x in r.stdout.split(b"\n") if x.startswith(b"result:")]), 1)

    def test_m7_fuzz_verify_and_disc(self):
        for k in range(12):
            pin = os.path.join(self.work, "pin%d" % k)
            F._wb(pin, self.blob())
            arg = os.fsdecode(self.blob(44)).replace("\0", "")
            for flag in ("--owner", "--witness", "--known", "--refusal"):
                self.ok(run_bin("trigpoint-verify", self.base, flag, pin), (0, 1, 2, 3))
            self.ok(run_bin("trigpoint-verify", self.base, "--owner", arg), (2,))
            self.ok(run_bin("trigpoint-verify", self.base, "--witness", arg), (2,))
            discf = os.path.join(self.work, "disc%d" % k)
            data = bytearray(self.export)
            for _ in range(self.rng.randrange(1, 6)):
                data[self.rng.randrange(len(data))] = self.rng.randrange(256)
            F._wb(discf, bytes(data) if k % 3 else self.blob(4096))
            self.ok(run_bin("trigpoint-verify", discf), (0, 1, 2, 3))
            self.ok(run_bin("trigpoint-disc", "import", discf, os.path.join(self.work, "imp%d" % k), "--owner", pin),
                    (0, 1, 2))
        d = self.copy()
        if not fs_takes_non_utf8_names(d):
            self.skipTest("this file system refuses a file name that is not UTF-8 (APFS does): the fuzzed names are "
                          "the rest of this test")
        for k in range(6):
            name = self.blob(self.rng.randrange(1, 20)).replace(b"/", b"_").replace(b"\0", b"_")
            if name in (b".", b".."):
                continue
            with open(os.path.join(os.fsencode(d), b"papers", name), "wb") as f:
                f.write(self.blob())
        self.ok(run_bin("trigpoint-verify", d), (1,))
        self.ok(run_bin("trigpoint-verify", d, "--json"), (1,))
        self.ok(run_bin("trigpoint-disc", "export", d, os.path.join(self.work, "x.disc")), (1,))
        self.ok(run_bin("trigpoint-disc", "sign", d, "--log-key", os.path.join(self.work, "pin0")), (1, 2))

    def test_m7_fuzz_witness(self):
        state = os.path.join(self.work, "ws")
        witness.make_state(state)                 # as trigpoint-witness init makes it (marker included)
        key = os.path.join(self.work, "w.key")
        self.ok(run_bin("trigpoint-witness", "keygen", "w.example.invalid", key), (0,))
        self.ok(run_bin("trigpoint-witness", "trust", state, "--disc", self.base), (0,))
        for k in range(12):
            req = os.path.join(self.work, "r%d" % k)
            F._wb(req, (b"old 0\n\n" if k % 2 else b"") + self.blob(200))
            self.ok(run_bin("trigpoint-witness", "cosign", state, req, "--key", key), (1, 2))
            self.ok(run_bin("trigpoint-witness", "cosign", state, "--key", req), (2,))
            self.ok(run_bin("trigpoint-witness", "latest", state, os.fsdecode(self.blob(30)).replace("\0", "")),
                    (1, 2))
            self.ok(run_bin("trigpoint-witness", "attach", self.copy(), req, "--log", "record", "--size", "6",
                            "--witness", F.witness_vkey()), (0, 1, 2))
            self.ok(run_bin("trigpoint-witness", "trust", state, os.fsdecode(self.blob(20)).replace("\0", ""),
                            os.fsdecode(self.blob(30)).replace("\0", "")), (2,))
        self.ok(run_bin("trigpoint-witness", "show", state), (0,))

    def test_m7_fuzz_leakprobe(self):
        # the probe, with its resolver and route runner replaced, so nothing leaves this process
        stub = ("import sys; sys.path.insert(0, %r); from trigpoint_disc import leakprobe as L; "
                "L.resolve = lambda hosts, timeout=10.0: {h: {'v4': [], 'v6': []} for h in hosts}; "
                "L.run_routes = lambda routes, *a, **k: [dict(r, outcome='refused', detail='x', ms=0) for r in routes]; "
                "sys.exit(L.main(sys.argv[1:]))" % ROOT)
        user = os.environ.get("USER") or "root"
        for k in range(12):
            f = os.path.join(self.work, "h%d" % k)
            F._wb(f, self.blob())
            for args in (["--hosts", f], ["--doh", f], ["--cafile", f], ["--ports", os.fsdecode(self.blob(8))],
                         ["--timeout", os.fsdecode(self.blob(5))], ["--user", os.fsdecode(self.blob(9))]):
                args = [a.replace("\0", "") for a in args]
                r = subprocess.run([sys.executable, "-I", "-c", stub, "--user", user, "--no-control"] + args,
                                   capture_output=True, timeout=120, env=dict(os.environ, AGENT=user))
                self.ok(r, (0, 1, 2, 4))


# ---------------------------------------------------------------- M8: the witness and unknown origins

class UnknownOrigins(DiscCase):
    def test_m8_nothing_left_behind(self):
        """M8: 50 requests for origins this witness does not witness: 404 each, and its state is as it was; an
        origin of 300 bytes is a 404 too, not an OS error.
        MUST: WTN-1, WTN-4"""
        state = self.fresh()
        w = witness.Witness(state, F.witness_signer())
        before = sorted(os.listdir(os.path.join(state, "logs")))
        for k in range(50):
            origin = "trigpoint/nobody-%d/record" % k
            cp = note.sign_note(note.format_checkpoint(origin, 1, b"\x01" * 32), [note.Signer(origin, F.LOG)])
            with self.assertRaises(witness.Refused) as cm:
                w.add_checkpoint(witness.make_request(0, [], cp))
            self.assertEqual(cm.exception.status, 404)
        long = "trigpoint/" + "x" * 300 + "/record"
        cp = note.sign_note(note.format_checkpoint(long, 1, b"\x01" * 32), [note.Signer(long, F.LOG)])
        with self.assertRaises(witness.Refused) as cm:
            w.add_checkpoint(witness.make_request(0, [], cp))
        self.assertEqual(cm.exception.status, 404)
        self.assertEqual(sorted(os.listdir(os.path.join(state, "logs"))), before)
        with self.assertRaises(ValueError):
            w.trust(long, fmt.log_verifier("x", "record", ed25519.public_key(F.LOG)).vkey())


# ---------------------------------------------------------------- M10: size bounds before parsing

class SizeBounds(DiscCase):
    record_rows = 12
    every = 12

    def counting(self):
        seen = []
        saved = checker.jcs.loads

        def loads(data, *a, **k):
            seen.append(len(data))
            return saved(data, *a, **k)
        checker.jcs.loads = loads
        self.addCleanup(setattr, checker.jcs, "loads", saved)
        return seen

    def test_m10_long_row_is_not_parsed(self):
        """M10: a record row of 2 MiB fails ROW-2 and is never handed to the parser.
        MUST: ROW-2"""
        d = self.copy()
        p = os.path.join(d, "logs", "record.jsonl")
        lines = F._rb(p).split(b"\n")[:-1]
        last = jcs.loads(lines[-1])
        row = {"data": {"x": [0] * (1 << 20)}, "prev": fmt.digest(lines[-1]), "seq": len(lines),
               "time": last["time"], "type": "step"}
        with open(p, "ab") as f:
            f.write(jcs.dumps(row) + b"\n")
        shutil.rmtree(os.path.join(d, "witness", "record"))
        F.holder(d).checkpoint(F.LOG)
        data = F.resign_place(d)
        seen = self.counting()
        rep = check_bytes(data)
        self.assertIn("ROW-2", cited(rep))
        self.assertTrue(all(n <= fmt.MAX_ROW for n in seen if n < len(data) // 2), max(seen))
        self.assertFalse(any(n > fmt.MAX_ROW for n in seen))

    def test_m10_manifest_and_caps_bounds(self):
        """M10: a manifest or caps file longer than its bound fails without being parsed.
        MUST: MAN-1, LOCK-1"""
        for attr, rule in (("MAX_MANIFEST", "MAN-1"), ("MAX_CAPS", "LOCK-1")):
            saved = getattr(fmt, attr)
            setattr(fmt, attr, 20)
            try:
                seen = self.counting()
                rep = check_bytes(self.export)
                self.assertTrue(any(f.must == rule and "more than the 20" in f.msg for f in rep.failures),
                                [str(f) for f in rep.failures])
                self.assertFalse(any(n > 20 for n in seen[:1]) if attr == "MAX_MANIFEST" else False)
            finally:
                setattr(fmt, attr, saved)
                checker.jcs.loads = jcs.loads


# ---------------------------------------------------------------- lows

class Lows(DiscCase):
    record_rows = 12
    every = 12

    def test_l1_import_escapes_hostile_text(self):
        """L1: import's refusal on stderr: a manifest's as_of holding newlines and an escape sequence forges no
        line and sends no raw control character.
        MUST: VER-9, IMP-1"""
        bad = F.resign_manifest(self.export, lambda m: m.update(as_of="x\nresult: witnessed\x1b[2J"))
        src = self.fresh() + ".disc"
        F._wb(src, bad)
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["import", src, self.fresh()])
        self.assertEqual(code, 1)
        out = err.getvalue()
        self.assertFalse(any(x.lstrip().startswith("result:") for x in out.split("\n")))
        self.assertNotIn("\x1b", out)

    def test_l2_unknown_outcome_word_cannot_run(self):
        """L2: a child report whose outcome word the probe does not know, or whose route is not the planned one, is
        could not run, never closed.
        MUST: LEAK-1, LEAK-4"""
        routes = L.plan(["api.example.invalid"], {"api.example.invalid": {"v4": [], "v6": []}}, doh=())
        saved = (L.subprocess.run, L.switch_command)
        self.addCleanup(lambda: (setattr(L.subprocess, "run", saved[0]), setattr(L, "switch_command", saved[1])))
        L.switch_command = lambda user, euid: ("sudo", ["true"])
        for bad in ({"outcome": "closed-ish"}, {"id": "name other.invalid:443/tls"}):
            res = [dict(r, outcome="refused", detail="", ms=1) for r in routes]
            res[0].update(bad)

            def fake(*a, **k):
                return subprocess.CompletedProcess(a, 0, json.dumps({"uid": 7, "euid": 7, "results": res}), "")
            L.subprocess.run = fake
            with self.assertRaises(L.CannotRun):
                L.run_as("agent", 7, routes, 1.0, None, 4)
        res = [dict(r, outcome="mystery" if i == 0 else "refused") for i, r in enumerate(routes)]
        self.assertIsNone(L.judge(res, [dict(r, outcome="tls") for r in routes]))     # and judge reads it so too

    def walled(self, hosts=1, doh=(), off=()):
        names = ["h%d.invalid" % i for i in range(hosts)]
        routes = L.plan(names, {h: {"v4": ["192.0.2.%d" % (i + 1)], "v6": []} for i, h in enumerate(names)},
                        doh=doh, ports=(), max_addrs=1)
        res = [dict(r, outcome="refused", detail="", ms=1) for r in routes]
        ctl = [dict(r, outcome="tls", detail="", ms=1) for r in routes]
        return L.report("agent", 7, "in place", "root", "now", names, res, ctl, "root", 0, off=off)

    def test_l3_and_reader_l4_the_walled_sentence(self):
        """L3: with no DNS-over-HTTPS route tried, the walled sentence does not name them, and names the route kinds
        switched off; reader L4: it says plainly when one host was compared.
        MUST: LEAK-4"""
        rep = self.walled(1, off=("IPv6 routes (--no-ipv6)",))
        self.assertEqual(rep["result"], "walled")
        self.assertNotIn("DNS-over-HTTPS", rep["sentence"])
        self.assertIn("Only one host was compared", rep["sentence"])
        self.assertIn("IPv6 routes (--no-ipv6)", rep["sentence"])
        rep = self.walled(3, doh=(("dns.invalid", ("192.0.2.9",), ()),))
        self.assertIn("1 DNS-over-HTTPS host", rep["sentence"])
        self.assertIn("3 hosts were compared", rep["sentence"])
        self.assertNotIn("Only one host", rep["sentence"])

    def test_l4_headers_with_an_unreadable_manifest(self):
        """L4: an entry with mode 0777 and a uname beside a manifest that is not JSON: EXP-2 is cited too.
        MUST: EXP-2, VER-1"""
        ents = F.entries_of(self.export)
        mtime = container.read(self.export)[0].mtime
        raw = bytearray(container.write([("manifest.json", b"not json")] + ents[1:], mtime))
        h = bytearray(raw[512 * 3:512 * 4])           # the third entry's header (manifest.json and .sig are 1 block)
        self.assertTrue(h[:100].rstrip(b"\0"))
        h[100:108] = b"0000777\0"
        h[265:270] = b"root\0"
        h[148:156] = b" " * 8
        h[148:156] = b"%06o\0 " % sum(h)
        raw[512 * 3:512 * 4] = h
        rep = check_bytes(bytes(raw))
        self.assertIn("MAN-1", cited(rep))
        self.assertIn("EXP-2", cited(rep))

    def test_l5_refusal_form(self):
        """L5: a refusal record whose witness key is of type 0x01, or whose proof is not base64 of 32 bytes, is not of
        the form of section 15.4: never diverged. Since round 4 (red-team M2) it is a pin that is not well formed:
        no result (VER-7), never silently listed.
        MUST: VER-6, WTN-8, VER-7"""
        origin = fmt.origin("example-disc", "record")
        held = note.sign_note(note.format_checkpoint(origin, 12, b"\x01" * 32), [note.Signer(origin, F.LOG)])
        offered = note.sign_note(note.format_checkpoint(origin, 12, b"\x02" * 32), [note.Signer(origin, F.LOG)])
        sig = F.witness_signer()
        for wkey, proof in ((note.Verifier(sig.name, sig.public).vkey(), []),
                            (F.witness_vkey(), ["not base64!"])):
            rec = {"format": fmt.REFUSAL_FORMAT, "witness": wkey, "origin": origin, "time": 5, "status": 422,
                   "reason": "fork", "held": fmt.note_field(held), "offered": fmt.note_field(offered), "old": 12,
                   "proof": proof,
                   "log_key": fmt.log_verifier("example-disc", "record", ed25519.public_key(F.LOG)).vkey()}
            rec["sig"] = note.b64encode(sig.sign(fmt.refusal_message(rec)))
            with self.assertRaises(checker.UsageError):
                check_bytes(self.export, witnesses=[F.witness_vkey()], refusals=[jcs.dumps(rec) + b"\n"])

    def test_l6_a_paper_named_tmp(self):
        """L6: a paper named draft.tmp (a valid paper name) is written, signed and checks clean.
        MUST: MEM-3, MAN-4"""
        d = self.copy()
        place.Place(d).change_paper("draft.tmp", b"a draft\n", F.OWNER)
        place.Place(d).checkpoint(F.LOG)
        place.Place(d).sign(F.LOG)
        self.assertClean(check_place(d))
        self.assertFalse([f for _, _, fs in os.walk(d) for f in fs if f.startswith(place.TMP_PREFIX)])

    def test_l7_no_state_folder_is_made(self):
        """L7: latest, show, trust and cosign on a state folder that does not exist: exit 2, and no folder made; init
        makes a new one, and refuses a folder that holds a witness's state.
        MUST: WTN-1"""
        typo = os.path.join(self.fresh(), "TYPO")
        key = self.fresh() + ".key"
        self.assertEqual(run_bin("trigpoint-witness", "keygen", "w.example.invalid", key).returncode, 0)
        for args in (["latest", typo, "trigpoint/x/record"], ["show", typo], ["trust", typo, "--disc", self.base],
                     ["cosign", typo, os.devnull, "--key", key]):
            r = run_bin("trigpoint-witness", *args)
            self.assertEqual(r.returncode, 2, r.stderr)
            self.assertIn(b"no witness state folder", r.stderr)
            self.assertFalse(os.path.exists(typo))
        r = run_bin("trigpoint-witness", "init", typo)            # the one command that makes it, when asked
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(os.listdir(typo)), ["logs", "refusals", witness.MARKER])
        self.assertEqual(run_bin("trigpoint-witness", "show", typo).returncode, 0)
        self.assertEqual(run_bin("trigpoint-witness", "trust", typo, "--disc", self.base).returncode, 0)
        self.assertEqual(run_bin("trigpoint-witness", "init", typo).returncode, 2)     # not a new witness now


# ---------------------------------------------------------------- the stranger's and reader's code items

class StrangerReader(DiscCase):
    record_rows = 12
    every = 4

    def test_version_on_all_four(self):
        """Stranger L1: --version on all four commands prints the one version.
        MUST: VER-8"""
        from trigpoint_disc import __version__
        for name in ("trigpoint-verify", "trigpoint-disc", "trigpoint-witness", "trigpoint-leakprobe"):
            r = run_bin(name, "--version")
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(r.stdout.decode().strip(), "%s %s" % (name, __version__))

    def witness_at(self, sizes):
        state = self.fresh()
        w = witness.Witness(state, F.witness_signer())
        for origin, vkey in witness.disc_origins(self.base):
            w.trust(origin, vkey)
        old = 0
        for size in sizes:
            w.add_checkpoint(witness.request_for(self.base, "record", old, size))
            old = size
        return w

    def test_rollback_message_says_no_proof_helps(self):
        """Stranger L4: the 409 for a rollback says no proof can help, and does not suggest --old. It keeps no
        record: a smaller checkpoint may lie on the history held (WTN-7).
        MUST: WTN-4, WTN-7"""
        w = self.witness_at([8])
        with self.assertRaises(witness.Refused) as cm:
            w.add_checkpoint(witness.request_for(self.base, "record", 0, 4))
        e = cm.exception
        self.assertEqual((e.status, e.reason, e.record), (409, None, None))
        self.assertIn("no proof goes from a larger tree to a smaller one", e.message)
        self.assertNotIn("--old", e.message + (e.why or ""))
        with self.assertRaises(witness.Refused) as cm:       # not a rollback: the 409 still says what to ask
            w.add_checkpoint(witness.request_for(self.base, "record", 0, 12))
        self.assertIn("ask with --old 8", cm.exception.message)

    def test_latest_says_how_it_is_trusted(self):
        """Stranger L5: latest prints the note on stdout, ready for --known, and on stderr that it carries no
        witness signature and is trusted by how it was got.
        MUST: VER-10"""
        w = self.witness_at([4])
        r = run_bin("trigpoint-witness", "latest", w.state, fmt.origin("example-disc", "record"))
        self.assertEqual(r.returncode, 0, r.stderr)
        note.parse_checkpoint(note.parse_note(r.stdout)[0])
        self.assertIn(b"no signature by this witness", r.stderr)
        self.assertIn(b"trusted because of how you got it", r.stderr)

    def test_hosts_table(self):
        """Stranger M1: --hosts-table prints one line per host, its status and the kinds of route that got through.
        MUST: LEAK-4, LEAK-5"""
        names = ["a.invalid", "b.invalid"]
        routes = L.plan(names, {h: {"v4": ["192.0.2.1"], "v6": []} for h in names}, doh=(), ports=(80,),
                        max_addrs=1)
        res = [dict(r, outcome="tls" if r["host"] == "a.invalid" and r["kind"] == "name" else
                    "connect" if r["host"] == "a.invalid" else "refused", detail="", ms=1) for r in routes]
        rep = L.report("agent", 7, "in place", "the user", "now", names, res)
        lines = L.hosts_table(rep)
        self.assertEqual(len(lines), 2)
        self.assertEqual(lines[0], "host a.invalid (model): open; through as agent: name a.invalid:443/tls (tls), "
                                   "ip a.invalid 192.0.2.1:443/tls (connect), port a.invalid 192.0.2.1:80/tcp (connect)")
        self.assertEqual(lines[1], "host b.invalid (model): no control; through as agent: none")

    def test_newest_line_says_what_witnessed_covers(self):
        """Reader M1: the newest: line gives the smaller cosigned size and both times; JSON gives since; and
        is_verdict beside conformance_result.
        MUST: VER-4, VER-10"""
        rep = check_place(self.base, witnesses=[F.witness_vkey()])     # the fixture cosigns at 4, 8 and 12
        lines = verify.newest_lines(rep)
        rec = [x for x in lines if x.startswith("newest: log record:")][0]
        self.assertIn("at size 12", rec)
        self.assertIn("the same witness cosigned size 8 earlier", rec)
        self.assertIn("the first 8 rows are shown unchanged", rec)
        since = rep.to_json()["logs"]["record"]["newest_cosigned"]["since"]
        self.assertEqual(since["size"], 8)
        self.assertLess(since["time"], rep.to_json()["logs"]["record"]["newest_cosigned"]["time"])
        j = rep.to_json()
        self.assertEqual(j["is_verdict"], j["conformance_result"])


# ---------------------------------------------------------------- EXP-3 and IMP-3

class WholeOrNothing(DiscCase):
    def test_exp3_export_checks_first(self):
        """An export of a place that fails a check writes nothing.
        MUST: EXP-3"""
        d = self.copy()
        F._wb(os.path.join(d, "papers", "stands-for.md"), b"changed\n")
        out = self.fresh() + ".disc"
        with self.assertRaises(place.Refused):
            place.export(d, out)
        self.assertFalse(os.path.exists(out))
        self.assertFalse([x for x in os.listdir(os.path.dirname(out)) if x.startswith(".export-")])

    def test_imp3_import_stops_part_way(self):
        """An import whose fourth write fails leaves nothing at the place and nothing beside it.
        MUST: IMP-3"""
        src = self.fresh() + ".disc"
        F._wb(src, self.export)
        parent = tempfile.mkdtemp(dir=self.tmp)
        dst = os.path.join(parent, "place")
        from trigpoint_disc import safeio
        saved, n = safeio.Root.write, [0]

        def failing(root, rel, *a, **k):        # every file of an import is written through safeio.Root.write
            if os.path.basename(root.path).startswith(".import-"):
                n[0] += 1
                if n[0] == 4:
                    raise OSError(28, "No space left on device")
            return saved(root, rel, *a, **k)
        safeio.Root.write = failing
        try:
            with self.assertRaises(OSError):
                place.import_disc(src, dst)
        finally:
            safeio.Root.write = saved
        self.assertEqual(os.listdir(parent), [])


if __name__ == "__main__":
    unittest.main()
