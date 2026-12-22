# SPDX-License-Identifier: Apache-2.0
"""Round 4's fix wave: one test (or a close group) per finding of the red-team report (M1 to M7, L1 to L7), the
reader's M1 (the empty log), and the stranger's L4 to L6, each naming the requirements it holds the code to. Each
fails on the code before the fix.

Every key here is a TEST KEY (tests/fixture.py), or made fresh and thrown away. The one test
that opens a connection (M4) opens it on loopback only, to a listener the test itself runs."""
import json
import os
import pwd
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import cli, container, ed25519, fmt, jcs, leakprobe as L, merkle, note, place, verify, witness

from . import fixture as F
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
ORIGIN = fmt.origin("example-disc", "record")
LOG_SIGNER = note.Signer(ORIGIN, F.LOG)
LOG_VKEY = note.Verifier(ORIGIN, ed25519.public_key(F.LOG)).vkey()
OWNER_VKEY = note.Verifier(fmt.owner_key_name("example-disc"), ed25519.public_key(F.OWNER)).vkey()


def run_bin(name, *args, stdin=b"", env=None):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + list(args), input=stdin,
                          capture_output=True, timeout=300, env=env)


def check_bytes(data, **kw):
    disc, rep = checker.read_export(data)
    return checker.check(disc, rep, **kw)


def check_place(path, **kw):
    disc, rep = checker.read_place(path)
    return checker.check(disc, rep, **kw)


def snapshot(root):
    out = {}
    for top, dirs, files in os.walk(root):
        for d in dirs:
            out[os.path.relpath(os.path.join(top, d), root) + "/"] = None
        for f in files:
            with open(os.path.join(top, f), "rb") as fh:
                out[os.path.relpath(os.path.join(top, f), root)] = fh.read()
    return out


def hostile(n):
    """The red-team's text: past 64 brackets, then a string that never closes, full of escaped quotes."""
    return ("[]" * 65 + '"' + '\\"' * n).encode()


def ref_too_deep(text):
    """A plain reference: walk every character, tracking strings and escapes."""
    depth = most = 0
    in_string = escaped = False
    for c in text:
        if in_string:
            if escaped:
                escaped = False
            elif c == "\\":
                escaped = True
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
        elif c in "[{":
            depth += 1
            most = max(most, depth)
        elif c in "]}":
            depth -= 1
    return most > jcs.MAX_DEPTH


class M1DepthScan(DiscCase):
    record_rows = 12
    every = 4

    def setUp(self):
        # a guard first, so that a quadratic scan fails here in seconds rather than hang on the larger texts below
        t = time.monotonic()
        with self.assertRaises(jcs.JCSError):
            jcs.loads(hostile(1 << 13), ints_only=True)
        self.assertLess(time.monotonic() - t, 0.25, "the depth scan is not linear: 16 KiB took over 0.25 s")

    def test_m1_a_row_at_the_bound_in_under_a_second(self):
        """M1: the depth scan is linear: the red-team's row, at the 1 MiB bound, is read (and refused) in well under a
        second, and doubling the text does not quadruple the time.
        MUST: JCS-2, ROW-2"""
        n = (fmt.MAX_ROW - 140) // 2
        data = hostile(n)
        self.assertLessEqual(len(data), fmt.MAX_ROW)
        t = time.monotonic()
        with self.assertRaises(jcs.JCSError):
            jcs.loads(data, ints_only=True)
        self.assertLess(time.monotonic() - t, 1.0)
        times = []
        for k in (1 << 17, 1 << 18, 1 << 19):
            t = time.monotonic()
            with self.assertRaises(jcs.JCSError):
                jcs.loads(hostile(k), ints_only=True)
            times.append(time.monotonic() - t)
        self.assertLess(times[2], 8 * times[0] + 0.2)         # linear would be 4x; quadratic 16x

    def test_m1_every_json_path_takes_the_hostile_text_in_step(self):
        """M1: every reader of JSON in the format goes through the same scan: a row, the manifest, lock/caps.json, a
        refusal record (a usage error, VER-7) each take the hostile text without a hang.
        MUST: JCS-2, VER-7"""
        big = hostile(1 << 18)
        # a row: appended to the record log of an export
        ents = F.entries_of(self.export)
        ents = [(n, b + big + b"\n" if n == "logs/record.jsonl" else b) for n, b in ents]
        t = time.monotonic()
        rep = check_bytes(F.repack(ents, self.export))
        self.assertEqual(rep.result, "fails")
        # the manifest
        rep2 = check_bytes(F.repack([("manifest.json", big)] + F.entries_of(self.export)[1:], self.export))
        self.assertEqual(rep2.result, "fails")
        # a refusal record
        with self.assertRaises(checker.UsageError):
            check_bytes(self.export, refusals=[big])
        # lock/caps.json in a place
        d = self.copy()
        F._wb(os.path.join(d, "lock", "caps.json"), big)
        self.assertEqual(check_place(d).result, "fails")
        self.assertLess(time.monotonic() - t, 30)

    def test_m1_the_count_matches_a_plain_reference(self):
        """M1: the linear scan counts exactly as a character-by-character walk does, on every text json accepts.
        MUST: JCS-2"""
        rnd = random.Random(4)
        leaves = ['1', '"x\\\\"', '"[{\\"]"', '"\\\\\\""', 'true', '"\\\\"', '"}}}"', '"\\u005b"']

        def gen(depth):
            r = rnd.random()
            if depth > 70 or r < 0.3:
                return rnd.choice(leaves)
            if r < 0.65:
                return "[" + ",".join(gen(depth + 1) for _ in range(rnd.randint(0, 3))) + "]"
            return "{" + ",".join('"k%d\\\\":%s' % (i, gen(depth + 1)) for i in range(rnd.randint(0, 3))) + "}"
        n = 0
        for _ in range(1500):
            k = rnd.randint(0, 70)
            text = "[" * k + gen(rnd.randint(-10, 64)) + "]" * k
            try:
                json.loads(text)
            except (ValueError, RecursionError):
                continue
            n += 1
            self.assertEqual(jcs._too_deep(text), ref_too_deep(text), text[:120])
        self.assertGreater(n, 1000)

    def test_m1_a_long_integer_is_refused_before_it_is_read(self):
        """M1, the general check: an integer of 100,000 digits is refused (JCS-3) without int() reading it, whose cost
        grows faster than its length on interpreters without a digit limit.
        MUST: JCS-3"""
        t = time.monotonic()
        with self.assertRaises(jcs.JCSError) as e:
            jcs.loads(b"[" + b"7" * 100000 + b"]", ints_only=True)
        self.assertEqual(e.exception.rule, "JCS-3")
        self.assertLess(time.monotonic() - t, 0.5)


class M2SizeBound(DiscCase):
    record_rows = 30
    every = 10

    def witness_at(self, size, root):
        st = os.path.join(self.fresh(), "state")
        clock = [1000]

        def tick():
            clock[0] += 5
            return clock[0]
        w = witness.Witness(st, F.witness_signer(), clock=tick)
        w.trust(ORIGIN, LOG_VKEY)
        w.cosign(note.sign_note(note.format_checkpoint(ORIGIN, size, root), [LOG_SIGNER]), 0)
        return w, st

    def test_m2_an_old_size_beyond_the_bound_is_refused_and_writes_nothing(self):
        """M2: a request whose old size is above 2^53 - 1 is refused (400) before anything is written: no refusal
        record, no change to the state, so no record the checker cannot read is ever made.
        MUST: WTN-3, WTN-7, WTN-8"""
        w, st = self.witness_at(20, bytes([1]) * 32)
        fork = note.sign_note(note.format_checkpoint(ORIGIN, 20, bytes([2]) * 32), [LOG_SIGNER])
        before = snapshot(st)
        for old in (2 ** 53, 2 ** 64 - 1):
            with self.subTest(old=old):
                with self.assertRaises(witness.Refused) as e:
                    w.add_checkpoint(witness.make_request(old, [], fork))
                self.assertEqual(e.exception.status, 400)
                self.assertIsNone(e.exception.record)
                with self.assertRaises(witness.Refused) as e:
                    w.cosign(fork, old)
                self.assertEqual(e.exception.status, 400)
                self.assertEqual(snapshot(st), before)
        # at the bound itself the request is read, and the fork's record is one the checker reads back
        with self.assertRaises(witness.Refused) as e:
            w.cosign(fork, 2 ** 53 - 1)
        self.assertEqual(e.exception.status, 400)              # old > size: step 3, with a record (a fork)
        with open(e.exception.record, "rb") as f:
            rec = f.read()
        self.assertEqual(jcs.loads(rec[:-1], ints_only=True)["old"], 2 ** 53 - 1)
        checker._parse_refusal(rec, 0)

    def test_m2_every_record_the_witness_writes_reads_back(self):
        """M2: every refusal record the witness can write, for each reason and old sizes from 0 to the bound, is in
        the form of section 15.4 as the checker reads it; jcs.dumps with ints_only raises rather than round.
        MUST: WTN-8, JCS-3, VER-6"""
        t = merkle.Tree()
        for i in range(40):
            t.append(b"row %d" % i)
        n = 0
        for reason, size, root in ((None, 10, t.root(10)), ("fork", 20, bytes([9]) * 32),
                                   ("inconsistent", 30, bytes([8]) * 32)):
            for old in (0, 10, 20, 30, 2 ** 53 - 1):
                w, st = self.witness_at(20, t.root(20))
                offered = note.sign_note(note.format_checkpoint(ORIGIN, size, root), [LOG_SIGNER])
                proof = t.consistency_proof(20, 30) if reason == "inconsistent" else []
                try:
                    w.cosign(offered, old, proof)
                except witness.Refused as e:
                    self.assertTrue(reason or not e.record)      # a rollback keeps no record (WTN-7)
                    if e.record:
                        with open(e.record, "rb") as f:
                            r = checker._parse_refusal(f.read(), 0)
                        self.assertEqual(r.rec["reason"], reason)
                        n += 1
        self.assertGreaterEqual(n, 6)
        for bad in (2 ** 53, -(2 ** 53), 1.5):
            with self.assertRaises(jcs.JCSError):
                jcs.dumps({"old": bad}, ints_only=True)
        self.assertEqual(jcs.dumps({"old": 2 ** 53}), b'{"old":9007199254740992}')    # full RFC 8785 unchanged

    def test_m2_an_unreadable_refusal_is_a_usage_error(self):
        """M2: a --refusal file the checker cannot read is a usage error (exit 2, VER-7), never ignored: the
        red-team's spoiled record (old written as a double) included.
        MUST: VER-7, VER-8, VER-6"""
        w, st = self.witness_at(20, bytes([1]) * 32)
        with self.assertRaises(witness.Refused) as e:
            w.cosign(note.sign_note(note.format_checkpoint(ORIGIN, 20, bytes([2]) * 32), [LOG_SIGNER]), 20)
        with open(e.exception.record, "rb") as f:
            good = f.read()
        spoiled = good.replace(b'"old":20', b'"old":18446744073709552000')
        path = os.path.join(self.fresh())
        os.makedirs(path)
        disc = os.path.join(path, "d.disc")
        F._wb(disc, self.export)
        for name, data in (("spoiled", spoiled), ("junk", b"\xff\xfe"), ("empty", b""), ("array", b"[]\n"),
                           ("two newlines", good + b"\n")):
            with self.subTest(name=name):
                rp = os.path.join(path, name.replace(" ", "-") + ".json")
                F._wb(rp, data)
                with self.assertRaises(checker.UsageError):
                    check_bytes(self.export, witnesses=[F.witness_vkey()], refusals=[data])
                r = run_bin("trigpoint-verify", disc, "--witness", F.witness_vkey(), "--refusal", rp)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertNotIn(b"result:", r.stdout)
                self.assertIn(b"--refusal file 1", r.stderr)

    def test_l1_a_checkpoint_beyond_the_bound_leaves_state_readable(self):
        """L1: a checkpoint of size 2^53 or more is refused (400); the state the witness holds still reads back.
        MUST: WTN-3, WTN-2"""
        w, st = self.witness_at(20, bytes([1]) * 32)
        before = snapshot(st)
        for size in (2 ** 53, 2 ** 60):
            with self.assertRaises(witness.Refused) as e:
                w.cosign(note.sign_note(note.format_checkpoint(ORIGIN, size, bytes([7]) * 32), [LOG_SIGNER]), 20)
            self.assertEqual(e.exception.status, 400)
        self.assertEqual(snapshot(st), before)
        self.assertEqual(run_bin("trigpoint-witness", "show", st).returncode, 0)
        self.assertEqual(run_bin("trigpoint-witness", "latest", st, ORIGIN).returncode, 0)


class M3ManifestSig(DiscCase):
    record_rows = 12
    every = 4

    def test_m3_only_the_owners_line(self):
        """M3: manifest.sig holds exactly the owner's line: a line by any other key fails MSIG-2, and import writes
        nothing; an honest export still passes.
        MUST: MSIG-2, IMP-1"""
        ents = F.entries_of(self.export)
        stranger = note.Signer("nobody", F.OTHER)
        text, _ = note.parse_note(ents[1][1])
        extra = note.parse_note(note.sign_note(text, [stranger]))[1][0].raw
        smuggled = b"\xe2\x80\x94 nobody " + note.b64encode(b"\0\0\0\1" + os.urandom(3000)).encode() + b"\n"
        self.assertIn(check_bytes(self.export, owner=OWNER_VKEY, witnesses=[F.witness_vkey()]).result,
                      ("witnessed", "consistent-unwitnessed"))
        for name, line in (("a real signature by another key", extra), ("unsigned bytes", smuggled)):
            with self.subTest(name=name):
                data = F.repack([ents[0], ("manifest.sig", ents[1][1] + line)] + ents[2:], self.export)
                rep = check_bytes(data, owner=OWNER_VKEY, witnesses=[F.witness_vkey()])
                self.assertFails(rep, "MSIG-2", text="other than the log key")
                tmp = self.fresh()
                os.makedirs(tmp)
                src = os.path.join(tmp, "in.disc")
                F._wb(src, data)
                with self.assertRaises(place.Refused):
                    place.import_disc(src, os.path.join(tmp, "place"))
                self.assertEqual(sorted(os.listdir(tmp)), ["in.disc"])


class M4M5L7Probe(unittest.TestCase):
    def R(self, host, kind, outcome, group="model", proto="tls", addr=None, port=443):
        r = L._route(kind, group, proto, host, addr, port)
        r.update(outcome=outcome, detail="", ms=1)
        return r

    def test_m4_accept_then_close_is_open(self):
        """M4: a listener that accepts a connection and closes it at once gives that route through
        (connect-tls-failed), and the probe exits 1 (open), never dies on SIGPIPE. Loopback only.
        MUST: LEAK-4, LEAK-5"""
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(64)
        port = srv.getsockname()[1]
        stop = []

        def accept():
            while not stop:
                try:
                    c, _ = srv.accept()
                    c.close()
                except OSError:
                    return
        threading.Thread(target=accept, daemon=True).start()
        tmp = tempfile.mkdtemp(prefix="tp-r4-")
        try:
            hosts, doh = os.path.join(tmp, "hosts"), os.path.join(tmp, "doh")
            F._wt(hosts, "localhost\n")
            F._wt(doh, "")
            env = dict(os.environ, AGENT=pwd.getpwuid(os.geteuid()).pw_name)
            for _ in range(3):
                r = run_bin("trigpoint-leakprobe", "--hosts", hosts, "--doh", doh, "--no-ipv6", "--ports", "",
                            "--max-addrs", "1", "--timeout", "2", "--port", str(port), env=env)
                self.assertEqual(r.returncode, 1, r.stderr[-400:])
                rep = json.loads(r.stdout)
                self.assertEqual(rep["result"], "open")
                self.assertTrue(rep["through"])
                self.assertTrue(all(x["outcome"] in L.THROUGH for x in rep["routes"] if x["id"] in rep["through"]))
        finally:
            stop.append(1)
            srv.close()
            shutil.rmtree(tmp, ignore_errors=True)

    def test_m4_sigpipe_is_left_alone_until_the_report(self):
        """M4: the probe does not set SIGPIPE to its default before it tries routes (only before it writes).
        MUST: LEAK-5"""
        import inspect
        src = inspect.getsource(L.main) + inspect.getsource(L.probe) + inspect.getsource(L.run_routes)
        self.assertNotIn("SIG_DFL", src)
        self.assertIn("_quiet_pipe()", inspect.getsource(L.main))

    def test_m5_no_address_is_not_tried_never_walled(self):
        """M5: a host whose every agent route ended in no-address was not tried: never walled, and the verdict with
        no other host compared is not walled; with one host really compared the sentence counts the one not tried.
        MUST: LEAK-4"""
        a = [self.R("a", "name", "timeout"), self.R("a", "ip", "timeout", addr="192.0.2.1"),
             self.R("x", "name", "no-address")]
        c = [self.R("a", "name", "timeout"), self.R("a", "ip", "timeout", addr="192.0.2.1"),
             self.R("x", "name", "tls")]
        hs = {h["host"]: h["status"] for h in L.host_status(a, c)}
        self.assertEqual(hs, {"a": "no control", "x": "not tried"})
        self.assertEqual(L.judge(a, c), "closed-uncontrolled")
        rep = L.report("agent", 1, "t", "t", "t", ["a", "x"], a, c, "root", 0)
        self.assertIn("not tried", rep["sentence"])
        self.assertNotIn("walled:", rep["sentence"])
        # one host walled for real, one not tried: walled, and the sentence says one was not tried
        a2 = [self.R("a", "name", "refused"), self.R("x", "name", "no-address")]
        c2 = [self.R("a", "name", "tls"), self.R("x", "name", "tls")]
        self.assertEqual(L.judge(a2, c2), "walled")
        rep = L.report("agent", 1, "t", "t", "t", ["a", "x"], a2, c2, "root", 0)
        self.assertIn("1 host was compared: 1 walled, 0 no control", rep["sentence"])
        self.assertIn("1 not tried", rep["sentence"])
        self.assertEqual({h["host"]: h["status"] for h in rep["hosts"]}, {"a": "walled", "x": "not tried"})

    def test_l7_a_host_named_twice_counts_once(self):
        """L7: a host the list repeats is counted once, in the sentence and in model_hosts.
        MUST: LEAK-4, LEAK-5"""
        a = [self.R("a", "name", "refused"), self.R("x", "name", "refused")]
        c = [self.R("a", "name", "tls"), self.R("x", "name", "refused")]
        rep = L.report("agent", 1, "t", "t", "t", ["a", "a", "x"], a, c, "root", 0)
        self.assertEqual(rep["model_hosts"], 2)
        self.assertIn("2 model API hosts", rep["sentence"])
        self.assertNotIn("3 model API hosts", rep["sentence"])

    def test_stranger_l4_one_name_per_route(self):
        """Stranger L4: the host lines name each route by the same id the sentence and the through list use.
        MUST: LEAK-5"""
        routes = L.plan(["a.invalid"], {"a.invalid": {"v4": ["192.0.2.1"], "v6": []}}, doh=(), ports=(80,),
                        max_addrs=1)
        res = [dict(r, outcome="connect" if r["kind"] == "port" else "refused", detail="", ms=1) for r in routes]
        rep = L.report("agent", 7, "in place", "the user", "now", ["a.invalid"], res)
        line = L.hosts_table(rep)[0]
        for rid in rep["through"]:
            self.assertIn(rid, line)
            self.assertIn(rid, rep["sentence"])
        self.assertIn("port a.invalid 192.0.2.1:80/tcp (connect)", line)


class WitnessLows(DiscCase):
    record_rows = 12
    every = 4

    def test_l2_cosign_refuses_a_folder_that_is_not_a_state(self):
        """L2: cosign (and every command but init) refuses a folder without the marker init writes, and writes
        nothing in it; init writes the marker.
        MUST: WTN-1"""
        tmp = self.fresh()
        folder = os.path.join(tmp, "some-folder")
        os.makedirs(folder)
        F._wt(os.path.join(folder, "keep.txt"), "x")
        key = os.path.join(tmp, "w.key")
        self.assertEqual(run_bin("trigpoint-witness", "keygen", "w.example.invalid", key).returncode, 0)
        req = os.path.join(tmp, "req")
        F._wb(req, witness.make_request(0, [], place.Place(self.base).read("witness/record/4.note")))
        for args in (["cosign", folder, req, "--key", key], ["trust", folder, "--disc", self.base],
                     ["show", folder], ["latest", folder, ORIGIN]):
            with self.subTest(cmd=args[0]):
                r = run_bin("trigpoint-witness", *args)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertEqual(sorted(os.listdir(folder)), ["keep.txt"])
        with self.assertRaises(ValueError):
            witness.Witness(folder, F.witness_signer(), create=False)
        self.assertEqual(sorted(os.listdir(folder)), ["keep.txt"])
        st = os.path.join(tmp, "state")
        self.assertEqual(run_bin("trigpoint-witness", "init", st).returncode, 0)
        with open(os.path.join(st, witness.MARKER), "rb") as f:
            self.assertEqual(f.read(), witness.MARKER_TEXT)
        self.assertEqual(run_bin("trigpoint-witness", "trust", st, "--disc", self.base).returncode, 0)

    def test_l3_trust_disc_is_all_or_none(self):
        """L3: trust --disc checks every origin first: a disc whose manifest names a log it does not have trusts
        nothing; one log held with another key stops the others too.
        MUST: WTN-1, PWIT-1"""
        def evil(m):
            m["parts"]["witness"]["logs"]["x/y.z"] = {"rows": 0, "checkpoints": []}
        tmp = self.fresh()
        os.makedirs(tmp)
        p = os.path.join(tmp, "evil.disc")
        F._wb(p, F.resign_manifest(self.export, evil))
        st = os.path.join(tmp, "st")
        witness.make_state(st)
        r = run_bin("trigpoint-witness", "trust", st, "--disc", p)
        self.assertEqual(r.returncode, 1, r.stderr)       # a refusal by a rule (PWIT-1, WTN-1): 1 since round 4
        self.assertEqual(os.listdir(os.path.join(st, "logs")), [])
        # another log key already held for lock: nothing new is trusted
        st2 = os.path.join(tmp, "st2")
        w = witness.Witness(st2, F.witness_signer())
        lock = fmt.origin("example-disc", "lock")
        w.trust(lock, note.Verifier(lock, ed25519.public_key(F.OTHER)).vkey())
        r = run_bin("trigpoint-witness", "trust", st2, "--disc", self.base)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertEqual(w.origins(), [lock])


class WriterLows(DiscCase):
    record_rows = 12
    every = 4

    def test_l4_export_leaves_no_temporary_file(self):
        """L4: export to a path that is a folder fails and leaves no temporary file beside it.
        MUST: EXP-3"""
        tmp = self.fresh()
        os.makedirs(os.path.join(tmp, "full"))
        before = sorted(os.listdir(tmp))
        with self.assertRaises(OSError):
            place.export(self.base, os.path.join(tmp, "full"))
        self.assertEqual(sorted(os.listdir(tmp)), before)

    def test_l5_keygen_writes_both_files_or_neither(self):
        """L5: keygen --out with NAME.vkey already there writes no private key.
        MUST: KEY-1"""
        tmp = self.fresh()
        os.makedirs(tmp)
        F._wt(os.path.join(tmp, "k.vkey"), "x")
        r = run_bin("trigpoint-disc", "keygen", "--disc", "d", "--out", os.path.join(tmp, "k"))
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(sorted(os.listdir(tmp)), ["k.vkey"])
        r = run_bin("trigpoint-disc", "keygen", "--disc", "d", "--out", os.path.join(tmp, "j"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(os.listdir(tmp)), ["j.key", "j.vkey", "k.vkey"])


class EmptyLogs(DiscCase):
    """Reader M1: an empty log has no result of its own and is left out of the disc's."""
    record_rows = 12
    every = 4

    def test_reader_m1_a_cosignature_at_zero_never_makes_witnessed(self):
        """An empty log cosigned at size 0 is shown empty, not witnessed; a disc of empty logs is at most
        consistent-unwitnessed, and unanchored with no pins.
        MUST: VER-4, VER-3"""
        def info(rows, cosigned=None):
            i = checker.LogInfo("x")
            i.count = rows
            i.checkpoints = {0: None} if not rows else {rows: None}
            i.cosigned = {"w": cosigned or {}}
            return i
        empty = info(0, {0: 5})
        self.assertEqual(checker._log_status(empty), checker.EMPTY)
        self.assertEqual(checker._log_status(empty, pinned=True), checker.EMPTY)
        rep = checker.Report()
        rep.logs = {"a": empty, "b": info(0)}
        for i in rep.logs.values():
            i.status = checker._log_status(i)
        self.assertEqual(checker._disc_result(rep), "unanchored")
        rep.pinned = True
        self.assertEqual(checker._disc_result(rep), "consistent-unwitnessed")

    def test_reader_m1_an_agent_disc_with_an_empty_growth_log(self):
        """A disc whose growth log is empty and has no cosignature is witnessed through its other logs (before, the
        empty log needed a cosignature at 0, or it pulled the disc down to unanchored).
        MUST: VER-4, VER-3"""
        d = os.path.join(self.fresh(), "p")
        F.build(d, record_rows=12, every=4, growth=False, cosign=False)
        p = place.Place(d)
        for log in ("record", "lock"):
            sizes = p.checkpoint_sizes(log)
            if len(sizes) < 2:
                n = len(p.rows(log))
                p.append(log, "step", {"i": n}, F.t(10 ** 7 + n)) if log == "record" else None
            for k, s in enumerate(p.checkpoint_sizes(log)):
                F._cosign(p, log, s, 1764500000 + k)
        p.sign(F.LOG)
        rep = check_place(d, witnesses=[F.witness_vkey()])
        self.assertEqual(rep.logs["growth"].count, 0)
        self.assertEqual(rep.logs["growth"].status, checker.EMPTY)
        self.assertEqual(rep.logs["record"].status, "witnessed")
        if rep.logs["lock"].status == "witnessed":
            self.assertEqual(rep.result, "witnessed")
        else:
            self.assertEqual(rep.result, rep.logs["lock"].status)
        out = verify.render(rep, d)
        self.assertIn("log growth: 0 rows", out)
        self.assertIn("empty: no result of its own", out)
        self.assertEqual(rep.to_json()["logs"]["growth"]["status"], "empty")

class StrangerNotes(DiscCase):
    record_rows = 30
    every = 10

    def test_stranger_l5_a_note_for_the_logs_with_no_known(self):
        """Stranger L5: --known for some logs and not others: a note names the logs with no pin.
        MUST: VER-10, VER-5"""
        known = place.Place(self.base).read("witness/growth/%d.note" % place.Place(self.base).checkpoint_sizes(
            "growth")[-1])
        rep = check_bytes(self.export, known=[known])
        hits = [n for n in rep.notes if n.startswith("you gave --known for log growth but none for logs lock, record")]
        self.assertEqual(len(hits), 1, rep.notes)
        rep = check_bytes(self.export)
        self.assertFalse([n for n in rep.notes if "you gave --known" in n])

    def test_stranger_l6_quiet_on_diverged_gives_the_first_reason(self):
        """Stranger L6: --quiet on a diverged disc prints its first diverged: line before the result line.
        MUST: VER-11, VER-9"""
        tmp = self.fresh()
        os.makedirs(tmp)
        disc = os.path.join(tmp, "d.disc")
        F._wb(disc, self.export)
        other = note.Verifier(fmt.owner_key_name("example-disc"), ed25519.public_key(F.OTHER)).vkey()
        r = run_bin("trigpoint-verify", disc, "--owner", other, "--quiet")
        self.assertEqual(r.returncode, 3)
        lines = r.stdout.decode().splitlines()
        self.assertEqual(len(lines), 2, lines)
        self.assertTrue(lines[0].startswith("diverged: ") and lines[0].endswith("[VER-2]"), lines)
        self.assertEqual(lines[1], "result: diverged")


if __name__ == "__main__":
    unittest.main()
