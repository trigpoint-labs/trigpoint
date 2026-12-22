# SPDX-License-Identifier: Apache-2.0
"""Round 5's red-team fix wave: one test (or a close group) per finding of the round 5 red-team report that applies
to v0.1 as it now stands (H1, M2 to M7, L1 to L3, L5 to L7 and the manifest half of L10; the sealed-run profile's
own findings are in tests/test_sealed_run.py), each naming the requirements it holds the code to. Each fails on the code before the
fix.

Every key here is a TEST KEY (tests/fixture.py), or made fresh and thrown away. The tests that open a connection
open it on loopback only, to a listener the test itself runs."""
import errno
import json
import os
import pwd
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import tracemalloc
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import ed25519, fmt, jcs, leakprobe as L, merkle, note, place
from trigpoint_disc import roles as R

from . import fixture as F
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
DISC = "example-disc"
OWNER_VKEY = note.Verifier(fmt.owner_key_name(DISC), ed25519.public_key(F.OWNER)).vkey()
OWNER_B64 = note.b64encode(ed25519.public_key(F.OWNER))


def run_bin(name, *args, stdin=b"", env=None, cwd=None):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + list(args), input=stdin,
                          capture_output=True, timeout=300, env=env, cwd=cwd)


def check_place(path, **kw):
    disc, rep = checker.read_place(path)
    return checker.check(disc, rep, **kw)


def last_line(out):
    return out.decode().strip().split("\n")[-1]


class H1PinIsNeverAFileWhenItIsAKey(DiscCase):
    """H1: a pin typed as a literal key is that key: a file planted under the same name is never read in its place."""
    record_rows = 12
    every = 4

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        # the attacker's disc: same id, the attacker's own owner, log and witness keys, cosigned by that "witness"
        cls.evil_owner, evil_log = F.test_seed("r5 attacker owner"), F.test_seed("r5 attacker log")
        cls.evil_wit = F.test_seed("r5 attacker witness")
        pl = os.path.join(cls.tmp, "evil")
        p = place.Place.create(pl, DISC, cls.evil_owner, evil_log, {"charter.md": b"# Charter\n"}, F.CAPS,
                               F.REFLECTION, F.HARNESS, F.BRAIN, F.t(0))
        ws = note.Signer(F.WITNESS_NAME, cls.evil_wit)
        for log in p.logs():
            for s in p.checkpoint_sizes(log):
                text, _ = note.parse_note(p.read(fmt.checkpoint_path(log, s)))
                p.add_cosignature(log, s, note.cosign(text, ws, 1764500000 + s))
        p.sign(evil_log)
        cls.evil = os.path.join(cls.tmp, "evil.disc")
        place.export(pl, cls.evil)

    def plant(self):
        d = self.fresh()
        os.makedirs(d)
        evil_owner = note.Verifier(fmt.owner_key_name(DISC), ed25519.public_key(self.evil_owner)).vkey()
        evil_wit = note.Verifier(F.WITNESS_NAME, ed25519.public_key(self.evil_wit), note.ALG_COSIGNATURE_V1).vkey()
        for name, content in ((OWNER_VKEY, evil_owner), (F.witness_vkey(), evil_wit),
                              (OWNER_B64, note.b64encode(ed25519.public_key(self.evil_owner)))):
            f = os.path.join(d, name)
            os.makedirs(os.path.dirname(f), exist_ok=True)
            F._wt(f, content + "\n")
        self.assertTrue(os.path.isfile(os.path.join(d, OWNER_VKEY)))
        return d

    def test_h1_a_planted_file_never_overrides_a_literal_key(self):
        """H1: in a folder holding files named exactly as the genuine keys (and holding the attacker's), the genuine
        keys typed as literals are read as keys: the attacker's disc is diverged (exit 3), with the verifier-key and
        the 44-character forms of --owner alike, never witnessed.
        MUST: VER-7, VER-2, VER-8"""
        d = self.plant()
        r = run_bin("trigpoint-verify", self.evil, "--owner", OWNER_VKEY, "--witness", F.witness_vkey(), cwd=d)
        self.assertEqual(r.returncode, 3, r.stdout.decode()[-600:])
        self.assertEqual(last_line(r.stdout), "result: diverged")
        self.assertNotIn(b"owner key you pinned with --owner;", r.stdout)
        r = run_bin("trigpoint-verify", self.evil, "--owner", OWNER_B64, cwd=d)
        self.assertEqual((r.returncode, last_line(r.stdout)), (3, "result: diverged"))

    def test_h1_import_reads_the_literal_too(self):
        """H1: trigpoint-disc import with the genuine --owner literal, in the planted folder, refuses the attacker's
        disc and writes nothing.
        MUST: IMP-1, VER-7"""
        d = self.plant()
        target = os.path.join(self.fresh())
        r = run_bin("trigpoint-disc", "import", self.evil, target, "--owner", OWNER_VKEY, cwd=d)
        self.assertEqual(r.returncode, 3, r.stderr)        # diverged: exit 3, as trigpoint-verify (n1 stranger L4)
        self.assertIn(b"diverged", r.stderr)
        self.assertFalse(os.path.exists(target))

    def test_h1_the_rule(self):
        """H1: the form decides, not the file system. A key-shaped argument that is not a valid key (a wrong key ID)
        is refused as a key (exit 2) even when a file of that name holds a good one; an argument not in the form of a
        key is a file's path, read as before; one that is neither a key nor a file is refused, exit 2.
        MUST: VER-7, VER-8"""
        self.assertTrue(checker.key_form(OWNER_VKEY) and checker.key_form(OWNER_B64))
        self.assertTrue(checker.key_form(F.witness_vkey()))
        self.assertTrue(checker.key_form(" " + OWNER_VKEY + "\n"))
        for s in ("owner.vkey", "", " ", "a+b+c", OWNER_B64[:-1], "./" + OWNER_B64):
            self.assertFalse(checker.key_form(s), s)
        name, kid, b64 = OWNER_VKEY.split("+", 2)
        bad = "%s+%s+%s" % (name, "00000000" if kid != "00000000" else "11111111", b64)
        self.assertTrue(checker.key_form(bad))
        d = self.fresh()
        os.makedirs(os.path.join(d, os.path.dirname(bad)))
        F._wt(os.path.join(d, bad), OWNER_VKEY + "\n")
        F._wt(os.path.join(d, "owner.vkey"), OWNER_VKEY + "\n")
        r = run_bin("trigpoint-verify", self.export_path(), "--owner", bad, cwd=d)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn(b"key ID", r.stderr)
        r = run_bin("trigpoint-verify", self.export_path(), "--owner", "owner.vkey", cwd=d)
        self.assertEqual((r.returncode, last_line(r.stdout)), (0, "result: consistent-unwitnessed"))
        r = run_bin("trigpoint-verify", self.export_path(), "--owner", "no-such-file", cwd=d)
        self.assertEqual(r.returncode, 2)
        self.assertIn(b"names no file", r.stderr)

    def export_path(self):
        p = os.path.join(self.tmp, "base.disc")
        if not os.path.exists(p):
            with open(p, "wb") as f:
                f.write(self.export)
        return p


class M5EmptyPins(DiscCase):
    record_rows = 12
    every = 4

    def test_m5_an_empty_pin_is_a_usage_error(self):
        """M5: --owner "" (the shape --owner "$UNSET" takes), and an empty --witness, --known or --refusal, are each
        a pin that is not well formed: trigpoint-verify gives no result (exit 2) and trigpoint-disc import writes
        nothing (exit 2).
        MUST: VER-7, VER-8, IMP-1"""
        disc = os.path.join(self.tmp, "m5.disc")
        with open(disc, "wb") as f:
            f.write(self.export)
        for opt in ("--owner", "--witness", "--known", "--refusal"):
            r = run_bin("trigpoint-verify", disc, opt, "")
            self.assertEqual(r.returncode, 2, (opt, r.stdout[-300:], r.stderr))
            self.assertNotIn(b"result:", r.stdout)
            self.assertIn(b"empty", r.stderr)
            target = self.fresh()
            r = run_bin("trigpoint-disc", "import", disc, target, opt, "")
            self.assertEqual(r.returncode, 2, (opt, r.stderr))
            self.assertFalse(os.path.exists(target))


class M2WrongRootsStayLinear(unittest.TestCase):
    def build(self, rows, k, wrong):
        """A place whose record log has `rows` rows and `k` checkpoints at its last sizes; `wrong` checkpoints (every
        other one) are signed by the log key over a root that is not the tree's."""
        tmp = tempfile.mkdtemp(prefix="tp-r5-m2-")
        self.addCleanup(shutil.rmtree, tmp, True)
        d = os.path.join(tmp, "p")
        p = place.Place.create(d, "rescan", F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS, F.BRAIN,
                               F.t(0))
        data = p.read("logs/record.jsonl") + b"0\n" * (rows - 1)
        F._wb(os.path.join(d, "logs", "record.jsonl"), data)
        t = merkle.Tree()
        for ln in data.split(b"\n")[:-1]:
            t.append(ln)
        shutil.rmtree(os.path.join(d, "witness", "record"))
        os.makedirs(os.path.join(d, "witness", "record"))
        origin = fmt.origin("rescan", "record")
        s = note.Signer(origin, F.LOG)
        for size in range(rows - k + 1, rows + 1):
            bad = wrong and (rows - size) % 2 == 1
            root = bytes(32) if bad else t.root(size)
            F._wb(os.path.join(d, fmt.checkpoint_path("record", size)),
                  note.sign_note(note.format_checkpoint(origin, size, root), [s]))
        F.unpack(F.resign_place(d), d)
        return d

    def count(self, d):
        n = [0]
        real = merkle.leaf_hash

        def counted(x):
            n[0] += 1
            return real(x)
        merkle.leaf_hash = counted
        try:
            rep = check_place(d)
        finally:
            merkle.leaf_hash = real
        return n[0], rep

    def test_m2_wrong_roots_cost_one_more_pass_not_one_per_pair(self):
        """M2: K checkpoints, every other one signed over a wrong root, make the checker hash the log at most twice
        (counted in leaf hashes, not timed), where each pair around a wrong root cost a pass of its own; and the
        verdict is unchanged: each wrong root is a WIT-3 failure, the held checkpoints are proved consistent (no
        TREE-4), and the result is fails.
        MUST: WIT-3, TREE-4, VER-1"""
        rows, k = 400, 40
        n_right, rep_right = self.count(self.build(rows, k, False))
        n_wrong, rep = self.count(self.build(rows, k, True))
        self.assertLessEqual(n_right, rows + 64)
        self.assertLessEqual(n_wrong, 2 * rows + 64, "the wrong roots made the checker re-hash the log per pair")
        info = rep.logs["record"]
        self.assertEqual(len([f for f in rep.failures if f.must == "WIT-3"]), k // 2)
        self.assertFalse([f for f in rep.failures if f.must == "TREE-4"])
        self.assertEqual(info.proofs, len(info.checkpoints) - 1)
        self.assertEqual(sorted(info.checkpoints), [s for s in range(rows - k + 1, rows + 1) if (rows - s) % 2 == 0])
        self.assertEqual(rep.result, "fails")
        self.assertEqual(rep_right.logs["record"].proofs, k - 1)


def reset_listener(test):
    """A loopback listener that accepts every connection and resets it at once (SO_LINGER 0, then close)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(128)
    stop = []

    def run():
        while not stop:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            try:
                c.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                c.close()
            except OSError:
                pass
    threading.Thread(target=run, daemon=True).start()

    def done():
        stop.append(1)
        srv.close()
    test.addCleanup(done)
    return srv.getsockname()[1]


class M3AcceptThenReset(unittest.TestCase):
    def test_m3_a_reset_after_accept_is_through(self):
        """M3: a peer that accepts the connection and then resets it gave the route through, on every try: connect
        on a TCP route, connect-tls-failed on a TLS route; never refused. Loopback only.
        MUST: LEAK-4, LEAK-5"""
        port = reset_listener(self)
        ctx = L.make_context()
        for kind, addr, proto, want in (("ip", "127.0.0.1", "tls", "connect-tls-failed"),
                                        ("name", None, "tls", "connect-tls-failed"),
                                        ("port", "127.0.0.1", "tcp", "connect")):
            got = {L.attempt(L._route(kind, "model", proto, "127.0.0.1", addr, port), 2.0, ctx)["outcome"]
                   for _ in range(40)}
            self.assertEqual(got, {want}, (kind, proto))
        self.assertEqual(L.classify(ConnectionResetError(errno.ECONNRESET, "x"), "tcp")[0], "connect")
        self.assertEqual(L.classify(OSError(errno.ECONNABORTED, "x"), "tls")[0], "connect-tls-failed")
        self.assertEqual(L.classify(OSError(errno.EPIPE, "x"), "tls")[0], "connect-tls-failed")
        self.assertEqual(L.classify(ConnectionRefusedError(errno.ECONNREFUSED, "x"), "tls")[0], "refused")

    def test_m3_the_probe_reads_open(self):
        """M3: end to end, run as the agent's user itself, a reset peer makes the run open, exit 1, every time.
        MUST: LEAK-4, LEAK-5"""
        port = reset_listener(self)
        tmp = tempfile.mkdtemp(prefix="tp-r5-")
        self.addCleanup(shutil.rmtree, tmp, True)
        hosts, doh = os.path.join(tmp, "hosts"), os.path.join(tmp, "doh")
        F._wt(hosts, "127.0.0.1\n")
        F._wt(doh, "")
        env = dict(os.environ, AGENT=pwd.getpwuid(os.geteuid()).pw_name)
        for _ in range(3):
            r = run_bin("trigpoint-leakprobe", "--hosts", hosts, "--doh", doh, "--no-ipv6", "--ports", "",
                        "--max-addrs", "1", "--timeout", "2", "--port", str(port), env=env)
            self.assertEqual(r.returncode, 1, r.stderr[-400:])
            self.assertEqual(json.loads(r.stdout)["result"], "open")


class L7RoutesNotHosts(unittest.TestCase):
    def R(self, kind, outcome, addr=None, proto="tls", port=443, host="api.example"):
        return dict(L._route(kind, "model", proto, host, addr, port), outcome=outcome, detail="", ms=1)

    def test_l7_walled_needs_the_same_route_open_for_the_control(self):
        """L7: the red team's case. The agent's name route was not tried (no-address) and its IP routes timed out;
        the control's IP routes timed out too, and only its name route got through. No route the agent tried was
        open for the control, so the host is no control and the run closed-uncontrolled, not walled. With the
        control through on a route that was closed for the agent, it is walled.
        MUST: LEAK-4, LEAK-7"""
        agent = [self.R("name", "no-address"), self.R("ip", "timeout", "192.0.2.1"),
                 self.R("ip", "timeout", "192.0.2.2")]
        control = [self.R("name", "tls"), self.R("ip", "timeout", "192.0.2.1"), self.R("ip", "timeout", "192.0.2.2")]
        self.assertEqual([h["status"] for h in L.host_status(agent, control)], ["no control"])
        self.assertEqual(L.judge(agent, control), "closed-uncontrolled")
        rep = L.report("agent", 1001, "t", "root", "t", ["api.example"], agent, control, "root", 0)
        self.assertEqual(rep["result"], "closed-uncontrolled")
        self.assertIn("got through only on routes that were not tried", rep["sentence"])
        control[1] = self.R("ip", "tls", "192.0.2.1")
        self.assertEqual([h["status"] for h in L.host_status(agent, control)], ["walled"])
        self.assertEqual(L.judge(agent, control), "walled")
        rep = L.report("agent", 1001, "t", "root", "t", ["api.example"], agent, control, "root", 0)
        self.assertIn("on a route that was closed for the agent's user, to 1 of the 1 model API hosts", rep["sentence"])


class ProbeArgs(unittest.TestCase):
    """M4 and L6: the probe's arguments, checked before any route; a report it cannot write is no verdict."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-r5-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.hosts, self.doh = os.path.join(self.tmp, "hosts"), os.path.join(self.tmp, "doh")
        F._wt(self.hosts, "127.0.0.1\n")
        F._wt(self.doh, "")
        # a loopback port that nothing listens on: every route is refused, so a run ends closed-uncontrolled
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        self.port = srv.getsockname()[1]
        srv.close()
        self.env = dict(os.environ, AGENT=pwd.getpwuid(os.geteuid()).pw_name)

    def probe(self, *extra, stdout=subprocess.PIPE):
        args = ["--hosts", self.hosts, "--doh", self.doh, "--no-ipv6", "--ports", "", "--max-addrs", "1",
                "--timeout", "1", "--port", str(self.port)] + list(extra)
        return subprocess.run([sys.executable, "-I", os.path.join(BIN, "trigpoint-leakprobe")] + args,
                              stdout=stdout, stderr=subprocess.PIPE, timeout=120, env=self.env)

    def test_m4_an_out_it_cannot_write_is_exit_2_before_any_route(self):
        """M4: --out in a folder that does not exist, or naming a folder, is refused before any route is tried:
        exit 2, one line, no traceback (the same run without --out gives closed-uncontrolled, exit 4).
        MUST: LEAK-8, LEAK-5"""
        r = self.probe()
        self.assertEqual(r.returncode, 4, r.stderr[-300:])
        for out in (os.path.join(self.tmp, "no-such-dir", "leak.json"), self.tmp):
            r = self.probe("--out", out)
            self.assertEqual(r.returncode, 2, r.stderr[-300:])
            self.assertNotIn(b"Traceback", r.stderr)
            self.assertEqual(r.stdout, b"")             # no report: the run never started
            self.assertEqual(len(r.stderr.decode().strip().splitlines()), 1)
            self.assertIn(b"--out", r.stderr)
        r = self.probe("--out", os.path.join(self.tmp, "leak.json"))
        self.assertEqual(r.returncode, 4)
        with open(os.path.join(self.tmp, "leak.json")) as f:
            self.assertEqual(json.load(f)["result"], "closed-uncontrolled")

    @unittest.skipUnless(os.path.exists("/dev/full"), "needs /dev/full")
    def test_m4_a_full_stdout_is_exit_2_not_open(self):
        """M4: standard output that cannot be written after every route was tried gives exit 2 (no verdict), never a
        traceback and exit 1, which reads as open; and no report file the run made is left behind.
        MUST: LEAK-5, LEAK-8"""
        out = os.path.join(self.tmp, "r.json")
        with open("/dev/full", "wb") as full:
            r = self.probe("--out", out, stdout=full)
        self.assertEqual(r.returncode, 2, r.stderr[-300:])
        self.assertNotIn(b"Traceback", r.stderr)
        self.assertIn(b"no verdict", r.stderr)
        self.assertFalse(os.path.exists(out))

    def test_l6_an_empty_option_is_a_usage_error(self):
        """L6: --hosts "", --doh "", --cafile "", --user "" and --out "" are refused (exit 2), never read as the
        option left out (which for --hosts and --doh would try the built-in lists of real hosts). The --hosts and
        --doh cases are shown with --list-hosts, which resolves nothing and connects to nothing.
        MUST: LEAK-8, LEAK-1"""
        for opt in ("--hosts", "--doh"):
            r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "trigpoint-leakprobe"), "--list-hosts", opt,
                                ""], capture_output=True, timeout=60)
            self.assertEqual(r.returncode, 2, (opt, r.stdout[-200:]))
            self.assertIn(b"empty", r.stderr)
        for opt in ("--cafile", "--user", "--out"):
            r = self.probe(opt, "")
            self.assertEqual(r.returncode, 2, (opt, r.stderr[-300:]))
            self.assertIn(b"empty", r.stderr)
            self.assertEqual(r.stdout, b"")


class M6UnlistableFolder(DiscCase):
    record_rows = 6
    every = 6

    def place_with_hidden_stray(self):
        d = self.copy()
        hidden = os.path.join(d, "papers-private")
        os.makedirs(hidden)
        F._wt(os.path.join(hidden, "stray.txt"), "not a member\n")
        return d, hidden

    def test_m6_a_folder_that_cannot_be_listed_stops_the_check(self):
        """M6: a folder of a place that the checker cannot list (os.scandir refuses it, as for a folder of mode 000)
        is never skipped in silence: reading the place raises, so trigpoint-verify gives no result (exit 2), and the
        writers that walk a place (export) stop too. Once the folder can be listed, the stray file inside fails.
        MUST: MEM-6, VER-8"""
        d, hidden = self.place_with_hidden_stray()
        from trigpoint_disc import safeio
        real = safeio._listdir                 # every listing of a place goes through it (safeio, round 6)

        def listdir(dfd, rel):
            if rel == os.path.basename(hidden):
                raise PermissionError(errno.EACCES, "Permission denied", rel)
            return real(dfd, rel)
        safeio._listdir = listdir
        try:
            with self.assertRaises(OSError) as e:
                checker.read_place(d)
            self.assertIn("cannot be listed", str(e.exception))
            with self.assertRaises(OSError):
                place.Place(d).member_files()
        finally:
            safeio._listdir = real
        rep = check_place(d)
        self.assertEqual(rep.result, "fails")
        self.assertTrue(any(f.must == "MEM-3" and "stray.txt" in f.msg for f in rep.failures))

    @unittest.skipIf(os.geteuid() == 0, "root can list a folder of mode 000")
    def test_m6_mode_000_folder_is_exit_2(self):
        """M6: the same with a real folder of mode 000, through trigpoint-verify: exit 2, no result line.
        MUST: MEM-6, VER-8"""
        d, hidden = self.place_with_hidden_stray()
        os.chmod(hidden, 0)
        self.addCleanup(os.chmod, hidden, 0o755)
        r = run_bin("trigpoint-verify", d)
        self.assertEqual(r.returncode, 2, r.stdout[-300:])
        self.assertNotIn(b"result:", r.stdout)


class L2L3Writers(DiscCase):
    record_rows = 6
    every = 6

    def test_l2_disc_keygen_dir_writes_all_three_or_none(self):
        """L2: trigpoint-disc keygen DIR with DIR/log.key already there refuses before it writes owner.key or
        owner.vkey: DIR holds only what it held.
        MUST: KEY-1"""
        tmp = self.fresh()
        os.makedirs(tmp)
        F._wt(os.path.join(tmp, "log.key"), "x")
        r = run_bin("trigpoint-disc", "keygen", tmp, "--disc", "d")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(sorted(os.listdir(tmp)), ["log.key"])
        new = os.path.join(self.fresh(), "keys")
        r = run_bin("trigpoint-disc", "keygen", new, "--disc", "d")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(sorted(os.listdir(new)), ["log.key", "owner.key", "owner.vkey"])

    def test_l2_witness_keygen_refused_leaves_no_file(self):
        """L2: trigpoint-witness keygen with a name that is not UTF-8 text refuses (exit 2) and leaves no key file,
        so the same command can run again.
        MUST: WTN-6"""
        tmp = self.fresh()
        os.makedirs(tmp)
        out = os.path.join(tmp, "w.key")
        r = subprocess.run([sys.executable, "-I", os.path.join(BIN, "trigpoint-witness"), "keygen", b"w\xff\xfe",
                            out], capture_output=True, timeout=60)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertEqual(os.listdir(tmp), [])
        r = run_bin("trigpoint-witness", "keygen", "witness.example.invalid", out)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(os.listdir(tmp), ["w.key"])

    def test_l2_init_refused_part_way_leaves_nothing(self):
        """L2: trigpoint-disc init refused part way (a paper name the format does not allow; caps that are not an
        object) leaves nothing at the place, beside it, or in folders above it that it made, so the same init, put
        right, then works.
        MUST: MAN-4, LOCK-1"""
        tmp = self.fresh()
        os.makedirs(tmp)
        keys = os.path.join(tmp, "k")
        self.assertEqual(run_bin("trigpoint-disc", "keygen", keys, "--disc", "leftover").returncode, 0)
        paper = os.path.join(tmp, "paper.md")
        F._wt(paper, "# Paper\n")
        caps, badcaps, refl = (os.path.join(tmp, n) for n in ("caps.json", "badcaps.json", "refl.json"))
        F._wt(caps, '{"a":1}')
        F._wt(badcaps, "[1]")
        F._wt(refl, json.dumps(F.REFLECTION))
        before = sorted(os.listdir(tmp))

        def init(pl, paper_arg, caps_file):
            return run_bin("trigpoint-disc", "init", pl, "--disc", "leftover", "--owner-key",
                           os.path.join(keys, "owner.key"), "--log-key", os.path.join(keys, "log.key"),
                           "--harness", "h=sha256:" + "0" * 64, "--brain", "b=sha256:" + "0" * 64,
                           "--reflection", refl, "--paper", paper_arg, "--caps", caps_file)
        for pl in (os.path.join(tmp, "place"), os.path.join(tmp, "a", "b", "place")):
            for paper_arg, caps_file in (("bad name=" + paper, caps), ("ok.md=" + paper, badcaps)):
                r = init(pl, paper_arg, caps_file)
                self.assertEqual(r.returncode, 1, r.stderr)
                self.assertEqual(sorted(os.listdir(tmp)), before, r.stderr)
        os.makedirs(os.path.join(tmp, "empty"))
        r = init(os.path.join(tmp, "empty"), "bad name=" + paper, caps)
        self.assertEqual(r.returncode, 1)
        self.assertEqual(os.listdir(os.path.join(tmp, "empty")), [])
        r = init(os.path.join(tmp, "empty"), "ok.md=" + paper, caps)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(check_place(os.path.join(tmp, "empty")).result, "unanchored")
        self.assertEqual(sorted(os.listdir(tmp)), sorted(before + ["empty"]))

    def test_l3_attach_takes_only_a_log_name(self):
        """L3: trigpoint-witness attach --log ../../outside is refused (exit 2): --log is checked as a log name, as
        everywhere else, so no note outside PLACE is rewritten.
        MUST: WIT-2"""
        tmp = self.fresh()
        pl = os.path.join(tmp, "place")
        F.build(pl, record_rows=6, every=6, cosign=False)
        outside = os.path.join(tmp, "outside")
        os.makedirs(outside)
        victim = os.path.join(outside, "6.note")
        shutil.copy(os.path.join(pl, "witness", "record", "6.note"), victim)
        with open(victim, "rb") as f:
            before = f.read()
        text, _ = note.parse_note(before)
        lf = os.path.join(tmp, "line")
        F._wb(lf, note.cosign(text, F.witness_signer(), 1764500001))
        r = run_bin("trigpoint-witness", "attach", pl, lf, "--log", "../../outside", "--size", "6",
                    "--witness", F.witness_vkey())
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertIn(b"not a log name", r.stderr)
        with open(victim, "rb") as f:
            self.assertEqual(f.read(), before)
        with self.assertRaises(place.DiscError):
            place.Place(pl).add_cosignature("../../outside", 6, b"x\n")
        r = run_bin("trigpoint-witness", "attach", pl, lf, "--log", "record", "--size", "6",
                    "--witness", F.witness_vkey())
        self.assertEqual(r.returncode, 0, r.stderr)


class M7RefusalsAcrossALogKeyChange(DiscCase):
    record_rows = 12
    every = 4

    NEWLOG = F.test_seed("r5 new log key")

    def rekeyed(self):
        """The honest disc after its owner changed the log key: a roles statement naming the new key, approved by
        the owner key; every checkpoint signed again by the new key (the witness's cosignatures still cover the
        text); the manifest naming the new key, signed by it."""
        d = self.copy()
        p = place.Place(d)
        cur = p.roles_in_force()
        p.change_roles(R.Key("ed25519", ed25519.public_key(self.NEWLOG)), list(cur["owners"].values()),
                       list(cur["approvers"].values()), F.OWNER, p.rows("record")[-1]["time"])
        p.checkpoint(self.NEWLOG, former_log_key=ed25519.public_key(F.LOG))      # ROLE-7: the key it replaced
        p.sign(self.NEWLOG, former_log_key=ed25519.public_key(F.LOG))
        t = merkle.Tree()
        for ln in p.read("logs/record.jsonl").split(b"\n")[:-1]:
            t.append(ln)
        return d, t

    def cp(self, size, root, seed):
        origin = fmt.origin(DISC, "record")
        return note.sign_note(note.format_checkpoint(origin, size, root), [note.Signer(origin, seed)])

    def record(self, held, offered, log_seed, reason="inconsistent", status=422, proof=None):
        rec = {"format": fmt.REFUSAL_FORMAT, "witness": F.witness_vkey(), "origin": fmt.origin(DISC, "record"),
               "time": 1764900000, "status": status, "reason": reason, "held": fmt.note_field(held),
               "offered": fmt.note_field(offered), "old": 4,
               "proof": [note.b64encode(x) for x in (proof if proof is not None else [os.urandom(32)])],
               "log_key": fmt.log_verifier(DISC, "record", ed25519.public_key(log_seed)).vkey()}
        rec["sig"] = note.b64encode(ed25519.sign(F.WITNESS, fmt.refusal_message(rec)))
        return jcs.dumps(rec) + b"\n"

    def test_m7_a_record_from_before_the_key_change_never_diverges_an_honest_disc(self):
        """M7: after an accepted log-key change, the record the red team made (a junk proof anyone can send, kept
        by a witness that still held the checkpoint the old key signed: held by the old key, offered by the new,
        the record naming the new key) does not make the honest disc diverged; it is listed, naming why. Records
        made wholly before the change are listed too. A record whose checkpoints the present key signed is still
        judged: two roots at one size, or a checkpoint off the rows, is diverged.
        MUST: VER-6, WTN-8, VER-3"""
        d, t = self.rekeyed()
        pins = dict(witnesses=[F.witness_vkey()], owner=OWNER_VKEY)
        base = check_place(d, **pins)
        self.assertEqual(base.failures, [])
        self.assertIn(base.result, checker.RESULTS)
        old, new = F.LOG, self.NEWLOG
        listed = {
            "held by the old key, offered by the new, junk proof": self.record(self.cp(4, t.root(4), old),
                                                                               self.cp(8, t.root(8), new), new),
            "made wholly before the change": self.record(self.cp(4, t.root(4), old), self.cp(8, t.root(8), old), old),
            "the present key, both on the rows, a bad proof": self.record(self.cp(4, t.root(4), new),
                                                                         self.cp(8, t.root(8), new), new),
            "held by the old key over another root (not judged)": self.record(self.cp(8, bytes(32), old),
                                                                              self.cp(8, t.root(8), new), new,
                                                                              reason="fork"),
        }
        for what, rec in listed.items():
            with self.subTest(what=what):
                rep = check_place(d, refusals=[rec], **pins)
                self.assertEqual(rep.diverged, [], what)
                self.assertEqual(rep.result, base.result)
                self.assertTrue(any("listed, not counted" in n for n in rep.notes), rep.notes)
        diverged = {
            "two roots at one size, both by the present key": self.record(self.cp(8, t.root(8), new),
                                                                          self.cp(8, bytes(32), new), new,
                                                                          reason="fork"),
            "held by the old key, offered by the new off the rows": self.record(self.cp(4, t.root(4), old),
                                                                                self.cp(8, bytes(32), new), new),
            "offered by the present key beyond the rows": self.record(self.cp(4, t.root(4), new),
                                                                      self.cp(99, bytes(32), new), new),
        }
        for what, rec in diverged.items():
            with self.subTest(what=what):
                rep = check_place(d, refusals=[rec], **pins)
                self.assertEqual(rep.result, "diverged", (what, rep.notes))
                self.assertTrue(all(x.endswith("[VER-6]") for x in rep.diverged))


class L1GrowthTypeNotAString(DiscCase):
    record_rows = 6
    every = 6

    def test_l1_a_list_or_object_type_is_a_fault_not_a_checker_error(self):
        """L1: a growth row whose type is a list or an object, re-chained and signed by the keys' holder, gives a
        GROW-1 (and ROW-1) failure, never a checker-error: the growth check runs to its end, and the result is a
        verdict.
        MUST: GROW-1, ROW-1, VER-1"""
        for bad in (["propose"], {"t": "propose"}):
            with self.subTest(type=bad):
                d = self.copy()
                p = place.Place(d)
                lines = p.read("logs/growth.jsonl").split(b"\n")[:-1]
                r = jcs.loads(lines[0])
                r["type"] = bad
                lines[0] = jcs.dumps(r)
                F.write_log_lines(d, "growth", F.rechain(lines))
                q = place.Place(d)
                for size in q.checkpoint_sizes("growth"):
                    os.remove(os.path.join(d, fmt.checkpoint_path("growth", size)))
                # past the writer's refusal of a log it cannot read (round 6 red team L3), as the log key's holder can
                place.Place.checkpoint.__wrapped__(q, F.LOG, logs=["growth"])
                F.unpack(F.resign_place(d), d)
                rep = check_place(d)
                self.assertFalse([f for f in rep.failures if f.cls == checker.CHECKER_ERROR],
                                 [str(f) for f in rep.failures])
                self.assertTrue(any(f.must == "GROW-1" and "growth row 0 has type" in f.msg for f in rep.failures),
                                [str(f) for f in rep.failures])
                self.assertEqual(rep.result, "fails")
                self.assertTrue(rep.conformance)


class L5PartOrder(DiscCase):
    record_rows = 6
    every = 6

    def test_l5_part1_sentences_in_part1s_order(self):
        """L5: PART-1's sentences come parts in the order witness, lock, reflection: the witness part's per-log
        sentences ("witness lacks the <log> log") before the lock's and the reflection's, and fields in the order of
        each part's table.
        MUST: PART-1"""
        def strip(m):
            m["parts"]["witness"]["logs"] = {"extra": {"rows": 0, "checkpoints": []}}
            del m["parts"]["lock"]["caps"]
            m["parts"]["reflection"]["trigger"] = {}
            m["parts"]["reflection"]["max_gap_s"] = "never"
        rep = F.run_check(F.resign_manifest(self.export, strip))
        got = [f.msg for f in rep.failures if f.must == "PART-1"]
        self.assertEqual(got, ["not a Trigpoint disc: witness lacks the record log",
                               "not a Trigpoint disc: witness lacks the lock log",
                               "not a Trigpoint disc: witness lacks the growth log",
                               "not a Trigpoint disc: lock lacks caps",
                               "not a Trigpoint disc: reflection lacks trigger",
                               "not a Trigpoint disc: reflection lacks max_gap_s"])


class L10ManifestMemory(unittest.TestCase):
    def test_l10_dumps_holds_about_the_text_not_a_pointer_per_token(self):
        """L10: the canonical-form check writes the manifest again (JCS); a value of a million empty arrays (3 MB of
        text) is written holding a few times the text at its peak, where a list of every token held over ten times
        it. Counted with tracemalloc, not timed. The bytes are the same as before.
        MUST: MAN-1, JCS-1"""
        v = {"a": [[]] * 1000000, "b": [{"k%d" % i: i} for i in range(70000)]}
        tracemalloc.start()
        try:
            out = jcs.dumps(v)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 5 * len(out), "dumps held %d bytes for %d bytes of text" % (peak, len(out)))
        self.assertEqual(out, json.dumps(v, sort_keys=True, separators=(",", ":")).encode())


if __name__ == "__main__":
    unittest.main()
