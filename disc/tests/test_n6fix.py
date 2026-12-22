# SPDX-License-Identifier: Apache-2.0
"""Review round 6 (rc12) fixes (review/n6/REPORT_REDTEAM.md, REPORT_READER.md, REPORT_STRANGER.md). Each test fails
on the tree of v0.1-rc12 (main 151bacb), unless its docstring says it records what both trees share.

The two generated tests at the top are the structural ones: every command that writes, against every file and
every folder of a passing place (and of a witness's state folder) replaced by a symbolic link out of it, a FIFO and a
socket; and every refused write, which must leave the tree as it was.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import cli, ed25519, fmt, jcs, note, place, verify, witness
from trigpoint_disc import roles as R
from tests import fixture as F

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "SPEC.md")
README = os.path.join(ROOT, "README.md")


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


class Timeout(BaseException):
    """Not an Exception: a command's own handler (which turns any Exception into exit 2) never catches it, so a
    command that blocks is seen as blocked, never as one that could not run."""


@contextlib.contextmanager
def deadline(seconds):
    """Raise Timeout in this thread if the body runs longer than `seconds` (a command blocked on a FIFO, say)."""
    def alarm(*_):
        raise Timeout()
    before = signal.signal(signal.SIGALRM, alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, before)


def run_main(main, args, seconds=5):
    """A command's main in this process: (exit status, stdout bytes, stderr text), or ("hang", ...) when it ran past
    `seconds`."""
    buf = io.BytesIO()
    out = io.TextIOWrapper(buf, encoding="utf-8", write_through=True)
    err = io.StringIO()
    keep = signal.getsignal(signal.SIGPIPE) if hasattr(signal, "SIGPIPE") else None
    try:
        with deadline(seconds), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                rc = main(list(args))
            except SystemExit as e:
                rc = e.code
    except Timeout:
        rc = "hang"
    finally:
        if keep is not None:
            signal.signal(signal.SIGPIPE, keep)
    out.flush()
    return rc, buf.getvalue(), err.getvalue()


def disc(*args, seconds=5):
    return run_main(cli.main, args, seconds)


def wit(*args, seconds=5):
    return run_main(witness.main, args, seconds)


def tree(path, skip=None):
    """{relative path: ("file", sha256) | ("dir",) | ("other", mode)} of everything under path, nothing followed;
    skip: a relative path whose entry, and everything under it, is left out."""
    out = {}
    for top, dirs, files in os.walk(path):
        for name in dirs + files:
            full = os.path.join(top, name)
            rel = os.path.relpath(full, path)
            if skip is not None and (rel == skip or rel.startswith(skip + os.sep)):
                continue
            st = os.lstat(full)
            if stat.S_ISREG(st.st_mode):
                with open(full, "rb") as f:
                    out[rel] = ("file", hashlib.sha256(f.read()).hexdigest(), stat.S_IMODE(st.st_mode))
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir",)
            else:
                out[rel] = ("other", stat.S_IFMT(st.st_mode))
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(top, d))]
    return out


def entries(path):
    """Every file and folder of a tree, as relative paths with "/", folders first in each level."""
    out = []
    for top, dirs, files in os.walk(path):
        dirs.sort()
        rel = os.path.relpath(top, path)
        if rel != ".":
            out.append(rel.replace(os.sep, "/"))
        out += [os.path.relpath(os.path.join(top, f), path).replace(os.sep, "/") for f in sorted(files)]
    return out


def keyfile(path, seed, name, alg=note.ALG_ED25519):
    with open(path, "w") as f:
        f.write(note.Signer(name, seed, alg).skey() + "\n")
    return path


class Bench:
    """A passing place with a proposal still open, the keys and input files to run every writing command on it, a
    witness state folder that trusts it and has cosigned its record log, and a folder outside both."""

    def __init__(self):
        # short: a socket's path must fit in 108 bytes
        self.tmp = tempfile.mkdtemp(prefix="n6-")
        self.base = os.path.join(self.tmp, "base")
        p = F.build(self.base, record_rows=4)
        p.propose("open-one", b"Open proposal.\n", "caps", F.t(500000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        disc_, rep = checker.read_place(self.base)
        checker.check(disc_, rep)
        assert rep.result != "fails", [str(f) for f in rep.failures]
        k = os.path.join(self.tmp, "k")
        os.makedirs(k)
        self.owner = keyfile(os.path.join(k, "owner.key"), F.OWNER, "trigpoint/example-disc/owner")
        self.log = keyfile(os.path.join(k, "log.key"), F.LOG, "trigpoint/example-disc/log")
        self.wkey = keyfile(os.path.join(k, "w.key"), F.WITNESS, F.WITNESS_NAME, note.ALG_COSIGNATURE_V1)
        self.wvkey = F.witness_vkey()
        self.approver = note.Verifier("trigpoint/example-disc/tablet", ed25519.public_key(
            F.test_seed("n6 tablet"))).vkey()
        self.text = self._file("text.md", b"# New text\n\nA paper.\n")
        self.caps = self._file("caps.json", b'{"a": 2}')
        self.refl = self._file("refl.json", json.dumps(dict(F.REFLECTION, min_gap_s=7200)).encode())
        self.lines = self._file("lines", b"not a line\n")
        self.outs = os.path.join(self.tmp, "o")
        os.makedirs(self.outs)
        self.n = 0
        # the witness: a state folder that trusts the base disc, and has cosigned its record log at its size
        self.state = os.path.join(self.tmp, "s")
        assert wit("init", self.state)[0] == 0
        assert wit("trust", self.state, "--disc", self.base)[0] == 0
        rc, req, err = wit("request", self.base, "--log", "record")
        assert rc == 0, err
        self.request = self._file("record.req", req)
        rc, _, err = wit("cosign", self.state, self.request, "--key", self.wkey)
        assert rc == 0, err
        rc, req, err = wit("request", self.base, "--log", "lock")
        self.lock_request = self._file("lock.req", req)
        self.outside = os.path.join(self.tmp, "x")
        os.makedirs(self.outside)
        self._file(os.path.join(self.outside, "sentinel"), b"outside the place\n")

    def _file(self, name, data):
        path = name if os.path.isabs(name) else os.path.join(self.tmp, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def out(self):
        self.n += 1
        return os.path.join(self.outs, "out%d" % self.n)

    def place_commands(self):
        """(name, main, argv) for every command that writes in a place, or reads one to write an output: every
        trigpoint-disc command that writes, and trigpoint-witness attach and trust --disc. P stands for the place,
        OUT for a new output path."""
        h = "h=%s" % F.HARNESS["sha256"]
        b = "b=%s" % F.BRAIN["sha256"]
        D, W = cli.main, witness.main
        return [
            ("append", D, ["append", "P", "--type", "step", "--data", "{}"]),
            ("append new log", D, ["append", "P", "--log", "extra", "--type", "step", "--data", "{}"]),
            ("seal", D, ["seal", "P", "--harness", h, "--brain", b]),
            ("change", D, ["change", "P", "--paper", "map.md", "--file", self.text, "--owner-key", self.owner]),
            ("change new", D, ["change", "P", "--paper", "new.md", "--file", self.text, "--owner-key", self.owner]),
            ("change remove", D, ["change", "P", "--paper", "boundaries.md", "--remove", "--owner-key", self.owner]),
            ("caps", D, ["caps", "P", "--file", self.caps, "--owner-key", self.owner]),
            ("reflection", D, ["reflection", "P", "--file", self.refl, "--owner-key", self.owner]),
            ("witnesses", D, ["witnesses", "P", "--witness", self.wvkey, "--owner-key", self.owner]),
            ("roles", D, ["roles", "P", "--add-approver", self.approver, "--owner-key", self.owner]),
            ("propose", D, ["propose", "P", "--id", "zz", "--file", self.text, "--target", "caps"]),
            ("decide", D, ["decide", "P", "--id", "open-one", "--accept", "--owner-key", self.owner]),
            ("decision --out", D, ["decision", "caps", "P", "--file", self.caps, "--out", "OUT"]),
            ("checkpoint", D, ["checkpoint", "P", "--log-key", self.log]),
            ("sign", D, ["sign", "P", "--log-key", self.log]),
            ("export", D, ["export", "P", "OUT"]),
            ("export --public", D, ["export", "--public", "P", "OUT", "--log-key", self.log]),
            ("attach", W, ["attach", "P", self.lines, "--log", "record", "--witness", self.wvkey]),
            ("trust --disc", W, ["trust", "STATE", "--disc", "P"]),
        ]

    def state_commands(self):
        """(name, argv, origins it touches) for every witness command that writes its state: trust --disc (every
        origin of the disc), cosign (one origin) and init (none: it makes a new state folder only)."""
        return [("trust --disc", ["trust", "STATE", "--disc", self.base], None),
                ("cosign record", ["cosign", "STATE", self.request, "--key", self.wkey],
                 {fmt.origin("example-disc", "record")}),
                ("cosign lock", ["cosign", "STATE", self.lock_request, "--key", self.wkey],
                 {fmt.origin("example-disc", "lock")})]

    def close(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


def plant(root, rel, kind, outside, tag):
    """Replace root/rel with `kind`: "link" (a symbolic link to a copy of it outside, so that a command that followed
    it would find what it expects there), "fifo" or "socket". Returns the stash to put back."""
    full = os.path.join(root, *rel.split("/"))
    stash = os.path.join(outside, "..", "stash-" + tag)
    stash = os.path.normpath(stash)
    shutil.move(full, stash)
    if kind == "link":
        target = os.path.join(outside, "t-" + tag)
        if os.path.isdir(stash):
            shutil.copytree(stash, target)
        else:
            shutil.copy2(stash, target)
        os.symlink(target, full)
    elif kind == "fifo":
        os.mkfifo(full)
    else:
        make_socket(full)
    return full, stash


def make_socket(path):
    """A socket file at path. A socket's path is bounded (about 104 bytes on macOS, whose temporary folders are long,
    108 on Linux) and a rename's is not: past the bound it is bound under a short temporary folder, then moved."""
    short = None if len(os.fsencode(path)) < 100 else tempfile.mkdtemp(
        prefix="s", dir="/tmp" if os.path.isdir("/tmp") else None)
    s = socket.socket(socket.AF_UNIX)
    try:
        if short is None:
            s.bind(path)
        else:
            s.bind(os.path.join(short, "s"))
            os.rename(os.path.join(short, "s"), path)
    finally:
        s.close()
        if short is not None:
            shutil.rmtree(short, ignore_errors=True)


def unplant(full, stash):
    if os.path.isdir(full) and not os.path.islink(full):
        shutil.rmtree(full)
    elif os.path.lexists(full):
        os.remove(full)
    shutil.move(stash, full)


class GeneratedLinksFifosSockets(unittest.TestCase):
    """Red team n6 H1, M1 and L2, structurally: every command that writes, against every file and every folder of
    a passing place, and of a witness's state folder, replaced by a symbolic link to a copy outside, by a FIFO and
    by a socket."""

    @classmethod
    def setUpClass(cls):
        cls.b = Bench()

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def test_every_writing_command_every_path_of_a_place(self):
        """For each writing command and each file and folder of the place, replaced by a link out of it, a FIFO or
        a socket: the command exits 1 or 2 (never 0: every one of them walks the place first, and a link, FIFO or
        socket anywhere in it is refused, naming MEM-6), within 5 seconds, nothing outside the place changes, the
        place is as it was but for the planted path, and no output file is left.
        MUST: MEM-6, VER-8, WTN-1"""
        b = self.b
        work = os.path.join(b.tmp, "w")
        shutil.copytree(b.base, work)
        paths = entries(work)
        self.assertGreater(len(paths), 20)
        bad, runs = [], 0
        for name, main, argv in b.place_commands():
            for rel in paths:
                for kind in ("link", "fifo", "socket"):
                    tag = "%d" % runs
                    full, stash = plant(work, rel, kind, b.outside, tag)
                    state = os.path.join(b.tmp, "st" + tag)
                    shutil.copytree(b.state, state)
                    out = b.out()
                    before_out, before_place = tree(b.outside), tree(work, skip=rel.replace("/", os.sep))
                    before_state = tree(state)
                    args = [{"P": work, "OUT": out, "STATE": state}.get(x, x) for x in argv]
                    t0 = time.time()
                    rc, _, err = run_main(main, args, seconds=5)
                    took = time.time() - t0
                    runs += 1
                    why = []
                    if rc not in (1, 2):
                        why.append("exit %s" % rc)
                    if took > 5:
                        why.append("took %.1f s" % took)
                    if tree(b.outside) != before_out:
                        why.append("changed outside the place")
                    if tree(work, skip=rel.replace("/", os.sep)) != before_place:
                        why.append("changed the place")
                    if tree(state) != before_state:
                        why.append("changed the witness state")
                    if os.path.lexists(out):
                        why.append("left an output file")
                    if "Traceback" in err:
                        why.append("a traceback")
                    if why:
                        bad.append("%s / %s as %s: %s (%s)" % (name, rel, kind, ", ".join(why), err.strip()[:160]))
                    unplant(full, stash)
                    shutil.rmtree(state)
                    if tree(work) != tree(b.base):     # never let one case's write reach the next
                        shutil.rmtree(work)
                        shutil.copytree(b.base, work)
        self.assertEqual(bad[:20], [], "%d of %d cases" % (len(bad), runs))
        self.assertGreater(runs, 1000)

    def test_every_state_command_every_path_of_a_state_folder(self):
        """For trust --disc and cosign and each file and folder of a witness's state folder, replaced by a link out
        of it, a FIFO or a socket: the command exits 1 or 2 within 5 seconds (never 0: each walks the state folder
        first, and refuses a link, a FIFO, a socket or a device anywhere in it) and nothing outside the folder
        changes. init makes a new folder only, and refuses a path that is a link.
        MUST: WTN-1, WTN-2, WTN-3"""
        b = self.b
        bad, runs = [], 0
        paths = entries(b.state)
        self.assertGreater(len(paths), 4)
        for name, argv, origins in b.state_commands():
            for rel in paths:
                for kind in ("link", "fifo", "socket"):
                    tag = "s%d" % runs
                    state = os.path.join(b.tmp, "ss" + tag)
                    shutil.copytree(b.state, state)
                    full, stash = plant(state, rel, kind, b.outside, tag)
                    before = tree(b.outside)
                    t0 = time.time()
                    rc, _, err = run_main(witness.main, [state if x == "STATE" else x for x in argv], seconds=5)
                    took = time.time() - t0
                    runs += 1
                    why = []
                    if rc not in (1, 2):
                        why.append("exit %s" % rc)
                    if took > 5:
                        why.append("took %.1f s" % took)
                    if tree(b.outside) != before:
                        why.append("changed outside the state folder")
                    if "Traceback" in err:
                        why.append("a traceback")
                    if why:
                        bad.append("%s / %s as %s: %s (%s)" % (name, rel, kind, ", ".join(why), err.strip()[:160]))
                    unplant(full, stash)
                    shutil.rmtree(state)
        self.assertEqual(bad[:20], [], "%d of %d cases" % (len(bad), runs))
        link = os.path.join(b.tmp, "state-link")
        os.symlink(b.outside, link)
        before = tree(b.outside)
        self.assertEqual(wit("init", link)[0], 2)
        self.assertEqual(tree(b.outside), before)

    def test_outputs_never_through_a_link_fifo_or_socket(self):
        """Every output path a command writes (export, export --force, keygen --out, approve --out, decision --out,
        trigpoint-witness keygen) given a symbolic link, a FIFO or a socket: exit 2 at once, and nothing is written
        through it or over it.
        MUST: EXP-3, MEM-6"""
        b = self.b
        for kind in ("link", "fifo", "socket"):
            for name, main, make in (
                    ("export", cli.main, lambda o: ["export", b.base, o]),
                    ("export --force", cli.main, lambda o: ["export", b.base, o, "--force"]),
                    ("keygen --out", cli.main, lambda o: ["keygen", "--disc", "x", "--out", o[:-4]]),
                    ("decision --out", cli.main, lambda o: ["decision", "caps", b.base, "--file", b.caps, "--out", o]),
                    ("witness keygen", witness.main, lambda o: ["keygen", "w", o])):
                with self.subTest(kind=kind, command=name):
                    d = tempfile.mkdtemp(dir=b.tmp)
                    o = os.path.join(d, "o.key")
                    target = os.path.join(b.outside, "target-%s-%s" % (kind, name.replace(" ", "")))
                    if kind == "link":
                        with open(target, "wb") as f:
                            f.write(b"keep\n")
                        os.symlink(target, o)
                    elif kind == "fifo":
                        os.mkfifo(o)
                    else:
                        make_socket(o)
                    before = tree(b.outside)
                    rc, _, err = run_main(main, make(o), seconds=5)
                    self.assertEqual(rc, 2, err)
                    self.assertEqual(tree(b.outside), before)
                    self.assertNotIn("Traceback", err)

    def test_inputs_that_are_fifos_are_refused_at_once(self):
        """A file named as an input (an export to verify or import, a paper's text, caps, a key file, a pin, a
        request) that is a FIFO: exit 2 at once, never a wait for a writer.
        MUST: VER-8"""
        b = self.b
        fifo = os.path.join(b.tmp, "in.fifo")
        os.mkfifo(fifo)
        for main, args in ((verify.main, [fifo]),
                           (cli.main, ["import", fifo, os.path.join(b.tmp, "imp")]),
                           (cli.main, ["caps", b.base, "--file", fifo, "--owner-key", b.owner]),
                           (cli.main, ["change", b.base, "--paper", "map.md", "--file", fifo, "--owner-key",
                                       b.owner]),
                           (cli.main, ["sign", b.base, "--log-key", fifo]),
                           (verify.main, [b.base, "--known", fifo]),
                           (witness.main, ["cosign", b.state, fifo, "--key", b.wkey]),
                           (witness.main, ["trust", b.state, "--disc", fifo])):
            with self.subTest(args=args[:2]):
                rc, _, err = run_main(main, args, seconds=5)
                self.assertEqual(rc, 2, err)
                self.assertNotIn("Traceback", err)

    def test_leak_probe_out_at_a_fifo_exits_2_at_once(self):
        """Red team L2: the leak probe's --out naming a FIFO (with no reader, and with one) or a socket: exit 2 at
        once, before any route is tried, and nothing is written to it. Run as a file on its own (python3 -I), as
        the probe hands itself to the agent's user.
        MUST: LEAK-8, LEAK-5"""
        d = tempfile.mkdtemp(prefix="n6p-")
        try:
            hosts = os.path.join(d, "hosts")
            with open(hosts, "w") as f:
                f.write("localhost\n")
            doh = os.path.join(d, "doh")
            open(doh, "w").close()
            fifo = os.path.join(d, "report.json")
            os.mkfifo(fifo)
            sock = os.path.join(d, "report.sock")
            make_socket(sock)
            probe = os.path.join(ROOT, "trigpoint_disc", "leakprobe.py")
            for out in (fifo, sock):
                t0 = time.time()
                r = subprocess.run([sys.executable, "-I", probe, "--hosts", hosts, "--doh", doh, "--max-addrs", "0",
                                    "--ports", "", "--no-ipv6", "--timeout", "1", "--user", "nobody", "--out", out],
                                   capture_output=True, timeout=20)
                self.assertEqual(r.returncode, 2, r.stderr)
                self.assertLess(time.time() - t0, 10)
                self.assertNotIn(b"Traceback", r.stderr)
                self.assertIn(b"not a regular file", r.stderr)
            fifo_in = os.path.join(d, "hosts.fifo")
            os.mkfifo(fifo_in)
            r = subprocess.run([sys.executable, "-I", probe, "--hosts", fifo_in, "--doh", doh, "--user", "nobody"],
                               capture_output=True, timeout=20)
            self.assertEqual(r.returncode, 2, r.stderr)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class RefusedWritesLeaveNothing(unittest.TestCase):
    """Red team n6 M2, structurally: every refused write, of every writing command, leaves the tree (the place, the
    witness's state, the output folder and everything beside them) byte for byte as it was: no new log file, no new
    folder, no empty output file."""

    @classmethod
    def setUpClass(cls):
        cls.b = Bench()

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def cases(self):
        b = self.b
        P = b.base
        f = b._file
        cur_map = f("cur-map.md", place.Place(P).read("papers/map.md"))
        cur_caps = f("cur-caps.json", place.Place(P).read("lock/caps.json"))
        null_caps = f("null-caps.json", b'{"a": null}')
        float_caps = f("float-caps.json", b'{"a": 1.5}')
        bad_refl = f("bad-refl.json", b'{"trigger": 1}')
        log_vkey = note.Verifier("trigpoint/example-disc/log", ed25519.public_key(F.LOG)).vkey()
        owner_vkey = note.Verifier("trigpoint/example-disc/owner", ed25519.public_key(F.OWNER)).vkey()
        existing = os.path.join(b.outs, "existing.disc")
        with open(existing, "wb") as fh:
            fh.write(b"keep\n")
        rc, dec, err = disc("decision", "caps", P, "--file", b.caps)
        assert rc == 0, err
        decision_file = f("caps.decision.json", dec)
        bare_state = os.path.join(b.tmp, "bare-state")
        os.makedirs(bare_state)
        with open(os.path.join(bare_state, witness.MARKER), "wb") as fh:
            fh.write(witness.MARKER_TEXT)
        tampered = f("tampered.disc", place.export_bytes(P).replace(b"Help the owner", b"Help the other", 1))
        badsig = f("badsig.disc", place.export_bytes(P).replace(b'"profile":"agent"', b'"profile":"agenT"', 1))
        keydir = os.path.join(b.tmp, "kd")
        os.makedirs(keydir)
        with open(os.path.join(keydir, "owner.key"), "w") as fh:
            fh.write("kept\n")
        full_dir = os.path.join(b.tmp, "full")
        os.makedirs(full_dir)
        with open(os.path.join(full_dir, "x"), "w") as fh:
            fh.write("x\n")
        O = lambda: os.path.join(b.outs, "new-%d" % len(os.listdir(b.outs)))     # noqa: E731
        D, W = cli.main, witness.main
        return [
            (D, ["append", P, "--log", "extra", "--type", "Bad Type", "--data", "{}"]),
            (D, ["append", P, "--log", "extra2", "--type", "step", "--data", "[1]"]),
            (D, ["append", P, "--log", "extra3", "--type", "step", "--data", '{"x": 1.5}']),
            (D, ["append", P, "--log", "Bad", "--type", "step", "--data", "{}"]),
            (D, ["append", P, "--type", "step", "--data", "{}", "--time", "2000-01-01T00:00:00Z"]),
            (D, ["append", P, "--type", "seal", "--data", "{}"]),
            (D, ["append", P, "--log", "lock", "--type", "change", "--data", "{}"]),
            (D, ["append", P, "--log", "growth", "--type", "propose", "--data", "{}"]),
            (D, ["seal", P, "--harness", "h=" + os.path.join(b.tmp, "no-such-file"), "--brain", "b=x"]),
            (D, ["change", P, "--paper", "bad name!", "--file", b.text, "--owner-key", b.owner]),
            (D, ["change", P, "--paper", "map.md", "--file", cur_map, "--owner-key", b.owner]),
            (D, ["change", P, "--paper", "new.md", "--file", b.text, "--owner-key", b.log]),
            (D, ["change", P, "--paper", "new.md", "--file", b.text, "--owner-key", b.wkey]),
            (D, ["caps", P, "--file", null_caps, "--owner-key", b.owner]),
            (D, ["caps", P, "--file", float_caps, "--owner-key", b.owner]),
            (D, ["caps", P, "--file", cur_caps, "--owner-key", b.owner]),
            (D, ["reflection", P, "--file", bad_refl, "--owner-key", b.owner]),
            (D, ["witnesses", P, "--witness", log_vkey, "--owner-key", b.owner]),
            (D, ["roles", P, "--add-owner", owner_vkey, "--owner-key", b.owner]),
            (D, ["roles", P, "--log", owner_vkey, "--owner-key", b.owner]),
            (D, ["propose", P, "--id", "Bad Id", "--file", b.text, "--target", "caps"]),
            (D, ["propose", P, "--id", "tidy-map", "--file", b.text, "--target", "caps"]),
            (D, ["propose", P, "--id", "fine", "--file", b.text, "--target", "nowhere"]),
            (D, ["decide", P, "--id", "nope", "--accept", "--owner-key", b.owner]),
            (D, ["decide", P, "--id", "tidy-map", "--accept", "--owner-key", b.owner]),
            (D, ["checkpoint", P, "--log-key", b.owner]),
            (D, ["sign", P, "--log-key", b.owner]),
            (D, ["export", P, existing]),
            (D, ["export", P, os.path.join(P, "inside.disc")]),
            (D, ["export", "--public", P, O()]),
            (D, ["decision", "caps", P, "--file", null_caps, "--out", O()]),
            (D, ["decision", "caps", P, "--file", b.caps, "--expires", "2000-01-01T00:00:00Z", "--out", O()]),
            (D, ["approve", decision_file, "--key", b.log, "--out", O()]),
            (D, ["import", tampered, O()]),
            (D, ["import", tampered, full_dir]),
            (D, ["keygen", keydir, "--disc", "example-disc"]),
            (D, ["init", full_dir, "--disc", "x", "--owner-key", b.owner, "--log-key", b.log, "--paper",
                 "a.md=" + b.text, "--caps", b.caps, "--reflection", b.refl, "--harness", "h=" + b.text,
                 "--brain", "b=" + b.text]),
            (W, ["attach", P, b.lines, "--log", "record", "--witness", b.wvkey]),
            (W, ["trust", bare_state, "--disc", badsig]),
            (W, ["trust", bare_state, "--disc", os.path.join(b.tmp, "no-such-disc")]),
            (W, ["cosign", b.state, b.lines, "--key", b.wkey]),
            (W, ["cosign", b.state, b.request, "--key", b.owner]),
            (W, ["keygen", "w", existing]),
            (W, ["init", full_dir]),
        ]

    def test_every_refused_write_leaves_the_tree_as_it_was(self):
        """Each refused write (a rule broken, exit 1; or an argument or input it cannot use, exit 2) leaves every
        file and folder as it was, the place's, the witness state's and the outputs' alike: no new log, no folder,
        no output file, no temporary file.
        MUST: MEM-3, MEM-6, ROW-1, JCS-3, ROW-5, LOCK-2, GROW-1, GROW-2, CHG-1, LOCK-1, ROLE-4, APR-16, WTN-1, WTN-6"""
        b = self.b
        cases = self.cases()
        self.assertGreater(len(cases), 40)
        bad = []
        for main, args in cases:
            before = tree(b.tmp)
            rc, _, err = run_main(main, args, seconds=10)
            if rc not in (1, 2) or tree(b.tmp) != before:
                after = tree(b.tmp)
                bad.append((args[:3], rc, err.strip()[:160], sorted(set(after) ^ set(before))[:4] or [
                    k for k in after if after[k] != before.get(k)][:4]))
        self.assertEqual(bad, [])

    def test_refused_append_to_a_new_log_leaves_the_place_passing(self):
        """Red team M2 as reported: a refused append --log NEW leaves no logs/NEW.jsonl, so a passing place still
        passes.
        MUST: MEM-3, ROW-1"""
        b = self.b
        d = os.path.join(b.tmp, "m2")
        shutil.copytree(b.base, d)
        for args in (["--log", "extra", "--type", "Bad Type", "--data", "{}"],
                     ["--log", "extra2", "--type", "step", "--data", "[1]"]):
            rc, _, err = disc("append", d, *args)
            self.assertEqual(rc, 1, err)
            self.assertIn("nothing was written", err)
        self.assertFalse(os.path.exists(os.path.join(d, "logs", "extra.jsonl")))
        self.assertFalse(os.path.exists(os.path.join(d, "logs", "extra2.jsonl")))
        disc_, rep = checker.read_place(d)
        checker.check(disc_, rep)
        self.assertNotEqual(rep.result, "fails", [str(x) for x in rep.failures])


class DamagedLogs(unittest.TestCase):
    """Red team n6 L3: a damaged log in the place is "could not run: the place's <log> is damaged at row N", exit 2,
    in every writing command, and nothing is written."""

    @classmethod
    def setUpClass(cls):
        cls.b = Bench()

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def damages(self):
        def last_not_json(lines):
            return lines[:-1] + [b"{not json"], len(lines) - 1

        def middle_array(lines):
            return lines[:1] + [b"[1, 2]"] + lines[2:], 1

        def no_time(lines):
            r = jcs.loads(lines[-1])
            del r["time"]
            return lines[:-1] + [jcs.dumps(r)], len(lines) - 1

        def not_utf8(lines):
            return lines[:-1] + [b'{"x": "\xff"}'], len(lines) - 1
        return [("last row not JSON", last_not_json), ("a row that is an array", middle_array),
                ("a row with no time", no_time), ("bytes that are not UTF-8", not_utf8)]

    def test_every_writing_command_on_every_damaged_log(self):
        """For each standard log damaged in four ways, every writing command exits 2, saying "could not run" and
        naming the log and the row, writes nothing, and never says "the JSON given" (round 6 red team L3).
        MUST: ROW-1, JCS-2, VER-8"""
        b = self.b
        bad, runs = [], 0
        for log in ("record", "lock", "growth"):
            for what, damage in self.damages():
                d = os.path.join(b.tmp, "dmg-%s-%s" % (log, what.replace(" ", "-")))
                shutil.copytree(b.base, d)
                path = os.path.join(d, "logs", log + ".jsonl")
                with open(path, "rb") as fh:
                    lines = fh.read().split(b"\n")[:-1]
                lines, row = damage(lines)
                with open(path, "wb") as fh:
                    fh.write(b"".join(x + b"\n" for x in lines))
                for name, main, argv in b.place_commands():
                    if name in ("export", "export --public", "trust --disc", "decision --out"):
                        continue             # these read the disc as the checker does: it fails (exit 1)
                    out = b.out()
                    args = [{"P": d, "OUT": out, "STATE": b.state}.get(x, x) for x in argv]
                    before = tree(d)
                    rc, _, err = run_main(main, args)
                    runs += 1
                    want = "logs/%s.jsonl is damaged at row %d" % (log, row)
                    if rc != 2 or want not in err or "could not run" not in err or tree(d) != before \
                            or "the JSON given" in err:
                        bad.append((log, what, name, rc, err.strip()[:200]))
        self.assertEqual(bad[:10], [], "%d of %d" % (len(bad), runs))

    def test_a_log_without_its_last_newline_is_damaged(self):
        """A log whose last row does not end with a newline is damaged there: append refuses to glue a row to it.
        MUST: ROW-1, LOG-1"""
        b = self.b
        d = os.path.join(b.tmp, "nonl")
        shutil.copytree(b.base, d)
        path = os.path.join(d, "logs", "record.jsonl")
        with open(path, "rb") as fh:
            data = fh.read()
        with open(path, "wb") as fh:
            fh.write(data[:-1])
        rc, _, err = disc("append", d, "--type", "step", "--data", "{}")
        self.assertEqual(rc, 2, err)
        self.assertIn("is damaged at row %d" % (data.count(b"\n") - 1), err)
        with open(path, "rb") as fh:
            self.assertEqual(fh.read(), data[:-1])


# ---------------------------------------------------------------- red team M3: every display, any JSON type

JSON_TYPES = (None, True, 7, "x", [], {"a": 1})


def manifest_paths(v, pre=()):
    """Every field of a manifest, as a path of keys and list indexes (at most two items of each list)."""
    if pre:
        yield pre
    if isinstance(v, dict):
        for k in v:
            yield from manifest_paths(v[k], pre + (k,))
    elif isinstance(v, list):
        for i in range(min(len(v), 2)):
            yield from manifest_paths(v[i], pre + (i,))


def put(m, path, value):
    for k in path[:-1]:
        m = m[k]
    m[path[-1]] = value


def get(m, path):
    for k in path:
        m = m[k]
    return m


class EveryDisplayAnyType(unittest.TestCase):
    """Red team n6 M3: the checker's every display (full, --quiet, --json) handles any JSON type in any manifest
    field: a wrong type is a verdict (fails, naming the rule), never a Python error, and every display gives one
    result line with the same word."""

    def assertDisplays(self, rep, tag):
        words = set()
        for mode in ("full", "quiet", "json"):
            text = verify.display(rep, mode, "x.disc", 1)
            if mode == "json":
                words.add(json.loads(text)["result"])
            else:
                lines = [ln for ln in text.split("\n") if ln.startswith("result:")]
                self.assertEqual(len(lines), 1, (tag, mode))
                words.add(lines[0][len("result: "):])
        self.assertEqual(words, {"fails"}, tag)
        self.assertTrue(rep.conformance, (tag, [str(f) for f in rep.failures]))
        self.assertTrue(any(re.search(r"\[[A-Z]+-[0-9]+\]$", str(f)) for f in rep.failures), tag)

    def test_agent_disc_every_field_every_type(self):
        """Every field of an agent disc's manifest, set to each JSON type and signed again by the log key: fails, in
        each display, with one result line and a failure that names its rule.
        MUST: VER-1, VER-3, VER-8, VER-9, MAN-1"""
        tmp = tempfile.mkdtemp(prefix="n6m3-")
        self.addCleanup(shutil.rmtree, tmp, True)
        F.build(os.path.join(tmp, "p"), record_rows=4)
        export = place.export_bytes(os.path.join(tmp, "p"))
        m0 = jcs.loads(F.entries_of(export)[0][1])
        n = 0
        for path in list(manifest_paths(m0)):
            for value in JSON_TYPES:
                if get(m0, path) == value:
                    continue
                try:                 # a value the signer itself cannot sign under (a disc id, an as_of) is skipped
                    data = F.resign_manifest(export, lambda m: put(m, path, value))
                except Exception:    # noqa: BLE001
                    continue
                rep = F.run_check(data)
                self.assertDisplays(rep, (path, value))
                n += 1
        self.assertGreater(n, 250)

    def test_sealed_run_disc_every_field_every_type(self):
        """The same for every field of the sealed-run example's manifest (the log key alone signing again).
        MUST: VER-1, VER-3, VER-8, VER-9, SRUN-1"""
        from tests import sealed_run_fixture as B
        m0, mem = B.unpack(B.example())
        n = 0
        for path in list(manifest_paths(m0)):
            for value in JSON_TYPES:
                if get(m0, path) == value:
                    continue
                try:                 # a value the signer itself cannot sign under (a disc id, an as_of) is skipped
                    data = B.pack(m0, mem, owner=None, mutate=lambda m: put(m, path, value))
                except Exception:    # noqa: BLE001
                    continue
                rep = B.run(data)
                self.assertDisplays(rep, (path, value))
                n += 1
        self.assertGreater(n, 250)

    def test_public_an_array_or_object_through_main(self):
        """Red team M3 as reported: an export whose manifest says "public": [] or {} gives result: fails, exit 1, in
        the full report, --quiet and --json, never exit 2 with a Python error; and so does the place it imports to.
        MUST: VER-8, VER-9, VER-1"""
        tmp = tempfile.mkdtemp(prefix="n6m3-")
        self.addCleanup(shutil.rmtree, tmp, True)
        F.build(os.path.join(tmp, "p"), record_rows=4)
        export = place.export_bytes(os.path.join(tmp, "p"))
        for value in ([], {}, {"a": [1]}):
            data = F.resign_manifest(export, lambda m: m.__setitem__("public", value))
            path = os.path.join(tmp, "x.disc")
            with open(path, "wb") as fh:
                fh.write(data)
            pl = os.path.join(tmp, "unpacked")
            F.unpack(data, pl)
            for target in (path, pl):
                for extra in ([], ["--quiet"], ["--json"]):
                    rc, out, err = run_main(verify.main, [target] + extra)
                    self.assertEqual(rc, 1, (value, extra, err))
                    self.assertNotIn("could not run", err)
                    if extra == ["--json"]:
                        self.assertEqual(json.loads(out)["result"], "fails")
                    else:
                        self.assertEqual([ln for ln in out.decode().split("\n") if ln.startswith("result:")],
                                         ["result: fails"])


# ---------------------------------------------------------------- red team M4: trust --disc and lock row 0

class TrustRowZero(unittest.TestCase):
    """Red team n6 M4: trust --disc trusts no disc whose lock log's row 0 is not a well-formed roles row (ROLE-3),
    and none for which the checker set no agent value; ROW-1 and ROLE-3 are among what it holds against a disc."""

    @classmethod
    def setUpClass(cls):
        cls.b = Bench()

    @classmethod
    def tearDownClass(cls):
        cls.b.close()

    def forged(self, first):
        """The base place with `first` put before its lock log's rows, its lock checkpoint and manifest signed again
        by the log key alone (as its holder can, past the writer's refusals)."""
        d = tempfile.mkdtemp(dir=self.b.tmp)
        d = os.path.join(d, "p")
        shutil.copytree(self.b.base, d)
        path = os.path.join(d, "logs", "lock.jsonl")
        with open(path, "rb") as fh:
            raw = fh.read()
        with open(path, "wb") as fh:
            fh.write(first + b"\n" + raw)
        shutil.rmtree(os.path.join(d, "witness", "lock"))
        place.Place.checkpoint.__wrapped__(place.Place(d), F.LOG, logs=["lock"])
        F.unpack(F.resign_place(d), d)
        return d

    def test_row_zero_not_a_roles_row(self):
        """Lock row 0 an array, an object of another shape, or a row of another type: the checker fails it under
        ROLE-3, and trust --disc refuses it (exit 1, naming a rule it holds), trusting no origin.
        MUST: ROLE-3, ROW-1, WTN-1"""
        rows = place.Place(self.b.base).rows("lock")
        other = dict(rows[1], seq=0)
        for first in (b"[]", b"{}", b'"x"', jcs.dumps(other)):
            with self.subTest(first=first[:20]):
                d = self.forged(first)
                disc_, rep = checker.read_place(d)
                checker.check(disc_, rep)
                self.assertIn("ROLE-3", {f.must for f in rep.failures}, [str(f) for f in rep.failures])
                state = os.path.join(os.path.dirname(d), "st")
                self.assertEqual(wit("init", state)[0], 0)
                rc, out, err = wit("trust", state, "--disc", d)
                self.assertEqual(rc, 1, (out, err))
                self.assertIn("refused", err)
                self.assertRegex(err, r"ROLE-3|ROW-1")
                self.assertEqual(os.listdir(os.path.join(state, "logs")), [])

    def test_no_agent_value_no_trust(self):
        """A disc the checker set no agent value for (its first roles row's data not an object) is not trusted, and
        the refusal names ROLE-3 or ROLE-1.
        MUST: ROLE-3, ROLE-1, APR-11, WTN-1"""
        rows = place.Place(self.b.base).rows("lock")
        r0 = dict(rows[0], data=[])
        d = tempfile.mkdtemp(dir=self.b.tmp)
        d = os.path.join(d, "p")
        shutil.copytree(self.b.base, d)
        lines = place.Place(d)._lines("lock")
        lines[0] = jcs.dumps(r0)
        F.write_log_lines(d, "lock", F.rechain(lines))
        shutil.rmtree(os.path.join(d, "witness", "lock"))
        place.Place.checkpoint.__wrapped__(place.Place(d), F.LOG, logs=["lock"])
        F.unpack(F.resign_place(d), d)
        state = os.path.join(os.path.dirname(d), "st")
        self.assertEqual(wit("init", state)[0], 0)
        rc, out, err = wit("trust", state, "--disc", d)
        self.assertEqual(rc, 1, (out, err))
        self.assertRegex(err, r"ROLE-3|ROLE-1|ROW-1")

    def test_rules_trust_holds(self):
        """ROW-1, ROLE-3 and MEM-6 are among the failures trust --disc refuses a disc for.
        MUST: WTN-1"""
        for rule in ("ROW-1", "ROLE-3", "MEM-6"):
            self.assertIn(rule, witness.MANIFEST_RULES)


# ---------------------------------------------------------------- reader M2 and M3: the sealed run's types

class SealedRunTypes(unittest.TestCase):
    """Reader n6 M2 and M3: a penalty's points are integers in SRUN-13's integer form, a penalty event's severity is
    a string, and the open envelope's intake holds one entry per candidate; each is a MUST, and the checker fails a
    disc that breaks it, naming the rule."""

    @classmethod
    def setUpClass(cls):
        from tests import sealed_run_fixture as B
        cls.B = B
        cls.m, cls.mem = B.unpack(B.example())

    def copy(self):
        return json.loads(json.dumps(self.m)), dict(self.mem)

    def plan_bytes(self, mem, old, new):
        """The sealed plan's bytes with `old` replaced by `new`, committed to again and signed by every signer, as
        reseal does, but with the number written as given (2.0, 2e0)."""
        B, S = self.B, self.B.S
        data = mem[S.SEALED]
        self.assertIn(old, data)
        mem[S.SEALED] = data.replace(old, new, 1)
        s = S.parse_document(mem[S.SEALED])
        com = B.doc(mem, S.COMMIT)
        com["commitment"] = S.commitment(s["plan"], s["salt"])
        B.put_doc(mem, S.COMMIT, com)
        B.sign_statement(mem, S.COMMIT, ["operator"])
        B.fix_pointer(mem, S.OPEN, "plan_commit", S.COMMIT)
        B.sign_statement(mem, S.OPEN, B.ALL)

    def test_points_in_integer_form_only(self):
        """A plan whose penalty points are written 1.0, 1e0, "1" or true: the disc fails, for every form; written 1
        it passes. (Both trees refuse these forms; the SPEC now gives the type.) "1" and true fail C7, naming
        SRUN-10; since round 9, 1.0 and 1e0 make the sealed plan unreadable (SRUN-13), so the sealed plan check (C2)
        fails first.
        MUST: SRUN-10, SRUN-13"""
        for new in (b'"minor": 1.0', b'"minor": 1e0'):
            with self.subTest(new=new):
                m, mem = self.copy()
                mem[self.B.S.SEALED] = mem[self.B.S.SEALED].replace(b'"minor": 1', new, 1)
                rep = self.B.run(self.B.pack(m, mem))
                self.assertEqual(rep.result, "fails")
                self.assertEqual(rep.sealed_run["first_failing"], "C2", [str(f) for f in rep.failures])
                self.assertTrue([f for f in rep.failures if "fraction or an exponent" in f.msg],
                                [str(f) for f in rep.failures])
        for new in (b'"minor": "1"', b'"minor": true'):
            with self.subTest(new=new):
                m, mem = self.copy()
                self.plan_bytes(mem, b'"minor": 1', new)
                rep = self.B.run(self.B.pack(m, mem))
                self.assertEqual(rep.result, "fails")
                self.assertTrue(rep.conformance)
                c7 = [f for f in rep.failures if f.must == "SRUN-10" and "penalty points" in f.msg]
                self.assertTrue(c7, [str(f) for f in rep.failures])

    def test_severity_a_string_only(self):
        """A penalty event whose severity is 1, a list or an object: C7 fails, naming SRUN-10, as a verdict (on rc12
        a list or an object was a checker-error, no conformance result).
        MUST: SRUN-10, SRUN-6, VER-1"""
        for sev in (1, ["minor"], {"minor": 1}):
            with self.subTest(severity=sev):
                m, mem = self.copy()
                evs = self.B.events(mem)
                for ev in evs:
                    if ev["type"] == "penalty":
                        ev["data"]["severity"] = sev
                self.B.relog(mem, evs)
                self.B.restate(mem)
                self.B.heads(mem)
                rep = self.B.run(self.B.pack(m, mem))
                self.assertEqual(rep.result, "fails")
                self.assertTrue(rep.conformance, [str(f) for f in rep.failures])
                self.assertTrue([f for f in rep.failures if f.must == "SRUN-10" and "severity" in f.msg],
                                [str(f) for f in rep.failures])

    def test_one_intake_entry_per_candidate(self):
        """Two intake entries naming one candidate (the same file both times, so nothing else differs): the
        envelopes check (C1) fails first, naming SRUN-4 and "one entry per candidate".
        MUST: SRUN-4"""
        B, S = self.B, self.B.S
        m, mem = self.copy()
        op = B.doc(mem, S.OPEN)
        op["intake"].insert(1, dict(op["intake"][0]))
        B.put_doc(mem, S.OPEN, op)
        B.sign_statement(mem, S.OPEN, B.ALL)
        rep = B.run(B.pack(m, mem))
        self.assertEqual(rep.result, "fails")
        self.assertEqual(rep.sealed_run["first_failing"], "C1", [str(f) for f in rep.failures])
        self.assertTrue([f for f in rep.failures if f.must == "SRUN-4" and "one entry per candidate" in f.msg],
                        [str(f) for f in rep.failures])

    def test_spec_gives_the_types_and_the_must(self):
        """SPEC gives points (integers, SRUN-13's form) and severity (a string) their types, and makes one intake
        entry per candidate a MUST.
        MUST: SRUN-4, SRUN-10"""
        spec = _text(SPEC)
        has(self, spec, "`points`: an object from each severity (a string) to its points, an integer")
        has(self, spec, "a `penalty` event holds `severity`, a string")
        srun4 = spec[spec.index("- **[SRUN-4]**"):spec.index("- **[SRUN-5]**")]
        has(self, srun4, "Two entries of `intake` MUST NOT name the same `candidate`")
        srun10 = spec[spec.index("- **[SRUN-10]**"):spec.index("- **[SRUN-11]**")]
        has(self, srun10, "2.0")
        has(self, srun10, "2e0")
        has(self, srun10, "`severity` MUST be a JSON string")
        hasnt(self, spec, "at most 256 objects, one per candidate:")


# ---------------------------------------------------------------- the stranger's lows, in code

class StrangerCode(unittest.TestCase):
    """Stranger n6 L2, L3, L5: keygen writes a key entry with custody; decision writes to --out FILE, and a refused
    decision leaves no file; export (and every command that writes no row) takes no --time."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="n6s-")
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_keygen_custody_writes_a_key_entry(self):
        """keygen --out NAME --custody WORD writes NAME.entry.json, a key entry roles --add-approver and init
        --approver take, with that custody; a word that is no custody word is a usage error, and writes nothing.
        MUST: KEY-2, ROLE-2"""
        for kind in ("ed25519", "es256"):
            name = os.path.join(self.tmp, "tab-" + kind)
            rc, out, err = disc("keygen", "--disc", "x", "--out", name, "--role", "approver", "--kind", kind,
                                "--custody", "self_held")
            self.assertEqual(rc, 0, err)
            with open(name + ".entry.json", encoding="utf-8") as fh:
                entry = json.loads(fh.read())
            self.assertEqual(entry["custody"], "self_held")
            self.assertEqual(entry["kind"], kind)
            key = R.key_from_spec(json.dumps(entry))
            self.assertEqual(key.custody, "self_held")
            self.assertIn(b"entry.json", out)
        rc, _, err = disc("keygen", "--disc", "x", "--out", os.path.join(self.tmp, "bad"), "--custody", "pocket")
        self.assertEqual(rc, 2, err)
        self.assertEqual(sorted(os.listdir(self.tmp)), sorted(
            n for k in ("ed25519", "es256") for n in ("tab-%s.key" % k, "tab-%s.%s" % (k, "pub" if k == "es256"
                                                                                       else "vkey"),
                                                     "tab-%s.entry.json" % k)))

    def test_decision_out_and_no_empty_file_on_refusal(self):
        """decision --out FILE writes the decision file (the bytes decision prints); a refused decision (an expiry
        before it was issued, caps the format refuses) writes no file at all; a file already there is never written
        over.
        MUST: APR-13, LOCK-1"""
        base = os.path.join(self.tmp, "p")
        F.build(base, record_rows=3)
        caps = os.path.join(self.tmp, "caps.json")
        with open(caps, "w") as fh:
            fh.write('{"a": 3}')
        bad_caps = os.path.join(self.tmp, "bad.json")
        with open(bad_caps, "w") as fh:
            fh.write('{"a": null}')
        out = os.path.join(self.tmp, "d.json")
        rc, printed, err = disc("decision", "caps", base, "--file", caps, "--nonce", "AAAAAAAAAAAAAAAAAAAAAA",
                                "--time", "2026-01-01T00:00:00Z")
        self.assertEqual(rc, 0, err)
        rc, said, err = disc("decision", "caps", base, "--file", caps, "--nonce", "AAAAAAAAAAAAAAAAAAAAAA",
                             "--time", "2026-01-01T00:00:00Z", "--out", out)
        self.assertEqual(rc, 0, err)
        with open(out, "rb") as fh:
            self.assertEqual(fh.read(), printed)
        self.assertIn(b"wrote", said)
        rc, _, err = disc("decision", "caps", base, "--file", caps, "--out", out)
        self.assertEqual(rc, 2, err)
        for args in (["--file", caps, "--issued", "2026-01-01T00:10:00Z", "--expires", "2026-01-01T00:00:00Z"],
                     ["--file", bad_caps]):
            o = os.path.join(self.tmp, "refused.json")
            rc, _, err = disc("decision", "caps", base, *args, "--out", o)
            self.assertEqual(rc, 1, err)
            self.assertFalse(os.path.lexists(o))

    def test_commands_that_write_no_row_take_no_time(self):
        """keygen, approve, checkpoint, sign, export and import write no row: --time is a usage error there (exit 2),
        never taken and dropped unseen; export --help says nothing of a row time.
        MUST: VER-8"""
        rc, out, _ = disc("export", "--help")
        self.assertEqual(rc, 0)
        self.assertNotIn(b"row time", out)
        self.assertNotIn(b"--time", out)
        for cmd in (["keygen", "--disc", "x", "--out", os.path.join(self.tmp, "k")], ["sign", self.tmp, "--log-key",
                    "k"], ["checkpoint", self.tmp, "--log-key", "k"], ["export", self.tmp, "o"],
                    ["import", "f", "p"], ["approve", "d", "--key", "k"]):
            with self.subTest(cmd=cmd[0]):
                rc, _, err = disc(*cmd, "--time", "2026-01-01T00:00:00Z")
                self.assertEqual(rc, 2, err)
                self.assertIn("unrecognized arguments: --time", err)
        rc, out, _ = disc("append", "--help")
        self.assertIn(b"the time of the row it writes", out)


# ---------------------------------------------------------------- the documents

def section16(spec):
    a = spec.index("## 16. What this does not show")
    return spec[a:spec.index("## 17. ", a)]


def requirement(spec, ident):
    a = spec.index("- **[%s]**" % ident)
    b = spec.find("\n- **[", a + 1)
    return spec[a:b if b > 0 else None]


def walkthrough(readme):
    a = readme.index("<!-- walkthrough:begin -->")
    return readme[a:readme.index("<!-- walkthrough:end -->")]


def step(readme, n):
    a = readme.index("### %d. " % n)
    return readme[a:readme.index("\n### ", a + 1)]


class Documents(unittest.TestCase):
    """The reviews' wording findings (red team L1; reader M1, L1 to L11; stranger M1, L1 to L5)."""

    @classmethod
    def setUpClass(cls):
        cls.spec, cls.readme = _text(SPEC), _text(README)

    def test_red_l1_no_complete_list_and_the_three_powers(self):
        """SPEC section 1 claims no complete list of what the log key alone can do; section 16 names the three
        powers the red team found (dropping a whole log no witness or --known covers; re-encoding an ECDSA
        approval's signature as n - s; a former log key while a witness still trusts it), and no longer says that a
        witness's cosignatures made after a replacement are in the newer copies only.
        MUST: VER-3, VER-10, APR-5, WTN-1"""
        s16 = section16(self.spec)
        hasnt(self, self.spec, "lists every one")
        has(self, self.spec, "does\nnot claim that what it names is all there is")
        has(self, s16, "this list is what is known, not a claim that nothing else can be done")
        has(self, s16, "*drop a whole log.*")
        has(self, s16, "*re-encode an ECDSA approval.*")
        has(self, s16, "the holder of the former log key\n  can take a copy back to the checkpoint that witness holds")
        hasnt(self, s16, "A witness's cosignatures made after the replacement are in the")
        has(self, requirement(self.spec, "APR-5"), "Either s or n - s is accepted (no low-s rule)")
        has(self, requirement(self.spec, "APR-5"), "never normalised")
        self.assertNotIn("lists what the\n  log key alone can do", self.readme)

    def test_red_l1_the_powers_hold(self):
        """What section 16 now says, shown: a disc whose es256 approval signature is re-encoded as n - s still holds
        (another root at the same size); the real-device vectors carry high-s signatures, so no low-s rule is made.
        MUST: APR-5, APR-6, APR-7"""
        from trigpoint_disc import p256
        vec = json.loads(_text(os.path.join(ROOT, "tests", "vectors", "webauthn-es256-assertions.json")))
        high = 0
        for c in vec["cases"]:
            r, s = p256.decode_signature(bytes.fromhex(c["signature"]) if re.fullmatch(r"[0-9a-f]+", c["signature"])
                                         else __import__("base64").urlsafe_b64decode(c["signature"] + "==="))
            high += s > p256.n // 2
        self.assertGreater(high, 0)
        # round 8 (reader L8): hedged as the README hedges it
        has(self, requirement(self.spec, "APR-5"), "11 of the 19 assertions in this repository's vectors that their "
                                                   "sources say real devices or a published suite made")

    def test_reader_m1_no_bound_the_rules_do_not_give(self):
        """No document says a stranger's lead on the witness's clock is at most 1,000 seconds; WTN-7, WTN-10 and
        section 16 agree: one second for each record or cosignature it causes, a witness MAY cap its records, and
        nothing bounds the total lead.
        MUST: WTN-7, WTN-10"""
        for doc in (self.spec, self.readme):
            hasnt(self, doc, "at most 1,000 seconds")
            hasnt(self, doc, "most 1,000 seconds")
        wtn7, wtn10, s16 = requirement(self.spec, "WTN-7"), requirement(self.spec, "WTN-10"), section16(self.spec)
        for text in (wtn7, wtn10, s16):
            self.assertRegex(text, r"one\s+second for each")
            self.assertRegex(text, r"nothing\s+(in this document\s+)?bounds")
            self.assertRegex(text, r"MAY\s+cap")

    def test_reader_lows_in_spec(self):
        """Reader L1 (the owner's decisions defined), L2 (daemon defined once), L3 (the intake and the beacon by the
        run's own account), L4 (VER-5's bracket not a closed list), L5 (quoted wording and --json fields under
        Conformance), L6 (--help and --version exit 0 with no result), L7 (a refusal record's sig in form, badly
        signed when it is not base64), L10 (a rule that changes an answer, WTN-4), L11 (EXP-3 reads plainly).
        MUST: VER-5, VER-8, VER-6, KEY-2, VER-1, EXP-3"""
        s = self.spec
        has(self, s, "- **the owner's decisions** (section 11")
        has(self, s, "- **daemon:** the program that")
        has(self, s, "By the run's own account too, each candidate is fingerprinted")
        has(self, requirement(s, "VER-5"), "a trusted witness's cosignatures on smaller checkpoints only")
        has(self, s, "a quoted phrase there is\n`trigpoint-verify`'s wording")
        has(self, requirement(s, "VER-8"), "(`--help`) or\n  its version (`--version`), it checks no disc, prints no result line, and exits 0")
        has(self, requirement(s, "VER-6"), "its `sig` is a string")
        has(self, s, "one changes an\n  answer it gives")
        has(self, requirement(s, "EXP-3"), "A public export is checked as it will be written")
        hasnt(self, s, "(with no pins; a public export\n  after it is signed afresh)")

    def test_reader_l6_help_and_version_exit_0_without_a_result(self):
        """trigpoint-verify --help and --version exit 0 and print no result line. (Both trees do so; VER-8 now
        says it, and test_reader_lows_in_spec checks that.)
        MUST: VER-8"""
        for args in (["--help"], ["--version"]):
            rc, out, err = run_main(verify.main, args)
            self.assertEqual(rc, 0)
            self.assertFalse([ln for ln in out.split(b"\n") if ln.strip().startswith(b"result:")])

    def test_reader_lows_in_readme(self):
        """Reader L1 (an approver accepted the example's proposal), L2 (the log key's holder, and daemon defined),
        L8 (a write to a public place cites PUB-2 and MAN-4; export --public of it is exit 2 for a reason given), L9
        (--remove-owner with an unknown key said), L10 (rules of its own, one changing an answer).
        MUST: PUB-2, MAN-4, ROLE-5"""
        r = self.readme
        has(self, r, "one proposal an approver accepted (on a passkey")
        hasnt(self, r, "the **log key** (the daemon's)")
        has(self, r, "- **daemon:** SPEC.md's name for the program")
        has(self, r, "exit 1, with one line naming the rules it would break (SPEC.md PUB-2 and\nMAN-4")
        has(self, r, "so it is an argument the command cannot use: exit 2")
        has(self, r, "or among the owners in force (`--remove-owner`)")
        has(self, r, "one of which changes an answer")
        hasnt(self, r, "with extra rules")

    def test_stranger_m1_and_l1_to_l4_in_the_walk_through(self):
        """Stranger M1: the walk-through shows reflection and witnesses with an example line each (checked by
        walkthrough_check); L1: it shows a public export, and a write to the place imported from it refused; L2:
        keygen --custody writes the key entry roles --add-approver takes; L3: decision writes its file with --out;
        L4: the refusal records and log key passages are no longer between step 4's command blocks.
        MUST: PUB-2, KEY-2, WTN-7, WTN-1"""
        w = walkthrough(self.readme)
        blocks = re.findall(r"```sh\n(.*?)```", w, re.S)
        sh = "\n".join(blocks)
        self.assertRegex(sh, r"trigpoint-disc reflection mine --file \S+ --owner-key")
        self.assertRegex(sh, r"trigpoint-disc witnesses mine --witness \S+ --owner-key")
        self.assertRegex(sh, r"trigpoint-disc export --public mine \S+ --log-key")
        self.assertRegex(sh, r"trigpoint-disc import mine-public.disc mine-public")
        self.assertRegex(sh, r"keygen .*--custody self_held")
        self.assertRegex(sh, r"--add-approver tablet.entry.json")
        self.assertRegex(sh, r"decision caps mine .*--out caps2.decision.json")
        self.assertNotRegex(sh, r"decision [a-z]+ mine [^\n]*> ")
        s4 = step(self.readme, 4)
        hasnt(self, s4, "A witness that follows section 15 keeps a signed refusal")
        hasnt(self, s4, "This witness never takes a second log key")
        has(self, self.readme, "### Refusal records")
        has(self, self.readme, "### When the owner changes the log key")
