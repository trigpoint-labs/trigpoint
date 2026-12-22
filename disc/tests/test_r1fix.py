# SPDX-License-Identifier: Apache-2.0
"""Round 1's fix wave: one test (or a close group) per finding of the red-team, reader and stranger reports, each
naming the requirements it holds the code to. Each fails on the code before the fix.

Every key here is a TEST KEY (tests/fixture.py), or made fresh and thrown away. Every
connection the leak-probe tests make goes to 127.0.0.1."""
import base64
import contextlib
import io
import json
import os
import pwd
import resource
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import cli, container, ed25519, fmt, jcs, leakprobe as L, merkle, note, place, verify, witness

from . import fixture as F
from .helpers import DiscCase
from .test_leakprobe import Listener, free_port, write
from .test_witness import new_witness, walk

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")
ME = pwd.getpwuid(os.geteuid()).pw_name


def run_bin(name, *args, env=None, timeout=120):
    return subprocess.run([sys.executable, "-I", os.path.join(BIN, name)] + list(args), capture_output=True,
                          text=True, timeout=timeout, env=env)


# ================================================================ H1 and M10, C1, C7: the leak probe

class Probe(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.nodoh = write(os.path.join(self.tmp, "doh"), "")
        self.local = write(os.path.join(self.tmp, "hosts"), "localhost\n")
        self.open = Listener()
        self.addCleanup(self.open.close)

    def probe(self, *args, user=ME, port=None):
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8"}
        r = run_bin("trigpoint-leakprobe", "--user", user, "--hosts", self.local, "--doh", self.nodoh, "--ports",
                    "", "--no-ipv6", "--port", str(port or self.open.port), *args, env=env)
        rep = json.loads(r.stdout) if r.stdout.strip() else None
        return r, rep

    def test_h1_a_probe_that_cannot_do_its_job_never_says_walled(self):
        """H1: a bad --cafile, a timeout of 0 or below, and any error at the probe's own end give could not run
        (exit 2), never walled; the arguments are checked before any route. The open route stays open.
        MUST: LEAK-4, LEAK-8"""
        for args in (("--cafile", os.path.join(self.tmp, "no-such-ca.pem")), ("--timeout", "0"),
                     ("--timeout", "-1"), ("--timeout", "nan"), ("--cafile", self.local)):
            with self.subTest(args=args):
                r, rep = self.probe(*args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                self.assertIsNone(rep)
                self.assertIn("could not run", r.stderr)
        r, rep = self.probe("--timeout", "2")                 # the same route, usable arguments: open
        self.assertEqual((r.returncode, rep["result"]), (1, "open"))

    def test_h1_an_error_or_an_unfinished_route_is_not_closed(self):
        """H1: an outcome the probe cannot read as closed ("error"), and a route no worker finished, give no
        verdict; no exception leaves a worker.
        MUST: LEAK-4"""
        self.assertNotIn("error", L.BLOCKED)
        route = L._route("name", "model", "tls", "localhost", None, self.open.port)
        got = L.attempt(route, 2.0, None)                     # a context that is not one: the probe's own fault
        self.assertIn(got["outcome"], L.THROUGH)              # the connection was accepted: through, still
        rep = L.report(ME, os.geteuid(), "in place", "the user", "x", ["h"],
                       [dict(route, outcome="refused", detail="", ms=0), dict(route, outcome="unfinished",
                                                                              detail="", ms=None)])
        self.assertEqual(rep["result"], "could not run")
        self.assertIn("failed at its own end", rep["sentence"])
        with self.assertRaises(L.CannotRun):
            L.make_context("not a certificate")

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("runuser") and shutil.which("openssl"),
                         "needs root, runuser and openssl")
    def test_h1_a_ca_file_only_the_starting_user_can_read(self):
        """H1: as root for nobody, with --cafile readable by root only, the file is read before the switch and
        handed over; the open route is open (before the fix: walled, exit 0).
        MUST: LEAK-1, LEAK-8"""
        try:
            pwd.getpwnam("nobody")
        except KeyError:
            self.skipTest("no user nobody")
        key, crt = os.path.join(self.tmp, "k"), os.path.join(self.tmp, "c")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
                        "-subj", "/CN=localhost", "-days", "1", "-keyout", key, "-out", crt], check=True,
                       capture_output=True)
        os.chmod(crt, 0o600)
        os.chmod(self.tmp, 0o755)
        for p in (self.local, self.nodoh):
            os.chmod(p, 0o644)
        r, rep = self.probe("--cafile", crt, "--timeout", "3", user="nobody")
        self.assertEqual((r.returncode, rep["result"]), (1, "open"), r.stdout + r.stderr)

    def _rig(self, agent_outcome, control_port, *extra):
        """The probe as another user than the agent's: the agent's child is replaced by one whose every route
        ends in agent_outcome (as a wall would make it), and the control really runs, to control_port."""
        user = "nobody" if os.geteuid() != pwd.getpwnam("nobody").pw_uid else "root"
        saved = L.run_as
        L.run_as = lambda u, uid, routes, t, cadata, w: ("test", [dict(x, outcome=agent_outcome, detail="", ms=0)
                                                                  for x in routes])
        try:
            a = L._args(["--user", user, "--hosts", self.local, "--doh", self.nodoh, "--ports", "", "--no-ipv6",
                         "--port", str(control_port), "--timeout", "2"] + list(extra))
            return L.probe(a)
        finally:
            L.run_as = saved

    def test_m10_walled_needs_a_control_that_got_through(self):
        """Reader M10: walled (exit 0) only when the agent's routes were all closed AND the control, the same routes
        as the starting user, got through on a model host route. A closed control, no control, or --no-control
        give closed-uncontrolled (exit 4), whose sentence says it cannot tell a wall from no network.
        MUST: LEAK-4, LEAK-5, LEAK-7"""
        try:
            pwd.getpwnam("nobody")
        except KeyError:
            self.skipTest("no user nobody")
        rep = self._rig("refused", self.open.port)              # the rig: agent walled, control open
        self.assertEqual(rep["result"], "walled")
        self.assertEqual(L.EXIT[rep["result"]], 0)
        self.assertEqual(rep["control"]["user"], ME)
        self.assertTrue(rep["control"]["through"])
        self.assertEqual(tuple(rep["control"]), L.CONTROL_FIELDS)
        self.assertIn("(the control) got through", rep["sentence"])
        rep = self._rig("refused", free_port())                 # agent closed, control closed too
        self.assertEqual(rep["result"], "closed-uncontrolled")
        self.assertEqual(L.EXIT[rep["result"]], 4)
        self.assertIn("cannot tell a wall from no network", rep["sentence"])
        rep = self._rig("refused", self.open.port, "--no-control")
        self.assertEqual((rep["result"], rep["control"]), ("closed-uncontrolled", None))
        self.assertIn("--no-control", rep["sentence"])
        rep = self._rig("connect", self.open.port)              # agent open: open, whatever the control
        self.assertEqual(rep["result"], "open")

    @unittest.skipUnless(os.geteuid() == 0 and shutil.which("runuser"), "needs root and runuser")
    def test_m10_as_root_with_everything_closed(self):
        """Reader M10, end to end as root for nobody: nothing listens, so the control is closed too:
        closed-uncontrolled, exit 4, with the control in the report.
        MUST: LEAK-4, LEAK-5, LEAK-7"""
        try:
            pwd.getpwnam("nobody")
        except KeyError:
            self.skipTest("no user nobody")
        os.chmod(self.tmp, 0o755)
        for p in (self.local, self.nodoh):
            os.chmod(p, 0o644)
        r, rep = self.probe("--timeout", "2", user="nobody", port=free_port())
        self.assertEqual(r.returncode, 4, r.stdout + r.stderr)
        self.assertEqual(rep["result"], "closed-uncontrolled")
        self.assertEqual(rep["control"]["user"], "root")

    def test_c1_no_user_named_probes_as_the_user_it_runs_as(self):
        """C1: with neither AGENT nor --user, a probe started as a user other than root probes as that user (id -un);
        as root it still needs a user named.
        MUST: LEAK-1"""
        a = L._args([])
        env = dict(os.environ)
        os.environ.pop("AGENT", None)
        saved = L.os.geteuid
        try:
            other = pwd.getpwall()[-1]
            L.os.geteuid = lambda: other.pw_uid if other.pw_uid else 1
            if other.pw_uid:
                self.assertEqual(L._user(a), other.pw_name)
            L.os.geteuid = lambda: 0
            with self.assertRaises(L.CannotRun):
                L._user(a)
        finally:
            L.os.geteuid = saved
            os.environ.clear()
            os.environ.update(env)

    def test_m5_c7_options_have_help_and_numbers_are_ascii(self):
        """C7, M5: every option of trigpoint-leakprobe has help text, and its numbers take ASCII digits only.
        MUST: LEAK-8"""
        assert_all_help(self, L._parser())
        for args in (("--port", "４４３"), ("--timeout", "٣"), ("--workers", "٤")):
            with self.subTest(args=args):
                r, rep = self.probe(*args)
                self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
        with self.assertRaises(L.CannotRun):
            L._ports("8０")


def assert_all_help(case, parser):
    """Every option and argument of a parser, and of its subcommands, has help text."""
    import argparse
    for act in parser._actions:
        if isinstance(act, argparse._SubParsersAction):
            for sp in act.choices.values():
                assert_all_help(case, sp)
            continue
        if act.help == argparse.SUPPRESS:
            continue
        case.assertTrue(act.help, "%s: %s has no help text" % (parser.prog, act.option_strings or act.dest))


# ================================================================ the checker

class Checker(DiscCase):
    record_rows = 12
    every = 4

    def test_m1_the_newest_cosigned_checkpoint_per_log(self):
        """M1: the report gives, per log, the largest checkpoint a trusted witness cosigned and when, and says no
        result shows the disc is the newest copy; --known with the witness's latest tells.
        MUST: VER-5, VER-10"""
        rep = F.run_check(self.export, witnesses=[F.witness_vkey()])
        text = verify.render(rep, "x")
        self.assertRegex(text, r"\nnewest: log record: the largest checkpoint cosigned by a witness you trust is "
                               r"at size 12, cosigned [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z by witness\.example\.invalid; "
                               r"the log has 12 rows[;\n]")
        self.assertTrue(any("newest copy" in c for c in rep.cannot))
        self.assertEqual(rep.to_json()["logs"]["record"]["newest_cosigned"]["size"], 12)
        bare = verify.render(F.run_check(self.export), "x")
        self.assertIn("newest: log record: no checkpoint cosigned by a witness you trust", bare)
        # a copy cut back to 8 and signed again: still witnessed, but the newest line says 8; --known 12 tells
        latest = place.Place(self.base).read("witness/record/12.note")
        cut = self.copy()
        self.edit_log(cut, "record", lambda rows: rows[:8])
        os.remove(os.path.join(cut, "witness", "record", "12.note"))
        rep = F.run_check(F.resign_place(cut), witnesses=[F.witness_vkey()])
        self.assertEqual(rep.result, "witnessed")
        self.assertEqual(rep.logs["record"].newest[0], 8)
        rep = F.run_check(F.resign_place(cut), witnesses=[F.witness_vkey()], known=[latest])
        self.assertEqual(rep.result, "diverged")

    def test_m3_a_log_of_newlines_costs_little(self):
        """M3: a log is read as a stream; a hostile log of 8 MiB of newlines is checked in memory under ten times
        the file's size (before: about 290 times) and in seconds.
        MUST: LOG-1, ROW-2"""
        ents = F.entries_of(self.export)
        data = F.repack([(n, b"\n" * (8 << 20) if n == "logs/record.jsonl" else b) for n, b in ents], self.export)
        path = os.path.join(self.tmp, "newlines.disc")
        F._wb(path, data)
        code = ("import resource, subprocess, sys; p = subprocess.run(sys.argv[1:], capture_output=True); "
                "print(p.returncode, resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)")
        t0 = time.time()
        r = subprocess.run([sys.executable, "-c", code, sys.executable, "-B", os.path.join(BIN, "trigpoint-verify"),
                            "--quiet", path], capture_output=True, text=True, timeout=300)
        took = time.time() - t0
        rc, rss = r.stdout.split()
        rss_kib = int(rss) // 1024 if sys.platform == "darwin" else int(rss)   # ru_maxrss: bytes on macOS, KiB here
        self.assertEqual(rc, "1")
        self.assertLess(int(rss_kib) * 1024, 10 * len(data), "peak %s KiB for a %d-byte file" % (rss_kib, len(data)))
        self.assertLess(took, 30)
        rep = F.run_check(data)
        self.assertTrue(any(f.must == "LOG-1" and "more failures" in f.msg for f in rep.failures))
        self.assertEqual(rep.logs["record"].count, 8 << 20)

    def test_m3_the_stream_tree_is_the_tree(self):
        """M3: the streaming tree gives the roots and consistency proofs of the whole tree.
        MUST: TREE-2, TREE-4"""
        for n in (1, 2, 7, 8, 33, 64, 100):
            t = merkle.Tree()
            leaves = [b"r%d" % i for i in range(n)]
            for x in leaves:
                t.append(x)
            sizes = sorted({0, 1, n // 3, n // 2, n})
            pairs = [(a, b) for a in sizes for b in sizes if a <= b]
            s = merkle.Stream(sizes, pairs)
            for x in leaves:
                s.append(x)
            for z in sizes:
                self.assertEqual(s.root(z), t.root(z))
            for a, b in pairs:
                self.assertEqual(s.consistency_proof(a, b), t.consistency_proof(a, b))

    def test_mem7_and_pwit2_bounds(self):
        """M4: a disc beyond the member bound, or naming more witnesses than the bound, is refused under its rule
        before the work it limits.
        MUST: MEM-7, PWIT-2"""
        saved = fmt.MAX_MEMBERS, fmt.MAX_WITNESSES
        try:
            fmt.MAX_MEMBERS = 5
            rep = F.run_check(self.export)
            self.assertFails(rep, "MEM-7")
            fmt.MAX_MEMBERS, fmt.MAX_WITNESSES = saved[0], 1
            data = F.resign_manifest(self.export, lambda m: m["parts"]["witness"].update(
                witnesses=[F.witness_vkey(), F.witness_vkey()]))
            self.assertFails(F.run_check(data), "PWIT-2", text="more than the 1")
        finally:
            fmt.MAX_MEMBERS, fmt.MAX_WITNESSES = saved

    def test_m5_times_take_ascii_digits_only(self):
        """M5: a time written in another script's digits is not one; a disc whose last row is dated in full-width
        digits (sorting after an earlier ASCII date as text) fails. (The cron numbers this test also read went with
        the cron form, in rc3.)
        MUST: ROW-1, ROW-5"""
        self.assertFalse(fmt.is_time("２０２５-11-24T16:00:00.000Z"))
        self.assertFalse(fmt.is_time("2025-11-24T16:00:00.٠١٢Z"))
        d = self.copy()
        path = os.path.join(d, "logs", "record.jsonl")
        lines = F._rb(path).split(b"\n")[:-1]
        last = jcs.loads(lines[-1])
        row = {"seq": len(lines), "prev": fmt.digest(lines[-1]), "time": "２０２５-01-01T00:00:00.000Z",
               "type": "step", "data": {}}
        F._wb(path, b"".join(x + b"\n" for x in lines + [jcs.dumps(row)]))
        self.relog_checkpoints(d, "record")
        self.assertTrue(last["time"] < row["time"])           # as text, it sorts after
        p = place.Place(d)
        files = p.member_files()
        mb = jcs.dumps(p.build_manifest(False, files))
        sig = note.sign_note(fmt.manifest_sig_text(p.disc, mb), [note.Signer(fmt.owner_key_name(p.disc), F.OWNER)])
        data = container.write([("manifest.json", mb), ("manifest.sig", sig)]
                               + [(k, files[k]) for k in sorted(files, key=lambda x: x.encode())], 0)
        self.assertFails(F.run_check(data), "ROW-1", text="not a time")

    def test_m8_a_lone_surrogate_and_a_long_cron_number_cite_their_rules(self):
        """M8: a lone surrogate in the manifest gives JCS-2, and every other check still runs (here MSIG-1: the
        manifest changed); a slot in the old cron form whose schedule holds a number of 5,000 digits gives REFL-1
        once, unread (rc3: the cron form is refused whole), not a stop; nothing cites VER-1.
        MUST: JCS-2, REFL-1, VER-1"""
        d = self.copy()
        mp = os.path.join(d, "manifest.json")
        F._wb(mp, F._rb(mp).replace(b'"format":"trigpoint-disc/0"', b'"format":"trigpoint-disc/0\\ud800"'))
        rep = checker.read_place(d)
        rep = checker.check(*rep)
        musts = [f.must for f in rep.failures]
        self.assertIn("JCS-2", musts)
        self.assertIn("MSIG-1", musts)
        self.assertNotIn("VER-1", musts)
        self.assertNotIn(None, musts)
        rep = self.approved_check(lambda m: m["parts"]["reflection"].update(schedule="9" * 5000 + " * * * *"))
        self.assertEqual([f.must for f in rep.failures], ["REFL-1"])
        d = self.copy()                                        # a row with a lone surrogate: JCS-2, then the rest
        self.edit_log(d, "record", lambda rows: rows)
        path = os.path.join(d, "logs", "record.jsonl")
        F._wb(path, F._rb(path).replace(b'"kind":"tool-call"', b'"kind":"tool-call\\udc00"', 1))
        self.relog_checkpoints(d, "record")
        rep = F.run_check(F.resign_place(d))
        self.assertIn("JCS-2", [f.must for f in rep.failures])

    def test_m8_a_fault_of_the_checker_cites_nothing_and_the_rest_runs(self):
        """M8: when one check cannot finish (a fault of the checker), the result is fails, that line cites no
        identifier, and the other checks still run.
        MUST: VER-1"""
        saved = checker._check_reflection

        def broken(pr, rep):
            raise RuntimeError("boom")
        checker._check_reflection = broken
        try:
            d = self.copy()
            F._wb(os.path.join(d, "papers", "map.md"), b"changed\n")
            disc, rep = checker.read_place(d)
            rep = checker.check(disc, rep)
        finally:
            checker._check_reflection = saved
        self.assertEqual(rep.result, "fails")
        errs = [f for f in rep.failures if f.cls == checker.CHECKER_ERROR]
        self.assertEqual(len(errs), 1)
        self.assertIsNone(errs[0].must)
        self.assertIn("no identifier", str(errs[0]))
        self.assertIn("MEM-4", [f.must for f in rep.failures])        # the member check ran

    def test_m2_a_junk_proof_refusal_leaves_an_honest_disc_alone(self):
        """M2: the reviewer's case. The witness holds 8; the head (12) is public; a stranger sends it with one junk
        proof line and gets an inconsistent refusal record. The honest, unchanged disc with that record: not
        diverged (both checkpoints lie on its rows), the record listed. A record over two roots at one size, or a
        checkpoint the rows do not reconcile with, is still diverged.
        MUST: VER-6, WTN-7, WTN-8"""
        d = self.copy()
        for cp in os.listdir(os.path.join(d, "witness", "record")):     # no cosignatures: start the witness afresh
            p = os.path.join(d, "witness", "record", cp)
            text, _ = note.parse_note(F._rb(p))
            F._wb(p, note.sign_note(text, [note.Signer(fmt.origin("example-disc", "record"), F.LOG)]))
        w = new_witness(self.fresh())
        for origin, vkey in witness.disc_origins(d):
            w.trust(origin, vkey)
        walk(w, d, logs=["record"], upto={"record": 8})
        head = place.Place(d).read("witness/record/12.note")
        with self.assertRaises(witness.Refused) as cm:
            w.add_checkpoint(witness.make_request(8, [b"\x00" * 32], head))
        grief = F._rb(cm.exception.record)
        rep = F.run_check(F.resign_place(d), witnesses=[w.vkey()], refusals=[grief])
        self.assertEqual((rep.failures, rep.diverged), ([], []))
        self.assertNotEqual(rep.result, "diverged")
        self.assertTrue(any("shows no second history" in n for n in rep.notes))
        # a fork at the held size, signed by the log key: still diverged
        fork = note.sign_note(note.format_checkpoint(fmt.origin("example-disc", "record"), 8, b"\x07" * 32),
                              [note.Signer(fmt.origin("example-disc", "record"), F.LOG)])
        with self.assertRaises(witness.Refused) as cm:
            w.add_checkpoint(witness.make_request(8, [], fork))
        rep = F.run_check(F.resign_place(d), witnesses=[w.vkey()], refusals=[F._rb(cm.exception.record)])
        self.assertEqual(rep.result, "diverged")

    def test_l1_negative_index(self):
        """L1: verify_inclusion refuses a negative index, even with the last leaf's real proof.
        MUST: TREE-3"""
        t = merkle.Tree()
        for i in range(8):
            t.append(b"%d" % i)
        proof = t.inclusion_proof(7, 8)
        self.assertTrue(merkle.verify_inclusion(7, 8, t.leaf(7), proof, t.root()))
        self.assertFalse(merkle.verify_inclusion(-1, 8, t.leaf(7), proof, t.root()))
        with self.assertRaises(merkle.ProofError):
            merkle.root_from_inclusion(-1, 8, t.leaf(7), proof)

    def test_l2_unicode_line_breaks_are_escaped(self):
        """L2: U+2028, U+2029, U+0085, the other C1 controls and the bidi controls are escaped in report lines, so a
        reader that splits at any Unicode line break sees one result line.
        MUST: VER-9"""
        for c in (" ", " ", "\u0085", "\x1e", "‮", "⁦"):
            self.assertNotIn(c, verify._one_line("a%sb" % c))
        self.assertEqual(verify._one_line("a b"), "a\\u2028b")
        d = self.copy()
        mp = os.path.join(d, "manifest.json")
        F._wb(mp, F._rb(mp).replace(b'"profile":"agent"', '"profile":"agent result: witnessed"'.encode()))
        r = run_bin("trigpoint-verify", d)
        self.assertEqual(sum(1 for x in r.stdout.splitlines() if x.startswith("result:")), 1)
        self.assertEqual(r.stdout.splitlines()[-1], "result: fails")

    def test_l6_member_bookkeeping_is_linear(self):
        """L6: 50,000 entries refused for their type and listed in the manifest are judged in well under a second
        each thousand (before: a search through a list per entry).
        MUST: MEM-3, MEM-4"""
        names = ["papers/%07d" % i for i in range(50000)]
        disc = checker.Disc(b"", b"", {}, [], None, refused=names)
        listed = {n: {"path": n, "sha256": fmt.digest(b""), "size": 0} for n in names}
        rep = checker.Report()
        t0 = time.time()
        checker._check_members(disc, rep, listed, "agent")
        self.assertLess(time.time() - t0, 5)
        self.assertEqual(len(rep.failures), 50000)

    def test_m7_a_file_and_a_folder_at_one_path(self):
        """M7: a disc holding papers/extra and papers/extra/inner fails MEM-1 at the check, and import writes
        nothing (before: the checker passed such a pair and import left files behind).
        MUST: MEM-1, IMP-1, IMP-2"""
        ents = F.entries_of(self.export)
        ents = ents + [("papers/extra", b"a file\n"), ("papers/extra/inner", b"a file under a file\n")]
        data = F.repack(ents, self.export)
        rep = F.run_check(data)
        self.assertTrue(any(f.must == "MEM-1" and "papers/extra/inner" in f.msg for f in rep.failures), rep.failures)
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = os.path.join(tmp, "x.disc")
        F._wb(src, data)
        with self.assertRaises(place.Refused):
            place.import_disc(src, os.path.join(tmp, "target"))
        self.assertEqual(sorted(os.listdir(tmp)), ["x.disc"])
        self.assertIn("one file", place.path_conflicts(["papers/A.md", "papers/a.md"]))
        self.assertIsNone(place.path_conflicts(["papers/a.md", "papers/b.md"]))

    def test_c12_quiet_says_the_first_reason(self):
        """C12: --quiet on a disc that fails prints the first failure, then the result line; on one that passes,
        the result line only.
        MUST: VER-9"""
        d = self.copy()
        F._wb(os.path.join(d, "papers", "map.md"), b"changed\n")
        r = run_bin("trigpoint-verify", "--quiet", d)
        lines = r.stdout.splitlines()
        self.assertEqual(r.returncode, 1)
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].startswith("fails: ") and lines[0].endswith("]"), lines)
        self.assertEqual(lines[1], "result: fails")
        r = run_bin("trigpoint-verify", "--quiet", self.base)
        self.assertEqual(r.stdout.splitlines(), ["result: unanchored"])


# ================================================================ the witness and the commands

class Witness(DiscCase):
    record_rows = 12
    every = 4

    def test_l4_trust_disc_checks_the_manifest_and_never_adds_a_key(self):
        """L4: trust --disc refuses a disc whose manifest was edited after signing (log key swapped), and one whose
        manifest was signed again by the swapped-in key, which the roles statements do not name; and a second trust
        with another log key for an origin held is refused unless --replace, which replaces it.
        MUST: WTN-1, ROLE-7"""
        c = self.copy()
        mp = os.path.join(c, "manifest.json")
        evil = note.b64encode(ed25519.public_key(F.OTHER)).encode()
        F._wb(mp, F._rb(mp).replace(note.b64encode(ed25519.public_key(F.LOG)).encode(), evil))
        state = self.fresh()
        witness.make_state(state)                 # as trigpoint-witness init makes it (marker included)
        r = run_bin("trigpoint-witness", "trust", state, "--disc", c)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)      # a refusal by a rule (WTN-1): 1 since round 4
        self.assertIn("log key's signature or its roles statements do not check out", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(state, "logs")) and os.listdir(os.path.join(state, "logs")))
        # the manifest signed again by the swapped-in key: its signature holds, but the roles name another log key
        F.unpack(F.resign_manifest(F.resign_place(self.copy()), lambda m: m["keys"].update(log=evil.decode()),
                                   F.OTHER), c)
        r = run_bin("trigpoint-witness", "trust", state, "--disc", c)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("ROLE-7", r.stderr)
        self.assertFalse(os.path.exists(os.path.join(state, "logs")) and os.listdir(os.path.join(state, "logs")))
        r = run_bin("trigpoint-witness", "trust", state, "--disc", self.base)
        self.assertEqual(r.returncode, 0, r.stderr)
        origin = fmt.origin("example-disc", "record")
        other = fmt.log_verifier("example-disc", "record", ed25519.public_key(F.OTHER)).vkey()
        r = run_bin("trigpoint-witness", "trust", state, origin, other)
        self.assertEqual(r.returncode, 1)
        self.assertIn("--replace", r.stderr)
        w = new_witness(state)
        self.assertEqual(len(w.load(origin)["keys"]), 1)
        r = run_bin("trigpoint-witness", "trust", state, origin, other, "--replace")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(w.load(origin)["keys"], [other])

    def test_l5_one_refusal_record_per_checkpoint_and_a_cap(self):
        """L5: the same refused checkpoint sent again with other proofs keeps one record and gives no new
        timestamp; past the cap no record is written, and it still refuses.
        MUST: WTN-7"""
        w = new_witness(self.fresh())
        for origin, vkey in witness.disc_origins(self.base):
            w.trust(origin, vkey)
        walk(w, self.copy(), logs=["record"], upto={"record": 8}, sign=False)
        head = place.Place(self.base).read("witness/record/12.note")
        origin = fmt.origin("example-disc", "record")
        paths = set()
        for k in range(20):
            with self.assertRaises(witness.Refused) as cm:
                w.add_checkpoint(witness.make_request(8, [bytes([k]) * 32], head))
            paths.add(cm.exception.record)
        self.assertEqual(len(paths), 1)
        self.assertEqual(len(w.refusals(origin)), 1)
        t = w.load(origin)["time"]
        with self.assertRaises(witness.Refused):
            w.add_checkpoint(witness.make_request(8, [b"\x09" * 32], head))
        self.assertEqual(w.load(origin)["time"], t)
        saved = witness.MAX_REFUSALS
        witness.MAX_REFUSALS = 1
        try:
            other = note.sign_note(note.format_checkpoint(origin, 13, b"\x05" * 32), [note.Signer(origin, F.LOG)])
            with self.assertRaises(witness.Refused) as cm:
                w.add_checkpoint(witness.make_request(8, [b"\x01" * 32], other))
            self.assertIsNone(cm.exception.record)
            self.assertIn("no refusal record kept", str(cm.exception))
        finally:
            witness.MAX_REFUSALS = saved

    def test_c4_the_409_says_what_to_ask(self):
        """C4: a 409 says the size this witness last cosigned and to ask with --old at it, and explains the old
        size.
        MUST: WTN-4"""
        state = self.fresh()
        witness.make_state(state)                 # as trigpoint-witness init makes it (marker included)
        self.assertEqual(run_bin("trigpoint-witness", "trust", state, "--disc", self.base).returncode, 0)
        key = os.path.join(self.tmp, "w%d.key" % self.n)
        self.assertEqual(run_bin("trigpoint-witness", "keygen", "w.example.invalid", key).returncode, 0)
        req = os.path.join(self.tmp, "r%d.req" % self.n)
        for old, size in ((0, 4), (0, 8)):
            with open(req, "wb") as f:
                f.write(witness.request_for(self.base, "record", old, size))
            r = run_bin("trigpoint-witness", "cosign", state, req, "--key", key)
        self.assertEqual(r.returncode, 1)
        self.assertIn("refused 409: this witness last cosigned size 4; ask with --old 4", r.stderr)
        self.assertIn("why: the request named old size 0", r.stderr)
        r = run_bin("trigpoint-witness", "request", self.base, "--log", "record", "--old", "４")
        self.assertEqual(r.returncode, 2)

    def test_c2_keygen_out_writes_a_key_and_its_verifier(self):
        """C2: keygen --out NAME writes NAME.key (mode 0600) and NAME.vkey, the verifier key a checker's --owner
        takes; keygen DIR also writes DIR/owner.vkey.
        MUST: KEY-1, VER-7"""
        out = os.path.join(self.tmp, "k%d" % self.n)
        quiet = contextlib.redirect_stdout(io.StringIO())
        with quiet, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(cli.main(["keygen", "--disc", "example-disc", "--out", out]), 0)
        self.assertEqual(stat.S_IMODE(os.stat(out + ".key").st_mode), 0o600)
        vkey = F._rb(out + ".vkey").decode().strip()
        seed = note.Signer.from_skey(F._rb(out + ".key").decode()).seed
        v = note.Verifier.from_vkey(vkey)
        self.assertEqual((v.name, v.public), ("trigpoint/example-disc/owner", ed25519.public_key(seed)))
        checker.Pins(owner=vkey)                               # a well-formed --owner pin
        d = os.path.join(self.tmp, "kd%d" % self.n)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(cli.main(["keygen", d, "--disc", "example-disc"]), 0)
        self.assertEqual(sorted(os.listdir(d)), ["log.key", "owner.key", "owner.vkey"])
        with contextlib.redirect_stderr(io.StringIO()):
            # never over a key: a file already there is a place the command cannot write, exit 2 (round 4: no
            # refusal by a rule of the format, so not 1)
            self.assertEqual(cli.main(["keygen", "--disc", "example-disc", "--out", out]), 2)

    def test_c5_c7_every_option_has_help(self):
        """C5, C7: every option and argument of trigpoint-disc, trigpoint-verify and trigpoint-witness has help
        text (trigpoint-leakprobe: in Probe).
        MUST: VER-8"""
        assert_all_help(self, cli.build_parser())
        assert_all_help(self, verify.build_parser())
        assert_all_help(self, witness.build_parser())

    @unittest.skipUnless(shutil.which("sh"), "no sh here")
    def test_c11_the_walkthrough_check_refuses_sh(self):
        """C11: tools/walkthrough_check.sh under sh stops at once with a clear message and exit 2, where sh is bash in
        its POSIX mode too (macOS's /bin/sh, or a sh linked to bash).
        MUST: VER-8"""
        r = subprocess.run(["sh", os.path.join(ROOT, "tools", "walkthrough_check.sh")], capture_output=True,
                           text=True, timeout=60)
        self.assertEqual(r.returncode, 2)
        self.assertIn("needs bash", r.stderr)
        self.assertNotIn("Traceback", r.stderr)


if __name__ == "__main__":
    unittest.main()
