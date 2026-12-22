# SPDX-License-Identifier: Apache-2.0
"""Round 2's fix wave: one test (or a close group) per finding of the reader and stranger reports that changed
code, each naming the requirements it holds the code to. Each fails on the code before the fix.

Every key here is a TEST KEY (tests/fixture.py), or made fresh and thrown away. No test here opens a network
connection."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import fmt, leakprobe as L, place, verify, witness

from . import fixture as F
from .helpers import DiscCase
from . import test_witness as TW

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "bin")


def run_bin(name, *args, flags=("-I",)):
    return subprocess.run([sys.executable] + list(flags) + [os.path.join(BIN, name)] + list(args),
                          capture_output=True, text=True, timeout=120)


def verify_out(*argv):
    """trigpoint-verify run in this process (so a test can break one check): (exit status, stdout)."""
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        code = verify.main(list(argv))
    return code, buf.getvalue()


class Conformance(DiscCase):
    """Reader M1: a fails that rests only on a fault of the checker is no conformance result, said on a line of its
    own just before the result line, in the full, --quiet and --json outputs. A fails with a rule the disc breaks
    stays a verdict. A profile version 0 does not define is named as the reason.
    MUST: VER-1, VER-9, MAN-2"""

    def broken(self):
        saved = checker._check_reflection

        def boom(pr, rep):
            raise RuntimeError("boom")
        checker._check_reflection = boom
        self.addCleanup(setattr, checker, "_check_reflection", saved)

    def test_checker_error_alone_is_no_conformance_result(self):
        self.broken()
        d = self.copy()
        code, out = verify_out(d)
        lines = out.splitlines()
        self.assertEqual(code, 1)
        self.assertEqual(lines[-1], "result: fails")
        self.assertTrue(lines[-2].startswith("no conformance result: "), lines[-3:])
        self.assertIn("not a verdict about the disc", lines[-2])
        self.assertEqual(sum(1 for x in lines if x.startswith("result:")), 1)
        code, out = verify_out("--quiet", d)
        lines = out.splitlines()
        self.assertEqual((code, len(lines)), (1, 3), lines)
        self.assertTrue(lines[0].startswith("fails: checker-error: "))
        self.assertTrue(lines[1].startswith("no conformance result: "))
        self.assertEqual(lines[2], "result: fails")
        code, out = verify_out("--json", d)
        j = json.loads(out)
        self.assertEqual((code, j["result"], j["conformance_result"]), (1, "fails", False))

    def test_a_rule_the_disc_breaks_keeps_fails_a_verdict(self):
        self.broken()
        d = self.copy()
        F._wb(os.path.join(d, "papers", "map.md"), b"changed\n")
        code, out = verify_out("--detail", d)
        self.assertEqual(code, 1)
        self.assertIn("checker-error", out)                    # the fault is still reported
        self.assertNotIn("no conformance result", out)          # but the disc breaks MEM-4: a verdict
        code, out = verify_out("--json", self.copy())
        self.assertFalse(json.loads(out)["conformance_result"])

    def test_a_clean_disc_is_a_conformance_result(self):
        code, out = verify_out("--json", self.base)
        self.assertEqual((code, json.loads(out)["conformance_result"]), (0, True))
        code, out = verify_out(self.base)
        self.assertNotIn("no conformance result", out)

    def test_an_undefined_profile_is_named(self):
        rep = self.manifest_check(lambda m: m.__setitem__("profile", "diary"))
        hits = self.assertFails(rep, "MAN-2", checker.PROFILE)
        self.assertIn("'diary'", hits[0].msg)
        self.assertIn("version 0 defines only", hits[0].msg)
        self.assertTrue(rep.conformance)


class Quiet(DiscCase):
    """Reader M2: --quiet is a reduced display, and its help says what it hides; the full report, --detail (the
    default before the answer came first), has the key:, newest: and cannot check: lines.
    MUST: VER-11, VER-5, VER-10, KEY-2"""

    def test_help_says_quiet_hides_the_limits(self):
        h = verify.build_parser().format_help()
        self.assertIn("reduced display", " ".join(h.split()))
        self.assertIn("cannot check:", h)

    def test_the_full_report_is_offered_and_quiet_hides_its_limits(self):
        code, full = verify_out("--detail", self.base)
        kinds = {ln.split(":", 1)[0] for ln in full.splitlines()}
        for k in ("key", "newest", "cannot check", "result"):
            self.assertIn(k, kinds)
        self.assertIn("custody:", full)
        code, quiet = verify_out("--quiet", self.base)
        self.assertEqual(quiet.splitlines(), ["result: unanchored"])


class Behind(DiscCase):
    """Stranger L4: a copy behind a --known checkpoint is said to be behind it, not why. A --known checkpoint at
    another root at its size is said so, not called a rewrite.
    MUST: VER-3"""

    def test_behind_and_another_root_say_what_is_seen(self):
        known = place.Place(self.base).read("witness/record/30.note")
        d = self.copy()
        self.edit_log(d, "record", lambda rows: rows[:20])
        self.relog_checkpoints(d, "record")
        rep = self.resign_check(d, known=[known])
        self.assertEqual(rep.result, "diverged")
        self.assertTrue(any("the copy is behind this checkpoint" in x for x in rep.diverged), rep.diverged)
        self.assertFalse(any("cut back" in x for x in rep.diverged), rep.diverged)

        def fn(rows):
            rows[3]["data"] = {"kind": "other"}
            return rows
        d = self.copy()
        self.edit_log(d, "record", fn, repair_chain=True)
        self.relog_checkpoints(d, "record")
        rep = self.resign_check(d, known=[known])
        self.assertEqual(rep.result, "diverged")
        self.assertTrue(any("another root at that size" in x for x in rep.diverged), rep.diverged)
        self.assertFalse(any("rewritten" in x for x in rep.diverged), rep.diverged)


def _r(host, outcome, group="model", kind="name"):
    return dict(L._route(kind, group, "tls", host, None, 443), outcome=outcome, detail="", ms=0)


class Walled(unittest.TestCase):
    """Reader M4: each host is walled, no control or open; walled overall needs one model API host walled and none
    open, and the sentence says how many hosts were compared.
    MUST: LEAK-4, LEAK-5, LEAK-7"""

    def test_each_host_and_the_count_compared(self):
        agent = [_r("a.example", "refused"), _r("b.example", "timeout"), _r("c.example", "refused"),
                 _r("dns.example", "refused", "doh", "doh")]
        control = [_r("a.example", "tls"), _r("b.example", "refused"), _r("c.example", "timeout"),
                   _r("dns.example", "tls", "doh", "doh")]
        self.assertEqual(L.host_status(agent, control), [
            {"host": "a.example", "group": "model", "status": "walled"},
            {"host": "b.example", "group": "model", "status": "no control"},
            {"host": "c.example", "group": "model", "status": "no control"},
            {"host": "dns.example", "group": "doh", "status": "walled"}])
        self.assertEqual(L.judge(agent, control), "walled")
        rep = L.report("agent", 1001, "test", "root", "2026-11-25T00:00:00Z",
                       ["a.example", "b.example", "c.example"], agent, control, "root", 0)
        self.assertEqual(tuple(rep), L.REPORT_FIELDS)
        self.assertEqual([h["status"] for h in rep["hosts"]], ["walled", "no control", "no control", "walled"])
        self.assertIn("got through, on a route that was closed for the agent's user, to 1 of the 3 model API hosts, so 1 "
                      "host was compared: 1 walled, 2 no control", rep["sentence"])
        self.assertIn("only for the hosts where it did", " ".join(rep["not_shown"]))

    def test_no_model_host_walled_is_not_walled(self):
        agent = [_r("a.example", "refused"), _r("dns.example", "refused", "doh", "doh")]
        control = [_r("a.example", "refused"), _r("dns.example", "tls", "doh", "doh")]
        self.assertEqual(L.judge(agent, control), "closed-uncontrolled")
        self.assertEqual([h["status"] for h in L.host_status(agent, control)], ["no control", "walled"])
        self.assertEqual([h["status"] for h in L.host_status(agent)], ["no control", "no control"])

    def test_open_and_could_not_run_hosts(self):
        agent = [_r("a.example", "refused"), _r("b.example", "connect")]
        self.assertEqual([h["status"] for h in L.host_status(agent, [_r("a.example", "tls")])], ["walled", "open"])
        self.assertEqual(L.judge(agent, [_r("a.example", "tls")]), "open")
        agent = [_r("a.example", "refused"), _r("b.example", "error")]
        self.assertEqual([h["status"] for h in L.host_status(agent, [_r("a.example", "tls"), _r("b.example", "tls")])],
                         ["walled", "could not run"])
        self.assertIsNone(L.judge(agent, [_r("a.example", "tls")]))


class StateLost(TW.WitnessCase):
    """Reader M3: a witness whose state for an origin is gone does not start that origin again on its own: it
    refuses (404) until its operator trusts the origin anew, which WTN-9 forbids under the same key.
    MUST: WTN-9, WTN-1"""

    def test_lost_state_is_refused_not_restarted(self):
        d = self.copy()
        TW.walk(self.w, d, logs=["record"], upto={"record": 10}, sign=False)
        os.remove(self.w._path(fmt.origin("example-disc", "record")))
        with self.assertRaises(witness.Refused) as cm:
            self.w.add_checkpoint(witness.request_for(d, "record", 0, 20))
        self.assertEqual(cm.exception.status, 404)
        self.assertIsNone(self.w.load(fmt.origin("example-disc", "record")))


class WitnessLatest(DiscCase):
    """Stranger M3: trigpoint-witness latest prints the checkpoint it last cosigned for an origin, ready for
    --known. Stranger L8: cosign closes the request file it reads (no ResourceWarning).
    MUST: VER-3, VER-10"""
    record_rows = 30
    every = 10

    def test_latest_is_ready_for_known(self):
        d = self.copy()
        state = os.path.join(self.tmp, "wstate-latest")
        w = TW.new_witness(state)
        vkeys = dict(witness.disc_origins(d))
        w.trust(fmt.origin("example-disc", "record"), vkeys[fmt.origin("example-disc", "record")])
        TW.walk(w, d, logs=["record"], upto={"record": 20})
        origin = fmt.origin("example-disc", "record")
        r = run_bin("trigpoint-witness", "latest", state, origin)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout, w.held_note(w.load(origin)).decode())
        self.assertTrue(r.stdout.startswith(origin + "\n20\n"))
        known = os.path.join(self.tmp, "record.known")
        with open(known, "w", encoding="utf-8") as f:
            f.write(r.stdout)
        code, out = verify_out("--json", d, "--known", known)
        j = json.loads(out)
        self.assertEqual(code, 0, out)
        self.assertEqual(j["logs"]["record"]["status"], "consistent-unwitnessed")
        cut = self.copy()
        self.edit_log(cut, "record", lambda rows: rows[:10])
        self.relog_checkpoints(cut, "record")
        F.holder(cut).sign(F.LOG)
        code, out = verify_out("--json", cut, "--known", known)
        self.assertEqual((code, json.loads(out)["result"]), (3, "diverged"))
        r = run_bin("trigpoint-witness", "latest", state, fmt.origin("example-disc", "lock"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("holds no state", r.stderr)
        w.trust(fmt.origin("example-disc", "lock"), vkeys[fmt.origin("example-disc", "lock")])
        r = run_bin("trigpoint-witness", "latest", state, fmt.origin("example-disc", "lock"))
        self.assertEqual(r.returncode, 1)
        self.assertIn("no checkpoint", r.stderr)

    def test_cosign_leaves_no_file_open(self):
        d = self.copy()
        tmp = tempfile.mkdtemp(dir=self.tmp)
        key, state, req = os.path.join(tmp, "w.key"), os.path.join(tmp, "ws"), os.path.join(tmp, "r.req")
        self.assertEqual(run_bin("trigpoint-witness", "keygen", "w.example.invalid", key).returncode, 0)
        witness.make_state(state)                 # as trigpoint-witness init makes it (marker included)
        self.assertEqual(run_bin("trigpoint-witness", "trust", state, "--disc", d).returncode, 0)
        r = run_bin("trigpoint-witness", "request", d, "--log", "record", "--size", "10")
        with open(req, "w", encoding="utf-8") as f:
            f.write(r.stdout)
        r = run_bin("trigpoint-witness", "cosign", state, req, "--key", key, flags=("-I", "-W", "always"))
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("ResourceWarning", r.stderr)


if __name__ == "__main__":
    unittest.main()
