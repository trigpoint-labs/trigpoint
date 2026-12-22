# SPDX-License-Identifier: Apache-2.0
"""Review round 5 (rc11) fixes: the findings of the reader and the stranger (review/n5), and the sweep that followed
them. Each test fails on the tree of v0.1-rc11, unless its docstring says it records what both trees share.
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

from trigpoint_disc import cli, place, verify, witness

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EX = os.path.join(ROOT, "examples")
SEALED = os.path.join(EX, "sealed-run")
AGENT = os.path.join(EX, "agent")


def run_bin(name, *args, cwd=None, stdin=None):
    return subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", name)] + list(args), cwd=cwd,
                          capture_output=True, timeout=300, input=stdin)


def run_cli(*args):
    """trigpoint-disc in this process: (exit status, standard output, standard error)."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(args))
        except SystemExit as e:                 # argparse's own usage errors
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def flat(s):
    return re.sub(r"\s+", " ", s)


def spec_section(n):
    with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as f:
        text = f.read()
    m = re.search(r"\n## %d\. .*?(?=\n## %d\. |\Z)" % (n, n + 1), text, re.S)
    return m.group(0)


def readme():
    with open(os.path.join(ROOT, "README.md"), encoding="utf-8") as f:
        return f.read()


class WitnessedLimits(unittest.TestCase):
    """Reader L7: VER-5 asks, where a log is witnessed, for "History above the smaller checkpoint", "That a witness
    kept its word" and "That a witness is someone else"."""

    def test_witnessed_log_gets_the_three_lines(self):
        """VER-5: the example sealed run's record log is witnessed through the observer; the full report names it."""
        r = run_bin("trigpoint-verify", "--detail", os.path.join(SEALED, "example-sealed-run.disc"),
                    "--owner", os.path.join(SEALED, "owner.vkey"), "--witness", os.path.join(SEALED, "observer.vkey"))
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, out)
        self.assertIn("log record: 23 rows", out)
        self.assertIn("cannot check: history above the smaller checkpoint, for log record (witnessed):", out)
        self.assertIn("cannot check: that a witness kept its word:", out)
        self.assertIn("a run signer given as --witness promises none of it", out)
        self.assertIn("cannot check: that a witness is someone else:", out)

    def test_no_witnessed_log_no_lines(self):
        """VER-5: an unanchored disc has no witnessed log, so none of the three is due. A control: it holds on both
        trees."""
        r = run_bin("trigpoint-verify", "--detail", os.path.join(AGENT, "example-agent.disc"))
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, out)
        self.assertNotIn("history above the smaller checkpoint", out)
        self.assertNotIn("that a witness kept its word", out)

    def test_ver5_names_the_items(self):
        """VER-5 lists the three items for a witnessed log."""
        self.assertIn('Whenever a log is *witnessed*: "History above the smaller checkpoint, for a *witnessed* log", '
                      'naming the logs it speaks of, "That a witness kept its word" and "That a witness is someone '
                      'else"', flat(spec_section(14)))


class LeakResultField(unittest.TestCase):
    """Reader L8: the leak report's field for how the run ended held `could not run` under the name `verdict`,
    though *could not run* is no verdict. It is now `result`, as section 1.1 calls how a probe run ends."""

    def test_report_says_result_not_verdict(self):
        """LEAK-4, LEAK-5: a run that tried no route ends could not run, in the field `result`."""
        import pwd
        tmp = tempfile.mkdtemp(prefix="tp-n5-leak-")
        self.addCleanup(shutil.rmtree, tmp)
        hosts, doh = os.path.join(tmp, "hosts"), os.path.join(tmp, "doh")
        with open(hosts, "w") as f:
            f.write("nothing.invalid\n")
        with open(doh, "w") as f:
            f.write("# none\n")
        env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LANG": "C.UTF-8",
               "AGENT": pwd.getpwuid(os.geteuid()).pw_name}
        r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "trigpoint-leakprobe"), "--hosts", hosts,
                            "--doh", doh, "--timeout", "2"], capture_output=True, text=True, env=env, timeout=120)
        rep = json.loads(r.stdout)
        self.assertEqual(r.returncode, 2, r.stderr)
        self.assertEqual(rep["result"], "could not run")
        self.assertNotIn("verdict", rep)
        sec = spec_section(20)
        self.assertIn("| `result` | how the run ended:", sec)
        self.assertNotIn("| `verdict` |", sec)
        self.assertNotIn("whatever the field's name", sec)


def make_disc(tmp, disc="n5-disc"):
    """A small disc made with the commands, as the README's step 4 makes one; keys in the temp folder."""
    for name, text in (("p.md", "# p\n"), ("caps.json", '{"tool_calls_per_hour": 60}'),
                       ("refl.json", '{"trigger": {"rows": 1000}, "min_gap_s": 3600, "max_gap_s": 604800, "budget": {"proposals": 1}, "lands_in": "growth"}'),
                       ("h.txt", "h\n"), ("b.txt", "b\n")):
        with open(os.path.join(tmp, name), "w") as f:
            f.write(text)
    for args in (["keygen", "keys", "--disc", disc],
                 ["keygen", "--disc", disc, "--out", "phone", "--role", "approver", "--kind", "es256"],
                 ["init", "mine", "--disc", disc, "--owner-key", "keys/owner.key", "--log-key", "keys/log.key",
                  "--paper", "p.md=p.md", "--caps", "caps.json", "--reflection", "refl.json", "--harness", "h=h.txt",
                  "--brain", "b=b.txt", "--approver", "phone.pub"]):
        r = run_bin("trigpoint-disc", *args, cwd=tmp)
        assert r.returncode == 0, r.stderr
    return os.path.join(tmp, "mine")


class Work(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-n5-")
        self.addCleanup(shutil.rmtree, self.tmp)

    def disc(self, *args):
        return run_bin("trigpoint-disc", *args, cwd=self.tmp)

    def wit(self, *args, stdin=None):
        return run_bin("trigpoint-witness", *args, cwd=self.tmp, stdin=stdin)


class NewLogAndWitness(Work):
    """Stranger M1: a disc that gains a log the witness does not witness yet. The 404 says what to do, and running
    trust --disc again is safe: it adds the new log and keeps what the witness holds for the others."""

    def test_404_says_trust_again_and_trust_again_keeps_sizes(self):
        """WTN-1, WTN-4: unknown origin (404) names trust --disc; a second trust --disc keeps every held size."""
        make_disc(self.tmp)
        self.assertEqual(self.wit("keygen", "w.example", "w.key").returncode, 0)
        self.assertEqual(self.wit("init", "wstate").returncode, 0)
        self.assertEqual(self.wit("trust", "wstate", "--disc", "mine").returncode, 0)
        for log, size in (("record", 1), ("lock", 4)):
            req = self.wit("request", "mine", "--log", log)
            r = self.wit("cosign", "wstate", "--key", "w.key", stdin=req.stdout)
            self.assertEqual(r.returncode, 0, r.stderr)
        before = self.wit("show", "wstate").stdout.decode()
        self.assertIn("trigpoint/n5-disc/record: size 1,", before)
        self.assertIn("trigpoint/n5-disc/lock: size 4,", before)
        # the disc gains a log of its own
        for args in (["append", "mine", "--log", "rota", "--type", "shift", "--data", '{"week": 48}'],
                     ["checkpoint", "mine", "--log-key", "keys/log.key"], ["sign", "mine", "--log-key", "keys/log.key"]):
            r = self.disc(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
        req = self.wit("request", "mine", "--log", "rota")
        r = self.wit("cosign", "wstate", "--key", "w.key", stdin=req.stdout)
        err = flat(r.stderr.decode())
        self.assertEqual(r.returncode, 1, err)
        self.assertIn("refused 404: unknown origin 'trigpoint/n5-disc/rota'", err)
        self.assertIn("run trigpoint-witness trust <state> --disc <the disc> again", err)
        self.assertIn("keeps what it holds for the others", err)
        # trusting again: the new log is added, the others keep their sizes, and it says so
        r = self.wit("trust", "wstate", "--disc", "mine")
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("already witnessing trigpoint/n5-disc/record with log key", out)
        self.assertIn(": kept size 1", out)
        self.assertIn(": kept size 4", out)
        self.assertIn("witnessing trigpoint/n5-disc/rota with log key", out)
        after = self.wit("show", "wstate").stdout.decode()
        self.assertIn("trigpoint/n5-disc/record: size 1,", after)
        self.assertIn("trigpoint/n5-disc/lock: size 4,", after)
        self.assertIn("trigpoint/n5-disc/rota: size 0,", after)
        r = self.wit("cosign", "wstate", "--key", "w.key", stdin=req.stdout)
        self.assertEqual(r.returncode, 0, r.stderr)
        # the record checkpoint held is unchanged: asked again, the witness gives back the cosignature it made
        req = self.wit("request", "mine", "--log", "record", "--size", "1")
        r = self.wit("cosign", "wstate", "--key", "w.key", stdin=req.stdout)
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_readme_says_trust_again_is_safe(self):
        """README: running trust --disc again is safe and keeps what the witness holds."""
        r = flat(readme())
        self.assertIn("until you run `trigpoint-witness trust wstate --disc mine` again. Running it again is safe", r)


class ExpiresForms(Work):
    """Stranger L2: --expires takes the time form the checker prints (seconds, no milliseconds) as well as a disc
    time with milliseconds, and its help names the forms."""

    def test_expires_takes_both_forms(self):
        """APR-13: the decision's expires_at is a disc time (section 1.2) whichever form was typed."""
        make_disc(self.tmp)
        with open(os.path.join(self.tmp, "caps2.json"), "w") as f:
            f.write('{"tool_calls_per_hour": 30}')
        for typed, held in (("2030-01-01T00:00:00Z", "2030-01-01T00:00:00.000Z"),
                            ("2030-01-01T00:00:00.250Z", "2030-01-01T00:00:00.250Z")):
            r = self.disc("decision", "caps", "mine", "--file", "caps2.json", "--expires", typed)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(r.stdout)["decision"]["expires_at"], held)
        for bad in ("2030-01-01T00:00Z", "2030-02-30T00:00:00Z", "2030-01-01 00:00:00Z"):
            r = self.disc("decision", "caps", "mine", "--file", "caps2.json", "--expires", bad)
            self.assertEqual(r.returncode, 2, bad)
            self.assertIn("YYYY-MM-DDTHH:MM:SSZ", r.stderr.decode())
            self.assertNotIn("Traceback", r.stderr.decode())

    def test_help_names_the_forms(self):
        rc, out, _ = run_cli("decision", "caps", "--help")
        self.assertEqual(rc, 0)
        self.assertIn("YYYY-MM-DDTHH:MM:SS.mmmZ, or YYYY-MM-DDTHH:MM:SSZ", flat(out))


class RemovedApproverLine(Work):
    """Stranger L4: the key: line of an approver a later roles statement removed says "since removed"."""

    def test_removed_approver_says_since_removed(self):
        """VER-5, ROLE-6: a removed key keeps the rows it approved before, and its key: line says it was removed."""
        make_disc(self.tmp)
        with open(os.path.join(self.tmp, "caps2.json"), "w") as f:
            f.write('{"tool_calls_per_hour": 30}')
        r = self.disc("decision", "caps", "mine", "--file", "caps2.json")
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(self.tmp, "caps2.decision.json"), "wb") as f:
            f.write(r.stdout)
        for args in (["approve", "caps2.decision.json", "--key", "phone.key", "--out", "caps2.approval.json"],
                     ["caps", "mine", "--file", "caps2.json", "--approval", "caps2.approval.json"]):
            r = self.disc(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
        out = run_bin("trigpoint-verify", "--detail", os.path.join(self.tmp, "mine")).stdout.decode()
        line = [ln for ln in out.splitlines() if ln.startswith("key: approvals of lock changes: the key es256:")]
        self.assertEqual(len(line), 1, out)
        self.assertIn("which the roles in force named;", line[0])
        self.assertNotIn("since removed", out)
        for args in (["roles", "mine", "--remove-approver", "phone.pub", "--owner-key", "keys/owner.key"],
                     ["checkpoint", "mine", "--log-key", "keys/log.key"], ["sign", "mine", "--log-key", "keys/log.key"]):
            r = self.disc(*args)
            self.assertEqual(r.returncode, 0, r.stderr)
        r = run_bin("trigpoint-verify", "--detail", os.path.join(self.tmp, "mine"))
        out = r.stdout.decode()
        self.assertEqual(r.returncode, 0, out)
        line = [ln for ln in out.splitlines() if ln.startswith("key: approvals of lock changes: the key es256:")]
        self.assertEqual(len(line), 1, out)
        self.assertIn("which the roles in force named when it approved them; since removed: the roles in force now "
                      "name it as neither owner nor approver;", line[0])
        # the owner key, still in force, is not marked
        own = [ln for ln in out.splitlines() if ln.startswith("key: approvals of") and "ed25519:" in ln]
        self.assertTrue(own and not any("since removed" in ln for ln in own), out)
        self.assertIn("since removed: the roles in force now name it as neither owner nor approver", flat(readme()))


class AttachDefaultSize(Work):
    """Stranger L5: attach without --size uses the log's largest checkpoint in the place, the one request sends by
    default; a line on another checkpoint is still refused, naming its size, and nothing is written."""

    def test_attach_without_size(self):
        """WIT-5, COSIG-2: the line is checked against the checkpoint it is added to."""
        make_disc(self.tmp)
        vk = self.wit("keygen", "my-witness", "my.key").stdout
        with open(os.path.join(self.tmp, "my.vkey"), "wb") as f:
            f.write(vk)
        self.assertEqual(self.wit("init", "wstate").returncode, 0)
        self.assertEqual(self.wit("trust", "wstate", "--disc", "mine").returncode, 0)
        req = self.wit("request", "mine", "--log", "record")
        line = self.wit("cosign", "wstate", "--key", "my.key", stdin=req.stdout)
        self.assertEqual(line.returncode, 0, line.stderr)
        with open(os.path.join(self.tmp, "record.line"), "wb") as f:
            f.write(line.stdout)
        r = self.wit("attach", "mine", "record.line", "--log", "record", "--witness", "my.vkey")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("added 1 line to witness/record/1.note", r.stdout.decode())
        # the log grows: the old line, attached with no --size, is refused against the new largest, naming size 1
        for args in (["append", "mine", "--type", "step", "--data", '{"n": 1}'],
                     ["checkpoint", "mine", "--log-key", "keys/log.key"]):
            self.assertEqual(self.disc(*args).returncode, 0)
        with open(os.path.join(self.tmp, "mine", "witness", "record", "2.note"), "rb") as f:
            held = f.read()
        r = self.wit("attach", "mine", "record.line", "--log", "record", "--witness", "my.vkey")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("it is one on the checkpoint of size 1, so attach it with --size 1", flat(r.stderr.decode()))
        with open(os.path.join(self.tmp, "mine", "witness", "record", "2.note"), "rb") as f:
            self.assertEqual(f.read(), held)
        # a log with no checkpoint in the place: refused, nothing written
        r = self.wit("attach", "mine", "record.line", "--log", "rota", "--witness", "my.vkey")
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("the place has no checkpoint of log rota", r.stderr.decode())


class ReaderWords(unittest.TestCase):
    """The reader's and stranger's findings on the words of SPEC.md and README.md, each checked in the text."""

    @classmethod
    def setUpClass(cls):
        cls.s16 = flat(spec_section(16))
        with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as f:
            cls.spec = flat(f.read())
        cls.readme = flat(readme())

    def test_m1_cosignatures_do_not_catch_a_cut(self):
        """Reader M1, VER-10: no sentence says a witness's cosignatures catch a cut; a checkpoint brought from
        outside the copy does."""
        for text in (self.spec, self.readme):
            self.assertNotIn("(a witness's cosignatures, or `--known`)", text)
            self.assertNotIn("only a witness's cosignatures, or `--known`, made after the replacement", text)
            self.assertNotIn("as it catches any cut.", text)
        self.assertIn("A witness's cosignatures do not catch a cut: they travel inside the copy", self.s16)
        self.assertIn("What catches a cut is a checkpoint of size 1 or more that the user brings from outside the "
                      "copy, at a size above the cut", self.s16)
        self.assertIn("the cosignatures a copy carries never do, since a cut drops those above it", self.spec)

    def test_m2_readme_states_the_inconsistent_cap(self):
        """Reader M2, WTN-7: the README states the records' bound. (Round 5 red team M2 changed the rule to one
        record per checkpoint refused, dropped once cosigned; test_n5redteam holds the new words.)"""
        self.assertIn("A witness may stop writing `inconsistent` records once it keeps 1,000", self.readme)
        self.assertIn("WTN-7 says exactly what a stranger can and cannot spend", self.readme)

    def test_m3_section_16_holds_the_limits(self):
        """Reader M3, GROW-5: the proposal limit and the conformance status are items of section 16."""
        self.assertIn("**That a change did what the proposal it names said.**", self.s16)
        self.assertIn("not compared with the proposal's text or its `sha256`", self.s16)
        self.assertIn("one accepted proposal may be named by more than one change", self.s16)
        self.assertIn("rests on the two rows' times, which the log key's holder writes", self.s16)
        self.assertIn("**That this checker conforms.**", self.s16)
        self.assertIn("no one has yet shown that it conforms", self.s16)
        self.assertIn("**What a refusal record shows, or its absence.**", self.s16)
        self.assertIn("**Which side of a *diverged* is right.**", self.s16)
        self.assertIn("What a disc and each result do not show is in one place: SPEC.md section 16", self.readme)

    def test_lows(self):
        """Reader L1 to L6, L9; stranger L1, L3."""
        # L1: one list of what the owner decides, in SPEC section 1 and README
        self.assertIn("change to the papers, the caps, the reflection slot, the witnesses the disc names, the "
                      "sealed_run block (in the sealed-run profile) or the roles is approved", self.spec)
        # round 7 (reader L11): the README's list is the same, in a shorter sentence
        self.assertIn("a change to the instructions, the caps, the reflection slot, the witnesses the disc names, the "
                      "roles, or (in a sealed run's disc) the sealed_run block", flat(self.readme))   # words, 11 Dec
        # L2: an unfinished route is the probe's own failure for a host's status too
        self.assertIn("failed at the probe's own end (`error` or `unfinished`)", self.readme)
        # L3: WTN-10's extension lines cannot arise for a disc's logs, and what the cosignature covers
        self.assertIn("for a disc's logs a request whose checkpoint agrees with the one held in origin, size and "
                      "root but has other text cannot arise", self.spec)
        self.assertNotIn("is the same checkpoint here too", self.spec)
        # L4: no open to-do under KEY-2
        self.assertNotIn("short glosses in KEY-2 are this document's, to be checked", self.spec)
        # L5: SRUN-11's chain row covers every log
        self.assertIn("So the chain (C5) row covers the rows and checkpoints of every log of the disc", self.spec)
        # L6: the cross-log half of a decision's place
        self.assertIn("a growth decision is also made again when a roles statement is recorded in the lock log after "
                      "the decision was made and before it is recorded (SPEC.md ROLE-8)", self.readme)
        # L9: one log key per origin
        self.assertNotIn("one line of each log key it trusts for the origin", self.spec)
        # stranger L1: --owner-key takes any approver's key file
        self.assertIn("it takes the key file of any approver the roles in force name, and for a roles statement "
                      "that of an owner", self.readme)
        # stranger L3: the pip way sets TP, and the pip line keeps the guard
        # (round 11, stranger L6: the pip way sets TPBIN, which the walk-through's first block reads, in place of a
        # line to swap in by hand; the guard is kept)
        self.assertIn('export PATH="${TP:?set TP to the folder of your checkout first, as Install does}/${TPBIN:-bin}:'
                      '$PATH"', self.readme)
        pip = self.readme[self.readme.index("**With pip.**"):self.readme.index("That puts the four commands")]
        self.assertIn("TP=$PWD", pip)

    def test_readme_growth_decision_claim_holds(self):
        """ROLE-8: a growth decision made before a roles statement and recorded after it is refused, make again.
        Records what both trees share: the README's new sentence (reader L6) describes it."""
        tmp = tempfile.mkdtemp(prefix="tp-n5-")
        self.addCleanup(shutil.rmtree, tmp)
        make_disc(tmp)
        with open(os.path.join(tmp, "prop.txt"), "w") as f:
            f.write("x\n")
        steps = [["propose", "mine", "--id", "p1", "--file", "prop.txt", "--target", "caps"]]
        for args in steps:
            self.assertEqual(run_bin("trigpoint-disc", *args, cwd=tmp).returncode, 0)
        r = run_bin("trigpoint-disc", "decision", "decide", "mine", "--id", "p1", "--accept", cwd=tmp)
        with open(os.path.join(tmp, "d.json"), "wb") as f:
            f.write(r.stdout)
        for args in (["approve", "d.json", "--key", "phone.key", "--out", "a.json"],
                     ["keygen", "--disc", "n5-disc", "--out", "tab", "--role", "approver", "--kind", "es256"],
                     ["roles", "mine", "--add-approver", "tab.pub", "--owner-key", "keys/owner.key"]):
            r = run_bin("trigpoint-disc", *args, cwd=tmp)
            self.assertEqual(r.returncode, 0, r.stderr)
        r = run_bin("trigpoint-disc", "decide", "mine", "--id", "p1", "--accept", "--approval", "a.json", cwd=tmp)
        self.assertEqual(r.returncode, 1)
        self.assertIn("(SPEC.md ROLE-8): make the decision again", r.stderr.decode())


if __name__ == "__main__":
    unittest.main()
