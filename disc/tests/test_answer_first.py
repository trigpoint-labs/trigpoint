# SPDX-License-Identifier: Apache-2.0
"""The checker's answer first (12 Dec 2026): trigpoint-verify prints, by default, a reduced display whose first line
is the answer (the result word and one plain sentence, or the first reason for fails and diverged), then a more: line
and the result line; --detail prints the full report, line for line the earlier default; --quiet and --json are as
they were; the exit statuses are as they were."""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import verify

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AGENT = os.path.join(ROOT, "examples", "agent")
SEALED = os.path.join(ROOT, "examples", "sealed-run")
DISC = os.path.join(AGENT, "example-agent.disc")
PINS = ["--owner", os.path.join(AGENT, "owner.vkey"), "--witness", os.path.join(AGENT, "witness.vkey")]
MORE_PASS = "more: --detail prints the full report, with the keys used and what this result does not show"


def run(*args, cwd=None):
    env = {"PATH": os.path.dirname(sys.executable), "LANG": "C.UTF-8"}
    r = subprocess.run([sys.executable, "-I", os.path.join(ROOT, "bin", "trigpoint-verify")] + list(args),
                       capture_output=True, text=True, env=env, cwd=cwd)
    return r.returncode, r.stdout, r.stderr


def read(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as f:
        return f.read()


class AnswerFirst(unittest.TestCase):
    """MUST: VER-11, VER-9, VER-8"""

    def test_one_sentence_for_each_word_that_passes(self):
        self.assertEqual(set(verify.ANSWER), set(checker.RESULTS))
        for word, sentence in verify.ANSWER.items():
            self.assertNotIn("\n", sentence)
            self.assertTrue(sentence.startswith("the record is intact"), word)
            self.assertNotRegex(sentence, r"\b(held|holds|anchored)\b")

    def test_unanchored_and_consistent_unwitnessed(self):
        for pins, word in (([], "unanchored"), (PINS, "consistent-unwitnessed")):
            code, out, err = run(DISC, *pins)
            self.assertEqual((code, err), (0, ""))
            self.assertEqual(out.splitlines(), ["%s: %s" % (word, verify.ANSWER[word]), MORE_PASS,
                                                "result: %s" % word])

    def test_witnessed(self):
        rep = verify.run(DISC, None, [])
        rep.result = "witnessed"
        lines = verify.display(rep, "answer", DISC).splitlines()
        self.assertEqual(lines, ["witnessed: " + verify.ANSWER["witnessed"], MORE_PASS, "result: witnessed"])

    def test_the_witnessed_sentence(self):
        """Draft A (16 Dec 2026): for each log with rows, two sizes at two times, by the witness's own clock."""
        self.assertEqual(verify.ANSWER["witnessed"],
                         "the record is intact, and for each log with rows, a witness you trust signed it at two "
                         "sizes at two times: what it saw at the first had not changed by the second, by the "
                         "witness's own clock")

    def test_fails_names_the_first_failing_line(self):
        work = tempfile.mkdtemp(prefix="tp-answer-")
        self.addCleanup(shutil.rmtree, work, True)
        place = os.path.join(work, "agent")
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-disc"), "import", DISC, place],
                           capture_output=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        with open(os.path.join(place, "papers", "stands-for.md"), "a") as f:
            f.write("It may also delete the list.\n")
        code, out, _ = run(place)
        dcode, detail, _ = run("--detail", place)
        self.assertEqual((code, dcode), (1, 1))
        first = [x for x in detail.splitlines() if x.startswith("fails: ")]
        self.assertEqual(len(first), 2)
        self.assertEqual(out.splitlines(), [first[0], "more: --detail prints the full report, with every reason (2 "
                                            "in all), the keys used and what the check could not show",
                                            "result: fails"])

    def test_diverged_names_the_first_conflict_short(self):
        code, out, _ = run(DISC, "--owner", os.path.join(SEALED, "owner.vkey"))
        dcode, detail, _ = run("--detail", DISC, "--owner", os.path.join(SEALED, "owner.vkey"))
        self.assertEqual((code, dcode), (3, 3))
        first = [x for x in detail.splitlines() if x.startswith("diverged: ")][0]
        lines = out.splitlines()
        self.assertEqual(lines[0], verify._short(first))
        self.assertLessEqual(len(lines[0]), verify.SHORT)
        self.assertTrue(lines[0].startswith("diverged: the key that approved this disc's first roles statement "))
        self.assertTrue(lines[0].endswith(" [VER-2]"))
        self.assertNotRegex(lines[0], r"[0-9a-f]{64}")
        self.assertEqual(lines[-1], "result: diverged")

    def test_short(self):
        self.assertEqual(verify._short("fails: x: y [MEM-4]"), "fails: x: y [MEM-4]")
        long = "fails: x: " + "word " * 60 + "[MEM-4]"
        cut = verify._short(long)
        self.assertLessEqual(len(cut), verify.SHORT)
        self.assertTrue(cut.endswith(" ... [MEM-4]"))
        self.assertTrue(long.startswith(cut[:-len(" ... [MEM-4]")]))
        hexed = "diverged: key %s is not key %s [VER-2]" % ("a" * 64, "b" * 64) + " and more" * 10
        self.assertIn("aaaaaaaa...", verify._short(hexed))
        self.assertLessEqual(len(verify._short("fails: x: " + "a" * 400)), verify.SHORT)

    def test_detail_is_the_full_report(self):
        for pins in ([], PINS):
            code, out, _ = run("--detail", DISC, *pins)
            rep = verify.run(DISC, *([None, []] if not pins else
                                     [verify.pin_text(PINS[1], "--owner"), [verify.pin_text(PINS[3], "--witness")]]))
            self.assertEqual(out, verify.render(rep, DISC, os.path.getsize(DISC)) + "\n")
            self.assertEqual(code, verify.EXIT[rep.result])

    def test_quiet_and_json_as_they_were(self):
        code, out, _ = run("--quiet", DISC)
        self.assertEqual((code, out), (0, "result: unanchored\n"))
        code, out, _ = run("--json", DISC)
        self.assertEqual(code, 0)
        self.assertNotIn("result: ", out)

    def test_one_display_at_a_time(self):
        for a, b in (("--detail", "--quiet"), ("--detail", "--json"), ("--json", "--quiet")):
            code, out, err = run(a, b, DISC)
            self.assertEqual((code, out), (2, ""), (a, b))
            self.assertIn("not allowed with argument", err)

    def test_one_result_line_last(self):
        for args in ([DISC], [DISC] + PINS, ["--detail", DISC]):
            out = run(*args)[1].splitlines()
            self.assertEqual(sum(1 for x in out if x.startswith("result:")), 1)
            self.assertTrue(out[-1].startswith("result: "))


class TheDocsSayIt(unittest.TestCase):
    """MUST: VER-11"""

    def test_readme_shows_each_sentence(self):
        readme = read("README.md")
        for word, sentence in verify.ANSWER.items():
            self.assertIn("\n%s: %s\n" % (word, sentence), readme)
        self.assertIn("`%s`" % verify.UNCHECKED, " ".join(readme.split()))
        self.assertIn('trigpoint-verify --detail "$TP/examples/agent/example-agent.disc"', readme)

    def test_spec_says_the_default_is_a_reduced_display(self):
        spec = " ".join(read("SPEC.md").split())
        self.assertIn("By default `trigpoint-verify` prints a reduced display (VER-11), its answer first", spec)
        self.assertIn("(`trigpoint-verify`'s default display and `--quiet` are two)", spec)
        self.assertIn("In its full report (`trigpoint-verify --detail`) it prints one item per line", spec)
        self.assertIn("Read the full report (`trigpoint-verify --detail`) before relying on a result.", spec)

    def test_help_names_detail(self):
        h = " ".join(verify.build_parser().format_help().split())
        self.assertIn("--detail print the full report", h)
        self.assertIn("the checker prints its answer first, on one line", h)
        self.assertTrue(re.search(r"\[--detail \| --json \| --quiet\]", h), h)


if __name__ == "__main__":
    unittest.main()
