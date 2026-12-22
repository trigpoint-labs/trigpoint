# SPDX-License-Identifier: Apache-2.0
"""tools/check_words.py. Every banned word here is built at run time from pieces, so this file passes the check."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ROOT = os.path.dirname(TOOLS)
SCRIPT = os.path.join(TOOLS, "check_words.py")
sys.path.insert(0, TOOLS)
import check_words as C  # noqa: E402

V, S, CERT, T = "veri" + "fied", "sa" + "fe", "certi" + "ficate", "ti" + "tle"
SAME, B_ = "the same" + " agent", "bo" + "ut"


class Matcher(unittest.TestCase):
    def words(self, text, prose=True):
        return [(line, w) for line, w, ok in C.word_hits(text, prose) if not ok]

    def test_whole_words_any_case_across_lines(self):
        self.assertEqual(self.words("It is %s." % V.upper()), [(1, V)])
        self.assertEqual(self.words("un%s, %sly, a%s" % (V, V, B_)), [])
        self.assertEqual(self.words("x\n" + SAME.replace(" agent", "\nagent")), [(2, SAME)])
        self.assertEqual(self.words("a " + B_), [(1, B_)])
        self.assertEqual(self.words("it stops prompt" + " injection"), [(1, C.CLAIMS[0])])
        self.assertEqual(self.words("blocks all prompt" + "-injections"), [(1, C.CLAIMS[0])])

    def test_technical_phrases_pass(self):
        for text in ("thread-%s" % S, "keep it %s" % S, "quote(p, %s='')" % S, "env(%s-area-inset-top)" % S,
                     "it fails %s" % S, "only as %s as the user" % S, "Apple's Sec" + "ure Enclave",
                     "a TLS %s" % CERT, "who issued a %s" % CERT, "%s transparency" % CERT):
            self.assertEqual(self.words(text), [], text)
        self.assertEqual(self.words("it is %s to use" % S), [(1, S)])
        self.assertEqual(self.words("a Trigpoint %s" % CERT), [(1, CERT)])

    def test_title_counts_in_prose_only(self):
        self.assertEqual(self.words("the %s %s" % (T, T), prose=True), [(1, T), (1, T)])
        self.assertEqual(self.words("<%s>Trigpoint</%s> issue[%r]" % (T, T, T), prose=False), [])
        self.assertEqual(self.words("it is %s" % V, prose=False), [(1, V)])


H, HD, HOLD = "ho" + "lds", "he" + "ld", "ho" + "ld"


class Verdicts(unittest.TestCase):
    """The words rule of 11 Dec: "holds" is never a verdict. The rule is narrow: literal uses pass."""

    def hits(self, text, prose=True):
        return [line for line, what in C.verdict_hits(text, prose)]

    def test_verdicts_in_prose_and_examples(self):
        for text in ("daemon row 2: %s" % H, "```\nevery lift: %s\n```" % H, "%s: the decision signs it" % H,
                     "until it %s again" % H, "Everything %s." % H, "which limits %s, and when" % HD):
            self.assertEqual(self.hits(text), [text.count("\n", 0, text.index(H if H in text else HD)) + 1], text)

    def test_verdicts_in_code_strings(self):
        for line in ('print("daemon row %%d: %s" %% seq)' % H, "raise E('its chain doesn\\'t %s (a gap)')" % HOLD,
                     'say("x\'s pin does not %s.")' % HOLD, "t = `the pin didn't %s`" % HOLD,
                     'stamp = "%s"' % HD.upper(), 'm = "DEN" "IED"'.replace('" "', ""), "toast('until it %s again')" % H):
            self.assertEqual(self.hits(line, prose=False), [1], line)

    def test_literal_uses_pass(self):
        for text in ("The daemon %s the keys." % H, "a file %s a token" % H, "a pause %s for a person" % HD,
                     "limits %s by the daemon's defaults" % HD, "What it %s:" % H, "MAX_%s = 4" % HD.upper()):
            self.assertEqual(self.hits(text), [], text)
        for line in ('print("%%s doesn\'t %s a token" %% f)' % HOLD, 'fail("a statement on %%s, which the disc does '
                     'not %s" %% p)' % HOLD, 'MAX_%s = 4' % HD.upper(), 'e = {"%s": 1, "%s": 2}' % (H, HD),
                     "x = 1  # a pin that doesn't %s, so" % HOLD, '    """A row that does not %s."""' % HOLD,
                     "// once it %s again" % H, '"""\nits chain doesn\'t %s.\n"""' % HOLD):
            self.assertEqual(self.hits(line, prose=False), [], line)

    def test_a_verdict_in_a_tree_fails_it(self):
        tree = tempfile.mkdtemp(prefix="words-")
        self.addCleanup(shutil.rmtree, tree, True)
        with open(os.path.join(tree, "AGENTS.md"), "w", encoding="utf-8") as f:
            f.write("```text\ndaemon row 2: %s\nexit 0\n```\nThe daemon %s the keys.\n" % (H, H))
        r = subprocess.run([sys.executable, "-I", SCRIPT, tree, "--quiet"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("AGENTS.md:2: %s as a verdict" % H, r.stdout)
        self.assertNotIn("AGENTS.md:5", r.stdout)


class Tree(unittest.TestCase):
    def setUp(self):
        self.tree = tempfile.mkdtemp(prefix="words-")
        self.addCleanup(shutil.rmtree, self.tree, True)

    def put(self, rel, text):
        path = os.path.join(self.tree, rel)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(text)

    def run_it(self, *extra):
        return subprocess.run([sys.executable, "-I", SCRIPT, self.tree] + list(extra), capture_output=True, text=True)

    def test_a_hit_fails_and_names_file_and_line(self):
        self.put("README.md", "fine\nthe record is %s\n" % V)
        self.put("app/page.html", "<%s>x</%s>" % (T, T))
        r = self.run_it("--quiet")
        self.assertEqual(r.returncode, 1, r.stdout)
        self.assertIn("README.md:2: %s" % V, r.stdout)
        self.assertNotIn("page.html", r.stdout)

    def test_skips_licences_vectors_git_and_binaries(self):
        self.put("LICENSE", "%s\n" % T)
        self.put("disc/tests/vectors/x.json", V)
        self.put(".git/config", V)
        with open(os.path.join(self.tree, "blob.bin"), "wb") as f:
            f.write(b"\0" + V.encode())
        self.put("ok.md", "keep it %s\n" % S)
        r = self.run_it()
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("allowed: ok.md:1: %s" % S, r.stdout)

    def test_not_a_folder(self):
        self.assertEqual(subprocess.run([sys.executable, "-I", SCRIPT, os.path.join(self.tree, "none")],
                                        capture_output=True).returncode, 2)


class ThisTree(unittest.TestCase):
    def test_the_release_tools_and_root_docs_pass(self):
        """The root files this repository adds (docs, tools, golden tests, CI) hold none of the words."""
        hits = []
        for rel in ("README.md", "AGENTS.md", "KNOWN_LIMITS.md", "CONTRIBUTING.md", "SECURITY.md"):
            path = os.path.join(ROOT, rel)
            if os.path.isfile(path):
                with open(path, encoding="utf-8") as f:
                    text = f.read()
                hits += [(rel, n, w) for n, w, ok in C.word_hits(text) if not ok]
                hits += [(rel, n, w) for n, w in C.verdict_hits(text)]
        for top in ("tools", "golden", ".github"):
            if os.path.isdir(os.path.join(ROOT, top)):
                hits += [h for h in C.scan(os.path.join(ROOT, top))[0]]
        self.assertEqual(hits, [])


if __name__ == "__main__":
    unittest.main()
