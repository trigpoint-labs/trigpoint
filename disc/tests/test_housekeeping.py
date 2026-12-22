# SPDX-License-Identifier: Apache-2.0
"""PREREG D10, the parts a test can check in the tree: licences, SPDX lines, words, names and keys."""
import os
import re
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


SKIP_DIRS = (".git", "__pycache__", "venv", "build", "dist")     # never the project's own files


def _skipped(d):
    return d in SKIP_DIRS or d.startswith(".venv") or d.endswith(".egg-info")


def tracked(root=ROOT):
    """The project's own files, as paths relative to root. In a git checkout of this repository: the files git
    tracks (git ls-files), and nothing else, so a venv, a build or an editor's files beside them are not looked at.
    Elsewhere (an unpacked tarball, or no git): every file, skipping venv, .venv*, build, dist, *.egg-info,
    __pycache__ and .git folders, which pip, Python and git write."""
    try:
        top = subprocess.run(["git", "-C", root, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                             check=True).stdout.strip()
        if os.path.realpath(top) == os.path.realpath(root):
            r = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, text=True, check=True)
            return [p for p in r.stdout.split("\0") if p]
    except (OSError, subprocess.CalledProcessError):
        pass
    out = []
    for top, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if not _skipped(d))
        out += [os.path.relpath(os.path.join(top, f), root).replace(os.sep, "/") for f in sorted(files)]
    return out


def text(rel):
    with open(os.path.join(ROOT, rel), "rb") as f:
        return f.read().decode("utf-8", "replace")


class Tracked(unittest.TestCase):
    """r2 stranger M1: after the README's pip install (a venv inside the checkout, and pip's build/ and egg-info),
    the housekeeping tests look only at the project's own files."""

    def _tree(self, d):
        for rel in ("README.md", "pkg/mod.py", "venv/lib/site-packages/x.py", ".venv/lib/y.py",
                    "build/lib/pkg/mod.py", "pkg.egg-info/PKG-INFO", "pkg/__pycache__/mod.pyc"):
            os.makedirs(os.path.dirname(os.path.join(d, rel)) or d, exist_ok=True)
            with open(os.path.join(d, rel), "w", encoding="utf-8") as f:
                f.write("x\n")

    def test_without_git_the_walk_skips_venv_build_and_egg_info(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        self._tree(d)
        self.assertEqual(sorted(tracked(d)), ["README.md", "pkg/mod.py"])

    @unittest.skipUnless(__import__("shutil").which("git"), "git is not installed")
    def test_in_a_git_checkout_only_tracked_files(self):
        import tempfile
        d = tempfile.mkdtemp()
        self.addCleanup(__import__("shutil").rmtree, d, True)
        self._tree(d)
        env = dict(os.environ, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        subprocess.run(["git", "init", "-q", d], check=True, env=env)
        subprocess.run(["git", "-C", d, "add", "README.md", "pkg/mod.py"], check=True, env=env)
        with open(os.path.join(d, "untracked.txt"), "w", encoding="utf-8") as f:
            f.write("not tracked\n")
        self.assertEqual(sorted(tracked(d)), ["README.md", "pkg/mod.py"])

    def test_gitignore_covers_venv_and_build_files(self):
        lines = text(".gitignore").split()
        for want in ("venv/", ".venv/", "/build/", "*.egg-info/", "__pycache__/"):
            self.assertIn(want, lines)


THIRD_PARTY = ("This part includes test vectors copied from other projects (tests/vectors), under their own licences: "
               "the release's\nTHIRD_PARTY.md lists each, with where its licence text is.\n")


class Housekeeping(unittest.TestCase):
    def test_licences(self):
        self.assertTrue(text("LICENSE").lstrip().startswith("Apache License"))
        self.assertIn("Version 2.0, January 2004", text("LICENSE"))
        # the holder is named once, there; then the pointer to the release's list of third-party parts, which the disc
        # needs while it carries other projects' test vectors (tests/vectors)
        self.assertRegex(text("NOTICE"), r"\ATrigpoint disc\nCopyright 2026 [^\n]+\n\n" + re.escape(THIRD_PARTY) + r"\Z")
        self.assertIn("Creative Commons Attribution 4.0", text("LICENSE-docs"))
        for doc in ("SPEC.md",):
            head = text(doc)[:600]
            self.assertIn("CC-BY-4.0", head)
            self.assertIn("Creative Commons Attribution 4.0", head)

    # the licence texts themselves, exempt by name: they are the licences, and carry no SPDX line of their own
    LICENCE_TEXTS = ("LICENSE", "LICENSE-docs", "NOTICE")

    def test_spdx_in_every_source_file(self):
        """Every .py, .sh, .go, .toml and .md file, and every command in bin/, carries an SPDX line in its first
        three lines (PREREG D10). Exempt by name: LICENSE, LICENSE-docs, NOTICE and the copied licence texts in
        tests/vectors/LICENSES/. (n9 red team L1: tests/vectors/README.md had none, and .md files were not
        looked at.)"""
        missing, looked = [], 0
        for p in tracked():
            if p in self.LICENCE_TEXTS or p.startswith("tests/vectors/LICENSES/"):
                continue
            if p.startswith("PREREG_") and p.endswith(".md") and os.path.exists(os.path.join(ROOT, p + ".sha256")):
                continue          # a pre-registration, committed alone with its digest before any code: never edited
            if p.endswith((".py", ".go", ".toml", ".sh", ".md")) or p.startswith("bin/"):
                looked += 1
                if "SPDX-License-Identifier:" not in "\n".join(text(p).splitlines()[:3]):
                    missing.append(p)
        self.assertEqual(missing, [])
        self.assertGreater(looked, 50)

    # The words the release brief bans from anything shipped, as whole words in any case. Each is written split, so
    # that this file holds none of them whole (and passes its own test).
    BANNED = [w.replace("|", "") for w in (
        "auto|nomous", "auto|nomously", "veri|fied", "tamper|-proof", "tamper|proof", "tamper| proof", "certi|fied",
        "certi|ficate", "certi|ficates", "the same| agent", "keeps it| honest", "records| everything",
        "sec|ure", "sec|urely", "sa|fe", "sa|fely",
        # and the Ring's words, which stay out of the drop
        "bo|ut", "bo|uts", "weigh|-in", "weigh|-ins", "score|card", "score|cards", "conten|der", "conten|ders",
        "figh|ter", "figh|ters", "refe|ree", "refe|rees", "sanc|tion", "sanc|tions", "sanc|tioned", "re|match",
        "re|matches", "ti|tle", "ti|tles")]
    CLAIMS = [r"(stop|prevent|block)s? prompt injection"]
    # Ordinary technical uses, not claims about the disc: a hit inside one of these phrases is passed over.
    _SAFE, _SECURE, _CERT = "sa" + "fe", "sec" + "ure", "certi" + "ficate"
    ALLOW = [
        r"\b(thread|type|async|signal|memory)-" + _SAFE,      # thread-safe and its kind
        _SECURE + r"\s+enclave",                              # Apple's Secure Enclave, a product's name
        r"keep\s+(it|them)\s+" + _SAFE,                       # an instruction about a private key
        _SAFE + r"\s+to\s+run\s+again", r"again\s+is\s+" + _SAFE,   # a command that can be run twice
        r"true\s+or\s+" + _SAFE,                              # "nor do the names say that a disc is true or ..."
        _CERT + r"[-\s]transparency",                         # the name of RFC 6962's trees
        r"\b(tls|ca|pem|test|real|x\.509)\s+" + _CERT + "s?",  # TLS certificates, in the leak probe
        _CERT + r"\s+authorit(y|ies)", r"issued\s+a\s+" + _CERT, r"begin\s+" + _CERT,
        r"\b" + _CERT + r"\s+(that\s+)?match(es|ed)\s+the\s+host\s+name", r"holds\s+no\s+" + _CERT,
        r"not\s+a\s+" + _CERT,
    ]

    @classmethod
    def word_hits(cls, text):
        """[(line, word)] for every banned word or claim in text outside an allowed phrase."""
        low = text.lower()
        allowed = [m.span() for a in cls.ALLOW for m in re.finditer(a, low)]
        out = []
        pats = [(w, r"\b%s\b" % r"\s+".join(map(re.escape, w.split()))) for w in cls.BANNED]
        pats += [(c, c) for c in cls.CLAIMS]
        for word, pat in pats:
            for m in re.finditer(pat, low):
                if not any(a <= m.start() and m.end() <= b for a, b in allowed):
                    out.append((low.count("\n", 0, m.start()) + 1, word))
        return sorted(out)

    def test_banned_words(self):
        """The release brief's words (audit 81 f): none in any file of the disc but the licences and the published
        test vectors, whole words in any case, except inside the technical phrases ALLOW names."""
        hits = []
        for p in tracked():
            if p.startswith("LICENSE") or p.startswith("tests/vectors/"):
                continue
            hits += ["%s:%d: %s" % (p, n, w) for n, w in self.word_hits(text(p))]
        self.assertEqual(hits, [])

    def test_banned_words_matcher(self):
        """The matcher: whole words, any case, across a line break, and the allowed phrases only."""
        hit = self.word_hits
        v, s, c = "veri" + "fied", "sa" + "fe", "certi" + "ficate"
        self.assertEqual(hit("It is %s." % v.upper()), [(1, v)])
        self.assertEqual(hit("un%s and %sly" % (v, v)), [])
        same, b_, claim = "the same" + " agent", "bo" + "ut", "it stops prompt" + " injection"
        self.assertEqual(hit("x\n" + same.replace(" agent", "\nagent")), [(2, same)])
        self.assertEqual(hit("Thread-%s code, keep it %s" % (s, s)), [])
        self.assertEqual(hit("it is %s to use" % s), [(1, s)])
        self.assertEqual(hit("a TLS %s; a Trigpoint %s" % (c, c)), [(1, c)])
        self.assertEqual(hit("a" + b_ + " a " + b_), [(1, b_)])
        self.assertEqual(hit(claim), [(1, self.CLAIMS[0])])

    def test_no_persons_name(self):
        """No file but NOTICE names the copyright holder. (Other names are scanned for by tools kept outside this
        repository; this file holds none of them, in any form.)"""
        hits = []
        holder = text("NOTICE").splitlines()[1].replace("Copyright 2026 ", "").split()   # read, never written here
        for p in tracked():
            if p.startswith("LICENSE") or p == "NOTICE":
                continue
            if holder and re.search(r"\b(%s)\b" % "|".join(map(re.escape, holder)), text(p)):
                hits.append("%s: a person's name" % p)
        self.assertEqual(hits, [])

    def test_no_private_keys_but_named_test_vectors(self):
        """Real key material (a PEM private key block, or a signer key with a key in it) only in files named as
        test vectors. The format's own descriptions of the markers are not keys."""
        pem = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----\s*\n[A-Za-z0-9+/=\n]{40,}")
        skey = re.compile(r"PRIVATE\+KEY\+[^+\s]+\+[0-9a-f]{8}\+[A-Za-z0-9+/]{40,}={0,2}")
        hits = []
        for p in tracked():
            t = text(p)
            if (pem.search(t) or skey.search(t)) and "test-vectors" not in p:
                hits.append(p)
            if os.path.basename(p).endswith((".key", ".pem")) or os.path.basename(p) in (".env", "id_ed25519"):
                hits.append(p)
        self.assertEqual(hits, [])
        self.assertTrue(skey.search(text("tests/vectors/c2sp-test-vectors-from-go.json")))     # the control

if __name__ == "__main__":
    unittest.main()
