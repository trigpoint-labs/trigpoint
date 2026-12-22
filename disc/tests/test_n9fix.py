# SPDX-License-Identifier: Apache-2.0
"""Review round 9 of rc15: one test or more per finding of the three reports (review/n9). Each fails on rc15
(main 992bc46) unless its docstring says it records what both trees do."""
import hashlib
import json
import os
import re
import unittest

from trigpoint_disc import ed25519, jcs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SPEC = os.path.join(ROOT, "SPEC.md")
README = os.path.join(ROOT, "README.md")
VECTORS = os.path.join(ROOT, "tests", "vectors")


def _text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def flat(t):
    return " ".join(t.split())


def has(case, text, want):
    case.assertIn(flat(want), flat(text))


def hasnt(case, text, want):
    case.assertNotIn(flat(want), flat(text))


def req(spec, rid, nxt=None):
    """The text of requirement rid, up to the next bullet that starts a requirement."""
    i = spec.index("- **[%s]**" % rid)
    m = re.compile(r"\n- \*\*\[[A-Z]+-[0-9]+\]\*\*|\n#").search(spec, i + 5)
    return spec[i:m.start() if m else len(spec)]


def _is_identity(P):
    return P[0] % ed25519.p == 0 and (P[1] - P[2]) % ed25519.p == 0


def _neg(P):
    X, Y, Z, T = P
    return ((ed25519.p - X) % ed25519.p, Y, Z, (ed25519.p - T) % ed25519.p)


def cofactored(public, msg, sig):
    """The cofactored equation [8][S]B = [8]R + [8][k]A, which SIG-1 says a checker MUST NOT use."""
    A, R = ed25519._decode(public), ed25519._decode(sig[:32])
    S = int.from_bytes(sig[32:], "little")
    if A is None or R is None or S >= ed25519.L:
        return False
    k = int.from_bytes(hashlib.sha512(sig[:32] + public + msg).digest(), "little") % ed25519.L
    D = ed25519._add(ed25519._add(ed25519._mul_base(S), ed25519._mul(k, _neg(A))), _neg(R))
    return _is_identity(ed25519._mul(8, D))


# ---------------------------------------------------------------- reader M1: one Ed25519 equation

class ReaderM1Cofactorless(unittest.TestCase):
    """Reader M1: SIG-1 allowed the cofactored and the cofactorless equation, and the sentence after SIG-2 said the
    two disagree only for keys SIG-2 refuses. They also disagree for a key of order L and an R with a part of order
    8. SIG-1 now makes the cofactorless check normative, and the vector holds such a signature. The code already made
    this check on rc15: given the vector, the three tests of behaviour record what both trees do; the SPEC test is
    what fails on rc15."""

    @classmethod
    def setUpClass(cls):
        with open(os.path.join(VECTORS, "ed25519-torsion-r.json"), encoding="utf-8") as f:
            cls.v = json.load(f)

    def test_the_vector_is_what_it_says(self):
        """The vector is made again from its published seed and matches the file byte for byte: a key of order L, R
        = [r]B + T with T of order 8 (r RFC 8032's nonce), and S = r + k*a.
        MUST: SIG-1"""
        v = self.v
        seed = hashlib.sha256(v["seed_label"].encode()).digest()
        a, prefix = ed25519._expand(seed)
        A = ed25519.public_key(seed)
        self.assertEqual(A.hex(), v["public_key"])
        self.assertTrue(ed25519.valid_public(A))                              # order L: SIG-2 accepts the key
        T = ed25519._decode(bytes.fromhex(v["torsion_point"]))
        self.assertTrue(_is_identity(ed25519._mul(8, T)))
        self.assertFalse(_is_identity(ed25519._mul(4, T)))                    # order 8 exactly
        msg = bytes.fromhex(v["message"])
        r = int.from_bytes(hashlib.sha512(prefix + msg).digest(), "little") % ed25519.L
        R = ed25519._encode(ed25519._add(ed25519._mul_base(r), T))
        k = int.from_bytes(hashlib.sha512(R + A + msg).digest(), "little") % ed25519.L
        S = (r + k * a) % ed25519.L
        self.assertEqual((R + S.to_bytes(32, "little")).hex(), v["signature"])
        self.assertEqual(ed25519.sign(seed, msg).hex(), v["honest_signature"])
        self.assertEqual(ed25519._decode(R) is not None and ed25519._encode(ed25519._decode(R)), R)   # canonical R

    def test_this_checker_refuses_and_the_cofactored_equation_accepts(self):
        """MUST: SIG-1, SIG-2"""
        v = self.v
        pub, msg, sig = (bytes.fromhex(v[k]) for k in ("public_key", "message", "signature"))
        honest = bytes.fromhex(v["honest_signature"])
        self.assertFalse(ed25519.verify(pub, msg, sig))
        self.assertTrue(cofactored(pub, msg, sig))
        self.assertTrue(ed25519.verify(pub, msg, honest))
        self.assertTrue(cofactored(pub, msg, honest))
        self.assertEqual(v["expect"], {"cofactorless": "refuse", "cofactored": "accept", "honest_signature": "accept"})

    def test_a_note_and_a_checkpoint_with_that_signature_are_refused(self):
        """The same signature as a note signature line: the note checker refuses it, and accepts the honest one.
        MUST: SIG-1, NOTE-3"""
        from trigpoint_disc import note
        v = self.v
        pub, msg = bytes.fromhex(v["public_key"]), bytes.fromhex(v["message"])
        ver = note.Verifier(v["key_name"], pub)
        for sig, want in ((v["signature"], False), (v["honest_signature"], True)):
            self.assertEqual(ver.check(msg, bytes.fromhex(sig)), want)

    def test_spec_text(self):
        """SIG-1 names the equation, says the cofactored one does not conform, and names the vector; the sentence
        after SIG-2 no longer says the two disagree only for keys SIG-2 refuses.
        MUST: SIG-1"""
        spec = _text(SPEC)
        sig1 = req(spec, "SIG-1")
        has(self, sig1, "cofactorless equation, which RFC 8032 section 5.1.7 allows")
        has(self, sig1, "accept the signature if and only if those 32 bytes equal R")
        has(self, sig1, "A checker that uses the cofactored equation ([8][S]B = [8]R + [8][k]A) does not conform")
        has(self, sig1, "tests/vectors/ed25519-torsion-r.json")
        hasnt(self, spec, "the two can disagree only for keys SIG-2 refuses")
        has(self, spec, "for a key of order L, a signature whose R has a part of small order")
        self.assertIn("ed25519-torsion-r.json", _text(os.path.join(VECTORS, "README.md")))
        self.assertIn("ed25519-torsion-r.json", _text(os.path.join(ROOT, "tools", "interop_go.py")))

    def test_l14_section_19_says_there_is_no_acceptable_case(self):
        """Reader L14: APR-7 points to section 19 for "no acceptable case", and section 19 now says it.
        MUST: APR-7"""
        spec = _text(SPEC)
        s19 = spec[spec.index("## 19. Test material"):spec.index("## 20. The leak probe")]
        has(self, s19, 'its 484 cases are 174 "valid" and 310 "invalid", and none "acceptable"')


# ---------------------------------------------------------------- reader M2: integers told by the token

class ReaderM2Numbers(unittest.TestCase):
    """Reader M2: an integer is a number token with no fraction and no exponent, in clientDataJSON (APR-8 step 4)
    and in the run documents (SRUN-13) alike, and no number token is read as a float. rc15 read every token with a
    fraction or an exponent as a double, refused 1e400 (as Infinity) and kept 1e20 and 9007199254740993.0 in both
    places."""

    CASES = (b"1e400", b"1e20", b"9007199254740993.0", b"-0")

    def test_run_documents_refuse_every_fraction_and_exponent(self):
        """In a run document (this format's own), 1e400, 1e20 and 9007199254740993.0 are refused wherever they
        stand, a member no check reads among them; -0 is the integer 0; an integer beyond the bound is refused.
        MUST: SRUN-13"""
        from trigpoint_disc.profiles import sealed_run as S
        for tok in (b"1e400", b"1e20", b"9007199254740993.0", b"2.0", b"2e0", b"-1E-3"):
            with self.subTest(tok=tok):
                with self.assertRaises(S.Stop) as cm:
                    S.parse_document(b'{"unread": ' + tok + b', "n": 1}')
                self.assertIn("fraction or an exponent", str(cm.exception))
        got = S.parse_document(b'{"a": -0, "b": 9007199254740991, "c": -9007199254740991}')
        self.assertEqual(got, {"a": 0, "b": 9007199254740991, "c": -9007199254740991})
        self.assertIs(type(got["a"]), int)
        for tok in (b"9007199254740992", b"-9007199254740992", b"9007199254740993", b"1" * 400):
            with self.assertRaises(S.Stop):
                S.parse_document(b'{"unread": ' + tok + b"}")

    def test_client_data_json_keeps_unread_tokens_as_text(self):
        """In clientDataJSON (a browser's text) a token with a fraction or an exponent is kept as its text and not
        read: 1e400, 1e20 and 9007199254740993.0 in a member no check reads pass. -0 is the integer 0. An integer
        beyond the bound is refused before it is read. Nothing is a float.
        MUST: APR-8"""
        from trigpoint_disc import approval as A
        from tests.test_approval_kinds import DECISION, Synthetic
        s, h = Synthetic(), A.decision_hash(DECISION)
        for tok in self.CASES:
            with self.subTest(tok=tok):
                cdj = s.client_data(h)[:-1] + b',"later":' + tok + b"}"
                self.assertTrue(A.check_webauthn_es256(h, s.assertion(h, cdj=cdj), s.reg), tok)
                v = jcs.loads(cdj, tokens=True)["later"]
                if tok == b"-0":
                    self.assertEqual((type(v), v), (int, 0))
                else:
                    self.assertEqual((type(v), v.text), (jcs.NumberToken, tok.decode()))
        for tok in (b"9007199254740992", b"-9007199254740992", b"1" * 400):
            with self.subTest(tok=tok):
                cdj = s.client_data(h)[:-1] + b',"later":' + tok + b"}"
                self.assertEqual(A.check_webauthn_es256(h, s.assertion(h, cdj=cdj), s.reg).code, "client-data-json")
        # a member a check reads: a token is not false, nor a string
        for tok in (b"0.0", b"0e0", b"1e400"):
            cdj = s.client_data(h, crossOrigin=...)[:-1] + b',"crossOrigin":' + tok + b"}"
            self.assertEqual(A.check_webauthn_es256(h, s.assertion(h, cdj=cdj), s.reg).code, "cross-origin")
            cdj = s.client_data(h, type=...)[:-1] + b',"type":' + tok + b"}"
            self.assertEqual(A.check_webauthn_es256(h, s.assertion(h, cdj=cdj), s.reg).code, "type")

    def test_no_float_is_ever_made(self):
        """Neither way of reading calls float(): a token with a huge exponent costs nothing and gives no
        Infinity.
        MUST: SRUN-13, APR-8"""
        self.assertEqual(jcs.loads(b"[1e999999999]", tokens=True)[0].text, "1e999999999")
        with self.assertRaises(jcs.JCSError):
            jcs.loads(b"[1e999999999]", ints_only=True)

    def test_a_document_holding_1e20_fails_its_check(self):
        """A result sheet holding 1e20 in a member no check reads: each check that reads the sheet fails, the result
        sheet check (C7) among them, saying it cannot be read (rc15 passed it).
        MUST: SRUN-13"""
        from tests import sealed_run_fixture as B
        from trigpoint_disc.profiles import sealed_run as S
        m, mem = B.unpack(B.example())
        mem[S.SHEET] = mem[S.SHEET].replace(b'"does_not_show"', b'"extra": 1e20, "does_not_show"', 1)
        B.sign_statement(mem, S.SHEET, B.ENVELOPE_SIGNERS)
        B.fix_pointer(mem, S.CLOSE, "result_sheet", S.SHEET)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        rep = B.run(B.pack(m, mem))
        self.assertEqual(rep.result, "fails")
        self.assertTrue(rep.conformance)
        self.assertIn("C7", [c["id"] for c in rep.sealed_run["checks"] if not c["ok"]])
        self.assertTrue([f for f in rep.failures if "result-sheet.json cannot be read" in f.msg and
                         "fraction or an exponent: 1e20" in f.msg], [str(f) for f in rep.failures])

    def test_spec_text(self):
        """Section 1.2 defines an integer by its token; APR-8 step 4 and SRUN-13 settle 1e400, 1e20,
        9007199254740993.0 and -0.
        MUST: APR-8, SRUN-13"""
        spec = _text(SPEC)
        has(self, spec, "An **integer**, in every JSON this format reads, is a number token written with no fraction "
                        "and no exponent")
        has(self, spec, "A checker never converts a number token to a floating-point number")
        apr8 = req(spec, "APR-8")
        for t in ("`1e400`, `1e20`, `9007199254740993.0`) is kept as its text and never read as a number",
                  "`-0` is the integer 0", "`9007199254740992`"):
            has(self, apr8, t)
        srun13 = req(spec, "SRUN-13")
        for t in ("a checker refuses `3.0`, `3e0`, `1e20`, `1e400` and `9007199254740993.0` wherever they stand",
                  "`-0` is the integer 0", "one no check reads among them"):
            has(self, srun13, t)
        hasnt(self, srun13, "it is not read as Infinity")


# ---------------------------------------------------------------- reader M3: NOTE-1 is form only

def _short_line(note_bytes, name, cut=1):
    """The note with every line under `name` cut short by `cut` bytes (its key ID kept)."""
    from trigpoint_disc import note
    text, sigs = note.parse_note(note_bytes)
    out = text + b"\n"
    for sg in sigs:
        if sg.name == name:
            out += note.SIG_PREFIX + name.encode() + b" " + note.b64encode(sg.kid + sg.sig[:-cut]).encode() + b"\n"
        else:
            out += sg.raw
    return out


class ReaderM3NoteFormOnly(unittest.TestCase):
    """Reader M3: NOTE-1 held a rule that depends on the keys a checker knows (a known key's line has its type's
    length). It is now NOTE-3's: such a line is not a valid signature by that key. A --known with one is diverged
    (VER-3, exit 3), and a refusal record's held or offered with one is in form and judged in the later steps. The
    code already did this on rc15 (the tests below record what both trees do); the SPEC text is what changed."""

    @classmethod
    def setUpClass(cls):
        import shutil
        import tempfile
        from tests import fixture as F
        from trigpoint_disc import place
        cls.F = F
        cls.tmp = tempfile.mkdtemp(prefix="tp-n9-")
        cls.base = os.path.join(cls.tmp, "base")
        F.build(cls.base, record_rows=30, every=10)
        cls.export = place.export_bytes(cls.base)
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        with open(os.path.join(cls.base, "witness", "record", "30.note"), "rb") as f:
            cls.cp30 = f.read()

    def test_known_with_a_short_log_key_line_is_diverged(self):
        """MUST: NOTE-1, NOTE-3, VER-3, VER-7"""
        from trigpoint_disc import check as checker
        from trigpoint_disc import fmt
        from tests.test_n7fix import verify_cli
        origin = fmt.origin("example-disc", "record")
        for cut in (1, 8, 40):
            bad = _short_line(self.cp30, origin, cut)
            checker._parse_known(bad, 0)                     # in form: no usage error
            rep = self.F.run_check(self.export, known=[bad])
            self.assertEqual(rep.result, "diverged", cut)
            self.assertTrue([d for d in rep.diverged if "not signed by this disc's log key" in d and "[VER-3]" in d],
                            rep.diverged)
        path = os.path.join(self.tmp, "x.disc")
        kp = os.path.join(self.tmp, "known.note")
        self.F._wb(path, self.export)
        self.F._wb(kp, _short_line(self.cp30, origin, 1))
        code, out, err = verify_cli([path, "--known", kp])
        self.assertEqual(code, 3, out + err)
        self.assertIn("result: diverged", out)

    def test_refusal_with_a_short_line_is_in_form_and_judged_later(self):
        """held with a short log-key line and offered a fork at its size: the record is in form; held is not
        judged (it carries no valid signature by the log key), offered is, and has another root: diverged. With
        offered cut short as well, neither is judged, and the record changes nothing.
        MUST: NOTE-1, NOTE-3, VER-6, VER-7"""
        from trigpoint_disc import check as checker
        from trigpoint_disc import fmt, note
        from tests.test_n7fix import refusal, signed_checkpoint
        origin = fmt.origin("example-disc", "record")
        text, sigs = note.parse_note(self.cp30)
        held_good = text + b"\n" + b"".join(sg.raw for sg in sigs if sg.name == origin)
        held = _short_line(held_good, origin, 1)
        fork = signed_checkpoint(origin, 30, bytes(32))
        w = [self.F.witness_vkey()]
        rec = refusal(held, fork, "fork", 422)
        checker._parse_refusal(rec, 0)                       # in form
        rep = self.F.run_check(self.export, witnesses=w, refusals=[rec])
        self.assertEqual(rep.result, "diverged")
        both_short = refusal(held, _short_line(fork, origin, 1), "fork", 422)
        checker._parse_refusal(both_short, 0)
        base = self.F.run_check(self.export, witnesses=w)
        rep = self.F.run_check(self.export, witnesses=w, refusals=[both_short])
        self.assertEqual(rep.result, base.result)
        self.assertNotEqual(rep.result, "diverged")

    def test_a_short_line_in_the_disc_is_a_bad_signature_not_a_bad_note(self):
        """A checkpoint member, and manifest.sig, whose log-key line is a byte short: the disc fails on the
        signature (WIT-2, MSIG-2), never on NOTE-1.
        MUST: NOTE-1, NOTE-3, WIT-2, MSIG-2"""
        import shutil
        from trigpoint_disc import check as checker
        from trigpoint_disc import fmt, note
        for rel, name, must in (("witness/record/30.note", fmt.origin("example-disc", "record"), "WIT-2"),
                                ("manifest.sig", None, "MSIG-2")):
            d = os.path.join(self.tmp, "short-" + rel.replace("/", "-"))
            shutil.copytree(self.base, d)
            p = os.path.join(d, rel)
            with open(p, "rb") as f:
                data = f.read()
            with open(p, "wb") as f:
                f.write(_short_line(data, name or note.parse_note(data)[1][0].name, 1))
            disc, rep = checker.read_place(d)
            rep = checker.check(disc, rep)
            self.assertEqual(rep.result, "fails")
            self.assertIn(must, [f.must for f in rep.failures], [str(f) for f in rep.failures])
            self.assertNotIn("NOTE-1", [f.must for f in rep.failures])

    def test_spec_text(self):
        """MUST: NOTE-1, NOTE-3"""
        spec = _text(SPEC)
        n1, n3 = req(spec, "NOTE-1"), req(spec, "NOTE-3")
        hasnt(self, n1, "a line by a key it knows MUST have the length")
        has(self, n1, "none depends on which keys the checker knows")
        has(self, n3, "A line of another length MUST be taken as a line that is not a valid signature by that key, "
                      "never as a note out of form (NOTE-1)")
        has(self, n3, "is a checkpoint not signed by `keys.log` (VER-3, *diverged*)")


# ---------------------------------------------------------------- stranger M1, L6: the open sentence

class StrangerM1OpenSentence(unittest.TestCase):
    """Stranger M1: LEAK-4 says an open run's sentence names every route that got through; the code named six and
    "and N more". The code now names every one (and, as LEAK-4 asks of every sentence, the route kinds the run
    switched off); README says what the sentence holds, and its sample has no `...` inside a line (L6)."""

    def R(self, i, outcome="tls"):
        from trigpoint_disc import leakprobe as L
        return dict(L._route("ip", "model", "tls", "h%d.example" % i, "192.0.2.%d" % (i + 1), 443), outcome=outcome,
                    detail="", ms=1)

    def test_every_route_named(self):
        """MUST: LEAK-4"""
        from trigpoint_disc import leakprobe as L
        routes = [self.R(i) for i in range(40)] + [self.R(40 + i, "refused") for i in range(5)]
        rep = L.report("agent", 1001, "t", "agent", "t", ["h%d.example" % i for i in range(45)], routes,
                       off=("port 80",))
        self.assertEqual(rep["result"], "open")
        for r in routes[:40]:
            self.assertIn(r["id"], rep["sentence"])
        for r in routes[40:]:
            self.assertNotIn(r["id"] + ";", rep["sentence"])
        self.assertNotIn("more", rep["sentence"])
        self.assertTrue(rep["sentence"].startswith("open: as user agent (uid 1001), 40 of 45 direct routes got "
                                                   "through: " + "; ".join(r["id"] for r in routes[:40]) + "."))
        self.assertIn("Route kinds LEAK-2 lists that this run did not try: port 80.", rep["sentence"])
        self.assertEqual(rep["through"], [r["id"] for r in routes[:40]])

    def test_readme_says_what_the_sentence_holds(self):
        """MUST: LEAK-4"""
        readme = _text(README)
        has(self, readme, "The sentence names every route that got through, all k of them, by their ids")
        has(self, readme, '<k> of <m> direct routes got through: <each of the k routes, by its id, joined by "; ">.')
        hasnt(self, readme, "direct routes got through: name api.anthropic.com:443/tls; ...")


# ---------------------------------------------------------------- stranger M2, L5: the example builders

class StrangerM2ExampleBuilders(unittest.TestCase):
    """Stranger M2: make_example_agent.py stopped with a traceback when its files were there (its README says it
    rewrites them). L5: both builders took any argument, --help among them, as a folder. Now both rewrite their
    three files, print a usage line for -h/--help (exit 0), and refuse any other argument that starts with "-"
    (exit 2), writing nothing; both READMEs document the folder argument. (No MUST: these are build tools.)"""

    SCRIPTS = (("tools/make_example_agent.py", "examples/agent",
                ("example-agent.disc", "owner.vkey", "witness.vkey")),
               ("tools/make_example_sealed_run.py", "examples/sealed-run",
                ("example-sealed-run.disc", "owner.vkey", "observer.vkey")))

    def run_tool(self, script, *args, cwd=None):
        import subprocess
        import sys
        return subprocess.run([sys.executable, os.path.join(ROOT, script)] + list(args), capture_output=True,
                              text=True, cwd=cwd or ROOT)

    def test_rewrites_its_files_twice_with_the_shipped_bytes(self):
        import shutil
        import tempfile
        for script, shipped, names in self.SCRIPTS:
            with self.subTest(script=script):
                d = tempfile.mkdtemp(prefix="tp-n9-ex-")
                self.addCleanup(shutil.rmtree, d, True)
                for _ in range(2):                        # the second run finds the files there and replaces them
                    r = self.run_tool(script, d)
                    self.assertEqual(r.returncode, 0, r.stderr)
                    self.assertNotIn("Traceback", r.stderr)
                for n in names:
                    with open(os.path.join(d, n), "rb") as f, open(os.path.join(ROOT, shipped, n), "rb") as g:
                        self.assertEqual(f.read(), g.read(), n)

    def test_usage_and_dash_arguments(self):
        import tempfile
        for script, _, _ in self.SCRIPTS:
            name = os.path.basename(script)
            for h in ("-h", "--help"):
                r = self.run_tool(script, h)
                self.assertEqual(r.returncode, 0, r.stderr)
                self.assertTrue(r.stdout.startswith("usage: %s [-h] [OUT]" % name), r.stdout)
            cwd = tempfile.mkdtemp(prefix="tp-n9-dash-")
            self.addCleanup(__import__("shutil").rmtree, cwd, True)
            for bad in (["--force"], ["-x"], ["-"], ["--", "-x"], ["--hel"], ["a", "b"]):
                with self.subTest(script=script, args=bad):
                    r = self.run_tool(script, *bad, cwd=cwd)
                    self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
                    self.assertIn("usage: %s" % name, r.stderr)
                    self.assertNotIn("Traceback", r.stderr)
                    self.assertEqual(os.listdir(cwd), [])      # no folder named after an option

    def test_readmes_document_the_folder_argument(self):
        for script, shipped, _ in self.SCRIPTS:
            t = _text(os.path.join(ROOT, shipped, "README.md"))
            has(self, t, "It takes one optional argument, a folder to write the three files into instead")
            has(self, t, "`--help` prints its usage, and any other argument that starts with `-` is refused (exit 2)")
            self.assertIn("python3 %s /tmp/example-" % script, t)


# ---------------------------------------------------------------- red team M1, reader L17: the do-not-name mark

class RedM1DoNotNameMark(unittest.TestCase):
    """Red team M1: the code refuses `do`, `not` and `name` joined by `_` or `-` in any mix; MEM-5 named two strings.
    MEM-5, VER-1 and section 1.1 now give the code's mark. Reader L17: the short forms said "member paths"; the code
    scans paper names and proposal ids only (papers/ and growth/), and now every form says so. The code is
    unchanged: the tests record what both trees do, and the SPEC test is what fails on rc15."""

    def _disc_with_paper(self, name):
        import tempfile
        from unittest import mock
        from tests import fixture as F
        from trigpoint_disc import fmt, place
        papers = dict(F.PAPERS)
        papers[name] = b"a paper\n"
        top = tempfile.mkdtemp(prefix="tp-n9-dnn-")
        self.addCleanup(__import__("shutil").rmtree, top, True)
        d = os.path.join(top, "p")
        with mock.patch.object(fmt, "DO_NOT_NAME", re.compile(r"(?!)")):       # only so the writer makes the place
            p = place.Place.create(d, "example-disc", F.OWNER, F.LOG, papers, F.CAPS, F.REFLECTION, F.HARNESS,
                                   F.BRAIN, F.t(0), genesis_nonce=F.genesis_nonce("example-disc"))
            p.checkpoint(F.LOG)
            p.sign(F.LOG)
            e = F.resign_place(d)
        return F.run_check(e)                                     # the checker's own pattern

    def test_every_mix_and_case_is_refused_citing_mem5(self):
        """MUST: MEM-5"""
        from trigpoint_disc import fmt
        for nm in ("do_not_name", "do-not-name", "do-not_name", "do_not-name", "DO-Not_NAME", "x-do_not-name.md"):
            self.assertTrue(fmt.DO_NOT_NAME.search(nm), nm)
        for nm in ("do.not.name", "donotname", "do__not_name", "do not name"):
            self.assertFalse(fmt.DO_NOT_NAME.search(nm), nm)
        for nm in ("do-not_name.md", "Do_Not-Name.md"):
            rep = self._disc_with_paper(nm)
            self.assertEqual(rep.result, "fails")
            self.assertEqual(sorted({f.must for f in rep.failures}), ["MEM-5"], [str(f) for f in rep.failures])

    def test_a_log_named_do_not_name_is_not_scanned(self):
        """A log of one's own named do-not-name: no MEM-5 (only paper names and proposal ids are scanned).
        MUST: MEM-5, VER-1"""
        import tempfile
        from tests import fixture as F
        from trigpoint_disc import check as checker
        from trigpoint_disc import place
        top = tempfile.mkdtemp(prefix="tp-n9-dnnlog-")
        self.addCleanup(__import__("shutil").rmtree, top, True)
        d = os.path.join(top, "p")
        F.build(d, record_rows=4, every=4, cosign=False)
        p = place.Place(d)
        p.append("do-not-name", "note", {"n": 1}, F.t(5000))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        disc, rep = checker.read_place(d)
        rep = checker.check(disc, rep)
        self.assertEqual(rep.failures, [], [str(f) for f in rep.failures])

    def test_spec_text(self):
        """MUST: MEM-5, VER-1"""
        spec = _text(SPEC)
        mem5, ver1 = req(spec, "MEM-5"), req(spec, "VER-1")
        has(self, mem5, "`do`, `not` and `name`, in that order, each joined to the next by `_` or `-` in any mix "
                        "(`do_not_name`, `do-not-name`, `do_not-name` and `do-not_name`), in any case")
        has(self, mem5, "the do-not-name scan over the paper names and proposal ids in member paths (`papers/` and "
                        "`growth/`)")
        has(self, mem5, "a log may be named `do-not-name`")
        hasnt(self, mem5, "the do-not-name scan over the member paths, the names")
        has(self, ver1, "the do-not-name scan of the paper names and proposal ids in member paths")
        hasnt(self, spec, "contains `do_not_name` or `do-not-name` (any case)")
        has(self, spec, "holds a do-not-name mark (`do`, `not` and `name` joined by `_` or `-` in any mix, any case)")


# ---------------------------------------------------------------- red team M2: t_ms from 0

class RedM2TmsFromZero(unittest.TestCase):
    """Red team M2: the checker and the writer refuse a negative t_ms, a bound SRUN-8 did not state. SRUN-8, the
    event table and the bounds table now state it. The code is unchanged (both trees refuse); the SPEC test is what
    fails on rc15."""

    def test_an_event_before_the_start_fails_the_chain(self):
        """Event 0 at t_ms -1, every signer going along: the chain check (C5) fails, citing SRUN-8, and nothing
        else; the example passes.
        MUST: SRUN-8"""
        from tests import sealed_run_fixture as B
        S = B.S
        m, mem = B.unpack(B.example())
        self.assertNotEqual(B.run(B.pack(m, dict(mem))).result, "fails")
        evs = B.events(mem)
        evs[0]["t_ms"] = -1
        B.relog(mem, evs)
        B.restate(mem)
        for name in S.checkpoint_statements(mem):
            if S.CHECKPOINTS + name + ".note" in mem:
                B.sign_statement(mem, S.CHECKPOINTS + name, B.ALL)
        B.heads(mem)
        rep = B.run(B.pack(m, mem))
        self.assertEqual(rep.result, "fails")
        self.assertEqual(rep.sealed_run["first_failing"], "C5")
        self.assertEqual([(f.must, "t_ms is -1" in f.msg) for f in rep.failures], [("SRUN-8", True)],
                         [str(f) for f in rep.failures])

    def test_spec_text(self):
        """MUST: SRUN-8"""
        spec = _text(SPEC)
        has(self, req(spec, "SRUN-8"), "its `t_ms` MUST NOT be less than 0 and MUST NOT be less than event i - 1's")
        has(self, spec, "| `t_ms` | integer | milliseconds since the start: never less than 0, nor less than the "
                        "event before's (SRUN-8) |")
        has(self, spec, "| an event's `t_ms` | at least 0 (no event is before the start) | SRUN-8 |")


# ---------------------------------------------------------------- red team L2: no shortened option names

class RedL2NoAbbreviations(unittest.TestCase):
    """Red team L2: argparse took any unambiguous prefix of an option (`--own` for `--owner`). Every parser of the
    four commands, each subcommand's, and the tools' now take full names only. (No MUST: a property of the tools.)"""

    def parsers(self):
        import argparse
        from trigpoint_disc import cli, leakprobe, verify, witness
        out = []

        def walk(name, ap):
            out.append((name, ap))
            for act in ap._actions:
                if isinstance(act, argparse._SubParsersAction):
                    for sub, p in act.choices.items():
                        walk(name + " " + sub, p)
        for name, ap in (("trigpoint-verify", verify.build_parser()), ("trigpoint-disc", cli.build_parser()),
                         ("trigpoint-witness", witness.build_parser()), ("trigpoint-leakprobe", leakprobe._parser())):
            walk(name, ap)
        return out

    def test_every_parser_and_subparser(self):
        ps = self.parsers()
        self.assertGreater(len(ps), 20)
        self.assertEqual([n for n, p in ps if p.allow_abbrev], [])

    def test_a_shortened_name_is_refused(self):
        import contextlib
        import io
        from trigpoint_disc import verify
        for args in (["x.disc", "--own", "k"], ["x.disc", "--wit", "k"], ["x.disc", "--qui"]):
            err = io.StringIO()
            with contextlib.redirect_stderr(err), self.assertRaises(SystemExit) as cm:
                verify.build_parser().parse_args(args)
            self.assertEqual(cm.exception.code, 2)
            self.assertIn("unrecognized arguments: " + args[1], err.getvalue())
        self.assertEqual(verify.build_parser().parse_args(["x.disc", "--owner", "k"]).owner, "k")

    def test_the_tools_too(self):
        tools = os.path.join(ROOT, "tools")
        for name in sorted(os.listdir(tools)):
            if name.endswith(".py"):
                t = _text(os.path.join(tools, name))
                for m in re.finditer(r"argparse\.ArgumentParser\(([^)]*)\)", t):
                    self.assertIn("allow_abbrev=False", m.group(1), name)


# ---------------------------------------------------------------- reader L9: a run signer that is an owner or approver

class ReaderL9RunSignerCustody(unittest.TestCase):
    """Reader L9: KEY-2 said every run signer but the operator is "not declared"; SRUN-1 lets an owner's or
    approver's Ed25519 key be a run signer's, and that key's roles entry may declare custody. Its line now carries
    that entry's custody, in SPEC and in code."""

    def test_key_lines(self):
        """MUST: KEY-2"""
        import types
        from trigpoint_disc.profiles import sealed_run as S
        keys = {"operator": b"\x01" * 32, "observer": b"\x02" * 32, "judge": b"\x03" * 32, "other": b"\x04" * 32}
        ctx = types.SimpleNamespace(signers=keys, operator="operator", rep=types.SimpleNamespace(keys=[]))
        S.key_lines(ctx, "hsm", {b"\x02" * 32: (["approver"], "self_held"), b"\x03" * 32: (["owner"], None)})
        lines = dict((ln.split(":")[0].split(" by ")[1], ln) for ln in ctx.rep.keys)
        self.assertIn("which is the log key", lines["operator (the operator)"])
        self.assertTrue(lines["operator (the operator)"].endswith("(not checked): hsm"))
        self.assertIn("which is also the approver key of the roles in force", lines["observer"])
        self.assertTrue(lines["observer"].endswith("custody, as the roles statement declares it for that key (not "
                                                   "checked): self_held"), lines["observer"])
        self.assertIn("which is also the owner key of the roles in force", lines["judge"])
        self.assertTrue(lines["judge"].endswith("custody: not declared"))
        self.assertTrue(lines["other"].endswith("(from the disc, not pinned); custody: not declared"))

    def test_the_checker_hands_the_roles_entries_over(self):
        """The example sealed-run disc: the owner's Ed25519 key reaches the profile's key lines with its roles.
        MUST: KEY-2, SRUN-1"""
        from unittest import mock
        from tests import sealed_run_fixture as B
        from trigpoint_disc import ed25519
        from trigpoint_disc.profiles import sealed_run as S
        got = {}
        real = S.key_lines

        def spy(ctx, custody, entries=None):
            got["entries"] = entries
            return real(ctx, custody, entries)
        with mock.patch.object(S, "key_lines", spy):
            B.run(B.example())
        self.assertEqual(got["entries"].get(ed25519.public_key(B.OWNER)), (["owner", "approver"], None))

    def test_spec_text(self):
        """MUST: KEY-2"""
        has(self, req(_text(SPEC), "KEY-2"), "A run signer whose key is also the Ed25519 key of an owner or an "
                                             "approver of the roles in force (SRUN-1 allows it) takes that key's "
                                             "roles entry")


# ---------------------------------------------------------------- reader L16: a member too large for an export

class ReaderL16ExportSizeBound(unittest.TestCase):
    """Reader L16: EXP-2's 11 octal digits bound a member of an export, and nothing bounded a member in a place. SPEC
    now says so (EXP-2 and section 14.2's table), and export refuses such a place with exit 1 citing EXP-2, where it
    would have stopped with a traceback. (The bound is lowered for the test: 8 GiB is too large to write.)"""

    def test_export_refuses_citing_exp2(self):
        """MUST: EXP-2, EXP-3"""
        import contextlib
        import io
        import shutil
        import tempfile
        from unittest import mock
        from tests import fixture as F
        from trigpoint_disc import cli, container, place
        d = tempfile.mkdtemp(prefix="tp-n9-big-")
        self.addCleanup(shutil.rmtree, d, True)
        p = os.path.join(d, "p")
        F.build(p, record_rows=4, every=4, cosign=False)
        big = max(os.path.getsize(os.path.join(p, "logs", n)) for n in os.listdir(os.path.join(p, "logs")))
        out = os.path.join(d, "x.disc")
        err = io.StringIO()
        with mock.patch.object(container, "MAX_SIZE", big - 1), contextlib.redirect_stderr(err):
            with self.assertRaises(place.DiscError) as cm:
                place.export_bytes(p)
            code = cli.main(["export", p, out])
        self.assertIn("(SPEC.md EXP-2)", str(cm.exception))
        self.assertEqual(code, 1, err.getvalue())
        self.assertIn("EXP-2", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())
        self.assertFalse(os.path.exists(out))
        self.assertTrue(place.export_bytes(p))                      # at the real bound it exports
        self.assertEqual(container.MAX_SIZE, 8 ** 11 - 1)

    def test_spec_text(self):
        """MUST: EXP-2"""
        spec = _text(SPEC)
        has(self, spec, "Eleven octal digits hold a `size` of at most 8,589,934,591 bytes (8 GiB less one byte)")
        has(self, spec, "| a member of an export (no bound in a place) | 8,589,934,591 bytes: its header's `size`, 11 "
                        "octal digits | EXP-2 |")
        # L15: the paragraph names the rules it follows from, before EXP-3
        i = spec.index("By EXP-2 (`typeflag` `0`, `linkname` all NUL, `name` a member path) and MEM-1")
        self.assertLess(i, spec.index("- **[EXP-3]**"))
        hasnt(self, spec, "So an entry that is a link, a directory, an absolute path or a path with `..` is refused")


# ---------------------------------------------------------------- the other lows, in text

class ReaderLows(unittest.TestCase):
    """The reader's other lows. Each test names the low; each fails on rc15."""

    def test_l1_l4_stranger_l4_step_3_shows_both_with_exit_statuses(self):
        """Step 3 now shows a log line that is not a row (append exit 2, export exit 1) and a row that breaks a rule
        (export exit 1), and the export's exit status; the place entry's pointer says so; the pointer to
        "Decisions and approvals, in more detail" says what that section adds.
        MUST: LOG-1, ROW-3, EXP-3"""
        readme = _text(README)
        step3 = readme[readme.index("### 3. Tamper, and see it refused"):readme.index("### 4. Run a witness")]
        has(self, step3, "printf 'not a row\\n' >> broken/logs/record.jsonl")
        has(self, step3, "trigpoint-disc: could not run: the place's logs/record.jsonl is damaged at row 6")
        has(self, step3, "fails: row-changed: log record: row 6 has seq 5 (a row removed, inserted or moved) [ROW-3]")
        self.assertEqual(step3.count('trigpoint-disc export'), 4)
        self.assertGreaterEqual(step3.count("echo \"exit $?\""), 5)
        has(self, readme, "(step 3 shows both, with their exit statuses)")
        has(self, readme, '"Decisions and approvals, in more detail" adds when one must be made again, and what expiry '
                          'binds')

    def test_l2_l3_l7_exit_table(self):
        """MUST: LEAK-5, EXP-1"""
        readme = _text(README)
        has(self, readme, "A command that exits 1 or 2 writes nothing, with two exceptions")
        has(self, readme, "whose exit 1 is a verdict (*open*), not a refusal, and which writes its report")
        has(self, readme, "exit 2 here, where `trust` and the checker give 1, because `request` checks nothing")
        has(self, readme, "a file already at OUT without `--force`, or a link, FIFO, socket, device or hard link there")

    def test_l5_l6_l8_l20e_readme_words(self):
        """MUST: LOCK-1, MEM-6"""
        readme = _text(README)
        has(self, readme, "a reflection pass (one run of a program that reads what the agent did and writes "
                          "proposals for it into the growth log; this release includes none)")
        has(self, readme, "or a key entry (a JSON file holding the key with its kind")
        has(self, readme, 'as one JSON object in `lock/caps.json`, in JCS (for example `{"tool_calls_per_hour":60}`, no '
                          'spaces; `init` and `caps` write any object you give them so)')
        hasnt(self, readme, '(for example `{"tool_calls_per_hour": 60}`)')
        has(self, readme, "gives a member a link count above 1, and the checker then fails the place (SPEC.md MEM-6)")
        # 3.11 is promised; CI runs 3.10 to 3.13, all passing, and 3.10 is still not promised
        has(self, readme, "You need Python 3.11 or later. CI runs the tests on Python 3.10, 3.11, 3.12 and 3.13, and all "
                          "four pass; 3.10 is run to show whether it passes, and is not promised.")
        hasnt(self, readme, "You need Python 3.10 or later.")
        hasnt(self, readme, "It is written for Python 3.10 or later")

    def test_l10_to_l13_spec_wording(self):
        """MUST: SRUN-1, APR-15, ROLE-5, APR-12"""
        spec = _text(SPEC)
        has(self, req(spec, "SRUN-1"), "so a passing disc names at least two")
        hasnt(self, spec, "the roles in force at a lock row, or the roles as of a growth decision's `lock_row`")
        has(self, req(spec, "APR-15"), "for a lock row, the roles in force before it, or the statement's own owners "
                                       "for the first roles row")
        has(self, spec, "| `after_row` | digest | the digest of the row before the decision's own row, in the log it "
                        "is recorded in: the decision's row's own `prev` (ROW-4, APR-12)")
        has(self, spec, "- **statement:** the word has four uses, each named in full where two could meet")

    def test_l18_l19_section_16(self):
        """MUST: VER-5"""
        spec = _text(SPEC)
        has(self, spec, "It can also re-time any row that no later decision binds (a row at or after the last "
                        "decision of its log, when no decision of the other log names that row or a row after it")
        hasnt(self, spec, "It can also re-time the last row of a log")
        for short in ('"Rolling back the owner\'s decisions"', '"Which rows a reflection pass wrote"',
                      '"History above the smaller checkpoint"'):
            self.assertNotIn(short, flat(spec))
        has(self, req(spec, "VER-5"), '"For a sealed-run disc: that its record was written honestly while the run '
                                      'went on"')

    def test_l20_smaller_points(self):
        """MUST: WTN-4, WTN-8, COSIG-1, VER-10, LOG-1"""
        spec = _text(SPEC)
        has(self, spec, "With reason `fork`: 400 when the request's old size is larger than the checkpoint's size "
                        "(WTN-4 step 3), 409 when it is not larger but is not the size held (step 4), and 422 when "
                        "it is the size held (step 5)")
        has(self, req(spec, "WTN-4"), "consistency proof (TREE-4) from the root it holds to the checkpoint's root (422)")
        has(self, req(spec, "VER-10"), "one past the end of the year 9999 as its number of seconds after 1970")
        has(self, spec, "and so is every time it writes there (its state's `time` and a refusal record's `time`")
        has(self, req(spec, "LOG-1"), "or holds an empty line or a carriage return (U+000D) anywhere")
        has(self, spec, "(not the same string as the first line of the bytes `sig` signs, `trigpoint-witness/0 "
                        "refusal`, WTN-8")
        from trigpoint_disc import verify
        self.assertEqual(verify._when(2 ** 64 - 1), "%d seconds after 1970" % (2 ** 64 - 1))
        self.assertEqual(verify._when(253402300799), "9999-12-31T23:59:59Z")


class StrangerLows(unittest.TestCase):
    """The stranger's other lows (L1 to L3; L4 is in ReaderLows, L5 and L6 above)."""

    def test_l1_l2_l3(self):
        readme = _text(README)
        has(self, readme, "They take about 5 to 20 minutes")
        has(self, readme, "the output pauses for minutes at a time while those run: a pause is not a hang")
        has(self, readme, "one file in `wstate/refusals/<origin>/`, with the origin percent-encoded as a folder name")
        has(self, readme, "trigpoint-disc roles mine --log keys/newlog.vkey --owner-key keys/owner.key")
        has(self, readme, "trigpoint-disc checkpoint mine --log-key keys/newlog.key")


if __name__ == "__main__":
    unittest.main()
