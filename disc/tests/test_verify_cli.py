# SPDX-License-Identifier: Apache-2.0
"""trigpoint-verify as a separate, isolated process (python -I): verdicts, named failures, exit codes, and that it
needs nothing but the file (PREREG D6)."""
import json
import os
import subprocess
import sys

from trigpoint_disc import approval
from trigpoint_disc import fmt, note

from . import fixture as F
from .fixture import _wb
from .helpers import DiscCase

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
VERIFY = os.path.join(ROOT, "bin", "trigpoint-verify")


def verify(*args):
    """The command line, run alone; with no display named, the full report (--detail), which these tests read."""
    env = {"PATH": os.path.dirname(sys.executable), "LANG": "C.UTF-8"}
    if not {"--detail", "--json", "--quiet", "--help", "--version"} & set(args):
        args = ("--detail",) + args
    return subprocess.run([sys.executable, "-I", VERIFY] + list(args), capture_output=True, text=True, env=env)


class VerifyCLI(DiscCase):
    def setUp(self):
        self.disc = os.path.join(self.tmp, "example.disc")
        _wb(self.disc, self.export)
        self.wkey = os.path.join(self.tmp, "w.vkey")
        _wb(self.wkey, F.witness_vkey().encode() + b"\n")

    def test_example_verdicts(self):
        """MUST: VER-3, VER-4, VER-5"""
        r = verify(self.disc, "--witness", self.wkey)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(r.stdout.splitlines()[-1], "result: witnessed")
        self.assertIn("cannot check: that the lock was kept while the agent ran", r.stdout)
        r = verify(self.disc)
        self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (0, "result: unanchored"))
        self.assertIn("cannot check: history before anyone outside looked: nothing outside the disc vouches for logs growth, lock, record (unanchored)", r.stdout)
        r = verify(self.disc, "--witness", F.witness_vkey(), "--quiet")
        self.assertEqual(r.stdout, "result: witnessed\n")

    def test_d4_named(self):
        """MUST: VER-1"""
        for case, how, data, cls in F.d4_cases(self.export, self.base, self.tmp):
            with self.subTest(case=case, how=how):
                path = os.path.join(self.tmp, "t.disc")
                _wb(path, data)
                r = verify(path)
                self.assertEqual(r.returncode, 1)
                self.assertEqual(r.stdout.splitlines()[-1], "result: fails")
                self.assertIn("fails: %s: " % cls, r.stdout)

    def test_d5_named(self):
        """MUST: PART-1"""
        for part, how, data, want in F.d5_cases(self.export):
            with self.subTest(part=part, how=how):
                path = os.path.join(self.tmp, "t.disc")
                _wb(path, data)
                r = verify(path)
                self.assertEqual(r.returncode, 1)
                self.assertIn("fails: not-a-disc: %s [PART-1]" % want, r.stdout)

    def test_owner_pin_and_known(self):
        """MUST: VER-2, VER-3, VER-5"""
        good = note.Verifier(fmt.owner_key_name("example-disc"), note.ed25519.public_key(F.OWNER)).vkey()
        self.assertEqual(verify(self.disc, "--owner", good).returncode, 0)
        r = verify(self.disc, "--owner", good)
        self.assertEqual(r.stdout.splitlines()[-1], "result: consistent-unwitnessed")
        self.assertIn("key: the first roles statement, the disc's root of authority: approved by the key "
                      "ed25519:%s; the key you pinned with --owner" % approval.fingerprint("ed25519", note.ed25519.public_key(
                          F.OWNER)), r.stdout)
        r = verify(self.disc, "--owner", note.b64encode(note.ed25519.public_key(F.OTHER)))
        self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (3, "result: diverged"))
        self.assertIn("diverged: the key that approved this disc's first roles statement", r.stdout)
        # a checkpoint from another disc of the same name (another log key): diverged, exit 3
        other = note.sign_note(note.format_checkpoint(fmt.origin("example-disc", "record"), 5, bytes(32)),
                               [note.Signer(fmt.origin("example-disc", "record"), F.OTHER)])
        k = os.path.join(self.tmp, "k.note")
        _wb(k, other)
        r = verify(self.disc, "--known", k)
        self.assertEqual((r.returncode, r.stdout.splitlines()[-1]), (3, "result: diverged"))

    def test_json_and_usage(self):
        r = verify(self.disc, "--json")
        j = json.loads(r.stdout)
        self.assertEqual(j["result"], "unanchored")
        self.assertEqual(j["logs"]["record"]["rows"], 30)
        self.assertEqual(verify(os.path.join(self.tmp, "nope.disc")).returncode, 2)

    def test_place_directory(self):
        r = verify(self.base, "--witness", self.wkey)
        self.assertEqual(r.stdout.splitlines()[-1], "result: witnessed")

    def test_needs_nothing_but_the_file(self):
        """MUST: SIG-1"""
        code = ("import sys, runpy\nsys.argv = ['trigpoint-verify', %r]\n"
                "try:\n    runpy.run_path(%r, run_name='__main__')\nexcept SystemExit:\n    pass\n"
                "bad = sorted(m for m in sys.modules if m.split('.')[0] in ('socket', 'ssl', 'urllib', 'http', "
                "'subprocess', 'requests', 'ftplib', 'smtplib'))\nprint('IMPORTED', bad)\n") % (self.disc, VERIFY)
        r = subprocess.run([sys.executable, "-I", "-c", code], capture_output=True, text=True,
                           env={"PATH": "/nonexistent"})
        self.assertIn("IMPORTED []", r.stdout, r.stdout + r.stderr)
        for name in os.listdir(os.path.join(ROOT, "trigpoint_disc")):
            # leakprobe.py opens connections by design (SPEC 19) and no other module imports it
            # (tests/test_leakprobe.py checks that); the checker and the disc code stay off the network
            if name.endswith(".py") and name != "leakprobe.py":
                with open(os.path.join(ROOT, "trigpoint_disc", name), encoding="utf-8") as f:
                    src = f.read()
                for mod in ("import socket", "import subprocess", "import urllib", "import http", "import ssl",
                            "ssh-keygen"):
                    self.assertNotIn(mod, src, name)
