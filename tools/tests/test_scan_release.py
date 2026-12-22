# SPDX-License-Identifier: Apache-2.0
"""tools/scan_release.py. Every secret-shaped value here is built at run time from pieces, so this file itself
never matches the scan's rules."""
import os
import random
import shutil
import string
import subprocess
import sys
import tempfile
import unittest

TOOLS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(TOOLS, "scan_release.py")
R = random.Random(7)
# addresses, hosts and mail built from pieces, so this file holds none of them whole
PUB = "8.29." + "1.7"
PUB2 = "8.8." + "8.9"
SECT = "2.1." + "4.2"
NET = "100.64." + "0.0"
WORD_IP = "203.0." + "114.9"
HOST1 = "build-7" + ".internal"
HOST2 = "pi-box" + ".ts.net"
CODE = "self" + ".local and env" + ".local are code"
MAIL = "someone@" + "realcorp.io"


def rnd(n, alphabet=string.ascii_letters + string.digits):
    return "".join(R.choice(alphabet) for _ in range(n))


class Scan(unittest.TestCase):
    def setUp(self):
        self.top = tempfile.mkdtemp(prefix="scan-")
        self.tree = os.path.join(self.top, "tree")
        os.makedirs(self.tree)
        self.names = os.path.join(self.top, "names.txt")
        with open(self.names, "w") as f:
            f.write("# private words\nAda Quill\nMarrow\nhost-zeta\n" + WORD_IP + "\nTam\n?Bramble\n")

    def tearDown(self):
        shutil.rmtree(self.top, ignore_errors=True)

    def put(self, rel, text, mode="w"):
        p = os.path.join(self.tree, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, mode) as f:
            f.write(text)
        return p

    def scan(self, *extra):
        p = subprocess.run([sys.executable, SCRIPT, self.tree, "--names", self.names] + list(extra),
                           capture_output=True, text=True)
        return p.returncode, p.stdout + p.stderr

    def test_a_clean_tree_passes(self):
        self.put("a/README.md", "Nothing to see. RFC 9162 section " + SECT + "; 127.0.0.1 and 192.0.2.1; a@example.com\n")
        rc, out = self.scan()
        self.assertEqual(rc, 0, out)
        self.assertIn("0 hits", out)

    def test_keys(self):
        pem = "-----BEGIN EC " + "PRIVATE KEY-----\n" + rnd(64, string.ascii_letters + "+/") + "\n-----END\n"
        note = "PRIVATE" + "+KEY+name+" + rnd(8, "0123456789abcdef") + "+" + rnd(52) + "\n"
        self.put("k1.txt", pem)
        self.put("k2.txt", note)
        self.put("code.py", "MARK = '-----BEGIN ' + '" + "PRIVATE KEY-----'  # a check's own marker\n")
        rc, out = self.scan()
        self.assertEqual(rc, 1)
        self.assertIn("k1.txt:1: private-key-pem", out)
        self.assertIn("k2.txt:1: private-key-note", out)
        self.assertNotIn("code.py", out)

    def test_tokens_are_found_and_never_printed(self):
        toks = {"github-token": "gh" + "p_" + rnd(36),
                "github-fine-grained-token": "github" + "_pat_" + rnd(22) + "_" + rnd(59),
                "slack-token": "xo" + "xb-" + rnd(12, string.digits) + "-" + rnd(13, string.digits) + "-" + rnd(24),
                "anthropic-key": "sk-" + "ant-" + rnd(40),
                "aws-access-key": "AK" + "IA" + rnd(16, string.ascii_uppercase + string.digits),
                "broker-pass": "tp" + "p_" + rnd(43)}
        self.put("t.txt", "\n".join("%s = %s" % kv for kv in toks.items()) + "\n")
        rc, out = self.scan()
        self.assertEqual(rc, 1)
        for rule, value in toks.items():
            self.assertIn(": %s:" % rule, out)
            self.assertNotIn(value, out)
            self.assertNotIn(value[6:], out)

    def test_a_placeholder_of_a_real_shape_passes(self):
        self.put("t.py", "fake = 'xo' 'xb-'\nFAKE = '" + "xo" + "xb-111111111111-2222222222222-" + "Z" * 24 + "'\n")
        rc, out = self.scan()
        self.assertEqual(rc, 0, out)
        self.assertIn("a placeholder", out)

    def test_secret_file_names(self):
        for n in (".env", ".env.local", "prod.env", "owner.key", "door.token", "id_ed25519", "x.pem"):
            self.put("d/" + n, "anything\n")
        self.put("d/owner.vkey", "a public key\n")
        rc, out = self.scan()
        self.assertEqual(rc, 1)
        for n in (".env", ".env.local", "prod.env", "owner.key", "door.token", "id_ed25519", "x.pem"):
            self.assertIn("d/%s:0: secret-file-name" % n, out)
        self.assertNotIn("owner.vkey", out)

    def test_addresses_and_hosts(self):
        self.put("n.conf", "a " + PUB + "\nsee section " + SECT + " and 3.2.2.3\nnet " + NET + "/10\nlan 10.1.2.3\n"
                           "host " + HOST1 + "\nhost " + HOST2 + "\n" + CODE + "\n"
                           "mail " + MAIL + ", a placeholder me@example.com, version pkg@1.0.0\n")
        rc, out = self.scan()
        self.assertEqual(rc, 1)
        self.assertIn("n.conf:1: ip-address: " + PUB, out)
        self.assertNotIn(SECT, out)
        self.assertNotIn(NET, out)
        self.assertNotIn("10.1.2.3", out)
        self.assertIn("n.conf:5: private-host-name", out)
        self.assertIn("n.conf:6: private-host-name", out)
        self.assertNotIn("n.conf:7:", out)
        self.assertIn("n.conf:8: e-mail-address: an address at realcorp.io", out)
        self.assertEqual(out.count("e-mail-address"), 1, out)

    def test_home_folder_paths(self):
        self.put("h.py", "A = '/" + "home/" + "zed/work/x'\nB = '/" + "home/agent/x'\nC = '/" + "Users/" + "zed/x'\n")
        rc, out = self.scan()
        self.assertEqual(rc, 1)
        self.assertIn("h.py:1: home-folder-path", out)
        self.assertNotIn("h.py:2:", out)
        self.assertIn("h.py:3: home-folder-path", out)
        self.assertNotIn("zed", out)

    def test_word_list(self):
        self.put("p.md", "written by Ada  Quill\nby ada quill, in lower case\nhost-zeta.example\n"
                         "seen at " + WORD_IP + "\nAdaQuill is not a whole word\nTam wrote it\n"
                         "the tame Tamsin, Tamworth and tam\n")
        rc, out = self.scan()
        self.assertEqual(rc, 1)
        self.assertIn("p.md:1: word-list: entry 1", out)
        self.assertNotIn("p.md:2:", out)
        self.assertIn("p.md:3: word-list: entry 3", out)
        self.assertIn("p.md:4: word-list: entry 4", out)
        self.assertNotIn("p.md:5:", out)
        self.assertIn("review: p.md:6: word-list: entry 5", out)     # "tam" is on line 7, in lower case
        self.assertNotIn("p.md:7:", out)
        for word in ("Quill", "zeta", WORD_IP, "Tam "):
            self.assertNotIn(word, out)

    def test_a_name_that_is_also_a_word_is_for_review(self):
        self.put("q.md", "Marrow is a name here\nand marrow a word there\nBramble at a sentence's start\n")
        rc, out = self.scan()
        self.assertEqual(rc, 0, out)
        self.assertIn("review: q.md:1: word-list: entry 2", out)
        self.assertIn("review: q.md:3: word-list: entry 6", out)
        self.assertIn("0 hits, 2 for review", out)
        self.put("r.md", "Marrow\n")
        self.assertEqual(self.scan()[0], 0)
        os.remove(os.path.join(self.tree, "q.md"))
        rc, out = self.scan()                                           # no lowercase "marrow" left in the tree
        self.assertEqual(rc, 1, out)
        self.assertIn("r.md:1: word-list: entry 2", out)

    def test_notice_may_name_the_holder(self):
        self.put("NOTICE", "Thing\nCopyright 2026 Ada Quill\n")
        self.put("part/NOTICE", "Copyright 2026 Ada Quill\n")
        rc, out = self.scan()
        self.assertEqual(rc, 0, out)
        self.assertIn("allowed: NOTICE:2: word-list", out)
        self.put("NOTICE.md", "Ada Quill\n")
        self.assertEqual(self.scan()[0], 1)

    def test_the_word_list_must_be_outside_the_tree(self):
        inside = self.put("names.txt", "Ada Quill\n")
        p = subprocess.run([sys.executable, SCRIPT, self.tree, "--names", inside], capture_output=True, text=True)
        self.assertEqual(p.returncode, 2)

    def test_the_allow_file(self):
        self.put("v.json", "PRIVATE" + "+KEY+test+" + "0" * 8 + "+" + rnd(52) + "\nhost " + PUB + "\n")
        self.put("tools/scan_allow.txt", "v.json private-key-note *   # published test keys\n"
                                         "v.json ip-address " + PUB + "\nother.txt ip-address " + PUB2 + "\n")
        rc, out = self.scan()
        self.assertEqual(rc, 0, out)
        self.assertIn("listed in the allow file", out)
        self.assertIn("note: the allow file's entry other.txt ip-address " + PUB2 + " matched nothing", out)

    def test_binary_files_are_scanned_for_keys_only(self):
        self.put("b.bin", b"\0\1Ada Quill " + PUB.encode() + b" " + ("gh" + "p_" + rnd(36)).encode() + b"\0", mode="wb")
        rc, out = self.scan()
        self.assertEqual(rc, 1)
        self.assertIn("b.bin:1: github-token", out)
        self.assertNotIn("word-list:", out)
        self.assertNotIn("ip-address", out)


if __name__ == "__main__":
    unittest.main()
