# SPDX-License-Identifier: Apache-2.0
"""C2SP signed-note, tlog-checkpoint and tlog-cosignature/v1, against notes made by the Go implementations
(golang.org/x/mod/sumdb/note, github.com/transparency-dev/formats)."""
import hashlib
import json
import os
import unittest

from trigpoint_disc import note

V = os.path.join(os.path.dirname(__file__), "vectors", "c2sp-test-vectors-from-go.json")


class FromGo(unittest.TestCase):
    def setUp(self):
        with open(V, encoding="utf-8") as f:
            self.v = json.load(f)
        self.log = note.Signer.from_skey(self.v["log_skey"])
        self.wit = note.Signer.from_skey(self.v["witness_skey"])

    def test_key_ids_and_key_strings(self):
        """MUST: NOTE-2"""
        self.assertEqual(self.log.verifier().vkey(), self.v["log_vkey"])
        self.assertEqual(self.wit.verifier().vkey(), self.v["witness_vkey_ed25519"])
        wv = note.Verifier(self.wit.name, self.wit.public, note.ALG_COSIGNATURE_V1)
        self.assertEqual(wv.vkey(), self.v["witness_vkey_cosignature_v1"])
        kid = hashlib.sha256(self.log.name.encode() + b"\n" + b"\x01" + self.log.public).digest()[:4]
        self.assertEqual(note.key_id(self.log.name, 1, self.log.public), kid)
        self.assertEqual(self.v["log_vkey"].split("+")[1], kid.hex())
        self.assertEqual(note.Verifier.from_vkey(self.v["log_vkey"]).public, self.log.public)
        self.assertEqual(note.Signer.from_skey(self.log.skey()).seed, self.log.seed)

    def test_our_notes_are_byte_identical_to_go(self):
        """MUST: NOTE-1, NOTE-3"""
        self.assertEqual(note.sign_note(self.v["plain_text"].encode(), [self.log]), self.v["plain_note_by_go"].encode())
        self.assertEqual(note.sign_note(self.v["checkpoint_text"].encode(), [self.log]),
                         self.v["checkpoint_note_by_go"].encode())

    def test_go_note_opens_and_checks(self):
        """MUST: NOTE-1, NOTE-3"""
        text, sigs = note.parse_note(self.v["plain_note_by_go"].encode())
        self.assertEqual(text, self.v["plain_text"].encode())
        self.assertEqual(len(sigs), 1)
        v = note.Verifier.from_vkey(self.v["log_vkey"])
        self.assertEqual(sigs[0].kid, v.note_key_id)
        self.assertTrue(v.check(text, sigs[0].sig))
        self.assertFalse(v.check(text + b"x", sigs[0].sig))

    def test_go_cosignature_checks(self):
        """MUST: COSIG-1, COSIG-2"""
        text, sigs = note.parse_note(self.v["checkpoint_cosigned_by_go"].encode())
        self.assertEqual(len(sigs), 2)
        wv = note.Verifier.from_vkey(self.v["witness_vkey_cosignature_v1"])
        self.assertEqual(note.check_cosignature(text, sigs[1], wv), self.v["go_cosignature_timestamp"])
        # the same key written as a plain Ed25519 key still names the 0x04 key ID for cosignatures
        wv1 = note.Verifier.from_vkey(self.v["witness_vkey_ed25519"])
        self.assertEqual(note.check_cosignature(text, sigs[1], wv1), self.v["go_cosignature_timestamp"])
        self.assertIsNone(note.check_cosignature(text, sigs[0], wv))
        # a changed timestamp, or another checkpoint, does not check
        s = sigs[1]
        moved = note.SigLine(s.name, s.kid, (int.from_bytes(s.sig[:8], "big") + 1).to_bytes(8, "big") + s.sig[8:], s.raw)
        self.assertIsNone(note.check_cosignature(text, moved, wv))
        other = text.replace(b"\n8\n", b"\n9\n")
        self.assertIsNone(note.check_cosignature(other, sigs[1], wv))

    def test_our_cosignature_line(self):
        """MUST: COSIG-1, COSIG-2"""
        text = self.v["checkpoint_text"].encode()
        line = note.cosign(text, self.wit, 1764000000)
        _, sigs = note.parse_note(text + b"\n" + line)
        self.assertEqual(sigs[0].kid, note.key_id(self.wit.name, 4, self.wit.public))
        self.assertEqual(len(sigs[0].sig), 72)
        wv = note.Verifier(self.wit.name, self.wit.public, note.ALG_COSIGNATURE_V1)
        self.assertEqual(note.check_cosignature(text, sigs[0], wv), 1764000000)


class Form(unittest.TestCase):
    def setUp(self):
        self.s = note.Signer("example.invalid/k", bytes(range(32)))
        self.good = note.sign_note(b"hello\n", [self.s])

    def test_refusals(self):
        """MUST: NOTE-1"""
        dash = note.EM_DASH.encode()
        bad = [
            b"hello\n",                                     # no signatures
            b"hello\n\n",                                   # empty signature block
            self.good[:-1],                                 # no final newline
            self.good.replace(dash, b"-"),                  # not an em dash
            b"he\x01llo\n" + self.good[5:],                 # control character
            b"\xff" + self.good,                            # not UTF-8
            self.good.replace(b"example.invalid/k", b"example invalid"),   # name with a space
            self.good.replace(b"example.invalid/k", b"a+b"),               # name with a plus
            b"hello\n\n" + dash + b" k AAAA\n",             # signature too short
            b"hello\n\n" + dash + b" k !!!!\n",             # not base64
        ]
        for b in bad:
            with self.assertRaises(note.NoteError, msg=b):
                note.parse_note(b)
        line = self.good.split(b"\n\n", 1)[1]
        with self.assertRaises(note.NoteError):
            note.parse_note(b"hello\n\n" + line * 101)
        note.parse_note(b"hello\n\n" + line * 100)

    def test_text_must_end_in_newline(self):
        """MUST: NOTE-1"""
        with self.assertRaises(note.NoteError):
            note.sign_note(b"hello", [self.s])

    def test_bad_key_strings(self):
        """MUST: NOTE-2"""
        v = self.s.verifier().vkey()
        name, kid, b64 = v.split("+", 2)
        for bad in (name + "+" + "00000000" + "+" + b64, name + "+" + kid.upper() + "+" + b64, name + "+" + kid,
                    "a b+" + kid + "+" + b64):
            with self.assertRaises(note.NoteError):
                note.Verifier.from_vkey(bad)


class Checkpoints(unittest.TestCase):
    def test_round_trip_and_extensions(self):
        """MUST: CKPT-1"""
        root = bytes(range(32))
        t = note.format_checkpoint("example.invalid/log", 42, root)
        c = note.parse_checkpoint(t)
        self.assertEqual((c.origin, c.size, c.root, c.extensions), ("example.invalid/log", 42, root, ()))
        c = note.parse_checkpoint(t + b"ext one\n")
        self.assertEqual(c.extensions, ("ext one",))

    def test_refusals(self):
        """MUST: CKPT-1"""
        r = note.b64encode(bytes(32)).encode()
        for bad in (b"o\n042\n" + r + b"\n", b"o\n-1\n" + r + b"\n", b"\n1\n" + r + b"\n", b"o\n1\n" + r,
                    b"o\n1\n" + note.b64encode(bytes(31)).encode() + b"\n", b"o\n1\n", b"o\n1\n" + r + b"\n\n",
                    b"o\n18446744073709551616\n" + r + b"\n"):
            with self.assertRaises(note.NoteError, msg=bad):
                note.parse_checkpoint(bad)
        note.parse_checkpoint(b"o\n0\n" + r + b"\n")


if __name__ == "__main__":
    unittest.main()
