# SPDX-License-Identifier: Apache-2.0
"""Pure-Python Ed25519 against RFC 8032 section 7.1, and the inputs it must refuse."""
import json
import os
import unittest

from trigpoint_disc import ed25519

V = os.path.join(os.path.dirname(__file__), "vectors", "rfc8032-7.1-ed25519-test-vectors.json")


class RFC8032(unittest.TestCase):
    def setUp(self):
        with open(V) as f:
            self.tests = json.load(f)["tests"]

    def test_section_7_1_vectors(self):
        """MUST: SIG-1"""
        self.assertEqual([t["name"] for t in self.tests], ["TEST 1", "TEST 2", "TEST 3", "TEST 1024", "TEST SHA(abc)"])
        for t in self.tests:
            sk, pk = bytes.fromhex(t["secret_key"]), bytes.fromhex(t["public_key"])
            msg, sig = bytes.fromhex(t["message"]), bytes.fromhex(t["signature"])
            self.assertEqual(ed25519.public_key(sk), pk, t["name"])
            self.assertEqual(ed25519.sign(sk, msg), sig, t["name"])
            self.assertTrue(ed25519.verify(pk, msg, sig), t["name"])

    def test_changed_inputs_fail(self):
        """MUST: SIG-1"""
        for t in self.tests:
            pk, msg, sig = (bytes.fromhex(t[k]) for k in ("public_key", "message", "signature"))
            self.assertFalse(ed25519.verify(pk, msg + b"\x00", sig))
            for pos in (0, 31, 32, 63):
                bad = bytearray(sig)
                bad[pos] ^= 1
                self.assertFalse(ed25519.verify(pk, msg, bytes(bad)))
            badpk = bytearray(pk)
            badpk[0] ^= 1
            self.assertFalse(ed25519.verify(bytes(badpk), msg, sig))
            self.assertFalse(ed25519.verify(pk, msg, sig[:63]))
            self.assertFalse(ed25519.verify(pk[:31], msg, sig))

    def test_s_not_below_L_refused(self):
        """MUST: SIG-2"""
        t = self.tests[0]
        pk, msg, sig = (bytes.fromhex(t[k]) for k in ("public_key", "message", "signature"))
        S = int.from_bytes(sig[32:], "little") + ed25519.L
        self.assertFalse(ed25519.verify(pk, msg, sig[:32] + S.to_bytes(32, "little")))

    def test_noncanonical_public_key_refused(self):
        """MUST: SIG-2"""
        # y = p + 1 is the non-canonical encoding of y = 1 (the identity's y); RFC 8032 decoding refuses y >= p.
        enc = (ed25519.p + 1).to_bytes(32, "little")
        self.assertIsNone(ed25519._decode(enc))
        # x = 0 with the sign bit set is refused too.
        self.assertIsNone(ed25519._decode((1 | (1 << 255)).to_bytes(32, "little")))

    def test_noncanonical_R_refused(self):
        """MUST: SIG-2"""
        t = self.tests[0]
        pk, msg, sig = (bytes.fromhex(t[k]) for k in ("public_key", "message", "signature"))
        R = int.from_bytes(sig[:32], "little")
        y, sign = R & ((1 << 255) - 1), R >> 255
        if y + ed25519.p < 2 ** 255:
            alt = ((y + ed25519.p) | (sign << 255)).to_bytes(32, "little")
            self.assertFalse(ed25519.verify(pk, msg, alt + sig[32:]))


if __name__ == "__main__":
    unittest.main()
