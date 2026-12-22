# SPDX-License-Identifier: Apache-2.0
"""PREREG D13, P-256: pure-Python ECDSA P-256 / SHA-256 against RFC 6979 A.2.5, Wycheproof, OpenSSL, and the inputs
it must refuse."""
import hashlib
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import time
import unittest

from trigpoint_disc import p256, p256_sign

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
RFC6979_FILE = os.path.join(HERE, "vectors", "rfc6979-a.2.5-p256-sha256-test-vectors.json")
WYCHEPROOF_FILE = os.path.join(HERE, "vectors", "wycheproof-ecdsa_secp256r1_sha256_test.json")

# The "acceptable" rule (tests/vectors/README.md): an acceptable case is held to the same rule as every other case,
# so one whose flags are an encoding matter is refused; any other acceptable case stops this test until a decision
# for it is written down.
ACCEPTABLE_REFUSED_FLAGS = {"BerEncodedSignature", "MissingZero", "InvalidEncoding"}

_d = 0xC9AFA9D845BA75166B5C215767B1D6934E50C3DB36E89B127B8A622B120F6721     # RFC 6979 A.2.5 test key


def _with(sig, i, byte):
    b = bytearray(sig)
    b[i] = byte
    return bytes(b)


class RFC6979(unittest.TestCase):
    """D13: every RFC 6979 P-256/SHA-256 vector."""

    def setUp(self):
        with open(RFC6979_FILE) as f:
            self.v = json.load(f)

    def test_appendix_a_2_5_sha256(self):
        """MUST: APR-6, APR-7"""
        x = int(self.v["x"], 16)
        pub = bytes.fromhex("04" + self.v["Ux"] + self.v["Uy"])
        self.assertEqual(p256_sign.public_key(x), pub)
        self.assertEqual([t["message"] for t in self.v["tests"]], ["sample", "test"])
        for t in self.v["tests"]:
            m = t["message"].encode()
            k, r, s = (int(t[f], 16) for f in ("k", "r", "s"))
            self.assertEqual(p256_sign.rfc6979_k(x, m), k, t["message"])
            self.assertEqual(p256_sign.sign_rs(x, m), (r, s), t["message"])
            sig = p256_sign.sign(x, m)
            self.assertEqual(p256.decode_signature(sig), (r, s))
            self.assertTrue(p256.verify(pub, m, sig), t["message"])
            self.assertTrue(p256.verify(pub, m, p256_sign.der(r, p256.n - s)), "n - s is the same signature")
            self.assertFalse(p256.verify(pub, m + b"\x00", sig))
            self.assertFalse(p256.verify(pub, m, p256_sign.der(r, s ^ 1)))
            self.assertFalse(p256.verify(pub, m, p256_sign.der(r ^ 1, s)))


class Wycheproof(unittest.TestCase):
    """D13: every Wycheproof ecdsa_secp256r1_sha256 (DER) case gives its stated result."""

    @classmethod
    def setUpClass(cls):
        with open(WYCHEPROOF_FILE) as f:
            cls.d = json.load(f)
        cls.cases = [(g, t) for g in cls.d["testGroups"] for t in g["tests"]]

    def test_file_is_the_der_file(self):
        self.assertEqual(self.d["algorithm"], "ECDSA")
        self.assertEqual(self.d["schema"], "ecdsa_verify_schema_v1.json")
        for g, _ in self.cases:
            self.assertEqual(g["type"], "EcdsaVerify")
            self.assertEqual(g["publicKey"]["curve"], "secp256r1")
            self.assertEqual(g["sha"], "SHA-256")

    def test_counts(self):
        results = [t["result"] for _, t in self.cases]
        self.assertEqual(len(results), self.d["numberOfTests"])
        self.assertEqual((len(results), results.count("valid"), results.count("invalid"),
                          results.count("acceptable")), (484, 174, 310, 0))

    def test_every_case_gives_its_stated_result(self):
        """MUST: APR-5, APR-7"""
        wrong = []
        for g, t in self.cases:
            pub = bytes.fromhex(g["publicKey"]["uncompressed"])
            got = p256.verify(pub, bytes.fromhex(t["msg"]), bytes.fromhex(t["sig"]))
            if t["result"] == "valid":
                want = True
            elif t["result"] == "invalid":
                want = False
            else:
                self.assertTrue(set(t["flags"]) & ACCEPTABLE_REFUSED_FLAGS,
                                "tcId %d: an acceptable case with no stated rule (flags %s): decide it in "
                                "tests/vectors/README.md" % (t["tcId"], t["flags"]))
                want = False
            if got != want:
                wrong.append((t["tcId"], t["result"], t["comment"]))
        self.assertEqual(wrong, [])

    def test_every_group_key_is_a_key_this_module_takes(self):
        for g, _ in self.cases:
            pub = bytes.fromhex(g["publicKey"]["uncompressed"])
            self.assertIsNone(p256.check_public(pub))
            self.assertEqual(g["publicKeyDer"][-130:], pub.hex())


class Refusals(unittest.TestCase):
    """D13: points off the curve, at infinity, and r or s outside [1, n-1] are refused; and strict DER."""

    def setUp(self):
        self.pub = p256_sign.public_key(_d)
        self.msg = b"sample"
        self.r, self.s = p256_sign.sign_rs(_d, self.msg)
        self.sig = p256_sign.der(self.r, self.s)
        self.assertTrue(p256.verify(self.pub, self.msg, self.sig))

    def test_point_off_the_curve(self):
        """MUST: APR-4"""
        for i in (1, 32, 33, 64):
            bad = _with(self.pub, i, self.pub[i] ^ 1)
            self.assertEqual(p256.check_public(bad), "the P-256 public key is not a point on the curve")
            self.assertFalse(p256.verify(bad, self.msg, self.sig))

    def test_point_at_infinity(self):
        for bad in (b"\x00", b"\x04" + bytes(64), b"\x00" * 65):
            self.assertIsNotNone(p256.check_public(bad))
            self.assertFalse(p256.verify(bad, self.msg, self.sig))

    def test_coordinates_not_below_p(self):
        for bad in (b"\x04" + p256.p.to_bytes(32, "big") + self.pub[33:],
                    b"\x04" + self.pub[1:33] + (p256.p + 1).to_bytes(32, "big"),
                    b"\x04" + self.pub[1:33] + (2 ** 256 - 1).to_bytes(32, "big")):
            self.assertEqual(p256.check_public(bad), "a P-256 public key coordinate is not below p")
            self.assertFalse(p256.verify(bad, self.msg, self.sig))

    def test_other_encodings_of_the_same_key(self):
        """MUST: APR-4, APR-2"""
        x, y = p256.decode_public(self.pub)
        compressed = bytes([2 | (y & 1)]) + self.pub[1:33]
        hybrid = bytes([6 | (y & 1)]) + self.pub[1:]
        self.assertIn("compressed", p256.check_public(compressed))
        self.assertIn("starts with 0x04", p256.check_public(hybrid))
        for bad in (compressed, hybrid, self.pub + b"\x00", self.pub[:-1], self.pub[1:]):
            self.assertFalse(p256.verify(bad, self.msg, self.sig))
            self.assertIsNone(p256.decode_public(bad))
        self.assertFalse(p256.verify(self.pub.hex(), self.msg, self.sig))

    def test_r_and_s_outside_1_to_n_minus_1(self):
        n = p256.n
        for r, s in ((0, self.s), (self.r, 0), (n, self.s), (self.r, n), (self.r + n, self.s), (self.r, self.s + n),
                     (0, 0), (n, 1)):
            self.assertFalse(p256.verify(self.pub, self.msg, p256_sign.der(r, s)), (r, s))

    def test_strict_der(self):
        """MUST: APR-5"""
        sig = self.sig
        body = sig[2:]
        bad = [
            sig + b"\x00",                                    # trailing byte
            sig[:-1],                                         # truncated
            b"\x30\x81" + bytes([len(body)]) + body,          # long form length where short form suffices
            _with(sig, 0, 0x31),                              # not a SEQUENCE
            _with(sig, 1, sig[1] + 1),                        # SEQUENCE length too long
            _with(sig, 1, sig[1] - 1),                        # SEQUENCE length too short
            _with(sig, 2, 0x03),                              # r not an INTEGER
            b"",
            b"\x30\x00",
            b"\x30\x06\x02\x01\x01\x02\x01",                  # s missing its body
        ]
        r_body = self.r.to_bytes((self.r.bit_length() + 8) // 8, "big")
        s_body = self.s.to_bytes((self.s.bit_length() + 8) // 8, "big")

        def mk(rb, sb):
            inner = b"\x02" + bytes([len(rb)]) + rb + b"\x02" + bytes([len(sb)]) + sb
            return b"\x30" + bytes([len(inner)]) + inner
        self.assertEqual(mk(r_body, s_body), sig)
        bad += [
            mk(b"\x00" + r_body, s_body),                     # a leading zero that is not needed
            mk(r_body, b"\x00" + s_body),
            mk(b"\x80" + r_body.lstrip(b"\x00")[1:], s_body),   # negative r (high bit set, no leading zero)
            mk(b"", s_body),                                  # empty INTEGER
        ]
        for i, x in enumerate(bad):
            self.assertIsNone(p256.decode_signature(x), i)
            self.assertFalse(p256.verify(self.pub, self.msg, x), i)
        self.assertIsNone(p256.decode_signature(b"\x30" + b"\x00" * (1 << 20)))     # large input: refused quickly

    def test_not_bytes(self):
        self.assertFalse(p256.verify(self.pub, "sample", self.sig))
        self.assertFalse(p256.verify(self.pub, self.msg, self.sig.hex()))
        self.assertIsNone(p256.decode_signature(None))

    def test_signer_refuses_keys_out_of_range(self):
        for bad in (0, p256.n, -1, p256.n + 1, "1"):
            with self.assertRaises(ValueError):
                p256_sign.public_key(bad)


class Fingerprint(unittest.TestCase):
    def test_form(self):
        pub = p256_sign.public_key(_d)
        fp = p256.fingerprint(pub)
        self.assertRegex(fp, r"\Asha256:[0-9a-f]{64}\Z")
        self.assertEqual(fp, "sha256:" + hashlib.sha256(pub).hexdigest())
        self.assertNotEqual(fp, p256.fingerprint(p256_sign.public_key(_d + 1)))

    def test_no_fingerprint_for_a_refused_key(self):
        pub = p256_sign.public_key(_d)
        for bad in (pub[:33], _with(pub, 5, pub[5] ^ 1), b"\x04" + bytes(64)):
            with self.assertRaises(ValueError):
                p256.fingerprint(bad)


class Timing(unittest.TestCase):
    def test_verify_under_50_ms(self):
        """D13: a P-256 verify takes well under 50 ms (median of 20), so a disc with many approvals stays linear."""
        pub = p256_sign.public_key(_d)
        p256.verify(pub, b"warm", p256_sign.sign(_d, b"warm"))          # builds the base table once
        times = []
        for i in range(20):
            m = b"message %d" % i
            sig = p256_sign.sign(_d + i, m)
            k = p256_sign.public_key(_d + i)
            t = time.perf_counter()
            ok = p256.verify(k, m, sig)
            times.append(time.perf_counter() - t)
            self.assertTrue(ok)
        self.assertLess(statistics.median(times), 0.050)


@unittest.skipUnless(shutil.which("openssl"), "OpenSSL is not installed")
class OpenSSLInterop(unittest.TestCase):
    def test_tool_at_50(self):
        """D13: random keys and messages agree with OpenSSL, bit flips included (the tool runs 1,000 by hand)."""
        r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "interop_openssl_p256.py"), "--count", "50",
                            "--seed", "50"], capture_output=True, text=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        last = r.stdout.strip().splitlines()[-1]
        self.assertRegex(last, r"accepted by p256 50/50, .* accepted by OpenSSL 50/50, .* refused by both "
                               r"200/200, disagreements 0\Z")


if __name__ == "__main__":
    unittest.main()
