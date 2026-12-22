# SPDX-License-Identifier: Apache-2.0
"""JCS (RFC 8785): the RFC's own examples, its number table, and the strict parsing the disc needs."""
import os
import random
import struct
import unittest

from trigpoint_disc import jcs

V = os.path.join(os.path.dirname(__file__), "vectors", "rfc8785")


def _read(name):
    with open(os.path.join(V, name), "rb") as f:
        return f.read()


class RFC8785Examples(unittest.TestCase):
    def test_section_3_2_2_example(self):
        """MUST: JCS-1"""
        self.assertEqual(jcs.dumps(jcs.loads(_read("3.2.2-input.json"))), _read("3.2.2-output.json"))

    def test_section_3_2_3_sorting_by_utf16_code_units(self):
        """MUST: JCS-1"""
        self.assertEqual(jcs.dumps(jcs.loads(_read("3.2.3-input.json"))), _read("3.2.3-output.json"))

    def test_appendix_b_numbers(self):
        """MUST: JCS-1"""
        n = 0
        for line in _read("appendix-b-numbers.txt").decode().splitlines():
            if not line or line.startswith("#"):
                continue
            h, want = line.split()
            x = struct.unpack(">d", bytes.fromhex(h))[0]
            if want == "error":
                with self.assertRaises(jcs.JCSError):
                    jcs.dumps(x)
            else:
                self.assertEqual(jcs.dumps(x).decode(), want, h)
            n += 1
        self.assertEqual(n, 26)

    def test_outputs_are_canonical(self):
        self.assertTrue(jcs.is_canonical(_read("3.2.2-output.json")))
        self.assertFalse(jcs.is_canonical(_read("3.2.2-input.json")))


class StrictParsing(unittest.TestCase):
    def test_duplicate_names_refused(self):
        """MUST: JCS-2"""
        with self.assertRaises(jcs.JCSError):
            jcs.loads(b'{"a":1,"a":2}')

    def test_nan_and_infinity_refused(self):
        """MUST: JCS-2"""
        for t in (b"NaN", b"Infinity", b"-Infinity", b'{"a":NaN}'):
            with self.assertRaises(jcs.JCSError):
                jcs.loads(t)

    def test_not_utf8_or_bom_refused(self):
        """MUST: JCS-2"""
        for t in (b'{"a":"\xff"}', b"\xef\xbb\xbf{}"):
            with self.assertRaises(jcs.JCSError):
                jcs.loads(t)

    def test_lone_surrogate_has_no_canonical_form(self):
        """MUST: JCS-2"""
        bs = chr(92)
        with self.assertRaises(jcs.JCSError):
            jcs.dumps(jcs.loads(('"' + bs + 'ud800"').encode()))
        self.assertFalse(jcs.is_canonical(('"' + bs + 'ud800"').encode()))

    def test_ints_only_profile(self):
        """MUST: JCS-3"""
        for t in (b"1.5", b"1e3", b"1.0", b"9007199254740992", b"-9007199254740992"):
            with self.assertRaises(jcs.JCSError):
                jcs.loads(t, ints_only=True)
        self.assertEqual(jcs.loads(b"9007199254740991", ints_only=True), 2 ** 53 - 1)
        self.assertFalse(jcs.is_canonical(b"-0", ints_only=True))

    def test_whitespace_and_order_are_not_canonical(self):
        """MUST: JCS-1"""
        self.assertFalse(jcs.is_canonical(b'{"b":1,"a":2}'))
        self.assertFalse(jcs.is_canonical(b'{"a": 2}'))
        self.assertFalse(jcs.is_canonical(b'{"a":2}\n'))
        self.assertTrue(jcs.is_canonical(b'{"a":2,"b":1}'))
        bs = chr(92)
        self.assertFalse(jcs.is_canonical(('"' + bs + 'u0041"').encode()))   # an escape where none is needed

    def test_round_trip_random(self):
        rng = random.Random(8785)

        def val(depth):
            k = rng.randrange(7 if depth < 3 else 4)
            if k == 0:
                return rng.choice([None, True, False])
            if k == 1:
                return rng.randrange(-2 ** 53 + 1, 2 ** 53)
            if k == 2:
                return struct.unpack(">d", struct.pack(">Q", rng.getrandbits(62)))[0]
            if k == 3:
                return "".join(chr(rng.choice([rng.randrange(0x20), rng.randrange(0x20, 0xd800),
                                               rng.randrange(0xe000, 0x110000)])) for _ in range(rng.randrange(6)))
            if k in (4, 5):
                return {val(3) if False else "k%d" % rng.randrange(50): val(depth + 1) for _ in range(rng.randrange(4))}
            return [val(depth + 1) for _ in range(rng.randrange(4))]

        for _ in range(500):
            v = val(0)
            b = jcs.dumps(v)
            self.assertEqual(jcs.dumps(jcs.loads(b)), b)
            self.assertTrue(jcs.is_canonical(b))


if __name__ == "__main__":
    unittest.main()
