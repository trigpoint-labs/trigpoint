# SPDX-License-Identifier: Apache-2.0
"""Web push (option (a)): each primitive against its published vectors, and pass line 13 (one fixed body)."""
import json
import unittest

import kit  # noqa: F401  (paths)

from trigpoint_daemon import tpcrypto as C
from trigpoint_daemon import webpush as W

U = C.unb64u


class WebPush(unittest.TestCase):
    def test_aes_fips197(self):
        rk = W._expand(bytes(range(16)))
        self.assertEqual(W.aes128_encrypt_block(rk, bytes.fromhex("00112233445566778899aabbccddeeff")).hex(),
                         "69c4e0d86a7b0430d8cdb78070b4c55a")

    def test_gcm_test_case_2(self):
        self.assertEqual(W.aes128gcm_seal(b"\0" * 16, b"\0" * 12, b"\0" * 16).hex(),
                         "0388dace60b6a392f328c2b971b2fe78ab6e47d42cec13bdf53a67b21257bddf")

    def test_ecdsa_rfc6979_a_2_5_sample(self):
        sk = bytes.fromhex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
        sig = W.p256_sign(sk, b"sample")
        self.assertEqual(sig.hex(), "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716"
                                    "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8")

    def test_rfc8291_appendix_a(self):
        body = W.encrypt(U("BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4"),
                         U("BTBZMqHH6r4Tts7J_aSIgg"), U("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24"),
                         as_private=U("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), salt=U("DGv6ra1nlYgDCS1FRnbzlw"))
        self.assertEqual(C.b64u(body),
                         "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmY"
                         "WAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSx"
                         "sj_Qulcy4a-fN")

    def test_13_the_body_is_the_same_fixed_text_for_every_event(self):
        self.assertEqual(json.loads(W.PUSH_TEXT), {"t": "needs-you"})
        import inspect
        self.assertNotIn("plaintext", inspect.signature(W.send).parameters)    # send() takes no content at all

    def test_vapid_header_verifies(self):
        sk, pk = W.p256_keypair()
        h = W.vapid_header("https://push.example.invalid/x", sk, "mailto:owner@example.invalid", now=1800000000)
        t = h.split("t=")[1].split(",")[0]
        head, body, sig = t.split(".")
        r, s = int.from_bytes(U(sig)[:32], "big"), int.from_bytes(U(sig)[32:], "big")
        Q = W._point(pk)
        e = int.from_bytes(__import__("hashlib").sha256(("%s.%s" % (head, body)).encode()).digest(), "big")
        w = pow(s, C._n - 2, C._n)
        X = C._pa(C._pm(e * w % C._n, C._G), C._pm(r * w % C._n, Q))
        self.assertEqual(X[0] % C._n, r)
        self.assertEqual(json.loads(U(body))["aud"], "https://push.example.invalid")

    def test_the_daemon_pushes_only_to_push_services(self):
        from trigpoint_daemon.core import Daemon
        _, pk = W.p256_keypair()
        keys = {"p256dh": C.b64u(pk), "auth": C.b64u(b"\1" * 16)}
        for ep, ok in (("https://web.push.apple.com/QG", True), ("https://fcm.googleapis.com/fcm/send/x", True),
                       ("https://updates.push.services.mozilla.com/wpush/v2/x", True),
                       ("http://fcm.googleapis.com/x", False), ("https://evil.example/x", False),
                       ("https://fcm.googleapis.com.evil.example/x", False), ("https://127.0.0.1/x", False)):
            self.assertEqual(Daemon.push_ok({"endpoint": ep, "keys": keys}), ok, ep)
        self.assertFalse(Daemon.push_ok({"endpoint": "https://web.push.apple.com/x",
                                         "keys": {"p256dh": "AAAA", "auth": keys["auth"]}}))

    def test_send_posts_the_fixed_body_with_vapid(self):
        import urllib.request
        seen = {}

        class R:
            status = 201

            def __enter__(self):
                return self

            def __exit__(self, *a):
                return False

        def fake(req, timeout=None):
            seen["req"] = req
            return R()
        real = W._NO_REDIRECT.open
        W._NO_REDIRECT.open = fake
        try:
            _, pk = W.p256_keypair()
            code = W.send({"endpoint": "https://web.push.apple.com/x",
                           "keys": {"p256dh": C.b64u(pk), "auth": C.b64u(b"\2" * 16)}}, W.p256_keypair()[0],
                          "https://trigpoint.xyz")
        finally:
            W._NO_REDIRECT.open = real
        r = seen["req"]
        self.assertEqual(code, 201)
        self.assertEqual(r.get_header("Content-encoding"), "aes128gcm")
        self.assertTrue(r.get_header("Authorization").startswith("vapid t="))
        self.assertEqual(len(r.data), 16 + 4 + 1 + 65 + len(W.PUSH_TEXT) + 1 + 16)   # one record, the fixed text


if __name__ == "__main__":
    unittest.main()
