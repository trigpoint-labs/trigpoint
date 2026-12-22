# SPDX-License-Identifier: Apache-2.0
"""PREREG D13: an owner's decision approved in three kinds (ed25519, es256, webauthn-es256), each checked.

Published WebAuthn assertions (tests/vectors/webauthn-es256-assertions.json), and synthetic ones made with the test
signer for the tamper set. Test keys are derived from published strings and never written to disk."""
import dataclasses
import hashlib
import json
import os
import statistics
import time
import unittest

from trigpoint_disc import approval as A
from trigpoint_disc import ed25519, jcs, p256, p256_sign

HERE = os.path.dirname(os.path.abspath(__file__))
WEBAUTHN_FILE = os.path.join(HERE, "vectors", "webauthn-es256-assertions.json")


def _priv(label):
    return int.from_bytes(hashlib.sha256(b"trigpoint disc approvals test key " + label).digest(), "big") % p256.n


def _seed(label):
    return hashlib.sha256(b"trigpoint disc approvals ed25519 test seed " + label).digest()


def _flip(b, i=0, bit=0):
    x = bytearray(b)
    x[i] ^= 1 << bit
    return bytes(x)


DECISION = {
    "v": 1, "agent": "sha256:" + "ab" * 32, "item": "papers/charter.md", "action": "replace",
    "target": "papers/charter.md", "before": "sha256:" + "01" * 32, "after": "sha256:" + "02" * 32,
    "diff": "sha256:" + "03" * 32, "issued_at": "2026-11-26T00:00:00Z", "expires_at": "2026-11-27T00:00:00Z",
    "nonce": "6b1f0c2e9a7d4e58",
}


class DecisionHash(unittest.TestCase):
    def test_sha256_of_the_jcs_bytes(self):
        """D13: one decision object, one hash: H = SHA-256 of its JCS bytes.
        MUST: APR-1"""
        h = A.decision_hash(DECISION)
        self.assertEqual(len(h), 32)
        self.assertEqual(h, hashlib.sha256(jcs.dumps(DECISION)).digest())
        self.assertEqual(h, A.decision_hash(dict(reversed(list(DECISION.items())))))     # order of names is moot
        self.assertNotEqual(h, A.decision_hash(dict(DECISION, nonce="6b1f0c2e9a7d4e59")))

    def test_refusals(self):
        with self.assertRaises(TypeError):
            A.decision_hash([DECISION])
        with self.assertRaises(jcs.JCSError):
            A.decision_hash(dict(DECISION, v=1.5))          # the disc's integers-only profile


class Fingerprints(unittest.TestCase):
    def test_one_form_for_all_three_kinds(self):
        """MUST: APR-2"""
        ed = ed25519.public_key(_seed(b"1"))
        ec = p256_sign.public_key(_priv(b"1"))
        for kind, key, raw in (("ed25519", ed, ed), ("es256", ec, ec), ("webauthn-es256", ec, ec)):
            fp = A.fingerprint(kind, key)
            self.assertRegex(fp, r"\Asha256:[0-9a-f]{64}\Z")
            self.assertEqual(fp, "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertEqual(A.fingerprint_ed25519(ed), A.fingerprint("ed25519", ed))
        self.assertEqual(A.fingerprint("es256", ec), p256.fingerprint(ec))
        reg = A.Registration(b"id", ec, "example.org", "https://example.org")
        self.assertEqual(A.fingerprint("webauthn-es256", reg), p256.fingerprint(ec))

    def test_no_fingerprint_for_a_refused_key(self):
        ec = p256_sign.public_key(_priv(b"1"))
        for kind, bad in (("ed25519", bytes(32)), ("ed25519", b"\x01" * 31), ("es256", ec[:33]),
                          ("webauthn-es256", _flip(ec, 9)), ("es256", "04ab"), ("rsa", ec)):
            with self.assertRaises(ValueError):
                A.fingerprint(kind, bad)


class Ed25519Approval(unittest.TestCase):
    def setUp(self):
        self.h = A.decision_hash(DECISION)
        self.pub = ed25519.public_key(_seed(b"1"))
        self.sig = ed25519.sign(_seed(b"1"), self.h)

    def test_valid_is_accepted(self):
        r = A.check_ed25519(self.h, self.pub, self.sig)
        self.assertTrue(r)
        self.assertEqual((r.ok, r.code, r.reason), (True, None, None))
        self.assertTrue(A.check("ed25519", self.h, self.pub, self.sig))
        self.assertTrue(A.check_ed25519(self.h, self.pub, self.sig, A.fingerprint_ed25519(self.pub)))

    def test_wrong_hash_wrong_key_flipped_signature(self):
        other = ed25519.public_key(_seed(b"2"))
        for r in (A.check_ed25519(A.decision_hash(dict(DECISION, nonce="x")), self.pub, self.sig),
                  A.check_ed25519(self.h, other, self.sig),
                  A.check_ed25519(self.h, self.pub, _flip(self.sig, 0)),
                  A.check_ed25519(self.h, self.pub, _flip(self.sig, 40, 3))):
            self.assertFalse(r)
            self.assertEqual(r.code, "signature")
            self.assertEqual(r.reason, A.REASONS["signature"])

    def test_other_refusals(self):
        self.assertEqual(A.check_ed25519(self.h[:31], self.pub, self.sig).code, "hash")
        self.assertEqual(A.check_ed25519(self.h, bytes(32), self.sig).code, "key")
        self.assertEqual(A.check_ed25519(self.h, self.pub, self.sig.hex()).code, "form")
        fp_other = A.fingerprint_ed25519(ed25519.public_key(_seed(b"2")))
        self.assertEqual(A.check_ed25519(self.h, self.pub, self.sig, fp_other).code, "fingerprint")


class Es256Approval(unittest.TestCase):
    def setUp(self):
        self.h = A.decision_hash(DECISION)
        self.d = _priv(b"1")
        self.pub = p256_sign.public_key(self.d)
        self.sig = p256_sign.sign(self.d, self.h)         # the digest is SHA-256(H): H is the message

    def test_valid_is_accepted(self):
        self.assertTrue(A.check_es256(self.h, self.pub, self.sig))
        self.assertTrue(A.check("es256", self.h, self.pub, self.sig))
        self.assertTrue(A.check_es256(self.h, self.pub, self.sig, p256.fingerprint(self.pub)))

    def test_wrong_hash_wrong_key_flipped_signature(self):
        other = p256_sign.public_key(_priv(b"2"))
        for r in (A.check_es256(A.decision_hash(dict(DECISION, nonce="x")), self.pub, self.sig),
                  A.check_es256(self.h, other, self.sig),
                  A.check_es256(self.h, self.pub, _flip(self.sig, len(self.sig) - 1))):
            self.assertFalse(r)
            self.assertEqual(r.code, "signature")

    def test_h_taken_as_the_digest_is_not_an_es256_approval(self):
        """es256 is SecKeyCreateSignature with ecdsaSignatureMessageX962SHA256 given H: the digest is SHA-256(H).
        A signer that takes H itself as the digest makes a signature that fails."""
        r = A.check_es256(self.h, self.pub, p256_sign.sign_digest(self.d, self.h))
        self.assertEqual(r.code, "signature")
        self.assertTrue(p256.verify_digest(self.pub, int.from_bytes(self.h, "big"),
                                           p256_sign.sign_digest(self.d, self.h)))

    def test_other_refusals(self):
        rs = p256.decode_signature(self.sig)
        self.assertEqual(A.check_es256(self.h + b"\x00", self.pub, self.sig).code, "hash")
        self.assertEqual(A.check_es256(self.h, self.pub[:33], self.sig).code, "key")
        compressed = bytes([2 | (self.pub[-1] & 1)]) + self.pub[1:33]
        self.assertEqual(A.check_es256(self.h, compressed, self.sig).code, "key")
        self.assertIn("compressed", A.check_es256(self.h, compressed, self.sig).reason)
        self.assertEqual(A.check_es256(self.h, _flip(self.pub, 9), self.sig).code, "key")
        self.assertEqual(A.check_es256(self.h, self.pub, self.sig + b"\x00").code, "der")
        self.assertEqual(A.check_es256(self.h, self.pub, p256_sign.der(rs[0], rs[1] + p256.n)).code, "range")
        self.assertEqual(A.check_es256(self.h, self.pub, p256_sign.der(0, rs[1])).code, "range")
        fp_other = p256.fingerprint(p256_sign.public_key(_priv(b"2")))
        self.assertEqual(A.check_es256(self.h, self.pub, self.sig, fp_other).code, "fingerprint")


def _published():
    with open(WEBAUTHN_FILE) as f:
        doc = json.load(f)
    out = []
    for c in doc["cases"]:
        h = bytes.fromhex
        reg = A.Registration(h(c["credential_id"]), h(c["public_key"]), c["rp_id"], c["origin"])
        a = A.Assertion(h(c["authenticator_data"]), h(c["client_data_json"]), h(c["signature"]),
                        h(c["credential_id"]), p256.fingerprint(h(c["public_key"])))
        out.append((c, h(c["challenge"]), a, reg))
    return doc, out


class WebAuthnPublished(unittest.TestCase):
    """D13: published assertions from two test suites: java-webauthn-server's RealExamples (BSD-2-Clause), captured
    from named YubiKeys and Apple platform authenticators, and py_webauthn (BSD-3-Clause)."""

    def test_cose_keys_give_the_public_keys(self):
        _, cases = _published()
        for c, _, _, reg in cases:
            cose = bytes.fromhex(c["cose_key"])
            # COSE_Key {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}
            self.assertEqual(cose[:10], bytes.fromhex("a5010203262001215820"), c["name"])
            self.assertEqual(cose[42:45], bytes.fromhex("225820"), c["name"])
            self.assertEqual(reg.public_key, b"\x04" + cose[10:42] + cose[45:77], c["name"])

    def test_every_signature_holds(self):
        _, cases = _published()
        for c, _, a, reg in cases:
            msg = a.authenticator_data + hashlib.sha256(a.client_data_json).digest()
            self.assertTrue(p256.verify(reg.public_key, msg, a.signature), c["name"])

    def test_each_gives_its_stated_result(self):
        doc, cases = _published()
        got = []
        for c, challenge, a, reg in cases:
            r = A.check_webauthn_assertion(challenge, a, reg)
            got.append((c["source"], c["name"], "ok" if r else r.code))
            self.assertEqual("ok" if r else r.code, c["expect"], c["name"])
            self.assertIsInstance(r.sign_count, int)
        self.assertEqual(len(cases), 19)
        self.assertEqual(sorted({c["source"] for c, *_ in cases}), sorted(doc["sources"]))
        self.assertEqual(sorted(doc["sources"]), ["java-webauthn-server", "py_webauthn"])
        oks = {g[1] for g in got if g[2] == "ok"}
        self.assertGreaterEqual(len(oks), 1)                 # D13: at least one published assertion is accepted
        self.assertEqual(oks, {"YubiKey5Nano", "AppleAttestationIos", "AppleAttestationMacos", "YubikeyBio_5_5_4",
                               "YubikeyBio_5_5_5", "LargeBlobWrite", "LargeBlobRead"})
        self.assertEqual(sum(1 for g in got if g[2] == "uv"), 12)

    def test_real_device_assertions_as_approvals(self):
        """The Apple platform and YubiKey Bio 5.5.4 assertions (UP and UV set, 32-byte challenges) pass check_webauthn_es256
        with their challenge standing as H; a one-bit change to H, or another decision's hash, gives challenge."""
        _, cases = _published()
        by_name = {c["name"]: (challenge, a, reg) for c, challenge, a, reg in cases}
        for name in ("AppleAttestationIos", "AppleAttestationMacos", "YubikeyBio_5_5_4"):
            challenge, a, reg = by_name[name]
            self.assertEqual((reg.rp_id, reg.origin), ("demo.yubico.com", "https://demo.yubico.com"), name)
            self.assertEqual(len(challenge), 32, name)
            self.assertTrue(A.check_webauthn_es256(challenge, a, reg), name)
            self.assertTrue(A.check("webauthn-es256", challenge, reg, a), name)
            self.assertEqual(A.check_webauthn_es256(_flip(challenge), a, reg).code, "challenge", name)
            self.assertEqual(A.check("webauthn-es256", A.decision_hash(DECISION), reg, a).code, "challenge", name)
            self.assertEqual(A.check_webauthn_es256(challenge, a, dataclasses.replace(reg, origin="https://x")).code,
                             "origin", name)


class Synthetic:
    """A registration and an assertion of H made with the test signer, with any field changed before signing."""
    RP_ID, ORIGIN = "example.org", "https://example.org"

    def __init__(self, label=b"webauthn 1"):
        self.d = _priv(label)
        self.pub = p256_sign.public_key(self.d)
        self.cred = hashlib.sha256(b"credential " + label).digest()
        self.reg = A.Registration(self.cred, self.pub, self.RP_ID, self.ORIGIN)

    def client_data(self, h, **change):
        cd = {"type": "webauthn.get", "challenge": A.b64url(h), "origin": self.ORIGIN, "crossOrigin": False}
        cd.update(change)
        cd = {k: v for k, v in cd.items() if v is not ...}
        return json.dumps(cd, separators=(",", ":")).encode()

    def auth_data(self, flags=0x05, rp_id=None, count=7, tail=b""):
        return (hashlib.sha256((rp_id or self.RP_ID).encode()).digest() + bytes([flags]) +
                count.to_bytes(4, "big") + tail)

    def assertion(self, h, cdj=None, ad=None, signed=None, cred=None, fp=None):
        cdj = self.client_data(h) if cdj is None else cdj
        ad = self.auth_data() if ad is None else ad
        msg = ad + hashlib.sha256(cdj).digest() if signed is None else signed
        return A.Assertion(ad, cdj, p256_sign.sign(self.d, msg), self.cred if cred is None else cred,
                           p256.fingerprint(self.pub) if fp is None else fp)


class WebAuthnTamper(unittest.TestCase):
    """D13: a tamper set that fails, one case each, each with its own reason."""

    def setUp(self):
        self.s = Synthetic()
        self.h = A.decision_hash(DECISION)

    def test_the_untampered_assertion_holds(self):
        r = A.check_webauthn_es256(self.h, self.s.assertion(self.h), self.s.reg)
        self.assertTrue(r)
        self.assertEqual(r.sign_count, 7)

    def tamper_set(self):
        s, h = self.s, self.h
        other = Synthetic(b"webauthn 2")
        return {
            "UV clear": (s.assertion(h, ad=s.auth_data(flags=0x01)), s.reg),
            "UP clear": (s.assertion(h, ad=s.auth_data(flags=0x04)), s.reg),
            "wrong origin": (s.assertion(h, cdj=s.client_data(h, origin="https://example.net")), s.reg),
            "wrong rpId": (s.assertion(h, ad=s.auth_data(rp_id="example.net")), s.reg),
            "wrong challenge": (s.assertion(h, cdj=s.client_data(A.decision_hash(dict(DECISION, nonce="x")))),
                                s.reg),
            "type webauthn.create": (s.assertion(h, cdj=s.client_data(h, type="webauthn.create")), s.reg),
            "signature over other bytes": (
                s.assertion(h, signed=s.auth_data() + hashlib.sha256(s.client_data(h, origin="x")).digest()),
                s.reg),
            "another credential": (other.assertion(h), s.reg),
            "a key whose fingerprint does not match": (
                s.assertion(h), dataclasses.replace(s.reg, public_key=other.pub)),
        }

    def test_tamper_set(self):
        """MUST: APR-8, APR-9"""
        want = {"UV clear": "uv", "UP clear": "up", "wrong origin": "origin", "wrong rpId": "rp-id-hash",
                "wrong challenge": "challenge", "type webauthn.create": "type",
                "signature over other bytes": "assertion-signature", "another credential": "credential",
                "a key whose fingerprint does not match": "fingerprint"}
        got = {}
        for name, (a, reg) in self.tamper_set().items():
            r = A.check_webauthn_es256(self.h, a, reg)
            self.assertFalse(r, name)
            self.assertEqual(r.reason, A.REASONS[r.code], name)
            got[name] = r.code
        self.assertEqual(got, want)
        self.assertEqual(len(set(got.values())), 9)                         # each its own reason
        self.assertEqual(len({A.REASONS[c] for c in got.values()}), 9)

    def test_wrong_rpid_from_the_registration_side(self):
        r = A.check_webauthn_es256(self.h, self.s.assertion(self.h),
                                   dataclasses.replace(self.s.reg, rp_id="example.net"))
        self.assertEqual(r.code, "rp-id-hash")

    def test_fingerprint_recorded_wrongly(self):
        a = self.s.assertion(self.h, fp=p256.fingerprint(Synthetic(b"webauthn 2").pub))
        self.assertEqual(A.check_webauthn_es256(self.h, a, self.s.reg).code, "fingerprint")
        a = self.s.assertion(self.h, fp=p256.fingerprint(self.s.pub).upper())
        self.assertEqual(A.check_webauthn_es256(self.h, a, self.s.reg).code, "fingerprint")

    def test_client_data_json(self):
        s, h = self.s, self.h
        cases = {
            b'{"type":"webauthn.get","type":"webauthn.get","challenge":"%s","origin":"%s"}'
            % (A.b64url(h).encode(), s.ORIGIN.encode()): "client-data-json",            # duplicate name
            b"\xff" + s.client_data(h): "client-data-json",                              # not UTF-8
            b"[1]": "client-data-json",                                                  # not an object
            b"": "client-data-json",
            s.client_data(h, type=...): "type",
            s.client_data(h, challenge=A.b64url(h) + "="): "challenge",                   # padded
            s.client_data(h, challenge=__import__("base64").b64encode(h).decode()): "challenge",   # not base64url
            s.client_data(h, challenge=...): "challenge",
            s.client_data(h, origin=...): "origin",
            s.client_data(h, origin=s.ORIGIN + "/"): "origin",
            s.client_data(h, crossOrigin=True): "cross-origin",
            s.client_data(h, crossOrigin="false"): "cross-origin",
            s.client_data(h, crossOrigin=0): "cross-origin",
            s.client_data(h, crossOrigin=None): "cross-origin",
        }
        for cdj, code in cases.items():
            r = A.check_webauthn_es256(h, s.assertion(h, cdj=cdj), s.reg)
            self.assertEqual(r.code, code, cdj)
        for cdj in (s.client_data(h, crossOrigin=...), s.client_data(h, extra="later fields are allowed")):
            self.assertTrue(A.check_webauthn_es256(h, s.assertion(h, cdj=cdj), s.reg), cdj)

    def test_authenticator_data(self):
        s, h = self.s, self.h
        self.assertEqual(A.check_webauthn_es256(h, s.assertion(h, ad=s.auth_data()[:36]), s.reg).code,
                         "auth-data-length")
        self.assertEqual(A.check_webauthn_es256(h, s.assertion(h, ad=b""), s.reg).code, "auth-data-length")
        self.assertEqual(A.check_webauthn_es256(h, s.assertion(h, ad=s.auth_data(tail=b"\x00")), s.reg).code,
                         "auth-data-trailing")
        self.assertEqual(A.check_webauthn_es256(h, s.assertion(h, ad=s.auth_data(flags=0x00)), s.reg).code, "up")

    def test_extensions_and_attested_data_do_not_crash(self):
        """AT and ED: the bytes after 37 are not parsed; the signature covers them all."""
        s, h = self.s, self.h
        ext = bytes.fromhex("a16b6372656450726f74656374") + b"\x02"        # CBOR {"credProtect": 2}
        for flags, tail in ((0x85, ext), (0x45, b"\x00" * 20), (0xc5, b"\xff" * 3), (0x85, b"")):
            ad = s.auth_data(flags=flags, tail=tail)
            r = A.check_webauthn_es256(h, s.assertion(h, ad=ad), s.reg)
            self.assertTrue(r, (hex(flags), tail))
            changed = A.Assertion(ad + b"\x00", *dataclasses.astuple(s.assertion(h, ad=ad))[1:])
            self.assertEqual(A.check_webauthn_es256(h, changed, s.reg).code, "assertion-signature")

    def test_sign_count_is_read_not_judged(self):
        s, h = self.s, self.h
        for count in (0, 1, 2 ** 32 - 1):
            r = A.check_webauthn_es256(h, s.assertion(h, ad=s.auth_data(count=count)), s.reg)
            self.assertTrue(r)
            self.assertEqual(r.sign_count, count)
        r = A.check_webauthn_es256(h, s.assertion(h, ad=s.auth_data(flags=0x01, count=9)), s.reg)
        self.assertEqual((r.code, r.sign_count), ("uv", 9))

    def test_signature_encoding_and_range(self):
        s, h = self.s, self.h
        a = s.assertion(h)
        r_, s_ = p256.decode_signature(a.signature)
        for sig, code in ((a.signature + b"\x00", "der"), (b"", "der"),
                          (p256_sign.der(r_, s_ + p256.n), "range"), (p256_sign.der(r_, 0), "range"),
                          (_flip(a.signature, len(a.signature) - 1), "assertion-signature")):
            self.assertEqual(A.check_webauthn_es256(h, dataclasses.replace(a, signature=sig), s.reg).code, code)

    def test_form_key_hash_and_kind(self):
        s, h = self.s, self.h
        a = s.assertion(h)
        self.assertEqual(A.check_webauthn_es256(h[:16], a, s.reg).code, "hash")
        self.assertEqual(A.check_webauthn_es256(h, a, dataclasses.replace(s.reg, public_key=s.pub[:33])).code,
                         "key")
        self.assertEqual(A.check_webauthn_es256(h, dataclasses.replace(a, client_data_json="{}"), s.reg).code,
                         "form")
        self.assertEqual(A.check_webauthn_es256(h, dataclasses.replace(a, key_fingerprint=None), s.reg).code,
                         "form")
        self.assertEqual(A.check_webauthn_es256(h, s.reg, a).code, "form")
        self.assertEqual(A.check("webauthn-es256", h, s.reg, a).code, None)
        self.assertEqual(A.check("rsa", h, s.reg, a).code, "kind")
        self.assertEqual(set(A.KINDS), {"ed25519", "es256", "webauthn-es256"})

    def test_reasons_are_distinct(self):
        self.assertEqual(len(set(A.REASONS.values())), len(A.REASONS))

    def test_many_approvals_stay_linear(self):
        """A webauthn-es256 check costs one P-256 verify and two SHA-256: under 50 ms (median of 20)."""
        s, h = self.s, self.h
        a = s.assertion(h)
        A.check_webauthn_es256(h, a, s.reg)
        times = []
        for _ in range(20):
            t = time.perf_counter()
            ok = A.check_webauthn_es256(h, a, s.reg)
            times.append(time.perf_counter() - t)
            self.assertTrue(ok)
        self.assertLess(statistics.median(times), 0.050)


if __name__ == "__main__":
    unittest.main()
