# SPDX-License-Identifier: Apache-2.0
"""Approvals of a decision, in three kinds (PREREG D13). Standard library only.

    decision_hash(decision) -> 32 bytes        H = SHA-256(JCS bytes of the decision object)
    fingerprint(kind, key) -> "sha256:" + 64 lowercase hex digits
    check(kind, h, key, proof) -> Result       dispatches to the three below
    check_ed25519(h, public_key, signature, key_fingerprint=None) -> Result
    check_es256(h, public_key, signature, key_fingerprint=None) -> Result
    check_webauthn_es256(h, assertion, registration) -> Result

The kinds:
  ed25519         an Ed25519 signature (RFC 8032, held to SPEC.md SIG-2) over the 32 bytes of H.
  es256           an ECDSA P-256 signature, DER, whose digest is SHA-256(H): H is the message, as Apple's Secure
                  Enclave signs with SecKeyCreateSignature and ecdsaSignatureMessageX962SHA256 when given H. (A
                  signer that takes H itself as the digest makes a different signature, and it fails here.)
  webauthn-es256  a WebAuthn assertion (W3C Web Authentication, section 7.2) whose challenge is H, checked against a
                  registration (credential ID, P-256 key, RP ID, origin). The key is the registration's, and the
                  assertion records that key's fingerprint.

Fingerprints. One form for every kind: "sha256:" and the lowercase hex of SHA-256 over the key's bytes, which are
the 32-byte Ed25519 public key, or the 65-byte uncompressed P-256 point (0x04 || X || Y) for es256 and
webauthn-es256. A key that its kind refuses has no fingerprint (ValueError).

A Result is true when the approval holds. When it does not, `code` names the check that failed (a short fixed word
for the checker's messages) and `reason` says it in plain words. Checks run in a fixed order and stop at the first
that fails, so one fault gives one reason. For webauthn-es256, `sign_count` is the authenticator's signature counter
(bytes 33 to 36 of authenticatorData, big-endian), read and returned whenever authenticatorData is long enough; it
is not judged.
"""
import base64
import dataclasses
import hashlib

from . import ed25519, jcs, p256

__all__ = ["KINDS", "Result", "Registration", "Assertion", "decision_hash", "fingerprint", "fingerprint_ed25519",
           "b64url", "check", "check_ed25519", "check_es256", "check_webauthn_es256", "check_webauthn_assertion",
           "REASONS"]

KINDS = ("ed25519", "es256", "webauthn-es256")
HASH_SIZE = 32
AUTH_DATA_MIN = 37

FLAG_UP, FLAG_UV, FLAG_AT, FLAG_ED = 0x01, 0x04, 0x40, 0x80

# code -> reason. The checker's messages can be built from either.
REASONS = {
    "kind": "the approval kind is not one of ed25519, es256, webauthn-es256",
    "hash": "the decision hash is not 32 bytes",
    "form": "a field of the approval is not bytes, or the registration's rp_id or origin is not text",
    "key": "the key is not a valid key of its kind",
    "fingerprint": "the key's fingerprint does not match the fingerprint recorded with the approval",
    "der": "the signature is not strict DER (SEQUENCE of two minimal positive INTEGERs, nothing after)",
    "range": "the signature's r or s is outside [1, n-1]",
    "signature": "the signature does not match the decision hash under the key",
    "credential": "the assertion's credential ID is not the registered credential ID",
    "client-data-json": "clientDataJSON is not a strict JSON object (UTF-8, no duplicate names)",
    "type": "clientDataJSON type is not \"webauthn.get\"",
    "challenge": "clientDataJSON challenge is not base64url of the decision hash, without padding",
    "origin": "clientDataJSON origin is not the registered origin",
    "cross-origin": "clientDataJSON crossOrigin is present and not false",
    "auth-data-length": "authenticatorData is shorter than 37 bytes",
    "rp-id-hash": "authenticatorData rpIdHash is not SHA-256 of the registered RP ID",
    "up": "authenticatorData flag UP (user present, bit 0) is clear",
    "uv": "authenticatorData flag UV (user verification, bit 2) is clear",
    "auth-data-trailing": "authenticatorData is longer than 37 bytes but neither AT nor ED (bits 6, 7) is set",
    "assertion-signature": "the signature does not cover authenticatorData || SHA-256(clientDataJSON) under the "
                           "registered key",
}


@dataclasses.dataclass(frozen=True)
class Result:
    ok: bool
    code: str = None
    reason: str = None
    sign_count: int = None

    def __bool__(self):
        return self.ok


@dataclasses.dataclass(frozen=True)
class Registration:
    """What the relying party kept when the credential was made."""
    credential_id: bytes
    public_key: bytes            # 65-byte uncompressed SEC 1 P-256 point
    rp_id: str
    origin: str


@dataclasses.dataclass(frozen=True)
class Assertion:
    """The assertion as the browser and authenticator made it; clientDataJSON as raw bytes, never re-serialised."""
    authenticator_data: bytes
    client_data_json: bytes
    signature: bytes             # DER
    credential_id: bytes
    key_fingerprint: str         # fingerprint("webauthn-es256", registered key)


def _ok(sign_count=None):
    return Result(True, sign_count=sign_count)


def _fail(code, sign_count=None, detail=None):
    reason = REASONS[code] if detail is None else "%s: %s" % (REASONS[code], detail)
    return Result(False, code, reason, sign_count)


def _is_bytes(*xs):
    return all(isinstance(x, (bytes, bytearray)) for x in xs)


def b64url(data):
    """base64url (RFC 4648 section 5) without padding, as WebAuthn writes a challenge."""
    return base64.urlsafe_b64encode(bytes(data)).rstrip(b"=").decode("ascii")


def decision_hash(decision):
    """H = SHA-256 of the JCS bytes (RFC 8785, the disc's integers-only profile) of the decision object."""
    if not isinstance(decision, dict):
        raise TypeError("a decision is a JSON object")
    return hashlib.sha256(jcs.dumps(decision, ints_only=True)).digest()


def fingerprint_ed25519(public_key):
    if not _is_bytes(public_key) or not ed25519.valid_public(bytes(public_key)):
        raise ValueError("not an Ed25519 public key that SIG-2 accepts")
    return "sha256:" + hashlib.sha256(bytes(public_key)).hexdigest()


def fingerprint(kind, key):
    """The fingerprint of a key of the given kind. For webauthn-es256 the key is the registered P-256 point (a
    Registration is taken too)."""
    if kind == "ed25519":
        return fingerprint_ed25519(key)
    if kind in ("es256", "webauthn-es256"):
        if isinstance(key, Registration):
            key = key.public_key
        if not _is_bytes(key):
            raise ValueError("a P-256 public key is bytes")
        return p256.fingerprint(bytes(key))
    raise ValueError(REASONS["kind"])


def _hash_ok(h):
    return _is_bytes(h) and len(h) == HASH_SIZE


def check_ed25519(h, public_key, signature, key_fingerprint=None):
    if not _hash_ok(h):
        return _fail("hash")
    if not _is_bytes(public_key, signature):
        return _fail("form")
    if not ed25519.valid_public(bytes(public_key)):
        return _fail("key", detail="not an Ed25519 public key that SIG-2 accepts")
    if key_fingerprint is not None and fingerprint_ed25519(public_key) != key_fingerprint:
        return _fail("fingerprint")
    if not ed25519.verify(bytes(public_key), bytes(h), bytes(signature)):
        return _fail("signature")
    return _ok()


def _p256_signature(public_key, msg, signature, code, count=None):
    """None if signature (DER) holds for msg under public_key, else the failing Result. (A failing Result is false,
    so callers test `is not None`, never `or`.)"""
    rs = p256.decode_signature(signature)
    if rs is None:
        return _fail("der", count)
    if not all(1 <= v < p256.n for v in rs):
        return _fail("range", count)
    if not p256.verify(public_key, msg, signature):
        return _fail(code, count)
    return None


def check_es256(h, public_key, signature, key_fingerprint=None):
    if not _hash_ok(h):
        return _fail("hash")
    if not _is_bytes(public_key, signature):
        return _fail("form")
    why = p256.check_public(bytes(public_key))
    if why is not None:
        return _fail("key", detail=why)
    if key_fingerprint is not None and p256.fingerprint(bytes(public_key)) != key_fingerprint:
        return _fail("fingerprint")
    bad = _p256_signature(bytes(public_key), bytes(h), bytes(signature), "signature")
    return bad if bad is not None else _ok()


def check_webauthn_es256(h, assertion, registration):
    """The webauthn-es256 approval of H: check_webauthn_assertion with H, 32 bytes, as the challenge."""
    if not _hash_ok(h):
        return _fail("hash")
    return check_webauthn_assertion(bytes(h), assertion, registration)


def check_webauthn_assertion(challenge, assertion, registration):
    """The checks of a webauthn-es256 approval for any challenge bytes (the published vectors use challenges that
    are not 32 bytes). In order: the fields' types; credential ID; registered key; its fingerprint; clientDataJSON
    (strict JSON object; type; challenge; origin; crossOrigin); authenticatorData (length; rpIdHash; UP; UV; no
    bytes past 37 unless AT or ED is set); the signature (DER; range; over authenticatorData || SHA-256(cdj))."""
    a, r = assertion, registration
    if not isinstance(a, Assertion) or not isinstance(r, Registration):
        return _fail("form", detail="an Assertion and a Registration are needed")
    if not (_is_bytes(challenge, a.authenticator_data, a.client_data_json, a.signature, a.credential_id,
                      r.credential_id, r.public_key) and isinstance(a.key_fingerprint, str)
            and isinstance(r.rp_id, str) and isinstance(r.origin, str)):
        return _fail("form")
    auth, cdj = bytes(a.authenticator_data), bytes(a.client_data_json)
    count = int.from_bytes(auth[33:37], "big") if len(auth) >= AUTH_DATA_MIN else None

    if bytes(a.credential_id) != bytes(r.credential_id):
        return _fail("credential", count)
    pub = bytes(r.public_key)
    why = p256.check_public(pub)
    if why is not None:
        return _fail("key", count, why)
    if p256.fingerprint(pub) != a.key_fingerprint:
        return _fail("fingerprint", count)

    try:
        cd = jcs.loads(cdj, tokens=True)       # APR-8 step 4: a fraction or an exponent kept as a token, unread
    except jcs.JCSError as e:
        return _fail("client-data-json", count, str(e))
    if not isinstance(cd, dict):
        return _fail("client-data-json", count, "not an object")
    if cd.get("type") != "webauthn.get":
        return _fail("type", count)
    if cd.get("challenge") != b64url(challenge):
        return _fail("challenge", count)
    if cd.get("origin") != r.origin:
        return _fail("origin", count)
    if "crossOrigin" in cd and cd["crossOrigin"] is not False:
        return _fail("cross-origin", count)

    if len(auth) < AUTH_DATA_MIN:
        return _fail("auth-data-length", count)
    if auth[:32] != hashlib.sha256(r.rp_id.encode("utf-8")).digest():
        return _fail("rp-id-hash", count)
    flags = auth[32]
    if not flags & FLAG_UP:
        return _fail("up", count)
    if not flags & FLAG_UV:
        return _fail("uv", count)
    if len(auth) > AUTH_DATA_MIN and not flags & (FLAG_AT | FLAG_ED):
        return _fail("auth-data-trailing", count)

    signed = auth + hashlib.sha256(cdj).digest()
    bad = _p256_signature(pub, signed, bytes(a.signature), "assertion-signature", count)
    return bad if bad is not None else _ok(count)


def check(kind, h, key, proof):
    """kind "ed25519" or "es256": key is the public key, proof the signature. kind "webauthn-es256": key is the
    Registration, proof the Assertion."""
    if kind == "ed25519":
        return check_ed25519(h, key, proof)
    if kind == "es256":
        return check_es256(h, key, proof)
    if kind == "webauthn-es256":
        return check_webauthn_es256(h, proof, key)
    return _fail("kind")
