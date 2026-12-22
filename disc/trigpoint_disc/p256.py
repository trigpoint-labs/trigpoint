# SPDX-License-Identifier: Apache-2.0
"""ECDSA over P-256 with SHA-256 (FIPS 186-5, SEC 1 v2), verification only, pure Python, standard library only.

    verify(pub_sec1, msg, sig_der) -> bool      the ECDSA digest is SHA-256(msg)
    check_public(pub_sec1) -> None or a reason  why a key is refused, in plain words
    decode_public(pub_sec1) -> (x, y) or None
    decode_signature(sig_der) -> (r, s) or None strict DER; the range of r and s is judged by verify
    fingerprint(pub_sec1) -> "sha256:" + 64 hex digits

Keys. A public key is exactly 65 bytes, 0x04 || X || Y (SEC 1 section 2.3.3, uncompressed), with X and Y below p and
(X, Y) on the curve. The point at infinity has no 65-byte form, so it is refused with the rest. The 33-byte
compressed form (0x02 or 0x03 || X) and the hybrid form (0x06 or 0x07 || X || Y) are refused: one key has one
encoding, so one key has one fingerprint. P-256 has cofactor 1, so every point on the curve but infinity has order n,
and no further key check is needed.

Signatures. DER, as X9.62 and SEC 1 give it: SEQUENCE { INTEGER r, INTEGER s } and nothing after it. Strict: every
length in the short form (a P-256 signature is at most 72 bytes, so DER never needs the long form, and a long form
that is not needed is not DER); each INTEGER non-empty, positive (high bit of its first byte clear) and minimal (a
leading 0x00 only when the next byte's high bit is set). verify then refuses r or s outside [1, n-1]. Either s or
n - s passes (ECDSA as specified; this module does not ask for low s).

Points use Jacobian coordinates (X, Y, Z), x = X/Z^2, y = Y/Z^3, with Z = 0 for the point at infinity. Addition
handles equal and opposite inputs, so an intermediate sum that doubles or cancels is computed, not mistaken.

This code is not constant-time. It checks public data: signatures over public messages under public keys. The
signer for tests and tools is in p256_sign.py.
"""
import functools
import hashlib

__all__ = ["verify", "check_public", "decode_public", "decode_signature", "fingerprint", "PUBLIC_SIZE",
           "MAX_SIGNATURE_SIZE"]

PUBLIC_SIZE = 65
MAX_SIGNATURE_SIZE = 72

p = 2 ** 256 - 2 ** 224 + 2 ** 192 + 2 ** 96 - 1
n = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
Gx = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
Gy = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5

INFINITY = (1, 1, 0)
BASE = (Gx, Gy, 1)


def _on_curve(x, y):
    return (y * y - (x * x * x - 3 * x + b)) % p == 0


def _double(P):
    """dbl-2001-b (a = -3)."""
    X1, Y1, Z1 = P
    if Z1 == 0 or Y1 % p == 0:
        return INFINITY
    delta = Z1 * Z1 % p
    gamma = Y1 * Y1 % p
    beta = X1 * gamma % p
    alpha = 3 * (X1 - delta) * (X1 + delta) % p
    X3 = (alpha * alpha - 8 * beta) % p
    Z3 = ((Y1 + Z1) * (Y1 + Z1) - gamma - delta) % p
    Y3 = (alpha * (4 * beta - X3) - 8 * gamma * gamma) % p
    return (X3, Y3, Z3)


def _add(P, Q):
    """add-2007-bl, with the equal and opposite cases handled."""
    X1, Y1, Z1 = P
    X2, Y2, Z2 = Q
    if Z1 == 0:
        return Q
    if Z2 == 0:
        return P
    Z1Z1 = Z1 * Z1 % p
    Z2Z2 = Z2 * Z2 % p
    U1 = X1 * Z2Z2 % p
    U2 = X2 * Z1Z1 % p
    S1 = Y1 * Z2 * Z2Z2 % p
    S2 = Y2 * Z1 * Z1Z1 % p
    H = (U2 - U1) % p
    R = (S2 - S1) % p
    if H == 0:
        return _double(P) if R == 0 else INFINITY
    I = 4 * H * H % p
    J = H * I % p
    R = 2 * R % p
    V = U1 * I % p
    X3 = (R * R - J - 2 * V) % p
    Y3 = (R * (V - X3) - 2 * S1 * J) % p
    Z3 = ((Z1 + Z2) * (Z1 + Z2) - Z1Z1 - Z2Z2) * H % p
    return (X3, Y3, Z3)


def _affine(P):
    X, Y, Z = P
    if Z % p == 0:
        return None
    zi = pow(Z, -1, p)
    zi2 = zi * zi % p
    return (X * zi2 % p, Y * zi2 * zi % p)


def _mul(k, P):
    """[k]P with a 4-bit fixed window; k >= 0."""
    table = [INFINITY, P]
    for _ in range(14):
        table.append(_add(table[-1], P))
    Q = INFINITY
    for i in range((max(k.bit_length(), 1) + 3) // 4 - 1, -1, -1):
        Q = _double(_double(_double(_double(Q))))
        w = (k >> (4 * i)) & 15
        if w:
            Q = _add(Q, table[w])
    return Q


def _base_table():
    """For each 4-bit window position i, the multiples j * 16**i * G for j = 0..15, in affine form (Z = 1)."""
    out, P = [], BASE
    for _ in range(64):
        row = [INFINITY, P]
        for _ in range(14):
            row.append(_add(row[-1], P))
        nxt = _add(row[15], P)                        # 16 * P
        out.append([INFINITY] + [(*_affine(Q), 1) for Q in row[1:]])
        P = (*_affine(nxt), 1)
    return out


_BT = None


def _mul_base(k):
    """[k]G, k reduced mod n."""
    global _BT
    if _BT is None:
        _BT = _base_table()
    k %= n
    Q = INFINITY
    for i in range(64):
        w = (k >> (4 * i)) & 15
        if w:
            Q = _add(Q, _BT[i][w])
    return Q


def check_public(pub):
    """None if `pub` is a key this module accepts, else the reason it is refused."""
    if not isinstance(pub, (bytes, bytearray)):
        return "a P-256 public key is bytes"
    pub = bytes(pub)
    if len(pub) == 33 and pub[0] in (2, 3):
        return "a compressed P-256 public key; this format takes only the 65-byte uncompressed form"
    if len(pub) != PUBLIC_SIZE:
        return "a P-256 public key is 65 bytes (0x04 || X || Y), not %d" % len(pub)
    if pub[0] != 4:
        return "a P-256 public key starts with 0x04 (uncompressed), not 0x%02x" % pub[0]
    x, y = int.from_bytes(pub[1:33], "big"), int.from_bytes(pub[33:], "big")
    if x >= p or y >= p:
        return "a P-256 public key coordinate is not below p"
    if not _on_curve(x, y):
        return "the P-256 public key is not a point on the curve"
    return None


@functools.lru_cache(maxsize=1024)
def _decode_public(pub):
    if check_public(pub) is not None:
        return None
    return (int.from_bytes(pub[1:33], "big"), int.from_bytes(pub[33:], "big"))


def decode_public(pub):
    """(x, y) for a key check_public accepts, else None."""
    if not isinstance(pub, (bytes, bytearray)):
        return None
    return _decode_public(bytes(pub))


def fingerprint(pub):
    """"sha256:" + lowercase hex of SHA-256 over the 65-byte uncompressed key. ValueError for a key this module
    refuses, so that no fingerprint names a key that can check nothing."""
    why = check_public(pub)
    if why is not None:
        raise ValueError(why)
    return "sha256:" + hashlib.sha256(bytes(pub)).hexdigest()


def _der_integer(sig, i):
    """(value, next index) for a strict DER INTEGER at sig[i], else None."""
    if i + 2 > len(sig) or sig[i] != 0x02:
        return None
    ln = sig[i + 1]
    if ln == 0 or ln & 0x80:                          # empty, or a long form (never needed here, so never DER)
        return None
    body = sig[i + 2:i + 2 + ln]
    if len(body) != ln:
        return None
    if body[0] & 0x80:                                # negative
        return None
    if ln > 1 and body[0] == 0 and not body[1] & 0x80:   # a leading zero that is not needed
        return None
    return int.from_bytes(body, "big"), i + 2 + ln


def decode_signature(sig):
    """(r, s) for a strict DER ECDSA signature, else None. r and s are positive; their range is not judged here."""
    if not isinstance(sig, (bytes, bytearray)):
        return None
    sig = bytes(sig)
    if len(sig) < 8 or len(sig) > 2 + 2 * (2 + 33):
        return None
    if sig[0] != 0x30 or sig[1] & 0x80 or sig[1] != len(sig) - 2:
        return None
    a = _der_integer(sig, 2)
    if a is None:
        return None
    r, i = a
    c = _der_integer(sig, i)
    if c is None:
        return None
    s, j = c
    if j != len(sig):
        return None
    return r, s


def verify_digest(pub, e, sig):
    """ECDSA verification of the integer digest e (already reduced to 256 bits) under pub. The checks of verify."""
    Q = decode_public(pub)
    rs = decode_signature(sig)
    if Q is None or rs is None:
        return False
    r, s = rs
    if not (1 <= r < n and 1 <= s < n):
        return False
    w = pow(s, -1, n)
    u1, u2 = e * w % n, r * w % n
    R = _affine(_add(_mul_base(u1), _mul(u2, (Q[0], Q[1], 1))))
    if R is None:                                     # the point at infinity
        return False
    return R[0] % n == r


def verify(pub, msg, sig):
    """True if sig (strict DER) is an ECDSA P-256 signature of SHA-256(msg) under pub (65-byte SEC 1)."""
    if not isinstance(msg, (bytes, bytearray)):
        return False
    e = int.from_bytes(hashlib.sha256(bytes(msg)).digest(), "big")
    return verify_digest(pub, e, sig)
