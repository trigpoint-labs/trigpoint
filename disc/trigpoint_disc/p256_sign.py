# SPDX-License-Identifier: Apache-2.0
"""ECDSA P-256 / SHA-256 signing with the deterministic nonce of RFC 6979 section 3.2. FOR TESTS AND TOOLS ONLY.

    public_key(priv) -> 65 bytes (0x04 || X || Y)
    rfc6979_k(priv, msg) -> int          the nonce RFC 6979 gives for SHA-256(msg)
    sign(priv, msg) -> DER bytes         (r, s) as RFC 6979 gives them; s is not normalised to low s
    sign_rs(priv, msg) -> (r, s)
    sign_digest(priv, digest) -> DER bytes   signs 32 bytes taken as the digest itself (no hashing), for tests that
                                            show such a signature is not an es256 approval of those bytes

priv is an integer in [1, n-1]. Not for keys of real value: the arithmetic is not constant-time, so timing can leak
the key, and nothing here guards the key in memory. The checker never imports this module; it exists so that tests
and tools can make signatures for the vectors and the tamper sets.
"""
import hashlib
import hmac

from . import p256

__all__ = ["public_key", "rfc6979_k", "sign", "sign_rs", "sign_digest", "der"]

_n, _qlen = p256.n, 256


def _check_priv(priv):
    if not isinstance(priv, int) or not 1 <= priv < _n:
        raise ValueError("a P-256 private key is an integer in [1, n-1]")


def public_key(priv):
    _check_priv(priv)
    x, y = p256._affine(p256._mul_base(priv))
    return b"\x04" + x.to_bytes(32, "big") + y.to_bytes(32, "big")


def _bits2int(bs):
    return int.from_bytes(bs, "big") >> max(0, 8 * len(bs) - _qlen)


def _int2octets(x):
    return x.to_bytes(32, "big")


def _bits2octets(bs):
    return _int2octets(_bits2int(bs) % _n)


def rfc6979_k(priv, msg):
    """RFC 6979 section 3.2, HMAC-SHA-256, for the message digest h1 = SHA-256(msg)."""
    return _k(priv, hashlib.sha256(msg).digest())


def _k(priv, h1):
    _check_priv(priv)
    V, K = b"\x01" * 32, b"\x00" * 32
    seed = _int2octets(priv) + _bits2octets(h1)
    K = hmac.new(K, V + b"\x00" + seed, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\x01" + seed, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = _bits2int(V)
        if 1 <= k < _n:
            return k
        K = hmac.new(K, V + b"\x00", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def sign_rs(priv, msg):
    return _sign_h1(priv, hashlib.sha256(msg).digest())


def _sign_h1(priv, h1):
    _check_priv(priv)
    e = _bits2int(h1)
    k = _k(priv, h1)
    while True:
        x, _ = p256._affine(p256._mul_base(k))
        r = x % _n
        s = pow(k, -1, _n) * (e + r * priv) % _n
        if r and s:
            return r, s
        k = (k + 1) % _n or 1                     # unreachable in practice; RFC 6979 would draw the next k


def _der_int(v):
    body = v.to_bytes((v.bit_length() + 8) // 8, "big")    # one spare bit keeps the high bit clear
    if len(body) > 1 and body[0] == 0 and not body[1] & 0x80:
        body = body[1:]
    return b"\x02" + bytes([len(body)]) + body


def der(r, s):
    """The DER encoding of (r, s), for 1 <= r, s < 2**263."""
    body = _der_int(r) + _der_int(s)
    return b"\x30" + bytes([len(body)]) + body


def sign(priv, msg):
    return der(*sign_rs(priv, msg))


def sign_digest(priv, digest):
    if len(digest) != 32:
        raise ValueError("a SHA-256 digest is 32 bytes")
    return der(*_sign_h1(priv, bytes(digest)))
