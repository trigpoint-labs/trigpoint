# SPDX-License-Identifier: Apache-2.0
"""Ed25519 (RFC 8032 section 5.1) in pure Python, standard library only.

    public_key(seed) -> 32 bytes
    sign(seed, msg) -> 64 bytes
    verify(public, msg, sig) -> bool
    valid_public(public) -> bool     the key rule of SPEC.md SIG-2: canonical, and of prime order L

Points use extended homogeneous coordinates (X, Y, Z, T), x = X/Z, y = Y/Z, x*y = T/Z.

Decoding follows RFC 8032 section 5.1.3: a y that is not below p is refused, and so is x = 0 with the sign bit set.
verify refuses S >= L, then checks [S]B - [k]A by encoding it and comparing the bytes with R (the "cofactorless"
check). An honest signature passes this check and the cofactored one alike.

valid_public also refuses a key whose point is not of order L: the 8 small-order points and every "mixed-order"
point (an honest key plus a torsion point). No honest key generation makes one, and for such keys the cofactorless
and cofactored checks can disagree, or (small order) one signature can pass for many messages.

This code is not constant-time. Use it to check signatures, and to sign only with throwaway or test keys, or where
timing side channels do not matter.
"""
import functools
import hashlib

__all__ = ["public_key", "sign", "verify", "valid_public", "SEED_SIZE", "PUBLIC_SIZE", "SIGNATURE_SIZE"]

SEED_SIZE = 32
PUBLIC_SIZE = 32
SIGNATURE_SIZE = 64

p = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
d = -121665 * pow(121666, p - 2, p) % p
d2 = 2 * d % p
SQRT_M1 = pow(2, (p - 1) // 4, p)


def _sha512(*parts):
    h = hashlib.sha512()
    for x in parts:
        h.update(x)
    return h.digest()


def _add(P, Q):
    X1, Y1, Z1, T1 = P
    X2, Y2, Z2, T2 = Q
    A = (Y1 - X1) * (Y2 - X2) % p
    B = (Y1 + X1) * (Y2 + X2) % p
    C = T1 * d2 * T2 % p
    D = 2 * Z1 * Z2 % p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % p, G * H % p, F * G % p, E * H % p)


def _double(P):
    X1, Y1, Z1, _ = P
    A = X1 * X1 % p
    B = Y1 * Y1 % p
    C = 2 * Z1 * Z1 % p
    H = A + B
    E = H - (X1 + Y1) * (X1 + Y1) % p
    G = A - B
    F = C + G
    return (E * F % p, G * H % p, F * G % p, E * H % p)


IDENTITY = (0, 1, 1, 0)


def _recover_x(y, sign):
    if y >= p:
        return None
    x2 = (y * y - 1) * pow(d * y * y + 1, p - 2, p) % p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (p + 3) // 8, p)
    if (x * x - x2) % p != 0:
        x = x * SQRT_M1 % p
    if (x * x - x2) % p != 0:
        return None
    if x & 1 != sign:
        x = p - x
    return x


_By = 4 * pow(5, p - 2, p) % p
_Bx = _recover_x(_By, 0)
BASE = (_Bx, _By, 1, _Bx * _By % p)


def _encode(P):
    X, Y, Z, _ = P
    zi = pow(Z, p - 2, p)
    x, y = X * zi % p, Y * zi % p
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _decode(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little")
    sign = y >> 255
    y &= (1 << 255) - 1
    x = _recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, x * y % p)


def _mul(k, P):
    """[k]P with a 4-bit fixed window."""
    table = [IDENTITY, P]
    for _ in range(14):
        table.append(_add(table[-1], P))
    Q = IDENTITY
    for i in range((max(k.bit_length(), 1) + 3) // 4 - 1, -1, -1):
        Q = _double(_double(_double(_double(Q))))
        w = (k >> (4 * i)) & 15
        if w:
            Q = _add(Q, table[w])
    return Q


def _base_table():
    """For each 4-bit window position i, the multiples j * 16**i * B for j = 0..15."""
    out, P = [], BASE
    for _ in range(64):
        row = [IDENTITY, P]
        for _ in range(14):
            row.append(_add(row[-1], P))
        out.append(row)
        P = _add(row[15], P)                          # 16 * P
    return out


_BT = None


def _mul_base(k):
    global _BT
    if _BT is None:
        _BT = _base_table()
    k %= L
    Q = IDENTITY
    for i in range(64):
        w = (k >> (4 * i)) & 15
        if w:
            Q = _add(Q, _BT[i][w])
    return Q


def _expand(seed):
    if len(seed) != SEED_SIZE:
        raise ValueError("an Ed25519 seed is 32 bytes")
    h = _sha512(seed)
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:]


def public_key(seed):
    a, _ = _expand(seed)
    return _encode(_mul_base(a))


def sign(seed, msg):
    a, prefix = _expand(seed)
    A = _encode(_mul_base(a))
    r = int.from_bytes(_sha512(prefix, msg), "little") % L
    R = _encode(_mul_base(r))
    k = int.from_bytes(_sha512(R, A, msg), "little") % L
    S = (r + k * a) % L
    return R + S.to_bytes(32, "little")


@functools.lru_cache(maxsize=1024)
def valid_public(public):
    """True if `public` is 32 bytes that decode canonically (RFC 8032 section 5.1.3) to a point of order L.
    Refuses the identity, the other small-order points and the mixed-order points ([L]A is not the identity).
    SPEC.md SIG-2."""
    public = bytes(public)
    if len(public) != PUBLIC_SIZE:
        return False
    A = _decode(public)
    if A is None or (A[0] % p == 0 and (A[1] - A[2]) % p == 0):       # undecodable, or the identity (order 1)
        return False
    X, Y, Z, _ = _mul(L, A)
    return X % p == 0 and (Y - Z) % p == 0


def verify(public, msg, sig):
    """RFC 8032 section 5.1.7, cofactorless, held to SIG-2: a key valid_public refuses (not canonical, or not of
    order L) verifies nothing, whatever the caller checked before (SPEC.md SIG-2: every key this format reads)."""
    if len(public) != PUBLIC_SIZE or len(sig) != SIGNATURE_SIZE:
        return False
    if not valid_public(bytes(public)):
        return False
    A = _decode(bytes(public))
    if A is None:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= L:
        return False
    k = int.from_bytes(_sha512(bytes(sig[:32]), bytes(public), msg), "little") % L
    X, Y, Z, T = A
    minus_A = ((p - X) % p, Y, Z, (p - T) % p)
    R = _add(_mul_base(S), _mul(k, minus_A))
    return _encode(R) == bytes(sig[:32])
