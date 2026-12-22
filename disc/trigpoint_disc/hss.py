# SPDX-License-Identifier: Apache-2.0
"""HSS and LMS signature verification (RFC 8554), SHA-256 with n = m = 32 only. Standard library only (hashlib).

    verify(public_key, message, signature) -> int or None      RFC 8554 section 6.3, any SHA-256 M32/N32 types
    check_h10x2(public_key, message, signature) -> Result       the kind hss-sha256-h10x2 (SPEC.md PQ-1, PQ-2)
    key_problem(public_key) -> None or why                      PQ-1's rule on the 60 key bytes

`verify` reads every LMS type of RFC 8554 section 5.1 (LMS_SHA256_M32_H5 to H25, types 5 to 9) and every LM-OTS
type of section 4.1 (LMOTS_SHA256_N32_W1 to W8, types 1 to 4), so that the RFC's own test cases (Appendix F) run
through it. It returns the signature's leaf index (each level's q, top level first, joined as q1 * 2^h2 + q2 and so
on), or None when the signature does not hold. The format takes one kind only, `hss-sha256-h10x2`: L = 2 and both
levels LMS_SHA256_M32_H10 (type 6) with LMOTS_SHA256_N32_W4 (type 3); `check_h10x2` refuses anything else before
it verifies. This module verifies only: it holds no signer, and keeps no state.
"""
import dataclasses
import hashlib
import hmac
import struct

__all__ = ["AVAILABLE", "KIND", "KEY_SIZE", "SIG_SIZE", "LEAVES", "TOP_LAST_LEAF", "Result", "verify",
           "check_h10x2", "key_problem", "index_of", "top_part", "REASONS"]

# False in a build that ships the reservation without the verifier: a checker then reports an approval of this kind
# as "approval kind not checked by this version", a checker-error, never a pass (SPEC.md section 3.3.1).
AVAILABLE = True

KIND = "hss-sha256-h10x2"
N = 32                                   # n = m = 32 (SHA-256)
D_PBLC, D_MESG, D_LEAF, D_INTR = b"\x80\x80", b"\x81\x81", b"\x82\x82", b"\x83\x83"
LMOTS = {1: (1, 265, 7), 2: (2, 133, 6), 3: (4, 67, 4), 4: (8, 34, 0)}     # type -> (w, p, ls), RFC 8554 4.1
LMS = {5: 5, 6: 10, 7: 15, 8: 20, 9: 25}                                    # type -> h, RFC 8554 5.1
KIND_L, KIND_LMS, KIND_LMOTS = 2, 6, 3
LEAVES = 1 << LMS[KIND_LMS]                                                 # 1,024 per level
TOP_LAST_LEAF = (LEAVES - 1) * LEAVES     # the first index the top level's last leaf signs (PQ-6)


def _lms_sig_size(lms_type, ots_type):
    return 4 + (4 + N * (LMOTS[ots_type][1] + 1)) + 4 + N * LMS[lms_type]


KEY_SIZE = 4 + 4 + 4 + 16 + N                                               # 60: L || LMS pub key (56)
SIG_SIZE = 4 + 2 * _lms_sig_size(KIND_LMS, KIND_LMOTS) + (4 + 4 + 16 + N)   # 5,076

REASONS = {
    "form": "the message or the signature is not bytes",
    "key": "the public key is not an hss-sha256-h10x2 key (60 bytes: L = 2, LMS type 6, LM-OTS type 3, I, T)",
    "length": "the signature is not 5,076 bytes, the length of an hss-sha256-h10x2 signature",
    "levels": "the signature's Nspk is not 1 (two levels)",
    "type": "a type in the signature is not the kind's (LMS type 6, LM-OTS type 3, at both levels)",
    "signature": "the HSS signature does not match the decision hash under the key",
}


@dataclasses.dataclass(frozen=True)
class Result:
    ok: bool
    code: str = None
    reason: str = None
    index: int = None

    def __bool__(self):
        return self.ok


def _is_bytes(*xs):
    """Only bytes and bytearray are read: bytes(5) would be five zero bytes, so no other type is ever converted."""
    return all(isinstance(x, (bytes, bytearray)) for x in xs)


def _u32(b, at):
    return struct.unpack_from(">I", b, at)[0]


def _h(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def _coef(s, i, w):
    """coef(S, i, w), RFC 8554 section 3.1.3: the i-th w-bit digit of S, most significant first."""
    return ((1 << w) - 1) & (s[i * w // 8] >> (8 - (w * (i % (8 // w)) + w)))


def _cksm(s, w, ls):
    """Cksm(S), RFC 8554 section 4.4, as two bytes."""
    total = sum((1 << w) - 1 - _coef(s, i, w) for i in range(N * 8 // w))
    return struct.pack(">H", (total << ls) & 0xFFFF)


def _ots_candidate(ident, q, ots_sig, pubtype, message):
    """RFC 8554 Algorithm 4b: the candidate LM-OTS public key Kc, or None. ots_sig is the whole LM-OTS signature."""
    if len(ots_sig) < 4:
        return None
    sigtype = _u32(ots_sig, 0)
    if sigtype != pubtype or sigtype not in LMOTS:
        return None
    w, p, ls = LMOTS[sigtype]
    if len(ots_sig) != 4 + N * (p + 1):
        return None
    c = ots_sig[4:4 + N]
    qb = struct.pack(">I", q)
    qh = _h(ident, qb, D_MESG, c, message)
    qc = qh + _cksm(qh, w, ls)
    z = []
    for i in range(p):
        tmp = ots_sig[4 + N * (i + 1):4 + N * (i + 2)]
        a = _coef(qc, i, w)
        pre = ident + qb + struct.pack(">H", i)
        for j in range(a, (1 << w) - 1):
            tmp = hashlib.sha256(pre + bytes((j,)) + tmp).digest()
        z.append(tmp)
    return _h(ident, qb, D_PBLC, *z)


def _lms_verify(pub, message, sig):
    """RFC 8554 Algorithm 6 and 6a: the leaf index q if sig is an LMS signature of exactly its own length on
    message under pub (56 bytes), else None."""
    if len(pub) != 8 + 16 + N:
        return None
    pubtype, otstype = _u32(pub, 0), _u32(pub, 4)
    if pubtype not in LMS or otstype not in LMOTS:
        return None
    ident, t1 = pub[8:24], pub[24:]
    h = LMS[pubtype]
    if len(sig) < 8:
        return None
    q = _u32(sig, 0)
    if _u32(sig, 4) != otstype:
        return None
    ots_len = 4 + N * (LMOTS[otstype][1] + 1)
    if len(sig) < 4 + ots_len + 4:
        return None
    if _u32(sig, 4 + ots_len) != pubtype:
        return None
    if q >= (1 << h) or len(sig) != 4 + ots_len + 4 + N * h:
        return None
    kc = _ots_candidate(ident, q, sig[4:4 + ots_len], otstype, message)
    if kc is None:
        return None
    node = (1 << h) + q
    tmp = _h(ident, struct.pack(">I", node), D_LEAF, kc)
    path = sig[8 + ots_len:]
    i = 0
    while node > 1:
        sib = path[N * i:N * (i + 1)]
        parent = struct.pack(">I", node // 2)
        tmp = _h(ident, parent, D_INTR, sib, tmp) if node & 1 else _h(ident, parent, D_INTR, tmp, sib)
        node //= 2
        i += 1
    return q if hmac.compare_digest(tmp, t1) else None


def _lms_sig_len(sig, at):
    """The length of the LMS signature that starts at sig[at], from its own type fields (RFC 8554 6.3's parse), or
    None when a type is unknown or the bytes run out."""
    if len(sig) < at + 8:
        return None
    otstype = _u32(sig, at + 4)
    if otstype not in LMOTS:
        return None
    ots_len = 4 + N * (LMOTS[otstype][1] + 1)
    if len(sig) < at + 4 + ots_len + 4:
        return None
    lmstype = _u32(sig, at + 4 + ots_len)
    if lmstype not in LMS:
        return None
    return 4 + ots_len + 4 + N * LMS[lmstype]


def _levels(public_key, signature):
    """RFC 8554 section 6.3's parse: [(LMS public key, LMS signature, signed message or None for the last)], or None
    when the bytes do not parse. Every byte of the signature is used, and no more."""
    pub, sig = bytes(public_key), bytes(signature)
    if len(pub) < 4 or len(sig) < 4:
        return None
    big_l, nspk = _u32(pub, 0), _u32(sig, 0)
    if big_l < 1 or big_l > 8 or nspk + 1 != big_l or len(pub) != 4 + 8 + 16 + N:
        return None
    out, key, at = [], pub[4:], 4
    for _ in range(nspk):
        n = _lms_sig_len(sig, at)
        if n is None or len(sig) < at + n + 8 + 16 + N:
            return None
        child = sig[at + n:at + n + 8 + 16 + N]
        out.append((key, sig[at:at + n], child))
        key, at = child, at + n + 8 + 16 + N
    out.append((key, sig[at:], None))
    return out


def verify(public_key, message, signature):
    """RFC 8554 section 6.3 (HSS signature verification): the joined leaf index if the signature holds, else None.
    The last level's LMS signature is the rest of the bytes, and holds only at exactly its length (Algorithm 6a)."""
    if not _is_bytes(public_key, message, signature):
        return None
    levels = _levels(public_key, signature)
    if levels is None:
        return None
    index = 0
    for key, lsig, child in levels:
        q = _lms_verify(key, bytes(message) if child is None else child, lsig)
        if q is None:
            return None
        index = (index << LMS[_u32(key, 0)]) | q
    return index


def key_problem(public_key):
    """None if public_key is an hss-sha256-h10x2 public key (PQ-1), else why not."""
    k = public_key
    if not isinstance(k, (bytes, bytearray)) or len(k) != KEY_SIZE:
        return "%s (it is %s)" % (REASONS["key"], "%d bytes" % len(k) if isinstance(k, (bytes, bytearray))
                                  else "not bytes")
    got = (_u32(k, 0), _u32(k, 4), _u32(k, 8))
    if got != (KIND_L, KIND_LMS, KIND_LMOTS):
        return "%s (it has L = %d, LMS type %d, LM-OTS type %d)" % ((REASONS["key"],) + got)
    return None


def index_of(signature):
    """The index (q1 * 1024 + q2) an hss-sha256-h10x2 signature names, read without verifying it, or None when it
    is not of that form. Only an index of a signature that holds is ever judged (PQ-5, PQ-6)."""
    if not _is_bytes(signature):
        return None
    s = bytes(signature)
    if len(s) != SIG_SIZE or _u32(s, 0) != KIND_L - 1:
        return None
    return _u32(s, 4) * LEAVES + _u32(s, 4 + _lms_sig_size(KIND_LMS, KIND_LMOTS) + 56)


def top_part(signature):
    """The top level's LMS signature and the bottom level's public key (bytes 4 to 2,568) of an hss-sha256-h10x2
    signature: what the top level's one-time key at leaf q1 signs once. Two approval_pqs of one key with the same q1
    carry the same top part, byte for byte, or that one-time key signed twice (PQ-5). None if not of that form."""
    if not _is_bytes(signature) or len(signature) != SIG_SIZE:
        return None
    return bytes(signature[4:4 + _lms_sig_size(KIND_LMS, KIND_LMOTS) + 56])


def check_h10x2(public_key, message, signature):
    """The kind hss-sha256-h10x2 (PQ-1, PQ-2), in a fixed order that stops at the first failing check: the key; the
    signature's length; Nspk; every type at both levels (the two LMS signatures and the child public key); then RFC
    8554 verification. A Result whose index is the signature's (q1 * 1024 + q2) when it holds."""
    why = key_problem(public_key)
    if why is not None:
        return Result(False, "key", why)
    if not _is_bytes(message, signature):
        return Result(False, "form", "the message or the signature is not bytes")
    sig = bytes(signature)
    if len(sig) != SIG_SIZE:
        return Result(False, "length", REASONS["length"] + " (it is %d)" % len(sig))
    if _u32(sig, 0) != KIND_L - 1:
        return Result(False, "levels", REASONS["levels"] + " (it is %d)" % _u32(sig, 0))
    one = _lms_sig_size(KIND_LMS, KIND_LMOTS)
    ots_len = 4 + N * (LMOTS[KIND_LMOTS][1] + 1)
    child = 4 + one
    for name, at, want in (("the top level's LM-OTS type", 4 + 4, KIND_LMOTS),
                           ("the top level's LMS type", 4 + 4 + ots_len, KIND_LMS),
                           ("the child public key's LMS type", child, KIND_LMS),
                           ("the child public key's LM-OTS type", child + 4, KIND_LMOTS),
                           ("the bottom level's LM-OTS type", child + 56 + 4, KIND_LMOTS),
                           ("the bottom level's LMS type", child + 56 + 4 + ots_len, KIND_LMS)):
        if _u32(sig, at) != want:
            return Result(False, "type", "%s: %s is %d" % (REASONS["type"], name, _u32(sig, at)))
    index = verify(public_key, message, sig)
    if index is None:
        return Result(False, "signature", REASONS["signature"])
    return Result(True, index=index)
