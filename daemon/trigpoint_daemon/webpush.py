# SPDX-License-Identifier: Apache-2.0
"""Web push from the daemon (hand-off section 3, option (a)): standard library only.

A push says only that something needs the owner. Its body is always the same fixed text (PUSH_TEXT, pass line 13),
so a push service, Apple, Google or a lock screen learns nothing but that a push was sent. What needs the owner then
comes sealed through the relay as before.

- Message encryption: RFC 8291 (aes128gcm, RFC 8188), with a fresh P-256 key per message.
- The application server's identity: VAPID, RFC 8292 (an ES256 JWT, signed with the daemon's VAPID key).
- AES-128 and GCM, P-256 ECDH and ECDSA (RFC 6979 nonces) are written here and checked against published vectors.
"""
import hashlib
import hmac
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from .tpcrypto import _G, _n, _p, _pm, b64u, p256_on_curve, unb64u

PUSH_TEXT = b'{"t":"needs-you"}'      # the same bytes for every event (pass line 13)
RECORD_SIZE = 4096

# ---------------------------------------------------------------- AES-128 (FIPS-197), encryption only
def _make_sbox():
    """The AES S-box, made from its definition (the inverse in GF(2^8), then the affine map), not typed in."""
    def mul(a, b):
        r = 0
        while b:
            if b & 1:
                r ^= a
            a = ((a << 1) ^ 0x11b) if a & 0x80 else a << 1
            b >>= 1
        return r
    inv = [0] * 256
    for a in range(1, 256):
        for b in range(1, 256):
            if mul(a, b) == 1:
                inv[a] = b
                break
    out = []
    for a in range(256):
        x, y = inv[a], 0
        for k in range(8):
            bit = (x >> k ^ x >> (k + 4) % 8 ^ x >> (k + 5) % 8 ^ x >> (k + 6) % 8 ^ x >> (k + 7) % 8 ^ 0x63 >> k) & 1
            y |= bit << k
        out.append(y)
    return bytes(out)


_SBOX = _make_sbox()
_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36)


def _xt(a):
    return ((a << 1) ^ 0x1b) & 0xff if a & 0x80 else a << 1


def _expand(key):
    w = [list(key[i:i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        t = list(w[i - 1])
        if i % 4 == 0:
            t = [_SBOX[b] for b in t[1:] + t[:1]]
            t[0] ^= _RCON[i // 4 - 1]
        w.append([x ^ y for x, y in zip(w[i - 4], t)])
    return [sum(w[r * 4:r * 4 + 4], []) for r in range(11)]


def aes128_encrypt_block(rk, block):
    s = [b ^ k for b, k in zip(block, rk[0])]
    for r in range(1, 11):
        s = [_SBOX[b] for b in s]
        s = [s[(i + 4 * (i % 4)) % 16] for i in range(16)]           # shift rows (column-major state)
        if r != 10:
            m = []
            for c in range(4):
                a = s[4 * c:4 * c + 4]
                t = a[0] ^ a[1] ^ a[2] ^ a[3]
                m += [a[i] ^ t ^ _xt(a[i] ^ a[(i + 1) % 4]) for i in range(4)]
            s = m
        s = [b ^ k for b, k in zip(s, rk[r])]
    return bytes(s)


# ---------------------------------------------------------------- GCM (NIST SP 800-38D), 96-bit nonces
def _gmul(x, y):
    r, z, v = 0xE1000000000000000000000000000000, 0, y
    for i in range(127, -1, -1):
        if (x >> i) & 1:
            z ^= v
        v = (v >> 1) ^ r if v & 1 else v >> 1
    return z


def _ghash(h, data):
    y = 0
    for i in range(0, len(data), 16):
        y = _gmul(y ^ int.from_bytes(data[i:i + 16].ljust(16, b"\0"), "big"), h)
    return y


def aes128gcm_seal(key, nonce, pt, aad=b""):
    rk = _expand(key)
    h = int.from_bytes(aes128_encrypt_block(rk, b"\0" * 16), "big")
    j0 = nonce + b"\0\0\0\1"
    ct = bytearray()
    for i in range(0, len(pt), 16):
        ctr = nonce + (2 + i // 16).to_bytes(4, "big")
        ks = aes128_encrypt_block(rk, ctr)
        ct += bytes(a ^ b for a, b in zip(pt[i:i + 16], ks))
    pad = lambda b: b + b"\0" * (-len(b) % 16)                         # noqa: E731
    s = _ghash(h, pad(aad) + pad(bytes(ct)) + (8 * len(aad)).to_bytes(8, "big") + (8 * len(ct)).to_bytes(8, "big"))
    tag = bytes(a ^ b for a, b in zip(s.to_bytes(16, "big"), aes128_encrypt_block(rk, j0)))
    return bytes(ct) + tag


# ---------------------------------------------------------------- P-256
def p256_keypair(sk=None):
    while sk is None:
        d = int.from_bytes(os.urandom(32), "big")
        if 1 <= d < _n:
            sk = d.to_bytes(32, "big")
    Q = _pm(int.from_bytes(sk, "big"), _G)
    return sk, b"\x04" + Q[0].to_bytes(32, "big") + Q[1].to_bytes(32, "big")


def _point(pub):
    if len(pub) != 65 or pub[0] != 4:
        raise ValueError("not an uncompressed P-256 point")
    Q = (int.from_bytes(pub[1:33], "big"), int.from_bytes(pub[33:], "big"))
    if not (Q[0] < _p and Q[1] < _p and p256_on_curve(Q)):
        raise ValueError("not a point on P-256")
    return Q


def p256_ecdh(sk, pub):
    return _pm(int.from_bytes(sk, "big"), _point(pub))[0].to_bytes(32, "big")


def _rfc6979_k(d, h1):
    x, h = d.to_bytes(32, "big"), (int.from_bytes(h1, "big") % _n).to_bytes(32, "big")
    V, K = b"\1" * 32, b"\0" * 32
    K = hmac.new(K, V + b"\0" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b"\1" + x + h, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, "big")
        if 1 <= k < _n:
            return k
        K = hmac.new(K, V + b"\0", hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def p256_sign(sk, msg):
    """ECDSA P-256 SHA-256, deterministic (RFC 6979). Returns r || s, 64 bytes (the JWS form)."""
    d, h1 = int.from_bytes(sk, "big"), hashlib.sha256(msg).digest()
    e = int.from_bytes(h1, "big")
    k = _rfc6979_k(d, h1)
    r = _pm(k, _G)[0] % _n
    s = pow(k, _n - 2, _n) * (e + r * d) % _n
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


# ---------------------------------------------------------------- RFC 8291
def _hkdf(salt, ikm, info, n):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    return hmac.new(prk, info + b"\1", hashlib.sha256).digest()[:n]


def encrypt(ua_public, auth_secret, plaintext=PUSH_TEXT, as_private=None, salt=None):
    """The aes128gcm body (RFC 8291 section 4, RFC 8188) for one push to a subscription."""
    as_private, as_public = p256_keypair(as_private)
    salt = salt or os.urandom(16)
    ecdh = p256_ecdh(as_private, ua_public)
    ikm = _hkdf(auth_secret, ecdh, b"WebPush: info\0" + ua_public + as_public, 32)
    cek = _hkdf(salt, ikm, b"Content-Encoding: aes128gcm\0", 16)
    nonce = _hkdf(salt, ikm, b"Content-Encoding: nonce\0", 12)
    if len(plaintext) + 1 + 16 > RECORD_SIZE:
        raise ValueError("one record only")
    ct = aes128gcm_seal(cek, nonce, plaintext + b"\2")
    return salt + RECORD_SIZE.to_bytes(4, "big") + bytes([len(as_public)]) + as_public + ct


def vapid_header(endpoint, vapid_private, subject, now=None):
    """RFC 8292: Authorization: vapid t=<JWT>, k=<public key>."""
    sk, pk = p256_keypair(vapid_private)
    u = urllib.parse.urlsplit(endpoint)
    head = b64u(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
    body = b64u(json.dumps({"aud": "%s://%s" % (u.scheme, u.netloc), "exp": int((now or time.time()) + 12 * 3600),
                            "sub": subject}, separators=(",", ":")).encode())
    sig = b64u(p256_sign(sk, ("%s.%s" % (head, body)).encode()))
    return "vapid t=%s.%s.%s, k=%s" % (head, body, sig, b64u(pk))


class _Stay(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw):
        return None                                      # a 3xx is returned as the answer, never followed


_NO_REDIRECT = urllib.request.build_opener(_Stay)


def send(subscription, vapid_private, subject, timeout=10):
    """One push, the fixed text, to a subscription {endpoint, keys: {p256dh, auth}}. Returns the HTTP status (or 0 if
    the push service could not be reached). 404 and 410 mean the subscription is gone."""
    endpoint = subscription["endpoint"]
    u = urllib.parse.urlsplit(endpoint)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("a push endpoint is https")
    body = encrypt(unb64u(subscription["keys"]["p256dh"]), unb64u(subscription["keys"]["auth"]))
    req = urllib.request.Request(endpoint, data=body, method="POST", headers={
        "Content-Encoding": "aes128gcm", "Content-Type": "application/octet-stream", "TTL": "86400",
        "Urgency": "high", "Authorization": vapid_header(endpoint, vapid_private, subject)})
    try:
        # a push service's redirect is never followed: the VAPID header goes to the endpoint's own host only
        with _NO_REDIRECT.open(req, timeout=timeout) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
    except (urllib.error.URLError, OSError):
        return 0
