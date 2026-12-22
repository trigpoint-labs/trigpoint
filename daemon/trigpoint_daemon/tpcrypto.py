# SPDX-License-Identifier: Apache-2.0
"""The Trigpoint daemon's crypto, standard library only.

JCS (RFC 8785, the subset decisions use), SHA-256, HKDF-SHA256, X25519 (RFC 7748),
XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha, IETF AEAD), Ed25519 (RFC 8032),
P-256 ECDSA verify and a WebAuthn ES256 checker (registration + assertion).
Pure Python, written for clarity, checked against published test vectors (tests/test_crypto.py). Not
constant-time. The keys it handles are the daemon's own short-lived ones: each phone's mailbox and envelope keys,
and a pairing's X25519 key. They open sealed envelopes and sign relay requests; none signs the disc (the log key
signs through the disc's own library) and none approves anything. Timing them would take many operations measured
on this machine; v0.1 accepts that, and a later version may use a constant-time library (round 6 L9).
"""
import hashlib, hmac, json, os, struct, base64

# ---------------------------------------------------------------- encodings
def b64u(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b'=').decode()

def unb64u(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()

def jcs(obj) -> bytes:
    """RFC 8785 canonical JSON for the shapes decisions use: dicts, lists, strings,
    integers, booleans and null. Floats are refused rather than guessed at."""
    def enc(o):
        if o is None: return 'null'
        if o is True: return 'true'
        if o is False: return 'false'
        if isinstance(o, int): return str(o)
        if isinstance(o, float): raise ValueError('floats are not used in decisions')
        if isinstance(o, str): return json.dumps(o, ensure_ascii=False)
        if isinstance(o, (list, tuple)): return '[' + ','.join(enc(x) for x in o) + ']'
        if isinstance(o, dict):
            keys = sorted(o.keys(), key=lambda k: k.encode('utf-16-be'))
            return '{' + ','.join(json.dumps(k, ensure_ascii=False) + ':' + enc(o[k]) for k in keys) + '}'
        raise TypeError(type(o))
    return enc(obj).encode('utf-8')

def decision_hash(decision: dict) -> bytes:
    return sha256(jcs(decision))

def hkdf(ikm: bytes, salt: bytes, info: bytes, n: int = 32) -> bytes:
    prk = hmac.new(salt or b'\0' * 32, ikm, hashlib.sha256).digest()
    out, t, i = b'', b'', 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest(); out += t; i += 1
    return out[:n]

# ---------------------------------------------------------------- X25519
P25519 = 2**255 - 19
def _x25519(k: bytes, u: bytes) -> bytes:
    k = bytearray(k); k[0] &= 248; k[31] &= 127; k[31] |= 64
    k = int.from_bytes(k, 'little'); x1 = int.from_bytes(u, 'little') & ((1 << 255) - 1)
    x2, z2, x3, z3, swap = 1, 0, x1, 1, 0
    p, a24 = P25519, 121665
    for t in reversed(range(255)):
        kt = (k >> t) & 1; swap ^= kt
        if swap: x2, x3, z2, z3 = x3, x2, z3, z2
        swap = kt
        A = (x2 + z2) % p; AA = A * A % p; B = (x2 - z2) % p; BB = B * B % p; E = (AA - BB) % p
        C = (x3 + z3) % p; D = (x3 - z3) % p; DA = D * A % p; CB = C * B % p
        x3 = (DA + CB) ** 2 % p; z3 = x1 * (DA - CB) ** 2 % p
        x2 = AA * BB % p; z2 = E * (AA + a24 * E) % p
    if swap: x2, x3, z2, z3 = x3, x2, z3, z2
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, 'little')

def x25519(priv: bytes, pub: bytes) -> bytes:
    out = _x25519(priv, pub)
    if out == b'\0' * 32: raise ValueError('low-order point')
    return out

def x25519_public(priv: bytes) -> bytes:
    return _x25519(priv, (9).to_bytes(32, 'little'))

def x25519_keypair():
    sk = os.urandom(32); return sk, x25519_public(sk)

# ---------------------------------------------------------------- ChaCha20 / Poly1305 / XChaCha20
def _rotl(v, c): return ((v << c) & 0xffffffff) | (v >> (32 - c))
def _qr(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = _rotl(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = _rotl(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xffffffff; s[d] = _rotl(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xffffffff; s[b] = _rotl(s[b] ^ s[c], 7)
def _rounds(s):
    for _ in range(10):
        _qr(s, 0, 4, 8, 12); _qr(s, 1, 5, 9, 13); _qr(s, 2, 6, 10, 14); _qr(s, 3, 7, 11, 15)
        _qr(s, 0, 5, 10, 15); _qr(s, 1, 6, 11, 12); _qr(s, 2, 7, 8, 13); _qr(s, 3, 4, 9, 14)
_SIGMA = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]

def chacha20_block(key: bytes, counter: int, nonce12: bytes) -> bytes:
    st = _SIGMA + list(struct.unpack('<8I', key)) + [counter & 0xffffffff] + list(struct.unpack('<3I', nonce12))
    w = st[:]; _rounds(w)
    return struct.pack('<16I', *[(w[i] + st[i]) & 0xffffffff for i in range(16)])

def chacha20_xor(key: bytes, counter: int, nonce12: bytes, data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 64):
        ks = chacha20_block(key, counter + i // 64, nonce12)
        out += bytes(a ^ b for a, b in zip(data[i:i + 64], ks))
    return bytes(out)

def hchacha20(key: bytes, nonce16: bytes) -> bytes:
    st = _SIGMA + list(struct.unpack('<8I', key)) + list(struct.unpack('<4I', nonce16))
    _rounds(st)
    return struct.pack('<8I', *(st[0:4] + st[12:16]))

def poly1305(key: bytes, msg: bytes) -> bytes:
    r = int.from_bytes(key[:16], 'little') & 0x0ffffffc0ffffffc0ffffffc0fffffff
    s = int.from_bytes(key[16:], 'little'); p = (1 << 130) - 5; acc = 0
    for i in range(0, len(msg), 16):
        n = int.from_bytes(msg[i:i + 16] + b'\x01', 'little'); acc = (acc + n) * r % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, 'little')

def _pad16(b): return b'\0' * (-len(b) % 16)

def chacha20poly1305_seal(key, nonce12, pt, aad=b''):
    otk = chacha20_block(key, 0, nonce12)[:32]
    ct = chacha20_xor(key, 1, nonce12, pt)
    mac = poly1305(otk, aad + _pad16(aad) + ct + _pad16(ct) + struct.pack('<QQ', len(aad), len(ct)))
    return ct + mac

def chacha20poly1305_open(key, nonce12, box, aad=b''):
    ct, tag = box[:-16], box[-16:]
    otk = chacha20_block(key, 0, nonce12)[:32]
    mac = poly1305(otk, aad + _pad16(aad) + ct + _pad16(ct) + struct.pack('<QQ', len(aad), len(ct)))
    if not hmac.compare_digest(mac, tag): raise ValueError('envelope does not open')
    return chacha20_xor(key, 1, nonce12, ct)

def xchacha20poly1305_seal(key, nonce24, pt, aad=b''):
    return chacha20poly1305_seal(hchacha20(key, nonce24[:16]), b'\0' * 4 + nonce24[16:], pt, aad)

def xchacha20poly1305_open(key, nonce24, box, aad=b''):
    return chacha20poly1305_open(hchacha20(key, nonce24[:16]), b'\0' * 4 + nonce24[16:], box, aad)

# ---------------------------------------------------------------- sealed envelopes
ENV_INFO = b'trigpoint-envelope-v1'

def seal(recipient_pub: bytes, plaintext: bytes, aad: bytes = b'') -> dict:
    """Anonymous sealed envelope: ephemeral X25519 to the recipient, HKDF-SHA256, XChaCha20-Poly1305."""
    esk, epk = x25519_keypair()
    key = hkdf(x25519(esk, recipient_pub), epk + recipient_pub, ENV_INFO)
    n = os.urandom(24)
    return {'v': 1, 'epk': b64u(epk), 'n': b64u(n), 'ct': b64u(xchacha20poly1305_seal(key, n, plaintext, aad))}

def open_envelope(recipient_sk: bytes, env: dict, aad: bytes = b'') -> bytes:
    epk = unb64u(env['epk']); pk = x25519_public(recipient_sk)
    key = hkdf(x25519(recipient_sk, epk), epk + pk, ENV_INFO)
    return xchacha20poly1305_open(key, unb64u(env['n']), unb64u(env['ct']), aad)

# ---------------------------------------------------------------- Ed25519 (RFC 8032)
_q = 2**255 - 19; _L = 2**252 + 27742317777372353535851937790883648493
_d = -121665 * pow(121666, _q - 2, _q) % _q; _I = pow(2, (_q - 1) // 4, _q)
def _xrecover(y):
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q); x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q: x = x * _I % _q
    if x % 2: x = _q - x
    return x
_By = 4 * pow(5, _q - 2, _q) % _q; _B = (_xrecover(_By), _By, 1, _xrecover(_By) * _By % _q)
def _ed_add(P, Q):
    x1, y1, z1, t1 = P; x2, y2, z2, t2 = Q
    A = (y1 - x1) * (y2 - x2) % _q; B = (y1 + x1) * (y2 + x2) % _q; C = t1 * 2 * _d * t2 % _q; D = z1 * 2 * z2 % _q
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _q, G * H % _q, F * G % _q, E * H % _q)
def _ed_mul(s, P):
    Q = (0, 1, 1, 0)
    while s:
        if s & 1: Q = _ed_add(Q, P)
        P = _ed_add(P, P); s >>= 1
    return Q
def _ed_enc(P):
    x, y, z, _ = P; zi = pow(z, _q - 2, _q); x, y = x * zi % _q, y * zi % _q
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')
def _ed_dec(b):
    y = int.from_bytes(b, 'little'); sign = y >> 255; y &= (1 << 255) - 1
    if y >= _q: raise ValueError('bad point')
    x = _xrecover(y)
    if (x & 1) != sign: x = _q - x
    if (-x * x + y * y - 1 - _d * x * x * y * y) % _q: raise ValueError('bad point')
    return (x, y, 1, x * y % _q)
def _h(m): return int.from_bytes(hashlib.sha512(m).digest(), 'little')
def ed25519_public(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest(); a = int.from_bytes(h[:32], 'little')
    a &= (1 << 254) - 8; a |= 1 << 254
    return _ed_enc(_ed_mul(a, _B))
def ed25519_sign(seed: bytes, msg: bytes) -> bytes:
    h = hashlib.sha512(seed).digest(); a = int.from_bytes(h[:32], 'little'); a &= (1 << 254) - 8; a |= 1 << 254
    A = _ed_enc(_ed_mul(a, _B)); r = _h(h[32:] + msg) % _L; R = _ed_enc(_ed_mul(r, _B))
    S = (r + _h(R + A + msg) * a) % _L
    return R + S.to_bytes(32, 'little')
def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        if len(sig) != 64: return False
        R = _ed_dec(sig[:32]); A = _ed_dec(pub); S = int.from_bytes(sig[32:], 'little')
        if S >= _L: return False
        lhs = _ed_mul(S, _B); rhs = _ed_add(R, _ed_mul(_h(sig[:32] + pub + msg) % _L, A))
        return _ed_enc(lhs) == _ed_enc(rhs)
    except ValueError:
        return False

# ---------------------------------------------------------------- P-256 ECDSA verify
_p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
_a = _p - 3
_b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
_n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
_G = (0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
def _pa(P, Q):
    if P is None: return Q
    if Q is None: return P
    if P[0] == Q[0]:
        if (P[1] + Q[1]) % _p == 0: return None
        l = (3 * P[0] * P[0] + _a) * pow(2 * P[1], _p - 2, _p) % _p
    else:
        l = (Q[1] - P[1]) * pow(Q[0] - P[0], _p - 2, _p) % _p
    x = (l * l - P[0] - Q[0]) % _p
    return (x, (l * (P[0] - x) - P[1]) % _p)
def _pm(k, P):
    R = None
    while k:
        if k & 1: R = _pa(R, P)
        P = _pa(P, P); k >>= 1
    return R
def p256_on_curve(Q): return (Q[1] * Q[1] - (Q[0] ** 3 + _a * Q[0] + _b)) % _p == 0
def der_sig(der: bytes):
    if der[0] != 0x30: raise ValueError('not DER')
    i = 2; vals = []
    for _ in range(2):
        if der[i] != 0x02: raise ValueError('not DER')
        ln = der[i + 1]; vals.append(int.from_bytes(der[i + 2:i + 2 + ln], 'big')); i += 2 + ln
    return vals[0], vals[1]
def p256_verify(Q, msg: bytes, sig_der: bytes) -> bool:
    try:
        r, s = der_sig(sig_der)
    except (ValueError, IndexError):
        return False
    if not (1 <= r < _n and 1 <= s < _n) or not p256_on_curve(Q): return False
    e = int.from_bytes(sha256(msg), 'big'); w = pow(s, _n - 2, _n)
    X = _pa(_pm(e * w % _n, _G), _pm(r * w % _n, Q))
    return X is not None and X[0] % _n == r

# ---------------------------------------------------------------- tiny CBOR decoder (WebAuthn needs maps, ints, bytes, text)
def cbor_decode(b: bytes, i: int = 0):
    ib = b[i]; mt, ai = ib >> 5, ib & 31; i += 1
    if ai < 24: val = ai
    elif ai == 24: val = b[i]; i += 1
    elif ai == 25: val = int.from_bytes(b[i:i + 2], 'big'); i += 2
    elif ai == 26: val = int.from_bytes(b[i:i + 4], 'big'); i += 4
    elif ai == 27: val = int.from_bytes(b[i:i + 8], 'big'); i += 8
    else: raise ValueError('indefinite CBOR not supported')
    if mt == 0: return val, i
    if mt == 1: return -1 - val, i
    if mt == 2: return b[i:i + val], i + val
    if mt == 3: return b[i:i + val].decode(), i + val
    if mt == 4:
        out = []
        for _ in range(val): v, i = cbor_decode(b, i); out.append(v)
        return out, i
    if mt == 5:
        out = {}
        for _ in range(val):
            k, i = cbor_decode(b, i); v, i = cbor_decode(b, i); out[k] = v
        return out, i
    if mt == 7:
        return {20: False, 21: True, 22: None}.get(val), i
    raise ValueError('CBOR type not supported')

# ---------------------------------------------------------------- WebAuthn ES256
class WebAuthnError(ValueError): pass

def webauthn_register(attestation_object_b64u: str, client_data_b64u: str, challenge: bytes, origin: str, rp_id: str) -> dict:
    """Checks a registration ("none" attestation is fine: we trust the pairing ceremony, not the vendor)
    and returns the credential to remember: id, P-256 public key, fingerprint."""
    cd = json.loads(unb64u(client_data_b64u))
    if cd.get('type') != 'webauthn.create': raise WebAuthnError('not a registration')
    if unb64u(cd.get('challenge', '')) != challenge: raise WebAuthnError('wrong challenge')
    if cd.get('origin') != origin: raise WebAuthnError('wrong origin')
    att, _ = cbor_decode(unb64u(attestation_object_b64u)); ad = att['authData']
    if ad[:32] != sha256(rp_id.encode()): raise WebAuthnError('wrong relying party')
    flags = ad[32]
    if not flags & 0x01: raise WebAuthnError('no user presence')
    if not flags & 0x04: raise WebAuthnError('no user verification')
    if not flags & 0x40: raise WebAuthnError('no credential data')
    i = 37 + 16; ln = int.from_bytes(ad[i:i + 2], 'big'); i += 2
    cred_id = ad[i:i + ln]; i += ln
    cose, _ = cbor_decode(ad, i)
    if cose.get(1) != 2 or cose.get(3) != -7 or cose.get(-1) != 1: raise WebAuthnError('only ES256 on P-256')
    x, y = cose[-2], cose[-3]; Q = (int.from_bytes(x, 'big'), int.from_bytes(y, 'big'))
    if not p256_on_curve(Q): raise WebAuthnError('key not on the curve')
    pub = b'\x04' + x + y
    return {'id': b64u(cred_id), 'pub': b64u(pub), 'fp': sha256(pub).hex()[:16], 'sign_count': int.from_bytes(ad[33:37], 'big')}

def webauthn_check_assertion(cred: dict, authenticator_data_b64u: str, client_data_b64u: str, signature_b64u: str,
                             challenge: bytes, origin: str, rp_id: str) -> int:
    """Returns the new sign count if the assertion holds; raises otherwise."""
    cdj = unb64u(client_data_b64u); cd = json.loads(cdj); ad = unb64u(authenticator_data_b64u)
    if cd.get('type') != 'webauthn.get': raise WebAuthnError('not an assertion')
    if unb64u(cd.get('challenge', '')) != challenge: raise WebAuthnError('signed something else')
    if cd.get('origin') != origin: raise WebAuthnError('wrong origin')
    if ad[:32] != sha256(rp_id.encode()): raise WebAuthnError('wrong relying party')
    if not ad[32] & 0x01: raise WebAuthnError('no user presence')
    if not ad[32] & 0x04: raise WebAuthnError('no user verification')
    pub = unb64u(cred['pub']); Q = (int.from_bytes(pub[1:33], 'big'), int.from_bytes(pub[33:], 'big'))
    if not p256_verify(Q, ad + sha256(cdj), unb64u(signature_b64u)): raise WebAuthnError('signature does not match')
    count = int.from_bytes(ad[33:37], 'big')
    if count and cred.get('sign_count') and count <= cred['sign_count']: raise WebAuthnError('sign count went backwards')
    return count
