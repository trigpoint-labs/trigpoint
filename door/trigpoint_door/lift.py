# SPDX-License-Identifier: Apache-2.0
"""Signed lifts. Only the operator's lift key can make one; the body never sees that key.

token = base64url(canonical claims) + "." + HMAC-SHA256(lift_key, payload)
claims: agent, pause_id, iat, exp (10 minutes), nonce. A nonce is good once.
"""
import base64, hashlib, hmac, json, os, time

TTL = 600


def _b64(b):
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def make(lift_key, agent, pause_id, now=None, ttl=TTL):
    now = int(now if now is not None else time.time())
    claims = {"agent": agent, "pause_id": pause_id, "iat": now, "exp": now + ttl, "nonce": os.urandom(12).hex()}
    payload = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    sig = hmac.new(lift_key, payload.encode(), hashlib.sha256).hexdigest()
    return payload + "." + sig


def check(lift_key, token, active_pauses, used_nonces, now=None):
    """(ok, claims or None, reason). active_pauses: {pause_id: agent}."""
    now = now if now is not None else time.time()
    if not isinstance(token, str) or token.count(".") != 1 or len(token) > 4096:
        return False, None, "malformed"
    payload, sig = token.split(".")
    want = hmac.new(lift_key, payload.encode(), hashlib.sha256).hexdigest()
    if not hmac.compare_digest(sig, want):
        return False, None, "bad signature"
    try:
        claims = json.loads(_unb64(payload))
        agent, pid, iat, exp, nonce = (claims[k] for k in ("agent", "pause_id", "iat", "exp", "nonce"))
    except Exception:
        return False, None, "bad claims"
    if not (isinstance(iat, int) and isinstance(exp, int)) or exp - iat > TTL or iat > now + 60:
        return False, claims, "bad times"
    if now > exp:
        return False, claims, "expired"
    if nonce in used_nonces:
        return False, claims, "nonce reused"
    if active_pauses.get(pid) != agent:
        return False, claims, "no such active pause for this agent"
    return True, claims, "ok"


def make_claims(lift_key, claims, now=None, ttl=TTL):
    """A signed operator instruction other than a lift (a brain seal, a seat reset). Same format and expiry."""
    now = int(now if now is not None else time.time())
    c = dict(claims, iat=now, exp=now + ttl, nonce=os.urandom(12).hex())
    payload = _b64(json.dumps(c, sort_keys=True, separators=(",", ":")).encode())
    return payload + "." + hmac.new(lift_key, payload.encode(), hashlib.sha256).hexdigest()


def check_claims(lift_key, token, kind, used_nonces, now=None):
    """(ok, claims or None, reason) for a signed instruction of the given kind."""
    now = now if now is not None else time.time()
    if not isinstance(token, str) or token.count(".") != 1 or len(token) > 8192:
        return False, None, "malformed"
    payload, sig = token.split(".")
    if not hmac.compare_digest(sig, hmac.new(lift_key, payload.encode(), hashlib.sha256).hexdigest()):
        return False, None, "bad signature"
    try:
        c = json.loads(_unb64(payload))
        iat, exp, nonce = c["iat"], c["exp"], c["nonce"]
    except Exception:
        return False, None, "bad claims"
    if c.get("kind") != kind:
        return False, c, "wrong kind"
    if not (isinstance(iat, int) and isinstance(exp, int)) or exp - iat > TTL or iat > now + 60:
        return False, c, "bad times"
    if now > exp:
        return False, c, "expired"
    if nonce in used_nonces:
        return False, c, "nonce reused"
    return True, c, "ok"
