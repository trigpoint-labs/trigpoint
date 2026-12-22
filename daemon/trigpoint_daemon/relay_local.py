# SPDX-License-Identifier: Apache-2.0
"""The relay, in-process, with the same rules as relay/worker.js:
- A mailbox ID is the first 16 bytes of SHA-256 of its owner's Ed25519 public key, base64url.
  Knowing the ID is the right to drop. Collecting and acknowledging need the owner's signature.
- PUT /m/:id drops an envelope (64 KB at most, 200 waiting at most). GET /m/:id?after=n collects.
  DELETE /m/:id/:seq acknowledges. Envelopes older than 7 days are dropped.
- It stores ciphertext only and never logs bodies."""
import json, threading, time
from . import tpcrypto as C

MAX_BYTES = 64 * 1024; ANSWER_BYTES = 256 * 1024; MAX_WAITING = 200; MAX_BOXES = 2000; MAX_HELD = 64 * 1024 * 1024; KEEP_S = 7 * 24 * 3600; SKEW_S = 300

def mailbox_id(ed_pub: bytes) -> str:
    return C.b64u(C.sha256(ed_pub)[:16])

def signed_line(method, mbox, arg, ts):
    return f'{method} /m/{mbox} {arg} {ts}'.encode()

class Relay:
    def __init__(self):
        self.boxes = {}; self.seq = {}; self.lock = threading.Condition(); self.down = False

    def _gc(self, mbox):
        cut = time.time() - KEEP_S
        self.boxes[mbox] = [e for e in self.boxes.get(mbox, []) if e['at'] >= cut]

    def drop(self, mbox, body: bytes):
        if self.down: return 503, {'error': 'relay unreachable'}
        if len(body) > MAX_BYTES: return 413, {'error': 'too large'}
        try:
            env = json.loads(body)
            assert isinstance(env, dict) and set(env) == {'v', 'epk', 'n', 'ct'} and env.get('v') == 1 and all(isinstance(env.get(k), str) for k in ('epk', 'n', 'ct'))
        except Exception:
            return 400, {'error': 'not an envelope'}
        with self.lock:
            self._gc(mbox)
            if len(self.boxes.get(mbox, [])) >= MAX_WAITING: return 429, {'error': 'mailbox full'}
            # all mailboxes together hold 64 MB at most: the stand-in never grows without bound (round 6 red team L3)
            self.held = getattr(self, 'held', 0)
            if self.held + len(body) > MAX_HELD:
                for m in list(self.boxes): self._gc(m)
                self.held = sum(len(json.dumps(e['env'])) for es in self.boxes.values() for e in es)
                if self.held + len(body) > MAX_HELD: return 429, {'error': 'relay full'}
            self.held += len(body)
            if mbox not in self.boxes and len(self.boxes) >= MAX_BOXES:
                for m in [m for m, es in self.boxes.items() if not es]:
                    self.boxes.pop(m, None)
                if len(self.boxes) >= MAX_BOXES: return 429, {'error': 'too many mailboxes'}   # (round 3 L5)
            # a number that only grows, across restarts of the stand-in too, so a phone's and the daemon's saved
            # cursors never skip what comes after a restart (round 5 stranger M1)
            n = max(self.seq.get(mbox, 0) + 1, int(time.time() * 1000)); self.seq[mbox] = n
            self.boxes.setdefault(mbox, []).append({'seq': n, 'at': time.time(), 'env': env})
            self.lock.notify_all()
        return 200, {'seq': n}

    def _auth(self, method, mbox, arg, headers):
        try:
            pub = C.unb64u(headers.get('X-TP-Key', '')); ts = int(headers.get('X-TP-Ts', '0'))
            sig = C.unb64u(headers.get('X-TP-Sig', ''))
        except Exception:
            return False
        if mailbox_id(pub) != mbox or abs(time.time() - ts) > SKEW_S: return False
        return C.ed25519_verify(pub, signed_line(method, mbox, arg, ts), sig)

    def collect(self, mbox, after, headers, wait=0.0):
        if self.down: return 503, {'error': 'relay unreachable'}
        if not (isinstance(wait, (int, float)) and 0 <= wait <= 25): wait = 0.0     # nan never waits forever (L5)
        if not self._auth('GET', mbox, str(after), headers): return 401, {'error': 'not the owner'}
        deadline = time.time() + min(wait, 25)
        with self.lock:
            while True:
                self._gc(mbox)
                items, n = [], 0
                for e in self.boxes.get(mbox, []):                  # up to 256 KB an answer, at least one (as the Worker)
                    if e['seq'] <= after: continue
                    size = len(json.dumps(e['env']))
                    if items and n + size > ANSWER_BYTES: break
                    items.append({'seq': e['seq'], 'env': e['env']}); n += size
                if items or time.time() >= deadline: return 200, {'items': items}
                self.lock.wait(timeout=max(0.05, deadline - time.time()))

    def ack(self, mbox, seq, headers):
        if self.down: return 503, {'error': 'relay unreachable'}
        if not self._auth('DELETE', mbox, str(seq), headers): return 401, {'error': 'not the owner'}
        with self.lock:
            self.boxes[mbox] = [e for e in self.boxes.get(mbox, []) if e['seq'] > seq]
        return 200, {'ok': True}

    def raw_bytes(self, mbox):
        """What an operator of the relay could read: the stored JSON, for the plaintext test."""
        return json.dumps(self.boxes.get(mbox, [])).encode()

class Mailbox:
    """A client of the relay (the daemon's side), holding the Ed25519 key that owns one mailbox."""
    def __init__(self, relay, seed=None):
        import os
        self.relay = relay; self.sk = seed or os.urandom(32); self.pk = C.ed25519_public(self.sk)
        self.id = mailbox_id(self.pk); self.after = 0
    def headers(self, method, arg):
        ts = int(time.time())
        return {'X-TP-Key': C.b64u(self.pk), 'X-TP-Ts': str(ts), 'X-TP-Sig': C.b64u(C.ed25519_sign(self.sk, signed_line(method, self.id, arg, ts)))}
    def collect(self, wait=0.0, ack=True):
        code, out = self.relay.collect(self.id, self.after, self.headers('GET', str(self.after)), wait)
        if code != 200: return code, []
        items = out.get('items') if isinstance(out, dict) else None
        # a relay's answer is checked before it moves the cursor: a seq that isn't a whole number above the cursor
        # drops the answer, and the mailbox goes on (round 6 red team L4)
        if not isinstance(items, list) or not all(isinstance(i, dict) and isinstance(i.get('seq'), int) and
                                                  not isinstance(i.get('seq'), bool) and i['seq'] > self.after
                                                  for i in items):
            return 502, []
        if items and ack:
            self.after = items[-1]['seq']; self.relay.ack(self.id, self.after, self.headers('DELETE', str(self.after)))
        return 200, items
    def ack_through(self, seq):
        return self.relay.ack(self.id, seq, self.headers('DELETE', str(seq)))
