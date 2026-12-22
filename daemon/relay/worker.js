// SPDX-License-Identifier: Apache-2.0
// Trigpoint relay: a Cloudflare Worker with one Durable Object per mailbox. Not deployed yet.
//
// It carries sealed envelopes between an owner's daemon and their phone. It can't open them: it never
// holds a key that would. Rules (same as daemon/relay_local.py, which the stand-in runs in-process):
//   - A mailbox ID is the first 16 bytes of SHA-256 of the owner's Ed25519 public key, base64url.
//     Knowing the ID is the right to drop. Collecting, acknowledging and listening need the owner's
//     signature over "<METHOD> /m/<id> <arg> <unix seconds>", within five minutes.
//   - PUT /m/:id drops one envelope (64 KB at most, 200 waiting at most).
//   - GET /m/:id?after=n collects. DELETE /m/:id/:seq acknowledges everything up to seq.
//   - GET /m/:id/ws?ts=&key=&sig= keeps the daemon on a WebSocket; new envelopes are pushed at once.
//   - Envelopes older than 7 days are deleted. Limits per mailbox and per IP. No bodies in logs.

const MAX_BYTES = 64 * 1024, ANSWER_BYTES = 256 * 1024, MAX_WAITING = 200, KEEP_MS = 7 * 24 * 3600 * 1000, SKEW_S = 300;
const PER_MIN_MAILBOX = 120, PER_MIN_DROPS = 600, PER_MIN_IP_MAILBOX = 20, PER_MIN_IP = 600;
const json = (code, obj, extra = {}) => new Response(JSON.stringify(obj), { status: code, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...extra } });
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const MBOX = /^[A-Za-z0-9_-]{22}$/;
const CORS = { 'access-control-allow-origin': '*', 'access-control-allow-methods': 'GET, PUT, DELETE, OPTIONS', 'access-control-allow-headers': 'content-type, x-tp-key, x-tp-ts, x-tp-sig', 'access-control-max-age': '86400' };

export async function mailboxId(pub) { return b64u(new Uint8Array(await crypto.subtle.digest('SHA-256', pub)).slice(0, 16)); }

export async function ownerSigned(method, mbox, arg, keyB64, tsStr, sigB64, now = Date.now()) {
  try {
    const pub = unb64u(keyB64 || ''), sig = unb64u(sigB64 || ''), ts = parseInt(tsStr || '0', 10);
    if (pub.length !== 32 || sig.length !== 64 || !ts) return false;
    if (Math.abs(now / 1000 - ts) > SKEW_S) return false;
    if (await mailboxId(pub) !== mbox) return false;
    const k = await crypto.subtle.importKey('raw', pub, { name: 'Ed25519' }, false, ['verify']);
    return await crypto.subtle.verify({ name: 'Ed25519' }, k, sig, new TextEncoder().encode(`${method} /m/${mbox} ${arg} ${ts}`));
  } catch (_) { return false; }
}

export function isEnvelope(o) {
  return o && typeof o === 'object' && o.v === 1 && ['epk', 'n', 'ct'].every((k) => typeof o[k] === 'string') && Object.keys(o).length === 4;
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });
    // served on its own host, or under /relay/ on the phone page's host (a Worker route): the same mailboxes
    const path = url.pathname.replace(/^\/relay(?=\/m\/)/, '');
    const m = path.match(/^\/m\/([^/]+)(?:\/([^/]+))?$/);
    if (!m || !MBOX.test(m[1])) return json(404, { error: 'not here' }, CORS);
    const ip = req.headers.get('cf-connecting-ip') || 'unknown';
    const gate = env.MAILBOX.get(env.MAILBOX.idFromName('ip:' + ip));
    const g = await gate.fetch('https://do/hit?limit=' + PER_MIN_IP, { method: 'POST' });
    if (g.status === 429) return json(429, { error: 'slow down' }, CORS);
    if (req.method === 'PUT') {
      // one sender can drop only so much into one mailbox, so anyone who saw a QR can't crowd out the phone it
      // paired (round 4 L2)
      const pair = env.MAILBOX.get(env.MAILBOX.idFromName('ipm:' + ip + ':' + m[1]));
      if ((await pair.fetch('https://do/hit?limit=' + PER_MIN_IP_MAILBOX, { method: 'POST' })).status === 429) return json(429, { error: 'slow down' }, CORS);
    }
    const stub = env.MAILBOX.get(env.MAILBOX.idFromName('m:' + m[1]));
    const res = await stub.fetch(new Request('https://do' + path + url.search, req));
    if (res.webSocket) return res;
    const h = new Headers(res.headers); for (const [k, v] of Object.entries(CORS)) h.set(k, v);
    return new Response(res.body, { status: res.status, headers: h });
  },
};

export class Mailbox {
  constructor(state, env) { this.state = state; this.env = env; this.hits = []; this.ownerHits = []; this.waiters = []; }

  rate(limit, owner = false) {
    // drops and the owner's own calls are counted apart: no one else can spend the owner's rate (round 3 L6)
    const k = owner ? 'ownerHits' : 'hits'; const now = Date.now(); this[k] = this[k].filter((t) => now - t < 60000);
    if (this[k].length >= limit) return false; this[k].push(now); return true;
  }

  async fetch(req) {
    const url = new URL(req.url);
    if (url.pathname === '/hit') return this.rate(parseInt(url.searchParams.get('limit'), 10)) ? json(200, {}) : json(429, {});
    const [, , mbox, tail] = url.pathname.split('/');
    // a drop is counted at once (knowing the ID is the right to drop); collecting and acknowledging are counted only
    // once the owner's signature holds, so no one else can spend the owner's rate (round 2 RT-L7)
    if (req.method === 'PUT' && !this.rate(PER_MIN_DROPS)) return json(429, { error: 'slow down' });
    await this.expire();
    if (req.method === 'PUT' && !tail) return this.drop(req);
    if (req.method === 'GET' && !tail) return this.collect(req, mbox, url);
    if (req.method === 'DELETE' && tail && /^\d+$/.test(tail)) return this.ack(req, mbox, parseInt(tail, 10));
    if (req.method === 'GET' && tail === 'ws') return this.listen(req, mbox, url);
    return json(405, { error: 'no' });
  }

  async drop(req) {
    const len = parseInt(req.headers.get('content-length') || '0', 10);
    if (len > MAX_BYTES) return json(413, { error: 'too large' });
    const raw = await req.text();
    if (raw.length > MAX_BYTES) return json(413, { error: 'too large' });
    let env; try { env = JSON.parse(raw); } catch (_) { return json(400, { error: 'not an envelope' }); }
    if (!isEnvelope(env)) return json(400, { error: 'not an envelope' });
    const s = this.state.storage;
    const waiting = (await s.list({ prefix: 'e:' })).size;
    if (waiting >= MAX_WAITING) return json(429, { error: 'mailbox full' });
    const seq = ((await s.get('seq')) || 0) + 1;
    const item = { seq, at: Date.now(), env };
    await s.put({ seq, ['e:' + String(seq).padStart(12, '0')]: item });
    if (!(await s.getAlarm?.())) await s.setAlarm?.(Date.now() + 24 * 3600 * 1000);
    for (const ws of this.state.getWebSockets?.() || []) { try { ws.send(JSON.stringify({ items: [{ seq, env }] })); } catch (_) {} }
    const w = this.waiters; this.waiters = []; for (const f of w) f();
    return json(200, { seq });
  }

  async collect(req, mbox, url) {
    const after = parseInt(url.searchParams.get('after') || '0', 10);
    if (!(await ownerSigned('GET', mbox, String(after), req.headers.get('x-tp-key'), req.headers.get('x-tp-ts'), req.headers.get('x-tp-sig'))))
      return json(401, { error: 'not the owner' });
    if (!this.rate(PER_MIN_MAILBOX, true)) return json(429, { error: 'slow down' });
    // a long poll: with ?wait=s (20 at most) an empty mailbox answers when something is dropped, or after s seconds
    const wait = Math.max(0, Math.min(20, parseInt(url.searchParams.get('wait') || '0', 10) || 0));
    // one answer carries envelopes up to ANSWER_BYTES (and always at least one): the rest come with the next collect
    const list = async () => {
      const out = []; let n = 0;
      for (const e of (await this.state.storage.list({ prefix: 'e:' })).values()) {
        if (e.seq <= after) continue;
        const size = JSON.stringify(e.env).length;
        if (out.length && n + size > ANSWER_BYTES) break;
        out.push({ seq: e.seq, env: e.env }); n += size;
      }
      return out;
    };
    let items = await list();
    if (!items.length && wait > 0) {
      await new Promise((res) => { const t = setTimeout(res, wait * 1000); this.waiters.push(() => { clearTimeout(t); res(); }); });
      items = await list();
    }
    return json(200, { items });
  }

  async ack(req, mbox, seq) {
    if (!(await ownerSigned('DELETE', mbox, String(seq), req.headers.get('x-tp-key'), req.headers.get('x-tp-ts'), req.headers.get('x-tp-sig'))))
      return json(401, { error: 'not the owner' });
    if (!this.rate(PER_MIN_MAILBOX, true)) return json(429, { error: 'slow down' });
    const all = await this.state.storage.list({ prefix: 'e:' });
    const gone = [...all.entries()].filter(([, e]) => e.seq <= seq).map(([k]) => k);
    if (gone.length) await this.state.storage.delete(gone);
    return json(200, { ok: true });
  }

  async listen(req, mbox, url) {
    if (req.headers.get('upgrade') !== 'websocket') return json(426, { error: 'websocket only' });
    if (!(await ownerSigned('GET', mbox, 'ws', url.searchParams.get('key'), url.searchParams.get('ts'), url.searchParams.get('sig'))))
      return json(401, { error: 'not the owner' });
    if (!this.rate(PER_MIN_MAILBOX, true)) return json(429, { error: 'slow down' });
    const pair = new WebSocketPair(); this.state.acceptWebSocket(pair[1]);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  async expire(now = Date.now()) {
    const all = await this.state.storage.list({ prefix: 'e:' });
    const old = [...all.entries()].filter(([, e]) => now - e.at > KEEP_MS).map(([k]) => k);
    if (old.length) await this.state.storage.delete(old);
  }

  async alarm() {
    await this.expire();
    if ((await this.state.storage.list({ prefix: 'e:' })).size) await this.state.storage.setAlarm(Date.now() + 24 * 3600 * 1000);
  }
}
