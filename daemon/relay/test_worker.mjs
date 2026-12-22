// SPDX-License-Identifier: Apache-2.0
// Unit tests for relay/worker.js against a mock Durable Object storage. Run: node relay/test_worker.mjs
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
if (!globalThis.crypto) globalThis.crypto = webcrypto;
import worker, { Mailbox, mailboxId, ownerSigned, isEnvelope } from './worker.js';

class MockStorage {
  constructor() { this.m = new Map(); this.alarmAt = null; }
  async get(k) { return this.m.get(k); }
  async put(k, v) { if (typeof k === 'object') { for (const [a, b] of Object.entries(k)) this.m.set(a, structuredClone(b)); } else this.m.set(k, structuredClone(v)); }
  async delete(ks) { for (const k of [].concat(ks)) this.m.delete(k); }
  async list({ prefix }) { return new Map([...this.m.entries()].filter(([k]) => k.startsWith(prefix)).sort(([a], [b]) => (a < b ? -1 : 1))); }
  async getAlarm() { return this.alarmAt; }
  async setAlarm(t) { this.alarmAt = t; }
}
class MockState { constructor() { this.storage = new MockStorage(); this.sockets = []; } getWebSockets() { return this.sockets; } acceptWebSocket(ws) { this.sockets.push(ws); } }
class MockNamespace {
  constructor() { this.objs = new Map(); }
  idFromName(n) { return n; }
  get(id) { if (!this.objs.has(id)) this.objs.set(id, new Mailbox(new MockState(), {})); const o = this.objs.get(id); return { fetch: (u, init) => o.fetch(u instanceof Request ? u : new Request(u, init)) }; }
}

const b64u = (b) => Buffer.from(b).toString('base64url');
async function owner() {
  const kp = await crypto.subtle.generateKey({ name: 'Ed25519' }, true, ['sign', 'verify']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('raw', kp.publicKey));
  const id = await mailboxId(pub);
  const sign = async (method, arg, ts = Math.floor(Date.now() / 1000)) => {
    const sig = new Uint8Array(await crypto.subtle.sign({ name: 'Ed25519' }, kp.privateKey, new TextEncoder().encode(`${method} /m/${id} ${arg} ${ts}`)));
    return { 'x-tp-key': b64u(pub), 'x-tp-ts': String(ts), 'x-tp-sig': b64u(sig) };
  };
  return { id, pub, sign };
}
const ENV = (n = 'x') => ({ v: 1, epk: 'AAAA', n: 'BBBB', ct: n });
const env = { MAILBOX: new MockNamespace() };
const call = (method, path, { headers = {}, body, ip = '1.2.3.4' } = {}) =>
  worker.fetch(new Request('https://relay.trigpoint.xyz' + path, { method, headers: { 'cf-connecting-ip': ip, ...headers }, body }), env);

let pass = 0; const t = async (name, fn) => { await fn(); pass++; console.log('ok  ', name); };

await t('mailbox id is first 16 bytes of sha256 of the key, base64url', async () => {
  const pub = new Uint8Array(32).fill(7);
  const want = b64u(new Uint8Array(await crypto.subtle.digest('SHA-256', pub)).slice(0, 16));
  assert.equal(await mailboxId(pub), want); assert.equal(want.length, 22);
});

await t('only well-formed envelopes are accepted', async () => {
  assert.ok(isEnvelope(ENV()));
  assert.ok(!isEnvelope({ ...ENV(), plain: 'hello' }));
  assert.ok(!isEnvelope({ v: 2, epk: 'a', n: 'b', ct: 'c' }));
  const o = await owner();
  assert.equal((await call('PUT', `/m/${o.id}`, { body: '{"note":"plaintext"}' })).status, 400);
  assert.equal((await call('PUT', `/m/${o.id}`, { body: 'not json' })).status, 400);
});

await t('drop, collect with owner signature, ack', async () => {
  const o = await owner();
  for (const n of ['a', 'b', 'c']) assert.equal((await call('PUT', `/m/${o.id}`, { body: JSON.stringify(ENV(n)) })).status, 200);
  const r = await call('GET', `/m/${o.id}?after=0`, { headers: await o.sign('GET', '0') });
  assert.equal(r.status, 200); const { items } = await r.json();
  assert.deepEqual(items.map((i) => i.env.ct), ['a', 'b', 'c']); assert.deepEqual(items.map((i) => i.seq), [1, 2, 3]);
  const r2 = await call('GET', `/m/${o.id}?after=2`, { headers: await o.sign('GET', '2') });
  assert.deepEqual((await r2.json()).items.map((i) => i.seq), [3]);
  assert.equal((await call('DELETE', `/m/${o.id}/2`, { headers: await o.sign('DELETE', '2') })).status, 200);
  const r3 = await call('GET', `/m/${o.id}?after=0`, { headers: await o.sign('GET', '0') });
  assert.deepEqual((await r3.json()).items.map((i) => i.seq), [3]);
  assert.equal(r.headers.get('access-control-allow-origin'), '*');
});

await t('collect refuses: no signature, wrong key, stale time, signature for another arg', async () => {
  const o = await owner(), other = await owner();
  await call('PUT', `/m/${o.id}`, { body: JSON.stringify(ENV()) });
  assert.equal((await call('GET', `/m/${o.id}?after=0`)).status, 401);
  const wrong = await other.sign('GET', '0'); // valid signature, but the key doesn't hash to this mailbox
  assert.equal((await call('GET', `/m/${o.id}?after=0`, { headers: wrong })).status, 401);
  const stale = await o.sign('GET', '0', Math.floor(Date.now() / 1000) - 400);
  assert.equal((await call('GET', `/m/${o.id}?after=0`, { headers: stale })).status, 401);
  const otherArg = await o.sign('GET', '5');
  assert.equal((await call('GET', `/m/${o.id}?after=0`, { headers: otherArg })).status, 401);
  const ackAsGet = await o.sign('GET', '1');
  assert.equal((await call('DELETE', `/m/${o.id}/1`, { headers: ackAsGet })).status, 401);
});

await t('size and waiting limits', async () => {
  const o = await owner();
  const big = JSON.stringify(ENV('x'.repeat(65 * 1024)));
  assert.equal((await call('PUT', `/m/${o.id}`, { body: big })).status, 413);
  const box = env.MAILBOX.objs.get('m:' + o.id) || (env.MAILBOX.get('m:' + o.id), env.MAILBOX.objs.get('m:' + o.id));
  box.hits = []; box.rate = () => true; // isolate the waiting limit from the rate limit
  for (let i = 0; i < 200; i++) await box.drop(new Request('https://do/m/' + o.id, { method: 'PUT', body: JSON.stringify(ENV(String(i))) }));
  const full = await box.drop(new Request('https://do/m/' + o.id, { method: 'PUT', body: JSON.stringify(ENV('one more')) }));
  assert.equal(full.status, 429);
});

await t('envelopes older than seven days are deleted', async () => {
  const o = await owner();
  await call('PUT', `/m/${o.id}`, { body: JSON.stringify(ENV('old')) });
  const box = env.MAILBOX.objs.get('m:' + o.id);
  await box.expire(Date.now() + 8 * 24 * 3600 * 1000);
  const r = await call('GET', `/m/${o.id}?after=0`, { headers: await o.sign('GET', '0') });
  assert.deepEqual((await r.json()).items, []);
  assert.ok(box.state.storage.alarmAt, 'an alarm was set to clear old envelopes');
});

await t('rate limit per sender per mailbox: one sender can\'t crowd out another (round 4 L2)', async () => {
  const o = await owner(); let last;
  for (let i = 0; i < 25; i++) last = await call('PUT', `/m/${o.id}`, { body: JSON.stringify(ENV()), ip: '9.9.9.9' });
  assert.equal(last.status, 429);
  assert.equal((await call('PUT', `/m/${o.id}`, { body: JSON.stringify(ENV()), ip: '9.9.9.10' })).status, 200);
});

await t('unsigned collects never spend the owner\'s rate (round 2 RT-L7)', async () => {
  const o = await owner();
  for (let i = 0; i < 125; i++) await call('GET', `/m/${o.id}?after=0`, { ip: '8.8.' + (i % 50) + '.1' });
  const r = await call('GET', `/m/${o.id}?after=0`, { headers: await o.sign('GET', '0') });
  assert.equal(r.status, 200);
});

await t('one answer carries 256 KB at most, and at least one envelope: a big drop never wedges a mailbox (round 3 M1)', async () => {
  const o = await owner();
  for (let i = 0; i < 6; i++) assert.equal((await call('PUT', `/m/${o.id}`, { body: JSON.stringify(ENV('x'.repeat(60000))), ip: '7.7.7.' + i })).status, 200);
  let after = 0, seen = 0;
  while (seen < 6) {
    const r = await call('GET', `/m/${o.id}?after=${after}`, { headers: await o.sign('GET', String(after)) });
    const items = (await r.json()).items; assert.ok(items.length >= 1 && items.length <= 4);
    seen += items.length; after = items[items.length - 1].seq;
  }
});

await t('bad paths and bad mailbox ids are 404; unknown methods 405', async () => {
  assert.equal((await call('GET', '/')).status, 404);
  assert.equal((await call('GET', '/m/short')).status, 404);
  const o = await owner();
  assert.equal((await call('POST', `/m/${o.id}`, { body: '{}' })).status, 405);
  assert.equal((await call('OPTIONS', `/m/${o.id}`)).status, 204);
});

await t('websocket needs the upgrade header and the owner signature', async () => {
  const o = await owner();
  assert.equal((await call('GET', `/m/${o.id}/ws`)).status, 426);
  assert.equal((await call('GET', `/m/${o.id}/ws?key=x&ts=1&sig=y`, { headers: { upgrade: 'websocket' } })).status, 401);
});

await t('the relay never sees plaintext: what it stores is exactly the sealed envelope', async () => {
  const o = await owner(); const e = ENV('c2VhbGVk');
  await call('PUT', `/m/${o.id}`, { body: JSON.stringify(e) });
  const box = env.MAILBOX.objs.get('m:' + o.id);
  const stored = [...(await box.state.storage.list({ prefix: 'e:' })).values()][0];
  assert.deepEqual(Object.keys(stored).sort(), ['at', 'env', 'seq']); assert.deepEqual(stored.env, e);
});

await t('ownerSigned is false on garbage input, never throws', async () => {
  assert.equal(await ownerSigned('GET', 'x', '0', '!!', 'abc', '??'), false);
  assert.equal(await ownerSigned('GET', 'x', '0', undefined, undefined, undefined), false);
});

await t('the same mailboxes under /relay/ on the phone page\'s host; nothing else there', async () => {
  const o = await owner();
  assert.equal((await call('PUT', `/relay/m/${o.id}`, { body: JSON.stringify(ENV('p')) })).status, 200);
  const r = await call('GET', `/m/${o.id}?after=0`, { headers: await o.sign('GET', '0') });
  assert.deepEqual((await r.json()).items.map((i) => i.env.ct), ['p']);
  const r2 = await call('GET', `/relay/m/${o.id}?after=0`, { headers: await o.sign('GET', '0') });
  assert.equal(r2.status, 200);
  assert.equal((await call('GET', `/relay/x/${o.id}`)).status, 404);
  assert.equal((await call('GET', `/relayx/m/${o.id}?after=0`)).status, 404);
});

await t('a long poll answers as soon as something is dropped', async () => {
  const o = await owner(); const t0 = Date.now();
  const pending = call('GET', `/m/${o.id}?after=0&wait=5`, { headers: await o.sign('GET', '0') });
  await new Promise((r) => setTimeout(r, 200));
  await call('PUT', `/m/${o.id}`, { body: JSON.stringify(ENV('lp')) });
  const r = await pending; const { items } = await r.json();
  assert.deepEqual(items.map((i) => i.env.ct), ['lp']); assert.ok(Date.now() - t0 < 3000);
  const t1 = Date.now(); const r2 = await call('GET', `/m/${o.id}?after=1&wait=1`, { headers: await o.sign('GET', '1') });
  assert.deepEqual((await r2.json()).items, []); assert.ok(Date.now() - t1 >= 900);
});

console.log(`\n${pass} passed`);
