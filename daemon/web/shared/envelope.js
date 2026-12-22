// SPDX-License-Identifier: Apache-2.0
// Sealed envelopes, the browser side. Must match daemon/tpcrypto.py seal()/open_envelope().
import { x25519, ed25519, xchacha20poly1305, hkdf, sha256, randomBytes } from '../vendor/noble.js';
export const te = new TextEncoder(), td = new TextDecoder();
export const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
export const unb64u = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), (c) => c.charCodeAt(0));
const INFO = te.encode('trigpoint-envelope-v1');
const cat = (...a) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };
export function newX25519() { const sk = randomBytes(32); return { sk, pk: x25519.getPublicKey(sk) }; }
export function seal(recipientPub, plaintext, aad = new Uint8Array()) {
  const esk = randomBytes(32), epk = x25519.getPublicKey(esk);
  const key = hkdf(sha256, x25519.getSharedSecret(esk, recipientPub), cat(epk, recipientPub), INFO, 32);
  const n = randomBytes(24);
  return { v: 1, epk: b64u(epk), n: b64u(n), ct: b64u(xchacha20poly1305(key, n, aad).encrypt(plaintext)) };
}
export function openEnvelope(sk, env, aad = new Uint8Array()) {
  const epk = unb64u(env.epk), pk = x25519.getPublicKey(sk);
  const key = hkdf(sha256, x25519.getSharedSecret(sk, epk), cat(epk, pk), INFO, 32);
  return xchacha20poly1305(key, unb64u(env.n), aad).decrypt(unb64u(env.ct));
}
export const ed = ed25519;
export { sha256, randomBytes };
