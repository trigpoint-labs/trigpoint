// SPDX-License-Identifier: Apache-2.0
// Re-derives handoff/vectors.json with noble (independent of daemon/tpcrypto.py). Run from a folder with the noble packages installed.
import { x25519, ed25519 } from '@noble/curves/ed25519';
import { xchacha20poly1305 } from '@noble/ciphers/chacha';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { readFileSync } from 'node:fs';
const V = JSON.parse(readFileSync(process.argv[2])); const h = (s) => Uint8Array.from(Buffer.from(s, 'hex')); const x = (b) => Buffer.from(b).toString('hex');
const e = V.envelope, cat = (...a) => Uint8Array.from(a.flatMap((u) => [...u])); let bad = 0; const eq = (a, b, m) => { const ok = a === b; if (!ok) bad++; console.log(ok ? 'ok  ' : 'FAIL', m); };
eq(x(x25519.getPublicKey(h(e.recipient_sk))), e.recipient_pub, 'recipient public key');
const shared = x25519.getSharedSecret(h(e.ephemeral_sk), h(e.recipient_pub)); eq(x(shared), e.shared, 'shared secret');
const key = hkdf(sha256, shared, cat(h(e.ephemeral_pub), h(e.recipient_pub)), new TextEncoder().encode(e.info), 32); eq(x(key), e.key, 'HKDF key');
eq(x(xchacha20poly1305(key, h(e.nonce24)).encrypt(new TextEncoder().encode(e.plaintext_utf8))), e.ciphertext_with_tag, 'ciphertext');
const m = V.mailbox; eq(x(ed25519.getPublicKey(h(m.ed25519_seed))), m.ed25519_pub, 'ed25519 public key');
eq(Buffer.from(sha256(h(m.ed25519_pub)).slice(0, 16)).toString('base64url'), m.mailbox_id, 'mailbox id');
eq(x(ed25519.sign(new TextEncoder().encode(m.collect_message), h(m.ed25519_seed))), m.collect_sig, 'collect signature');
const p = V.pairing, te = new TextEncoder();
const c = sha256(cat(te.encode('trigpoint-code'), h(p.daemon_x25519_pub), h(p.phone_x25519_pub))).slice(0, 8);
eq(String(Buffer.from(c).readBigUInt64BE() % 1000000n).padStart(6, '0'), p.code, 'pairing code');
eq(x(sha256(cat(te.encode('trigpoint-pair'), h(p.daemon_x25519_pub), h(p.phone_x25519_pub)))), p.passkey_challenge, 'pairing challenge');
console.log(bad ? bad + ' FAILED' : 'all match'); process.exit(bad ? 1 : 0);
