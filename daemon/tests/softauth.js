// SPDX-License-Identifier: Apache-2.0
// A software WebAuthn authenticator for tests (ES256). Usage: node softauth.js '<json request>'
const c = require('crypto'); const fs = require('fs');
const req = JSON.parse(process.argv[2]); const store = req.store; let st = fs.existsSync(store) ? JSON.parse(fs.readFileSync(store)) : null;
const b64u = (b) => Buffer.from(b).toString('base64url'); const sha = (b) => c.createHash('sha256').update(b).digest();
const enc = (n, mt) => n < 24 ? Buffer.from([mt << 5 | n]) : n < 256 ? Buffer.from([mt << 5 | 24, n]) : Buffer.from([mt << 5 | 25, n >> 8, n & 255]);
const cb = { map: (o) => Buffer.concat([enc(o.length, 5), ...o.flat()]), int: (n) => n >= 0 ? enc(n, 0) : enc(-1 - n, 1), bytes: (b) => Buffer.concat([enc(b.length, 2), b]), text: (t) => Buffer.concat([enc(Buffer.byteLength(t), 3), Buffer.from(t)]) };
if (req.op === 'create') {
  const { privateKey, publicKey } = c.generateKeyPairSync('ec', { namedCurve: 'P-256' }); const j = publicKey.export({ format: 'jwk' });
  const id = c.randomBytes(16);
  const cose = cb.map([[cb.int(1), cb.int(2)], [cb.int(3), cb.int(-7)], [cb.int(-1), cb.int(1)], [cb.int(-2), cb.bytes(Buffer.from(j.x, 'base64url'))], [cb.int(-3), cb.bytes(Buffer.from(j.y, 'base64url'))]]);
  const ad = Buffer.concat([sha(req.rpId), Buffer.from([0x45]), Buffer.from([0, 0, 0, 0]), Buffer.alloc(16), Buffer.from([0, 16]), id, cose]);
  const cd = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: req.challenge, origin: req.origin }));
  const att = cb.map([[cb.text('fmt'), cb.text('none')], [cb.text('attStmt'), cb.map([])], [cb.text('authData'), cb.bytes(ad)]]);
  fs.writeFileSync(store, JSON.stringify({ id: b64u(id), key: privateKey.export({ format: 'pem', type: 'pkcs8' }), count: 0 }));
  console.log(JSON.stringify({ id: b64u(id), attestationObject: b64u(att), clientDataJSON: b64u(cd) }));
} else {
  st.count++; fs.writeFileSync(store, JSON.stringify(st));
  const ad = Buffer.concat([sha(req.rpId), Buffer.from([0x05]), Buffer.from([0, 0, 0, st.count])]);
  const cd = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: req.challenge, origin: req.origin }));
  const sig = c.sign('sha256', Buffer.concat([ad, sha(cd)]), st.key);
  console.log(JSON.stringify({ cred: st.id, authenticatorData: b64u(ad), clientDataJSON: b64u(cd), signature: b64u(sig) }));
}
