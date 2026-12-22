# SPDX-License-Identifier: Apache-2.0
"""Fixed test vectors for the sealed envelope, the pairing code and the mailbox ID, from daemon/tpcrypto.py.
Cross-checked against noble (an independent implementation) by handoff/check_vectors.mjs."""
import json, sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'daemon'))
import tpcrypto as C, hashlib
rsk = bytes(range(1, 33)); rpk = C.x25519_public(rsk)
esk = bytes(range(101, 133)); epk = C.x25519_public(esk)
n = bytes(range(200, 224))
pt = json.dumps({'t': 'proposal.new', 'id': '0003', 'title': 'Watch model retirement pages every week'}, separators=(',', ':')).encode()
key = C.hkdf(C.x25519(esk, rpk), epk + rpk, C.ENV_INFO)
ct = C.xchacha20poly1305_seal(key, n, pt)
assert C.open_envelope(rsk, {'v': 1, 'epk': C.b64u(epk), 'n': C.b64u(n), 'ct': C.b64u(ct)}) == pt
ed_seed = bytes(range(50, 82)); ed_pub = C.ed25519_public(ed_seed)
dx, px = C.x25519_public(bytes(range(7, 39))), C.x25519_public(bytes(range(9, 41)))
code = int.from_bytes(hashlib.sha256(b'trigpoint-code' + dx + px).digest()[:8], 'big') % 1000000
ts = 1795723700; msg = f'GET /m/{C.b64u(C.sha256(ed_pub)[:16])} 0 {ts}'.encode()
V = {
 'envelope': {'info': C.ENV_INFO.decode(), 'salt': 'epk || recipient_pub', 'recipient_sk': rsk.hex(), 'recipient_pub': rpk.hex(),
              'ephemeral_sk': esk.hex(), 'ephemeral_pub': epk.hex(), 'shared': C.x25519(esk, rpk).hex(), 'key': key.hex(),
              'nonce24': n.hex(), 'plaintext_utf8': pt.decode(), 'ciphertext_with_tag': ct.hex(),
              'wire': {'v': 1, 'epk': C.b64u(epk), 'n': C.b64u(n), 'ct': C.b64u(ct)}},
 'mailbox': {'ed25519_seed': ed_seed.hex(), 'ed25519_pub': ed_pub.hex(), 'mailbox_id': C.b64u(C.sha256(ed_pub)[:16]),
             'collect_message': msg.decode(), 'collect_sig': C.ed25519_sign(ed_seed, msg).hex()},
 'pairing': {'daemon_x25519_pub': dx.hex(), 'phone_x25519_pub': px.hex(), 'code': '%06d' % code,
             'code_rule': "sha256('trigpoint-code' || daemon_x || phone_x)[:8] as big-endian int, mod 1e6, 6 digits",
             'passkey_challenge': C.sha256(b'trigpoint-pair' + dx + px).hex(), 'challenge_rule': "sha256('trigpoint-pair' || daemon_x || phone_x)"},
}
json.dump(V, open(os.path.join(os.path.dirname(__file__), 'vectors.json'), 'w'), indent=1); print('ok', V['pairing']['code'])
