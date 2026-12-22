# SPDX-License-Identifier: Apache-2.0
import sys, os, json, subprocess, unittest
import kit  # noqa: F401  (paths)
from trigpoint_daemon import tpcrypto as C
H = bytes.fromhex
PT = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
class Vectors(unittest.TestCase):
    def setUp(self):
        import shutil, tempfile
        self.tmp = tempfile.mkdtemp(prefix='tpd-crypto-')
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_x25519_rfc7748(self):
        a = H('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a'); b = H('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')
        self.assertEqual(C.x25519_public(a).hex(), '8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a')
        self.assertEqual(C.x25519_public(b).hex(), 'de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f')
        self.assertEqual(C.x25519(a, C.x25519_public(b)).hex(), '4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742')
    def test_chacha_aead_rfc8439(self):
        key = bytes(range(0x80, 0xa0)); nonce = H('070000004041424344454647'); aad = H('50515253c0c1c2c3c4c5c6c7')
        box = C.chacha20poly1305_seal(key, nonce, PT, aad)
        self.assertEqual(box[-16:].hex(), '1ae10b594f09e26a7e902ecbd0600691')
        self.assertEqual(C.chacha20poly1305_open(key, nonce, box, aad), PT)
    def test_hchacha20(self):
        self.assertEqual(C.hchacha20(bytes(range(32)), H('000000090000004a0000000031415927')).hex(),
                         '82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc')
    def test_xchacha_aead_draft(self):
        key = bytes(range(0x80, 0xa0)); nonce = bytes(range(0x40, 0x58)); aad = H('50515253c0c1c2c3c4c5c6c7')
        box = C.xchacha20poly1305_seal(key, nonce, PT, aad)
        self.assertEqual(box[-16:].hex(), 'c0875924c1c7987947deafd8780acf49')
        with self.assertRaises(ValueError): C.xchacha20poly1305_open(key, nonce, box[:-1] + bytes([box[-1] ^ 1]), aad)
    def test_ed25519_rfc8032(self):
        sk = H('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
        self.assertEqual(C.ed25519_public(sk).hex(), 'd75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        sig = C.ed25519_sign(sk, b'')
        self.assertEqual(sig.hex(), 'e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
        self.assertTrue(C.ed25519_verify(C.ed25519_public(sk), b'', sig))
        self.assertFalse(C.ed25519_verify(C.ed25519_public(sk), b'x', sig))
    def test_jcs(self):
        self.assertEqual(C.jcs({'b': 2, 'a': 'é', 'c': [True, None]}), '{"a":"é","b":2,"c":[true,null]}'.encode())
    def test_p256_against_node(self):
        js = ("const c=require('crypto');const {privateKey,publicKey}=c.generateKeyPairSync('ec',{namedCurve:'P-256'});"
              "const s=c.sign('sha256',Buffer.from('decision'),privateKey);const j=publicKey.export({format:'jwk'});"
              "console.log(JSON.stringify({x:j.x,y:j.y,s:s.toString('hex')}))")
        for _ in range(3):
            o = json.loads(subprocess.check_output(['node', '-e', js]))
            Q = (int.from_bytes(C.unb64u(o['x']), 'big'), int.from_bytes(C.unb64u(o['y']), 'big'))
            sig = H(o['s'])
            self.assertTrue(C.p256_verify(Q, b'decision', sig))
            self.assertFalse(C.p256_verify(Q, b'decisioN', sig))
    def test_envelopes_cross_with_browser_code(self):
        sk, pk = C.x25519_keypair()
        here = os.path.dirname(os.path.abspath(__file__)); web = os.path.join(here, '..', 'web')
        js = f"""import {{ seal, openEnvelope, unb64u, b64u, te, td }} from '{web}/shared/envelope.js';
const env = seal(unb64u('{C.b64u(pk)}'), te.encode('from the phone'), te.encode('aad'));
const back = JSON.parse(process.argv[2] || 'null');
let opened = null;
if (back) opened = td.decode(openEnvelope(unb64u(back.sk), back.env, te.encode('aad')));
console.log(JSON.stringify({{ env, opened }}));"""
        envjs = os.path.join(self.tmp, 'env_test.mjs'); open(envjs, 'w').write(js)
        o = json.loads(subprocess.check_output(['node', envjs]))
        self.assertEqual(C.open_envelope(sk, o['env'], b'aad'), b'from the phone')
        sk2, pk2 = C.x25519_keypair()
        env = C.seal(pk2, b'from the daemon', b'aad')
        o = json.loads(subprocess.check_output(['node', envjs, json.dumps({'sk': C.b64u(sk2), 'env': env})]))
        self.assertEqual(o['opened'], 'from the daemon')
    def test_ed25519_against_noble(self):
        here = os.path.dirname(os.path.abspath(__file__)); web = os.path.join(here, '..', 'web')
        js = f"""import {{ ed, b64u, te }} from '{web}/shared/envelope.js';
const sk = new Uint8Array(32).fill(7); console.log(JSON.stringify({{ pk: b64u(ed.getPublicKey(sk)), sig: b64u(ed.sign(te.encode('collect /m/abc'), sk)) }}));"""
        edjs = os.path.join(self.tmp, 'ed_test.mjs'); open(edjs, 'w').write(js)
        o = json.loads(subprocess.check_output(['node', edjs]))
        self.assertEqual(C.b64u(C.ed25519_public(bytes([7] * 32))), o['pk'])
        self.assertTrue(C.ed25519_verify(C.unb64u(o['pk']), b'collect /m/abc', C.unb64u(o['sig'])))
if __name__ == '__main__': unittest.main(verbosity=2)
