# Test vectors: sources and licences

SPDX-License-Identifier: CC-BY-4.0

This file covers the vectors added for the approval kinds (PREREG D13) and SIG-1's torsion vector. The older files in this folder are
described in the tests that read them. Licence texts that must travel with copied material are in
[LICENSES/](LICENSES/).

## rfc6979-a.2.5-p256-sha256-test-vectors.json

RFC 6979, "Deterministic Usage of the Digital Signature Algorithm (DSA) and Elliptic Curve Digital Signature
Algorithm (ECDSA)", appendix A.2.5 (ECDSA, 256 Bits (Prime Field)): the private key x, the public key (Ux, Uy) and
the two SHA-256 signatures, for the messages "sample" and "test" (k, r and s for each). Copied from
https://www.rfc-editor.org/rfc/rfc6979.txt (SHA-256 of the text file read:
456e8f17558fdbd206f968b96fc6f1b4a71ea331ab30ad17f711ab3adaa7d701). The RFC is copyright 2013 IETF Trust and is subject to
BCP 78 and the IETF Trust's Legal Provisions Relating to IETF Documents; the file holds only its published test
values, with the RFC named as their source.

`tests/test_p256.py` checks that the test signer reproduces k, r and s for both messages, and that `p256.verify`
accepts both signatures and refuses changed ones.

## wycheproof-ecdsa_secp256r1_sha256_test.json

Project Wycheproof, `testvectors_v1/ecdsa_secp256r1_sha256_test.json`: ECDSA over secp256r1 (P-256) with SHA-256,
DER-encoded signatures (the `EcdsaVerify` schema; not the `_p1363_` file). Copied byte for byte.

- Source: https://github.com/C2SP/wycheproof, commit 65ca494727a52944c204441c860b039e6786b99b.
- Licence: Apache License 2.0 (Wycheproof's LICENSE; the same text as this repository's own LICENSE file). Wycheproof
  has no NOTICE file, and the vector file is copied unmodified and carries no notice of its own.
- SHA-256 of the file: 182db4f3e230f6f9fa9f800d2a614dede30284b8e8438bbfe1171905402e9332.
- Cases: 484 in 113 groups: 174 "valid", 310 "invalid", 0 "acceptable".

Every case gives its stated result: each "valid" case is accepted and each "invalid" case is refused
(`tests/test_p256.py`, class `Wycheproof`).

**The "acceptable" rule.** This file has no "acceptable" case. The rule, if a later copy has some: an acceptable case
is judged by the same rule as every case (strict DER, r and s in [1, n-1], the key a valid 65-byte point, and the
signature equation holds), so an acceptable case flagged `BerEncodedSignature`, `MissingZero` or `InvalidEncoding`
must be refused. The test fails on any other acceptable case, so that a decision for it is written here before the
file is updated.

## ed25519-torsion-r.json

This repository's own vector for SPEC.md SIG-1, made from a published string with `trigpoint_disc/ed25519.py`
(`tests/test_n9fix.py` makes it again and compares): a test key of order L (its seed is SHA-256 of `seed_label`), a
message, and a signature whose R is [r]B + T, where r is RFC 8032's nonce for that message and T is a point of order
8. The cofactorless check of SIG-1 refuses it and the cofactored equation accepts it; `honest_signature` is RFC
8032's own signature of the same message by the same key, which both accept. `tools/interop_go.py` runs both through
Go's `golang.org/x/mod/sumdb/note` (Go's `crypto/ed25519`), which gives the same answers. No licence beyond this
repository's own applies.

## OpenSSL cross-check (no file)

`tools/interop_openssl_p256.py` makes keys and signatures with OpenSSL and with this repository's code and checks
that each side accepts the other's, and that both refuse a one-bit change in either signature, the message or the
public key (in X or Y; OpenSSL takes the hybrid 0x06 / 0x07 prefix as the same key, which this format refuses). The
test suite runs it at 50 rounds; it runs at 1,000 by hand. No keys are kept: they live in a temporary folder that the
tool removes.

## webauthn-es256-assertions.json

Nineteen published WebAuthn ES256 assertions from two test suites, each with the registration it belongs to
(credential ID, the credential's COSE key and the 65-byte point taken from it, RP ID, origin) and the challenge.
Fields are hex; the authenticatorData, clientDataJSON and signature bytes are exactly as published. Each case has
`expect`: "ok", or the `approval.py` check code that refuses it under this format's rules (UV required, crossOrigin
absent or false). In every case the signature itself holds over authenticatorData || SHA-256(clientDataJSON) under
the registered key, so a refusal is the rule's and not the signature's (`tests/test_approval_kinds.py`, class
`WebAuthnPublished`). The challenge is the one the assertion's clientDataJSON carries, as the source suites check
it; the challenge check is therefore exercised by the synthetic tamper set, and everything else by these cases.

**java-webauthn-server test suite** (Yubico): https://github.com/Yubico/java-webauthn-server, file
`webauthn-server-core/src/test/scala/com/yubico/webauthn/test/RealExamples.scala`, commit
3a7edfb2609696808e8daad2508115bd43d88d3f. Licence: BSD-2-Clause, copyright Yubico AB; the repository's COPYING at
that commit, byte for byte, is in [LICENSES/java-webauthn-server-COPYING.txt](LICENSES/java-webauthn-server-COPYING.txt)
(it also carries a BSD-3-Clause notice of Google Inc. for other code in that repository). All 18 ES256 examples of
the file that have an assertion (the others are RSA, EdDSA, ML-DSA, or have no assertion). For each, the credential
ID, COSE key, RP ID and origin come from the example's registration (its attestationObject and clientDataJSON),
and the credential ID there equals the assertion's.

Whether the source states a real authenticator: the source file is named `RealExamples`, and it names each example
after the authenticator that made it. Each attestation statement in the source (not copied here, and its chain not
checked by these tests) carries a certificate under the root this table names.

| Case | Authenticator named by the source | Attestation root in the source | Flags | expect |
|---|---|---|---|---|
| YubiKeyNeo | YubiKey NEO | Yubico U2F Root CA Serial 457200631 | UP | uv |
| YubiKey4 | YubiKey 4 | Yubico U2F Root CA Serial 457200631 | UP | uv |
| YubiKey5 | YubiKey 5 | Yubico U2F Root CA Serial 457200631 | UP | uv |
| YubiKey5Nfc | YubiKey 5 NFC | Yubico U2F Root CA Serial 457200631 | UP | uv |
| YubiKey5NfcPost5cNfc | YubiKey 5 NFC (later firmware) | Yubico U2F Root CA Serial 457200631 | UP | uv |
| YubiKey5cNfc | YubiKey 5C NFC | Yubico U2F Root CA Serial 457200631 | UP | uv |
| YubiKey5Nano | YubiKey 5 Nano | Yubico U2F Root CA Serial 457200631 | UP, UV | ok |
| YubiKey5Ci | YubiKey 5Ci | Yubico U2F Root CA Serial 457200631 | UP | uv |
| SecurityKey | Security Key by Yubico | Yubico U2F Root CA Serial 457200631 | UP | uv |
| SecurityKey2 | Security Key by Yubico (second model) | Yubico U2F Root CA Serial 457200631 | UP | uv |
| SecurityKeyNfc | Security Key NFC by Yubico | Yubico U2F Root CA Serial 457200631 | UP | uv |
| AppleAttestationIos | Apple platform authenticator, iOS | Apple WebAuthn Root CA (via Apple WebAuthn CA 1) | UP, UV | ok |
| AppleAttestationMacos | Apple platform authenticator, macOS | Apple WebAuthn Root CA (via Apple WebAuthn CA 1) | UP, UV | ok |
| Yubikey5ciFips | YubiKey 5Ci FIPS | Yubico U2F Root CA Serial 457200631 | UP | uv |
| YubikeyBio_5_5_4 | YubiKey Bio, firmware 5.5.4 | Yubico U2F Root CA Serial 457200631 | UP, UV | ok |
| YubikeyBio_5_5_5 | YubiKey Bio, firmware 5.5.5 | Yubico U2F Root CA Serial 457200631 | UP, UV | ok |
| LargeBlobWrite | not named (a largeBlob write at localhost) | none (no attestation certificate) | UP, UV | ok |
| LargeBlobRead | not named (a largeBlob read at localhost) | none (no attestation certificate) | UP, UV | ok |

The YubiKey examples at RP ID example.com sign clientDataJSON the suite wrote by hand (challenge "CHALLENGE"); the
key's signature over it is still the key's. The real-device examples with UV clear are refused `uv` by this
format's rule (an approval needs user verification); their signatures hold.

**py_webauthn test suite**: https://github.com/duo-labs/py_webauthn, file
`tests/test_verify_authentication_response.py`, test `test_verify_authentication_response_with_EC2_public_key`,
commit c9ba2b7dad6b76bec89e44c76c8ed81fc43287bb. Licence: BSD-3-Clause, copyright Duo Security, Inc.; text in
[LICENSES/py_webauthn-BSD-3-Clause.txt](LICENSES/py_webauthn-BSD-3-Clause.txt) (the project's LICENSE at that commit,
byte for byte). RP ID localhost, origin http://localhost:5000, flags UP only, a 64-byte challenge, sign count 78:
"uv". The source does not say which authenticator made it.

Challenges that are not 32 bytes are checked with `approval.check_webauthn_assertion(challenge, ...)`, the same
checks as `check_webauthn_es256` without the 32-byte rule for H. The Apple iOS, Apple macOS and YubiKey Bio 5.5.4
assertions have 32-byte challenges, and pass `check_webauthn_es256` itself with the challenge standing as H.

The tamper set (UV clear, UP clear, wrong origin, wrong rpId, wrong challenge, type webauthn.create, signature over
other bytes, another credential, a key whose fingerprint does not match) is synthetic: made in memory by the test
signer `trigpoint_disc/p256_sign.py` with keys derived from fixed strings, and never written to disk.

## rfc8554-appendix-f.json

RFC 8554, "Leighton-Micali Hash-Based Signatures", Appendix F: test case 1 (HSS, L = 2, both levels
LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8) and test case 2 (HSS, L = 2, top level LMS_SHA256_M32_H10 with
LMOTS_SHA256_N32_W4, bottom level LMS_SHA256_M32_H5 with LMOTS_SHA256_N32_W8): the HSS public key, the message and
the HSS signature of each, as hex. The RFC is copyright 2019 IETF Trust and is subject to BCP 78 and the IETF
Trust's Legal Provisions Relating to IETF Documents; the file holds only its published test values, with the RFC
named as their source.

Where the values came from, exactly: not from the RFC's text, which was not read for this file (the build that
added it had no network beyond one clone). They are the hex strings of the file `tools/lms/rfc8554.json` in
https://github.com/mortiseagentvault/mortise at commit 8d69fc5fe287a5cb68e9ee61de26a4e8560230ea (SHA-256 of that file:
17535edf82c00bb6f4357cfcdac2247e5de3c5e6d143d92d261ed523c6c22685), copied field for field (`case`, `public_key`,
`message`, `signature`), with that file's own source line kept as `mortise_source`: it says it took them from
cisco/hash-sigs `test_testvector.c` and that test case 2 matches RustCrypto's `lms` known-answer test. That project's
licence is MIT; its text, byte for byte, is in [LICENSES/mortise-MIT.txt](LICENSES/mortise-MIT.txt).

What rests on them without the RFC's text: each signature holds under its key with `trigpoint_disc/hss.py`, written
from the RFC's algorithms, and with a reviewer's own RFC 8554 implementation, written separately; a wrong digit in a
signature, key or message would break that. And a reviewer, typing from memory of the RFC before reading this file,
wrote down case 1's whole public key, both messages (the Tenth and Ninth Amendments to the United States
Constitution, each ending in a newline), the first 44 bytes of each signature (Nspk, the top level's q, its LM-OTS
type and C) and each bottom-level public key; every one matched this file, and the leaf indices matched (q = 5 and 10
in case 1, 3 and 4 in case 2). Case 2's public key was not recalled. A comparison with the RFC's own text is still
to be made, with network.

`tests/test_pq.py` checks that both cases pass `hss.verify` with the leaf indices they name (top level q = 5 and
bottom q = 10 in case 1, q = 3 and q = 4 in case 2), that one bit changed in each field of a signature, in the key
or in the message makes each fail, and that `hss.check_h10x2`, the format's kind, refuses both (neither is two
levels of H10 with W4).

The format's own HSS signatures in the tests are made by a test-only signer, `tests/hss_signer.py`, from keys
derived from published strings, in memory; one test writes two of them to a temporary folder, which it removes,
to give them to `trigpoint-disc add-pq`. It is not a tool of this repository.
