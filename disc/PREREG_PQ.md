# Pre-registration: post-quantum approval reservations and an HSS verifier

SPDX-License-Identifier: CC-BY-4.0

Registered 6 Dec 2026, before any code of this build is written. Branch `pq` of the disc library, from main at
94fcfee (v0.1-rc3). Source: the owner's decision of 6 Dec 2026 (a hash-based post-quantum signature on owner
decisions, always beside a classical one, never alone) and the build brief of the same day. A near miss is a fail.
Amendments are dated and say why.

## What this build adds

1. `approval_pq`, an optional member of a decided row's data (roles, change, accept, decline), beside `approval`,
   over the same decision hash H: `{kind: "hss-sha256-h10x2", key: <fingerprint>, sig: <canonical base64>}`. A row's
   statement (and every digest of it) is its data without `decision`, `approval` and `approval_pq`. An
   `approval_pq` never approves anything alone: its row must carry a classical `approval` that holds.
2. The kind `hss-sha256-h10x2`: RFC 8554 HSS, L = 2, both levels LMS_SHA256_M32_H10 (type 6) with
   LMOTS_SHA256_N32_W4 (type 3). Key: the 60 HSS public key bytes, fingerprint by APR-2's rule over them. Signature:
   the HSS signature bytes. Any other L, LMS type or LMOTS type is refused.
3. `pq` in the roles statement (owner-signed, part of the statement): `key`, a key entry of that kind, and
   `required_for`, decision items among `change`, `roles`, `accept`, `decline` (default `["change", "roles"]`).
4. The index rules: per HSS key, strictly rising indices (q1 * 1024 + q2); the top level's last leaf (the last
   1,024 indices) signs only a roles decision that replaces the pq key.
5. Reporting: "PQ-locked since row N", in the full report and in `--json`; nothing new for a disc with no `pq`.
6. The verifier, `trigpoint_disc/hss.py`, standard library only (hashlib), RFC 8554 sections 4.6, 5.4.2 and 6.3.
7. The writer records `approval_pq` exactly as given, refuses a decision of a required item without one, and never
   makes one.

The rule identifiers, fixed now:

- **PQ-1** the key: a key entry of kind `hss-sha256-h10x2`, its 60 bytes, L, the two types, its fingerprint.
- **PQ-2** the signature: `approval_pq`'s fields, the signature's form (5,076 bytes, Nspk = 1, every type the
  kind's) and its RFC 8554 verification over H by the key.
- **PQ-3** `pq` in a roles statement: its form, `required_for` (which holds `roles`), once set never dropped, and
  a pq key once replaced never named again.
- **PQ-4** which rows carry `approval_pq` (every decision of an item in `required_for` of the roles judging it),
  by which key (the pq key of those roles), and only beside a classical approval that holds.
- **PQ-5** per pq key, strictly rising indices within each log, and no index used twice in the disc.
- **PQ-6** the top level's last leaf signs only a roles decision that replaces the pq key.

## Pass lines

- **V1, the vectors.** RFC 8554 Appendix F test cases 1 and 2, in `tests/vectors/` with their source and licence,
  pass the general verifier (`hss.verify`, which reads any SHA-256 M32/N32 LMS and LM-OTS type); each fails with
  one bit changed in its signature (at least one position in every field), its public key or its message. Both are
  refused by the kind's check (neither is two levels of H10/W4).
- **V2, own keys.** A test-only signer in `tests/` (never shipped as a tool) makes `hss-sha256-h10x2` keys and
  signatures; every one passes, at indices 0, 1, 1023, 1024, 5 * 1024 + 7, 1023 * 1024 and 2^20 - 1.
- **T, tampers.** In a disc, every tamper fails with its rule: of the signature (one bit in Nspk, in each level's
  q, LM-OTS type, C, a y value, LMS type and path, in the child public key's types, I and T, a byte added, a byte
  removed): PQ-2; of the key (L, LMS type, LM-OTS type, I, T, its length, its fingerprint): PQ-1; of the index
  (either level's q): PQ-2; of the levels (Nspk 0 or 2, L 1 or 3): PQ-2 or PQ-1.
- **R, indices.** An index reused (two rows signed at one leaf) and a falling index each fail PQ-5; the top level's
  last leaf used for a change, or for a roles decision that keeps the pq key, fails PQ-6; used for a roles decision
  that replaces it, the disc passes.
- **Q, required.** A pq-required decision without `approval_pq` fails PQ-4 in the checker and is refused by the
  writer (nothing written); an `approval_pq` whose row's classical approval does not hold fails PQ-4; an
  `approval_pq` on a row whose roles hold no `pq` fails PQ-4; an `approval_pq` by another HSS key fails PQ-4.
- **B, byte for byte.** A disc with no `pq` reads exactly as on main: main's and this branch's `trigpoint-verify`,
  in the full, `--quiet` and `--json` displays, with and without pins, over every disc main's
  `tools/make_fixture.py` writes and the two example discs: stdout, stderr and exit status equal in every run.
- **X, the cross-check.** github.com/mortiseagentvault/mortise (MIT), cloned into the scratch folder: its HSS
  verifiers that can run here (its Python reference `tools/lms/lms.py` and its TypeScript `hssVerify`, run under
  Node with shims for its hashing and hex imports only) give the same accept or refuse as `hss.py` on every case: the
  Appendix F cases, every signature from the test signer, and every tamper of T. Its Solidity `LmsVerifier` is read;
  it runs only if a Solidity toolchain is on the machine (none is expected: the report says so). Any disagreement is
  a finding.
- **F, the fallback.** With the verifier switched off (`hss.AVAILABLE = False`), a disc that carries an
  `approval_pq` gives *fails* with a `checker-error` line "approval kind not checked by this version" and no
  conformance result: never a pass.
- **S, the suites.** The disc suite passes (with main's skips), the README walk-through gives 0 bad, the Go interop
  gives 0 bad (Go does not read HSS: the report says so), and `tools/spec_xref.py` passes with PQ-1 to PQ-6 each
  named by a test.

Measured and reported, not pass lines: an HSS signature's and key's bytes; a decided row's size with both approvals;
a verification's time.
