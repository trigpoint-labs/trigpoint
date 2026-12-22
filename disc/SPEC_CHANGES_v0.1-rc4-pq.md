# SPEC.md changes: post-quantum approval reservations (6 Dec 2026)

SPDX-License-Identifier: CC-BY-4.0

This file lists the changes for post-quantum approvals. They were made beside rc4's rollover changes
(`SPEC_CHANGES_v0.1-rc4.md`) and came with them in rc4.

## 2026-12-06 a hash-based approval beside the classical one (branch `pq`)

The owner's decision of 6 December 2026: owner decisions may carry a hash-based post-quantum signature, always beside
a classical approval, never alone. This adds the format items for the 21 December freeze and the verifier, which is
cheap. Pre-registered in `PREREG_PQ.md`.

Requirements: 136 before, 142 now. New: PQ-1 to PQ-6. Changed: ROLE-1 (`pq` and `approval_pq` among a roles row's
fields) and APR-16 (the writer and an `approval_pq`). None was removed or renumbered.

- **Section 3.3, its last paragraph.** The post-quantum kind is not an approval kind: an `approval` of kind
  `hss-sha256-h10x2` fails APR-15, as any other kind than the three does.
- **New section 3.3.1, post-quantum approvals.** The kind `hss-sha256-h10x2`: RFC 8554 HSS, L = 2, both levels
  LMS_SHA256_M32_H10 (type 6) with LMOTS_SHA256_N32_W4 (type 3); a 60-byte public key, fingerprinted by APR-2's rule;
  a 5,076-byte signature over the 32 bytes of H; its index q1 * 1024 + q2. Two tables: a pq key entry and an
  `approval_pq` (`kind`, `key`, `sig`), and a roles statement's `pq` (`key`, `required_for`). `approval_pq` is an
  optional data field of every decided row and not part of its statement.
  - PQ-1: the key entry, and the one parameter set (any other length, L or type refused).
  - PQ-2: the `approval_pq`'s fields and the signature: 5,076 bytes, Nspk 1, every type the kind's at both levels
    (the bottom level's public key included), valid by RFC 8554 sections 6.3, 5.4.2 and 4.6; the results of
    Appendix F's two test cases.
  - PQ-3: `pq` in a roles statement: its form, `required_for` 1 to 4 distinct items among `change`, `roles`,
    `accept`, `decline` and holding `roles` (default `["change", "roles"]`); once set, held by every later statement;
    a replaced pq key never named again.
  - PQ-4: every decision of an item the judging roles' `required_for` holds carries an `approval_pq`, by those
    roles' pq key; none on a row whose roles hold no `pq`; and only beside a classical approval that holds.
  - PQ-5: per pq key, indices strictly rising in each log, and none used twice in the disc (the two logs have no
    order between them, so each is judged in its own); a repeated or falling index is PQ-5 and nothing else.
  - PQ-6: the top level's last leaf (indices 1,047,552 up) signs only a roles decision that replaces the pq key.
  - The fallback, as text under VER-1 (no new MUST): a checker with no HSS verifier reports every `approval_pq` as
    "approval kind not checked by this version", a `checker-error`, so no conformance result, never a pass.
- **Section 9.4.** The roles table holds `pq` and `approval_pq` (both optional); a roles row's statement is its data
  without `decision`, `approval` and `approval_pq`; ROLE-1 says the two are present only as PQ-3 and PQ-4 give.
- **Section 11.** A decided row carries an `approval_pq` where the roles judging it hold `pq`; its statement leaves
  `approval_pq` out (so `diff_sha256`, and a roles statement's digests, are unchanged by it). The change table
  (11.1) lists `approval_pq`. APR-16: a writer records an `approval_pq` exactly as given, never makes one, refuses
  before signing or writing a required decision without one (a key file given to approve with is then refused), and
  one a checker would refuse, its index judged against the disc's; a decision printed for a signer elsewhere names
  the pq key (`roles.pq_key`).
- **Section 14.** The report's table gains a `pq:` line, printed only on a disc that sets `pq`: "PQ-locked since row
  N of the lock log", never "PQ-locked" alone; the `key:` lines name the pq key. The `--json` table gains `pq`
  (`since_row`, `key`, `required_for`, `checked`), present only on such a disc. A disc with no `pq` reads as before,
  byte for byte, in every display.
- **Section 16.** Three new limits: what an approval_pq shows and from when (the rows before N, the root, the log
  key's and the witnesses' signatures stay classical); that a pq key's one-time keys were used once (only what one
  disc holds is seen); and that a phone cannot make an approval_pq (a decision that needs one goes to two signers).

## 2026-12-06 review fixes (branch `pq`, after ffe83bc; PREREG_PQ_AMENDMENTS.md)

A fresh review found a top-level one-time key that could sign twice unseen, an order between the logs left unused, a
report line that claimed more than held, and a pq key that could be set with no proof anyone can sign with it.
Requirements: 142 before, 143 now. New: PQ-7. Changed: PQ-5, PQ-6, ROLE-1, APR-16. None removed or renumbered.

- **Section 3.3.1.** The top part of a signature (the top level's LMS signature and the bottom public key) is
  defined, and the text says that every one-time key signs once, the top level's at each top leaf as well as the
  bottom level's at each index. An `approval_pq_new` has an approval_pq's fields.
  - PQ-5: per pq key, no index twice; every signature under one top leaf carries the same top part, byte for byte;
    and each index is above every index of the key on a row known to come before its row: earlier rows of its log,
    and rows of the other log at or before the row its decision binds (`lock_row`, `growth_row`), transitively. Rows
    nothing orders are not compared. A checker cites PQ-5 for all three.
  - PQ-6: an approval_pq_new never uses the last leaf.
  - New PQ-7: a roles statement whose `pq` names another key than the roles judging it (a first key after
    statements without one, or a replacement) carries `approval_pq_new`, the new key's signature of the same H, as
    PQ-2 asks; no other row carries one; it counts for that key under PQ-5 and PQ-6.
- **Section 9.4 and 11.** The roles table holds `approval_pq_new`; a row's statement leaves it out; ROLE-1 names it.
  APR-16: the writer refuses a statement naming a new pq key without `approval_pq_new` (a key file too), and judges
  top parts and order; `trigpoint-disc decision` prints `roles.pq_new_key`.
- **Section 14.** The `pq:` line gives, per item now required, the lock row from which it has been required without a
  break ("change from row A"), not today's items as if they held since row N; `--json` adds `required_since`.
- **Section 16.** The one-time-key limit names top leaves and the order; a new item: once PQ-locked, a lost pq key
  or index record freezes the lock log for good, what to keep backed up, and how a restore avoids signing twice.
