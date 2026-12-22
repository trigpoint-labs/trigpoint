# Amendments to PREREG_PQ.md

SPDX-License-Identifier: CC-BY-4.0

PREREG_PQ.md stays as registered (sha256 12d011b2596d676d7b429e53f048eeacfd6f063151f971b9544331988647143b). These
amendments are registered on 6 Dec 2026, after a fresh review of the build (ffe83bc, FIX_LIST_PQ.md: high 1, medium 3,
low 6) and before any code of the fixes is written. Each says why. A near miss is still a fail.

## A1 (H1, L6): a top-level one-time key signs once

Why: the build judged reuse on the joined index q1 * 1024 + q2 only. The top level's leaf q1 signs one message, the
bottom level's public key; two approval_pqs with the same q1 and different bottom keys (indices 5120 and 5121) passed,
and that is a top-level one-time key used twice. PQ-5 now also holds that every approval_pq of one pq key whose top
leaf is q1 carries the same top-level LMS signature and bottom public key, byte for byte.

R grows: two approval_pqs at (5, 0) and (5, 1) under different bottom keys fail PQ-5, in the checker and the writer
(the reviewer's t3_disc.py A among them); under the same bottom key and top signature they pass.

## A2 (M1): the order the logs bind

Why: a growth decision's `lock_row` and a roles statement's `growth_row` put an order between the two logs, which the
build did not use, so a provably falling index across the logs passed. PQ-5 now holds that each approval_pq's index
rises past every index of its key on the rows known to come before its row: the earlier rows of its own log, and the
rows of the other log at or before the row its decision binds, and so on through those rows' own bindings.

R grows: an accept at (0, 2) after a change at (0, 9) whose lock row it names fails PQ-5; a change at (0, 3) after a
roles statement whose growth_row names a growth row signed at (0, 5) fails PQ-5; rows with no order between them still
pass. Checker and writer.

## A3 (M2): the report claims no more than holds

Why: the `pq:` line said every decision of today's `required_for` carried an approval_pq since row N, which is false
when `required_for` was widened later. Pass line: the line and `--json` give, per item now required, the lock row of
the roles statement from which it has been required without a break; no sentence states more. The reviewer's
t3_disc.py B gives "change" from the widening row, not from N.

## A4 (M3): proof of possession; PQ-7

Why: a pq key could be set or replaced by a classical approval alone, with no proof that anyone can sign with it, and
the lock cannot be undone, so a key nobody holds freezes the lock log for good. New requirement **PQ-7**: a roles
statement whose `pq` names another key than the pq key of the roles judging it carries `approval_pq_new`, an
approval_pq of the same H by the key it names (PQ-2's form and check); no other row carries one; its index counts for
that key under PQ-5 and PQ-6. Pass lines: such a statement without `approval_pq_new`, or with one that does not hold
or is by another key, fails PQ-7 in the checker and is refused by the writer (the reviewer's t5_brick.py: the key with
no signer is refused, nothing written); `approval_pq_new` on any other row fails PQ-7; with a holding proof the disc
passes. Section 16 and `--pq-key`'s help say that losing the pq key or its signer's state freezes the lock log, and
what to keep.

## A5 (lows)

L1: `hss.py` refuses input that is not bytes plainly (never reads an int as zero bytes). L2: the vectors README says
exactly where the Appendix F values came from and what the reviewer's independent recollection matched. L3:
`roles --pq-required-for` alone restates the current pq key with new items. L4: a command, `trigpoint-disc add-pq`,
puts an HSS signature into an approval file as `approval_pq` (or `approval_pq_new`) after checking it over H; it never
signs. L5: the writer's reading of indices without verifying them is said where it is done.

Requirements after: 143 (PQ-7 new). Every earlier pass line stands; the reviewer's five scripts are rerun (t3_disc.py
and t5_brick.py set pq keys through the classical route the fix now refuses, so they are rerun as written, to show
the refusal, and with that setup changed to give the proof, to show the rest).
