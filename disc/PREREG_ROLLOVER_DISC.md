# Pre-registration: rollover and archive discs, the disc's side (stage 1 of 2)

Registered 5 Dec 2026, before any code of this stage is written. Branch `rollover` of the disc library, from main at
94fcfee (v0.1-rc3). Source: the design "the dream walk, the record walk, rollover and archive discs" (5 Dec 2026),
sections 2.3, 3 and 5, and the owner's decision of 2 Dec 2026. A near miss is a fail. Amendments are dated and say
why.

## What this stage builds

Design section 2.3 (LESS-1, LESS-2) and section 3 (3.1 to 3.7: OFF-1 to OFF-4, ARC-1 to ARC-3, the live disc checked
from its base, the `archive` profile, the checker's new behaviour, export and import and the disc's tools, the Go
interop checker), as SPEC.md v0.1-rc4 with SPEC_CHANGES_v0.1-rc4.md; and the two library calls stage 2 needs: one
that writes an archive place from a range, and one that writes the `offloaded` row, each refusing what the rules
forbid. The drop of the archived rows from the live place (design 4.2 step 6) is stage 2's; the tests here play the
daemon for it.

The owner's open questions (design section 6) are not answered yet. This stage builds on: 1 no approval per
offload; 2 no waiver; 3 the walk's limits US$15 / 3 h / 600 calls on the model the owner names; 4 archives in the
daemon's folder and a second folder the owner names; 5 the `record` log never moves; 6 `"via": "walk"`; 7 the
lessons file capped at 16 KiB; 8 fullness by bytes too (4 GiB of offloadable logs) beside members. Each is a constant
or a field named in BUILD_NOTES.md, so it is easy to change.

## The round-trip fixture (fixed now, so that the counts below can be stated before they are measured)

`rollover-disc`, made with the test keys of tests/fixture.py (owner, log key, test witness), its papers, caps and
reflection slot, and the test witness named (`witnesses`). At creation: lock 7 rows, record 1 (the seal), growth 0;
a checkpoint of each, every one cosigned by the test witness. Then ticks 1 to 11; each tick appends 4 rows to a log
`calls`, 2 rows to a log `daemon` and 1 row to `record`, signs a checkpoint of every log that grew, has the test
witness cosign every new checkpoint (timestamps rising), and signs the manifest. Tick 1 also changes the caps (lock
8 rows). The test bound on members is 38 (MEM-7 lowered for the test; 80% is 30.4).

- After tick 6 (31 members, past 80%): the fake walk's row (tick 6's last daemon row is of type `walked`, and the
  `offloaded` row names its digest); archive A1 of calls [0, 16) and daemon [0, 8); the `offloaded` row (record
  row 8); checkpoint, cosign, sign; the drop; sign. Tick 9's last daemon row is the second walk's.
- Ticks 7 to 9 (33 members, past 80% again): archive A2 of calls [16, 32) and daemon [8, 16); the second
  `offloaded` row (record row 12); the drop.
- Ticks 10 and 11.

At the end the live disc holds calls rows 32 to 43 (checkpoints 36, 40, 44), daemon rows 16 to 21 (18, 20, 22),
record 14 rows (checkpoints 1 to 14), lock 8 (7, 8), growth 0 (0). A1 holds 18 checkpoint members (calls 4, daemon
4, record 7, lock 2, growth 1); A2 22 (calls 4, daemon 4, record 11, lock 2, growth 1).

## Pass lines (this stage's)

- **P1, the round trip** (design test 1). With 2 cuts and the test witness: the live disc alone passes, *witnessed*
  with `--owner` and `--witness`; each archive alone passes, *witnessed* with `--owner` and `--witness`
  (`trigpoint-verify A --owner owner.vkey` gives a result word and no failure: design test 2); the live disc with
  both archives (`--archive`, twice) passes ARC-3 with both named and given; the `previous` chain links (A2's
  `previous` and the second row's `previous` are A1's digest, the first row's is null); every row ever written to
  calls and daemon is, by the digest of its line, in exactly one of A1, A2 and the live disc, in order, and none is
  anywhere twice; the record, lock and growth copies in each archive are prefixes of the live logs.
- **P2, tampering refused** (design test 3). Each of these fails, naming the rule: a frontier hash changed (OFF-3);
  the final checkpoint's signature changed (OFF-3); a range changed (OFF-4); an archive row changed (ARC-3) and one
  dropped (ARC-3); an archive whose digest is not the row's (ARC-3); the live file's first row's `prev` changed,
  checked with the archive (OFF-2); a write into an archive place (ARC-2, the tool's refusal, nothing written); an
  `offloaded` row in the calls log (OFF-4: record only); a cut at a size that is not a checkpoint (OFF-4). No case
  passes. (More cases may be added; none may pass.)
- **P6, Go reads it** (design 3.7, test 2). `tools/interop_go.py` gains a rollover section over the fixture above. It
  prints exactly **99** check lines, every one ok and none bad: Go's `log.ParseCheckpoint` (log key and test witness)
  on each of the live disc's 23 checkpoint members; Go's root from the base frontier plus the live leaves equal to
  each live checkpoint of a cut log (6); each final checkpoint in the two `offloaded` rows parsed by Go with the log
  key and the witness key (4), and its frontier's root by Go equal to its root (4); a consistency proof from each
  cut log's base to each of its live checkpoints, made by this repository from the frontier and the live leaves and
  checked by Go's `proof.VerifyConsistency` (6); the repository's witness client cosigning each cut log across the
  cut (its base, then each live checkpoint in turn, with proofs from the frontier), each line read by Go (8); each
  checkpoint member of A1 and A2 parsed by Go (40); and Go's root from A1's frontier plus A2's leaves equal to each
  checkpoint of A2's two cut logs (8). 23 + 6 + 8 + 6 + 8 + 40 + 8 = 99. The section on the example disc that runs
  today stays as it is, every line ok.
- **P7, the format half.** The disc's whole suite passes; the walk-through (`tools/walkthrough_check.sh`) passes;
  `tools/spec_xref.py` passes and lists OFF-1 to OFF-4, ARC-1 to ARC-3, LESS-1 and LESS-2, each named by a test;
  test 7 at the format level (LESS-1's rules: a `lessons.md` paper over 16,384 bytes, or not UTF-8, refused by the
  writer and by the checker; exactly 16,384 bytes accepted; LESS-2: `"via": "walk"` accepted, any other unknown
  `via` refused). The daemon's suite (tpd-broker1 at 285cf79), run against this branch, is reported in full; the
  pass line is that no test that passes against main (94fcfee) fails against this branch, and a disc with no
  `offloaded` row checks exactly as before (the example discs' reports byte for byte as on main).

## Stage 2's lines (written down here, not this stage's)

- **P3** no path offloads an unwalked row (design test 4), shown by test and by reading every caller of the drop.
- **P4** no pass or walk spends past any signed limit (test 5), on the fake brain's metered costs.
- **P5** the crash matrix (test 6) ends with a passing disc in every cell.
- **P8** a full disc at 80% of the real MEM-7, walked on a fake brain, offloaded and checked in under 10 minutes on
  the rig (the number measured first, then written down).
- The daemon's side of P7 (its own suite with its new code) and of test 7 (the walk's privacy check).
