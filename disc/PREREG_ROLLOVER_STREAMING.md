# Pre-registration: the disc library at a full disc (rollover stage 2's L-1 to L-5)

SPDX-License-Identifier: CC-BY-4.0

Registered 6 Dec 2026, before any code of this step is written and before anything is measured, the library as it is
included. Branch `rollover` of the disc library, from 6cb5b09. Source: FIX_LIST_ROLLOVER_STAGE2 (M5, M6) and the
design note DESIGN_NOTE_STAGE2_FIXES (L-1 to L-5). A near miss is a fail. Amendments are dated and say why.

## What is built

- **L-1.** The writer keeps each log's frontier, not its whole tree: appends and checkpoints need only that; an old
  root or a consistency proof is computed by streaming the log when it is asked for. The writer's check of a place
  against its signed manifest (ROLE-7) streams each log once.
- **L-2.** The checker reads a place's members when it needs them, one at a time, and each log as a stream: checking a
  live place, an archive, or both together (ARC-3) holds one log's frontier and one member at a time, plus what a
  check must keep (the lock and growth logs' rows, a log's checkpoint sizes, cosignature times).
- **L-3.** `prepare_offloaded(place, archive, walk, log_seed) -> plan` (every check, streaming, under no lock),
  `commit_offloaded(place, plan, log_seed, time=None) -> seq` (checks that the place only grew since the plan, then
  writes the row, checkpoints and signs: short), and a library `drop(place, archive, log_seed)` that rewrites each cut
  log from its cut by streaming (a temporary file, a copy from the byte offset, a rename), removes the checkpoints at
  or below the cut and signs; `undrop` its inverse. `write_offloaded_and_sign` and `write_offloaded` stay, built on
  them.
- **L-4.** `write_archive` writes each archived log by streaming the place's file, and checks the archive as L-2 does.
- **L-5.** Signing caches each member's digest by (inode, size, ctime) for files this writer wrote (in this process);
  a file whose stat differs is read again. The checker never uses the cache.

## The discs measured

Made by `tools/rollover_bench.py` (new, the disc library only), in the daemon bench's shape: each signing appends 20
`calls` rows and one `daemon` row and signs a checkpoint of each (two members), with the test keys, no witness. Sizes:
6,000, 24,000 and 80,000 members (80,000 is 80% of MEM-7: about 800,000 `calls` rows, a `calls` log of about
120 MB). The offload cuts `calls` and `daemon` at their checkpoint nearest 60% of their rows.

## Pass lines

- **S1, reports unchanged.** Every report byte for byte as at 6cb5b09: the review's a08 (337 runs over 63 discs against
  main) shows 0 differences; the rollover tests, P1, P2 (every tamper case naming its rule, no case passing) and P6
  (`tools/interop_go.py`: 121 ok, the rollover section's 99, 0 bad) hold; the disc suite, the walk-through and the
  daemon's suite (285cf79) pass.
- **S2, memory.** Peak resident memory of a process doing only the operation (the interpreter included), at 80,000
  members, at most 300 MB for each of: check (the live place alone), check with the archive (ARC-3), write_archive,
  prepare_offloaded, commit_offloaded, drop, and a sign after one appended row. Expected (after): check about 100 MB,
  check with the archive about 120 MB, write_archive about 120 MB, prepare_offloaded about 100 MB, commit_offloaded
  about 80 MB, drop about 60 MB, sign about 80 MB; at 6,000 members each under 60 MB, at 24,000 each under 100 MB.
  Expected before (6cb5b09, measured too, for comparison): each above 300 MB at 80,000 members, growing with the
  disc.
- **S3, time.** At 80,000 members on this box (2 CPUs, shared): check at most 4 minutes; check with the archive at
  most 6; write_archive at most 6; prepare_offloaded at most 4; commit_offloaded at most 30 s; drop at most 60 s; a
  sign after one row at most 30 s in a fresh process and at most 5 s in a process that signed before (the cache).
  The commit and the drop are the window that holds a daemon's writes (M5): their sum at 80,000 members at most 90 s,
  expected about 30 s.
- **S4, the cache.** A member changed behind the writer's back (same size, another content) is read again and its new
  digest signed; the checker, given the same place, finds what it found before the cache existed.

The numbers are measured once each, on this box, and reported with what else was running.
