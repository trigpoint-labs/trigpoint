# Amendments to PREREG_ROLLOVER_STREAMING.md

SPDX-License-Identifier: CC-BY-4.0

The registered text and its digest (PREREG_ROLLOVER_STREAMING.md.sha256) are left as they were. Each amendment is
dated, says why, and was made before the "after" numbers it touches were measured.

## 6 Dec 2026, before the measurements at 6,000, 24,000 and 80,000 members

1. **L-5's record takes one more kind of file.** The writer's record of a file's digest, bound to its stat key
   (device, inode, size, ctime, mtime), is made for a file this writer wrote (as registered) and also for a file it
   read whole itself and found with the same stat key before and after the read; a log's record (its rows read, its
   frontier, the digests of the prefixes the signed manifest lists) is carried over this process's own appends.
   Why: the guarantee is the same as for a file it wrote (any write to a file moves its ctime, which no caller sets;
   on this box's kernel, 6.18, a ctime read back is fine-grained: 0 of 2,000 same-size rewrites kept their stat key),
   and without it a sign in a process that signed before reads again every member it did not write (the 80,000
   checkpoint members of a full disc), and the writer's check before every write (ROLE-7) reads every log again, so
   S3's "at most 5 s in a process that signed before" could not be met by any build. The checker still never uses
   the record (S4 unchanged).
2. **The checker reads a file again rather than keep it**, and compares each later reading with its first (size
   and digest): a file that changed between readings gives no result (exit 2, a sentence added to MEM-6). Why: L-2
   reads members when a check wants them; without the comparison a file changed during a check would be judged in
   two states. Reports of a place that does not change while it is read are unchanged (S1).

## 6 Dec 2026, after the review of 882fb9c (FIX_LIST_ROLLOVER_STREAMING)

3. **Amendment 1 is withdrawn, and with it L-5's stat-keyed record.** Its guarantee was stated without its
   condition: a file's stat key does not move when its bytes are changed through a shared mapping whose page is
   already writable (the review's s20: same size, ctime and mtime, other bytes), so a writer that took the key for
   the bytes listed bytes it never read. From 882fb9c's successor on, the writer reads every member it judges and
   lists, once per command, and judges and lists the bytes of that reading; a record says only that bytes with a
   given digest were checked (a signature line, a checkpoint's text, a log's rows up to a digest-checked length).
   S3's "at most 5 s in a process that signed before" was registered with the stat cache in mind; it is measured
   again without it and reported as it is.
