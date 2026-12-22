# SPEC.md changes for v0.1-rc3 (5 Dec 2026)

SPDX-License-Identifier: CC-BY-4.0

This file lists what changed in `SPEC.md` for rc3, and, dated, every later candidate's. `SPEC_CHANGES_v0.1-rc1.md`
holds rc1's and `SPEC_CHANGES_v0.1-rc2.md` rc2's and every candidate's to rc19.

## 2026-12-05 the reflection slot runs on new data, not on a clock (rc3)

The owner's decision of 5 December 2026. A quiet agent has little to learn week to week; a reflection pass is useful
once enough new material has built up. So the slot no longer holds a schedule (`schedule`, a 5-field cron
expression): it holds a trigger on new data, with two guard rails, all owner-signed as the slot was. `budget` and
`lands_in` are unchanged.

Requirements: 135 before, 136 now. New: REFL-3 (a reflection runner starts a pass only when one is due). REFL-1
and SRUN-12 changed; none was removed or renumbered.

- **Section 9.3, REFL-1.** The slot's fields are now, in this order, `trigger`, `min_gap_s`, `max_gap_s`, `budget`
  and `lands_in`, all required. `trigger` is an object of thresholds counted since the last pass, reaching any one
  of which starts a pass: names matching the budget's rule (`^[a-z][a-z0-9_]{0,63}$`), each a non-negative
  integer, at least one. `min_gap_s` is the least time between passes and `max_gap_s` the most while anything at
  all is new, both non-negative integer seconds; `max_gap_s` is 0 (no ceiling) or not less than `min_gap_s`. The
  slot MUST NOT hold `schedule`: a checker refuses it under REFL-1 with a sentence saying that the slot is now a
  trigger on new data, and does not read its value (so a cron number, of any length, is no longer read anywhere).
  The cron rules (the five fields' ranges, `*`, `N-M`, `/S`, no names or `@` forms, ASCII digits) are gone. One
  allowance, so that a disc made before rc3 can move to the new form: a `change` row's value that a later change
  replaced MAY be in the earlier form, exactly `schedule` (a string, not read), `budget` and `lands_in`, the last
  two held to REFL-1 as before (and SRUN-12's zero budget in a sealed run). The slot in force, and every value a
  writer records, is in the new form.
- **Section 9.3, new text: what is new, the counts, when a pass is due.** A pass reads each log up to a mark; the
  new rows are those past the last pass's marks of every log but `lock` and `growth`, and the `decline` rows of
  `growth` past its mark; rows a pass writes, and a runner's own rows recording a pass, are never new. The format
  defines three threshold names: `rows` (the new rows of every log but `lock` and `growth`), `runs` (runs whose end
  is a new row: the format defines no run, so a runner reads it from the record the daemon writes) and `notable`
  (of the format's own row types, `decline` only; beside them the daemon's rows of a pause, a refused call and a
  failed run, read from the record the daemon writes, a row that counts several refusals counting as that many).
  Any other name's count is defined outside the format, as a cap's meaning is. A pass is due when something is
  new, at least `min_gap_s` has passed since the last pass began (no floor before the first), and a threshold is
  reached or (with `max_gap_s` not 0) `max_gap_s` has passed since the last pass began (before the first, since
  the oldest new row). Nothing is due when nothing is new.
- **REFL-3 (new).** A reflection runner MUST NOT start a pass unless one is due under the slot in force, nor any
  on a sealed-run disc; it counts `rows`, `runs` and `notable` as defined, and treats a threshold it cannot count
  as never reached. No row of the format records a pass, so no check sees this: section 1.2 lists REFL-3 among the
  requirements on conduct no check can see, and names the reflection runner among the parties a requirement binds.
- **SRUN-12 and section 18.2.** A sealed run never reflects: every limit of `reflection.budget` MUST be 0, as
  before, and now `reflection.max_gap_s` MUST be 0 too (no ceiling); its `trigger` and `min_gap_s` are any REFL-1
  allows. A change row's value is held to the same in the sealed-run profile (FIELD-1, CHG-1).
- **PART-1.** The reflection part's fields are named in the table's order; `trigger` is an object, `min_gap_s` and
  `max_gap_s` integers (never `true` or `false`; 0 is not empty). A slot in the old form lacks the first three
  (three PART-1 sentences) and REFL-1 names its `schedule` as well, once.
- **FIELD-1, CHG-1.** `reflection.trigger` joins the objects whose names are free and constrained by a pattern; a
  slot's other fields, `schedule` among them, are refused under REFL-1; in the sealed-run profile a value is held
  to SRUN-12's zero budget and zero `max_gap_s`.
- **LOCK-3.** Unchanged in substance: it compares the digest of the JCS bytes of the whole slot (its trigger, gaps,
  budget and `lands_in`), which it now says.
- **Section 8.3's table.** `parts.reflection.schedule` gives way to `parts.reflection.trigger`,
  `parts.reflection.trigger.*`, `parts.reflection.min_gap_s` and `parts.reflection.max_gap_s`, each the owner's,
  bound by LOCK-3.
- **Section 14.2's bounds.** The row for a cron number is gone; the slot's integers are bounded by JCS-3, as every
  integer of the manifest is.
- **Sections 1, 1.1 and 16.** The standard part and the reflection pass are described by the trigger; "That the
  reflection slot was kept to" says that no row of the format records a pass, so nothing shows that a pass started
  only when due, kept to its budget, or that a due pass ran. README's limits block regenerated.

*Against the earlier reading:* a disc whose slot in force holds `schedule` (every disc made before rc3) now
*fails*: PART-1 (the slot lacks `trigger`, `min_gap_s` and `max_gap_s`) and REFL-1. There is no conversion: the
slot is the owner's, so the owner approves a new one (`trigpoint-disc reflection PLACE --file NEW.json` with an
approval, then `checkpoint` and `sign` with the log key; the writer takes such a place as it is), after which the
manifest's slot is the new one and the old value, now replaced, passes under REFL-1's allowance: the disc passes
again, with its history whole. A daemon whose disc holds the old form sees its place fail the checker until then. The tools: `init --reflection` and `reflection
--file` refuse the old form, exit 1, naming REFL-1, the reason first, nothing written; their help names the new
fields. The library: `fmt.cron_ok` is gone; `fmt.REFLECTION_FIELDS`, `fmt.TRIGGER_NAMES` and
`fmt.reflection_due(slot, counts, now_s, last_start_s, oldest_new_s)` (REFL-3, for a runner) are new. The two
example discs are built again with the new slot (the agent example's one pass was due by its `rows` threshold).
