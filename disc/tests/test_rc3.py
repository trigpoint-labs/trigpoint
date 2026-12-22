# SPDX-License-Identifier: Apache-2.0
"""SPEC.md v0.1-rc3 (SPEC_CHANGES_v0.1-rc3.md): the reflection slot runs on new data, not on a clock. Its
`schedule` (a cron expression) gave way to `trigger` (thresholds on what is new since the last pass), `min_gap_s`
and `max_gap_s` (section 9.3, REFL-1, REFL-3); a sealed run's slot gives no ceiling (SRUN-12)."""
import contextlib
import io
import json
import os
import re
import shutil
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import cli, container, fmt, jcs, note, place

from . import fixture as F
from . import sealed_run_fixture as B
from .helpers import DiscCase, unguarded

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = {"schedule": "0 4 * * 1", "budget": {"proposals": 1}, "lands_in": "growth"}
SLOT = {"trigger": {"rows": 2000, "runs": 20, "notable": 5}, "min_gap_s": 3600, "max_gap_s": 604800,
        "budget": {"proposals": 1}, "lands_in": "growth"}


def run_cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            rc = cli.main(list(args))
        except SystemExit as e:
            rc = e.code
    return rc, out.getvalue(), err.getvalue()


def spec():
    with open(os.path.join(ROOT, "SPEC.md"), encoding="utf-8") as f:
        return f.read()


def flat(s):
    return re.sub(r"\s+", " ", s)


def section_9_3():
    t = spec()
    return flat(t[t.index("### 9.3 reflection"):t.index("### 9.4 Roles")])


def part1(rep):
    return [f.msg for f in rep.failures if f.must == "PART-1"]


class OldCronForm(DiscCase):
    """The cron form of drafts before rc3 is refused with a clear reason, wherever it stands."""

    def test_in_the_manifest(self):
        """A manifest whose slot is the old form: not whole (PART-1 lacks the three new fields), and one REFL-1
        failure that says what replaced `schedule`; the schedule's value is not read.
        MUST: PART-1, REFL-1, FIELD-1"""
        rep = self.manifest_check(lambda m: m["parts"].update(reflection=dict(OLD)))
        self.assertEqual(part1(rep), ["not a Trigpoint disc: reflection lacks trigger",
                                      "not a Trigpoint disc: reflection lacks min_gap_s",
                                      "not a Trigpoint disc: reflection lacks max_gap_s"])
        said = [f.msg for f in rep.failures if f.must == "REFL-1"]
        self.assertEqual(len(said), 1, said)
        self.assertIn("holds `schedule`, the cron form of drafts before v0.1-rc3", said[0])
        self.assertIn("a trigger on new data, with `trigger`, `min_gap_s` and `max_gap_s`", said[0])
        self.assertEqual(rep.result, "fails")

    def test_beside_the_new_fields(self):
        """A slot whole in the new form that also holds `schedule` (approved by the owner, so LOCK-3 holds): one
        REFL-1 failure and nothing else, whatever the schedule holds (a number of 5,000 digits is not read).
        MUST: REFL-1, FIELD-1"""
        for sched in ("0 4 * * 1", "9" * 5000 + " * * * *", 7, None):
            rep = self.approved_check(lambda m, s=sched: m["parts"]["reflection"].update(schedule=s))
            self.assertEqual([f.must for f in rep.failures], ["REFL-1"], rep.failures)
            self.assertIn("holds `schedule`", rep.failures[0].msg)

    def test_the_writer_refuses_it(self):
        """The writer runs the checker's own rules before it writes: init and a change of the slot refuse the old
        form, the clear reason first, and write nothing.
        MUST: REFL-1, CHG-1"""
        with self.assertRaises(place.DiscError) as cm:
            place.Place.create(self.fresh(), "old-form", F.OWNER, F.LOG, F.PAPERS, F.CAPS, dict(OLD), F.HARNESS,
                               F.BRAIN, F.t(0))
        msg = str(cm.exception)
        self.assertTrue(msg.startswith("the reflection slot is not one the checker accepts: parts.reflection holds "
                                       "`schedule`"), msg)
        self.assertIn("(SPEC.md REFL-1)", msg)
        d = self.copy()
        before = place.Place(d).rows("lock")
        with self.assertRaises(place.DiscError) as cm:
            place.Place(d).change_reflection(dict(OLD), F.OWNER, F.t(10 ** 9))
        self.assertIn("REFL-1", str(cm.exception))
        self.assertEqual(place.Place(d).rows("lock"), before)

    def test_the_command_refuses_it(self):
        """`trigpoint-disc reflection --file` with the old form: exit 1, naming REFL-1 and what replaced it.
        MUST: REFL-1"""
        d = self.copy()
        tmp = tempfile.mkdtemp(prefix="tp-rc3-")
        self.addCleanup(shutil.rmtree, tmp, True)
        f = os.path.join(tmp, "old.json")
        with open(f, "w") as fh:
            json.dump(OLD, fh)
        key = os.path.join(tmp, "owner.key")
        with open(key, "w") as fh:
            fh.write(note.Signer(fmt.owner_key_name("example-disc"), F.OWNER).skey() + "\n")
        before = place.Place(d).rows("lock")
        rc, out, err = run_cli("reflection", d, "--file", f, "--owner-key", key)
        self.assertEqual(rc, 1, err)
        self.assertIn("REFL-1", err)
        self.assertIn("a trigger on new data", err)
        self.assertIn("nothing was written", err)
        self.assertEqual(place.Place(d).rows("lock"), before)


class Migration(DiscCase):
    """A disc made before rc3 holds its slot in the cron form; the owner moves it to the new form by approving a new
    slot, and its history still passes (REFL-1's earlier form, for a replaced value only)."""

    def old_disc(self):
        d = self.copy()
        p = place.Place(d)
        with unguarded():                       # as a writer before rc3 recorded it
            p.change_reflection(dict(OLD), F.OWNER, F.t(10 ** 9))
        return d, p

    def test_in_force_it_fails_replaced_it_passes(self):
        """The earlier form in force fails (PART-1, REFL-1); once a new slot replaces it, the disc passes.
        MUST: REFL-1, CHG-1, LOCK-3"""
        d, p = self.old_disc()
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = F.run_check(F.resign_place(d))
        self.assertEqual(part1(rep), ["not a Trigpoint disc: reflection lacks trigger",
                                      "not a Trigpoint disc: reflection lacks min_gap_s",
                                      "not a Trigpoint disc: reflection lacks max_gap_s"])
        self.assertFails(rep, "REFL-1", text="holds `schedule`")
        p.change_reflection(dict(SLOT), F.OWNER, F.t(10 ** 9 + 1))      # the writer takes the place as it is
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertClean(F.run_check(F.resign_place(d)))

    def test_a_replaced_earlier_form_is_still_held_to_its_rules(self):
        """A replaced value in the earlier form holds exactly schedule (a string), budget and lands_in, the last two
        held to REFL-1; anything else fails on its row.
        MUST: REFL-1, CHG-1"""
        for bad, text in ((dict(OLD, budget={"Proposals": 1}), "named non-negative limits"),
                          (dict(OLD, lands_in="record"), "lands_in is not 'growth'"),
                          (dict(OLD, schedule=5), "'schedule' is not of the right type"),
                          (dict(OLD, extra=1), "holds a field the format does not define: 'extra'")):
            with self.subTest(bad=bad):
                d = self.copy()
                p = place.Place(d)
                with unguarded():
                    p.change_reflection(bad, F.OWNER, F.t(10 ** 9))
                p.change_reflection(dict(SLOT), F.OWNER, F.t(10 ** 9 + 1))
                p.checkpoint(F.LOG)
                p.sign(F.LOG)
                rep = F.run_check(F.resign_place(d))
                self.assertFails(rep, "REFL-1", text=text)

    def test_the_writer_never_records_the_earlier_form(self):
        """Even as a value the writer could replace at once, the writer records only the new form.
        MUST: REFL-1, CHG-1"""
        self.assertIn("REFL-1", place.value_refusal("reflection", dict(OLD)))


class Bounds(DiscCase):
    """Each field's bounds (REFL-1), its JSON type (PART-1), and the profile's (SRUN-12)."""

    def test_types_are_part1(self):
        """A field absent, empty or of another JSON type is PART-1's sentence, in the table's order: an object for
        trigger, an integer (never true or false; 0 is not empty) for each gap.
        MUST: PART-1"""
        for field, value in (("trigger", None), ("trigger", {}), ("trigger", [1]), ("trigger", 3),
                             ("min_gap_s", None), ("min_gap_s", "60"), ("min_gap_s", True), ("min_gap_s", {}),
                             ("max_gap_s", None), ("max_gap_s", False), ("max_gap_s", [0])):
            with self.subTest(field=field, value=value):
                rep = self.manifest_check(lambda m, f=field, v=value: m["parts"]["reflection"].update({f: v}))
                self.assertEqual(part1(rep), ["not a Trigpoint disc: reflection lacks %s" % field])
        rep = self.manifest_check(lambda m: [m["parts"]["reflection"].pop(k) for k in fmt.REFLECTION_FIELDS])
        self.assertEqual(part1(rep), ["not a Trigpoint disc: reflection lacks %s" % k for k in fmt.REFLECTION_FIELDS])

    def test_values_are_refl1(self):
        """Of the right type, a wrong value is REFL-1: a threshold named against the pattern, negative, or not an
        integer; a negative gap; a max_gap_s below a min_gap_s (unless 0).
        MUST: REFL-1"""
        for change, text in (({"trigger": {"Rows": 1}}, "named non-negative thresholds"),
                             ({"trigger": {"rows": -1}}, "named non-negative thresholds"),
                             ({"trigger": {"rows": "5"}}, "named non-negative thresholds"),
                             ({"trigger": {"rows": False}}, "named non-negative thresholds"),
                             ({"trigger": {"a" * 65: 1}}, "named non-negative thresholds"),
                             ({"min_gap_s": -1}, "min_gap_s is -1"),
                             ({"max_gap_s": -1}, "max_gap_s is -1"),
                             ({"min_gap_s": 100, "max_gap_s": 99}, "max_gap_s (99 s) is less than its min_gap_s")):
            with self.subTest(change=change):
                rep = self.approved_check(lambda m, c=change: m["parts"]["reflection"].update(c))
                self.assertFails(rep, "REFL-1", text=text)
                self.assertEqual(part1(rep), [])

    def test_the_edges_pass(self):
        """Every threshold 0; gaps 0 and 0; max_gap_s equal to min_gap_s; max_gap_s 0 (no ceiling) with any
        min_gap_s; a threshold of a name the format does not define; the largest integer JCS-3 allows.
        MUST: REFL-1"""
        for change in ({"trigger": {"rows": 0, "runs": 0, "notable": 0}}, {"min_gap_s": 0, "max_gap_s": 0},
                       {"min_gap_s": 86400, "max_gap_s": 86400}, {"min_gap_s": 10 ** 9, "max_gap_s": 0},
                       {"trigger": {"tool_errors": 3}}, {"trigger": {"rows": 2 ** 53 - 1}, "max_gap_s": 2 ** 53 - 1}):
            with self.subTest(change=change):
                self.assertClean(self.approved_check(lambda m, c=change: m["parts"]["reflection"].update(c)))

    def test_a_changed_slot_value_is_held_to_the_same_rules(self):
        """A change row's value is held to REFL-1 whether or not a later change replaces it.
        MUST: CHG-1, REFL-1"""
        d = self.copy()
        p = place.Place(d)
        with unguarded():
            p.change_reflection(dict(SLOT, min_gap_s=-3), F.OWNER, F.t(10 ** 9))
        p.change_reflection(dict(SLOT), F.OWNER, F.t(10 ** 9))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = F.run_check(F.resign_place(d))
        self.assertFails(rep, "REFL-1", text="the reflection slot's min_gap_s is -3")


class SealedRun(unittest.TestCase):
    """A sealed run never reflects: every budget limit 0 and max_gap_s 0 (SRUN-12)."""

    def test_max_gap_s_is_zero(self):
        """The example's slot passes; a max_gap_s of 1 the owner approved fails SRUN-12 in envelopes (C1); the
        writer refuses it.
        MUST: SRUN-12"""
        export = B.example()
        m, mem = B.unpack(export)
        self.assertEqual(m["parts"]["reflection"]["max_gap_s"], 0)
        self.assertEqual(B.run(export).failures, [])
        rep = B.run(B.pack(m, dict(mem), mutate=lambda m: m["parts"]["reflection"].update(max_gap_s=1)))
        self.assertEqual(rep.result, "fails")
        self.assertEqual(rep.sealed_run["first_failing"], "C1")
        hits = [f for f in rep.failures if f.must == "SRUN-12" and "max_gap_s" in f.msg]
        self.assertTrue(hits, "\n".join(map(str, rep.failures)))
        why = place.reflection_refusal(dict(m["parts"]["reflection"], max_gap_s=1), fmt.PROFILE_SEALED_RUN)
        self.assertIn("SRUN-12", why)
        self.assertIsNone(place.reflection_refusal(m["parts"]["reflection"], fmt.PROFILE_SEALED_RUN))

    def test_a_changed_value_in_a_sealed_run(self):
        """A change row's value in a sealed run is held to SRUN-12's max_gap_s too.
        MUST: SRUN-12, CHG-1"""
        rep = checker.Report()
        checker.check_value(rep, "lock row 9", "reflection", dict(SLOT, budget={"passes": 0}),
                            fmt.PROFILE_SEALED_RUN)
        self.assertTrue([f for f in rep.failures if f.must == "SRUN-12" and "max_gap_s is 604800" in f.msg],
                        rep.failures)


class Due(unittest.TestCase):
    """REFL-3: when a pass is due (section 9.3), as fmt.reflection_due works it out for a runner."""

    def due(self, counts, now, last=None, oldest=0, slot=None):
        return fmt.reflection_due(slot or SLOT, counts, now, last, oldest)[0]

    def test_nothing_new_is_never_due(self):
        """Nothing new: not due, however long since the last pass, even with a threshold of 0.
        MUST: REFL-3"""
        zero = dict(SLOT, trigger={"rows": 0})
        self.assertFalse(fmt.reflection_due(zero, {"rows": 0}, 10 ** 9, 0, None)[0])
        self.assertFalse(fmt.reflection_due(SLOT, {"rows": 99999}, 10 ** 9, None, None)[0])

    def test_a_threshold_reached_starts_a_pass(self):
        """Reaching any one threshold makes a pass due, once min_gap_s has passed; below every one, not.
        MUST: REFL-3"""
        self.assertTrue(self.due({"rows": 2000, "runs": 0, "notable": 0}, 10 ** 6, last=0))
        self.assertTrue(self.due({"rows": 1, "runs": 0, "notable": 5}, 10 ** 6, last=0))
        self.assertFalse(self.due({"rows": 1999, "runs": 19, "notable": 4}, 10 ** 5, last=0))
        due, why = fmt.reflection_due(SLOT, {"rows": 1, "runs": 20, "notable": 0}, 4000, 0, 10)
        self.assertTrue(due)
        self.assertIn("runs 20 of 20", why)

    def test_min_gap_holds_back_a_busy_agent(self):
        """A threshold reached less than min_gap_s after the last pass began: not due; at min_gap_s, due. Before the
        first pass there is no floor.
        MUST: REFL-3"""
        busy = {"rows": 10 ** 6, "runs": 10 ** 3, "notable": 10 ** 3}
        self.assertFalse(self.due(busy, 1000 + 3599, last=1000))
        self.assertTrue(self.due(busy, 1000 + 3600, last=1000))
        self.assertTrue(self.due(busy, 5, last=None, oldest=0))

    def test_max_gap_gives_a_slow_agent_a_look(self):
        """Below every threshold, a pass is due once max_gap_s has passed since the last pass began (before the
        first, since the oldest new row), when anything is new; max_gap_s 0 gives no ceiling.
        MUST: REFL-3"""
        slow = {"rows": 1, "runs": 0, "notable": 0}
        self.assertFalse(self.due(slow, 604799, last=0, oldest=500000))
        self.assertTrue(self.due(slow, 604800, last=0, oldest=500000))
        self.assertFalse(self.due(slow, 700000, last=None, oldest=100000))
        self.assertTrue(self.due(slow, 704800, last=None, oldest=100000))
        self.assertFalse(self.due(slow, 10 ** 12, last=0, slot=dict(SLOT, max_gap_s=0)))

    def test_a_name_the_runner_cannot_count_is_never_reached(self):
        """A threshold of a name the counts lack (one the runner cannot count) is never reached, even at 0.
        MUST: REFL-3"""
        slot = dict(SLOT, trigger={"tool_errors": 0}, max_gap_s=0)
        self.assertFalse(fmt.reflection_due(slot, {"rows": 5}, 10 ** 6, 0, 10)[0])
        self.assertTrue(fmt.reflection_due(slot, {"rows": 5, "tool_errors": 0}, 10 ** 6, 0, 10)[0])

    def test_the_example_pass_was_due(self):
        """The example agent disc's one reflection pass ran when one was due: its record held at least the slot's
        `rows` threshold of new rows (it is the disc's first pass, so every record row before it is new).
        MUST: REFL-3, REFL-2"""
        with open(os.path.join(ROOT, "examples", "agent", "example-agent.disc"), "rb") as fh:
            ents = container.read(fh.read())
        mem = {e.name: e.data for e in ents}
        slot = jcs.loads(mem["manifest.json"])["parts"]["reflection"]
        growth = [jcs.loads(x) for x in mem["logs/growth.jsonl"].split(b"\n") if x]
        passes = [r for r in growth if r["type"] == "propose" and r["data"].get("via") == "reflection"]
        self.assertEqual(len(passes), 1)
        at = fmt.time_seconds(passes[0]["time"])
        new = [jcs.loads(x) for x in mem["logs/record.jsonl"].split(b"\n") if x]
        new = [r for r in new if fmt.time_seconds(r["time"]) <= at]
        declines = [r for r in growth if r["type"] == "decline" and fmt.time_seconds(r["time"]) <= at]
        counts = {"rows": len(new), "runs": 0, "notable": len(declines)}
        due, why = fmt.reflection_due(slot, counts, at, None, fmt.time_seconds(new[0]["time"]))
        self.assertTrue(due, why)
        self.assertIn("rows", why)


class Text(unittest.TestCase):
    """The spec says what the slot is, exactly, in its own words."""

    def test_section_9_3(self):
        """Section 9.3: the table's five fields in order; the counts by the format's own row types (`decline` the
        only notable one) and the daemon's kinds read from its record; when a pass is due.
        MUST: REFL-1, REFL-3"""
        s = section_9_3()
        rows = re.findall(r"^\| `([a-z_]+)` \|", spec()[spec().index("### 9.3 reflection"):
                                                     spec().index("### 9.4 Roles")], re.M)
        self.assertEqual(tuple(rows), fmt.REFLECTION_FIELDS)
        for piece in ("The slot MUST NOT hold `schedule`",
                      "`max_gap_s` MUST be 0 or not less than `min_gap_s`",
                      "Of this format's own row types, the `decline` rows of the `growth` log",
                      "no other row type this format defines (`seal`, `roles`, `change`, `propose`, `accept`) counts",
                      "which a runner reads from the record the daemon writes",
                      "a threshold of 0 is reached whenever something is new",
                      "Nothing is ever due when nothing is new",
                      "MUST treat as never reached a threshold whose name it cannot count",
                      "MUST NOT start one on a disc of the sealed-run profile"):
            self.assertIn(piece, s)
        self.assertEqual(fmt.TRIGGER_NAMES, ("rows", "runs", "notable"))
        for name in fmt.TRIGGER_NAMES:
            self.assertIn("- `%s`:" % name, s)

    def test_no_cron_left(self):
        """No cron form is left in the spec but REFL-1's refusal of it, PART-1's note and FIELD-1/CHG-1's; the
        bounds table has no cron row; the field table names the new fields.
        MUST: REFL-1, PART-1"""
        t = spec()
        self.assertNotIn("a cron number", t)
        self.assertNotIn("parts.reflection.schedule", t)
        for f in ("trigger", "trigger.*", "min_gap_s", "max_gap_s"):
            self.assertIn("| `parts.reflection.%s` | owner | LOCK-3 |" % f, t)
        self.assertIn("be 0, and `reflection.max_gap_s` MUST be 0", flat(t))

    def test_the_change_notes(self):
        """SPEC_CHANGES_v0.1-rc3.md names the rules it touches.
        MUST: REFL-1, REFL-3, SRUN-12"""
        with open(os.path.join(ROOT, "SPEC_CHANGES_v0.1-rc3.md"), encoding="utf-8") as f:
            text = f.read()
        for rule in ("REFL-1", "REFL-3", "SRUN-12", "PART-1", "FIELD-1", "LOCK-3"):
            self.assertIn(rule, text)
        self.assertIn("SPDX-License-Identifier: CC-BY-4.0", text)


if __name__ == "__main__":
    unittest.main()
