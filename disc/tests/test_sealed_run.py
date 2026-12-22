# SPDX-License-Identifier: Apache-2.0
"""The sealed-run profile (SPEC.md section 18.2): its seven checks, the four that recompute the run (sealed-plan
commitment, intake against the stream, task assignment, result-sheet recomputation) each with its own tamper cases,
and the round 5 fixes made in the profile.

Every case starts from the shipped example, examples/sealed-run/example-sealed-run.disc (tools/
make_example_sealed_run.py). Its keys are EXAMPLE KEYS made from published strings, so a change "with every signer
going along" is signed again by every run signer and the owner: no signature catches it, and only a recomputation
can.
"""
import base64
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import container, ed25519, fmt, jcs, merkle, note, place
from trigpoint_disc.profiles import sealed_run as S

from . import fixture as F
from . import sealed_run_fixture as B

ROOT = B.ROOT
VERIFY = os.path.join(ROOT, "bin", "trigpoint-verify")
DISC_CLI = os.path.join(ROOT, "bin", "trigpoint-disc")
ALL = B.ALL
T = 1795000000


def cited(rep):
    return {f.must for f in rep.failures}


class SealedRunCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.export = B.example()
        cls.m, cls.mem = B.unpack(cls.export)
        cls.disc = cls.m["disc"]

    def copy(self):
        return json.loads(json.dumps(self.m)), dict(self.mem)

    def check(self, m, mem, mutate=None, **kw):
        # a copy of the members: pack has the owner approve a change to the block or the slot in the lock log it is
        # given, and since round 8 a replaced value is judged too (CHG-1), so one case's change must not stay for
        # the next case that starts from the same members
        return B.run(B.pack(m, dict(mem), mutate=mutate), **kw)

    def assertFirst(self, rep, cid, must=None, text=None):
        self.assertEqual(rep.result, "fails")
        self.assertEqual(rep.sealed_run["first_failing"], cid, "\n".join(map(str, rep.failures)))
        if must or text:
            hits = [f for f in rep.failures if (must is None or f.must == must) and (text is None or text in f.msg)]
            self.assertTrue(hits, "wanted %s %s in\n%s" % (must, text, "\n".join(map(str, rep.failures))))

    def assertRunClean(self, rep):
        self.assertEqual(rep.failures, [], "\n".join(map(str, rep.failures)))
        self.assertIsNone(rep.sealed_run["first_failing"])
        self.assertTrue(all(c["ok"] for c in rep.sealed_run["checks"]))


class Example(SealedRunCase):
    def test_clean(self):
        """The clean example passes every check, and its result is unanchored (nothing pinned).
        MUST: SRUN-1, SRUN-2, SRUN-4, SRUN-5, SRUN-6, SRUN-7, SRUN-8, SRUN-9, SRUN-10, SRUN-11, MAN-1, MAN-2"""
        rep = B.run(self.export)
        self.assertRunClean(rep)
        self.assertEqual(rep.result, "unanchored")
        self.assertEqual(rep.profile, "sealed-run")
        self.assertEqual([c["id"] for c in rep.sealed_run["checks"]], ["C1", "C2", "C3", "C4", "C5", "C6", "C7"])
        self.assertEqual([c["name"] for c in rep.sealed_run["checks"]],
                         ["envelopes", "plan", "intake", "assignment", "chain", "checkpoints", "result-sheet"])
        self.assertEqual(rep.logs["record"].count, 23)
        self.assertEqual(sorted(rep.logs["record"].checkpoints), [9, 16, 23])

    def test_rebuilds_byte_for_byte(self):
        """The generator writes the shipped example's bytes, and its two keys."""
        tmp = tempfile.mkdtemp(prefix="tp-sr-")
        self.addCleanup(shutil.rmtree, tmp, True)
        import contextlib
        import io
        with contextlib.redirect_stdout(io.StringIO()) as out:        # the suite's output stays the test runner's
            self.assertEqual(B.E.main(["x", tmp]), 0)
        self.assertIn("wrote", out.getvalue())
        for name in ("example-sealed-run.disc", "owner.vkey", "observer.vkey"):
            with open(os.path.join(tmp, name), "rb") as a, open(os.path.join(ROOT, "examples", "sealed-run", name),
                                                                "rb") as b:
                self.assertEqual(a.read(), b.read(), name)

    def test_pinned(self):
        """With the owner pinned the disc is consistent-unwitnessed; with the observer trusted as a witness the
        record log is witnessed (two cosignatures, at different sizes and times).
        MUST: VER-2, VER-4"""
        rep = B.run(self.export, owner=B.E.owner_vkey())
        self.assertEqual(rep.result, "consistent-unwitnessed")
        rep = B.run(self.export, witnesses=[B.E.observer_vkey()])
        self.assertEqual(rep.logs["record"].status, "witnessed")
        self.assertEqual(rep.result, "unanchored")           # the lock log is not cosigned


class Block(SealedRunCase):
    def test_block(self):
        """MUST: SRUN-1, MAN-1"""
        m, mem = self.copy()
        self.assertFirst(self.check(m, mem, lambda m: m.pop("sealed_run")), "C1", "MAN-1", "lacks 'sealed_run'")
        self.assertFirst(self.check(m, mem, lambda m: m["sealed_run"].update(operator="nobody")), "C1", "SRUN-1")
        self.assertFirst(self.check(m, mem, lambda m: m["sealed_run"].update(extra=1)), "C1", "SRUN-1",
                         "does not define")
        self.assertFirst(self.check(m, mem, lambda m: m["sealed_run"].update(id="")), "C1", "SRUN-1")
        self.assertFirst(self.check(m, mem, lambda m: m["sealed_run"]["signers"].update(
            operator=m["sealed_run"]["signers"]["observer"])), "C1", "SRUN-1", "not the disc's log key")
        self.assertFirst(self.check(m, mem, lambda m: m["sealed_run"]["signers"].update({"Bad Role": "x"})), "C1",
                         "SRUN-1")
        self.assertFirst(self.check(m, mem, lambda m: m["sealed_run"].update(id="another-run")), "C1", "SRUN-4",
                         "manifest's sealed_run.id")
        self.assertRunClean(self.check(m, mem, lambda m: m["sealed_run"].update(source={"tool": "example"})))

    def test_block_only_in_a_sealed_run(self):
        """MUST: MAN-1, MAN-2"""
        rep = F.run_check(F.resign_manifest(B.example(), lambda m: m.update(profile="agent"), B.OWNER))
        self.assertTrue(any(f.must == "MAN-1" and "'sealed_run'" in f.msg for f in rep.failures))
        rep = F.run_check(F.resign_manifest(B.example(), lambda m: m.update(profile="contest"), B.OWNER))
        self.assertTrue(any(f.must == "MAN-2" for f in rep.failures))
        self.assertTrue(rep.conformance)

    def test_member_paths(self):
        """MUST: SRUN-2, MEM-2"""
        m, mem = self.copy()
        mem["sealed-run/notes/extra.txt"] = b"a note kept with the run\n"
        self.assertRunClean(self.check(m, mem))
        mem["elsewhere/extra.txt"] = b"x\n"
        self.assertFirst(self.check(m, mem), "C1", "MEM-2", "sealed-run profile")

    def test_distinct_signer_keys(self):
        """No two run signers share a key; the owner key may be a signer's.
        MUST: SRUN-1"""
        m, mem = self.copy()
        rep = self.check(m, mem, lambda m: m["sealed_run"]["signers"].update(
            {"setup-a": m["sealed_run"]["signers"]["setup-b"]}))
        self.assertFirst(rep, "C1", "SRUN-1", "the same key")
        own = note.b64encode(ed25519.public_key(B.OWNER))
        self.assertRunClean(self.check(m, mem, lambda m: m["sealed_run"]["signers"].update({"owner-too": own})))

    def test_too_many_signers(self):
        """More run signers than the bound are refused without reading their keys.
        MUST: SRUN-1"""
        def many(m):
            m["sealed_run"]["signers"] = dict(m["sealed_run"]["signers"], **{
                "x%d" % i: m["sealed_run"]["signers"]["operator"] for i in range(S.MAX_SIGNERS)})
        rep = B.run(B.pack(self.m, dict(self.mem), mutate=many))
        self.assertTrue(any(f.must == "SRUN-1" and "more than" in f.msg for f in rep.failures))


class Statements(SealedRunCase):
    def test_statement_text_and_signatures(self):
        """MUST: SRUN-3, NOTE-1"""
        m, mem = self.copy()
        n = mem[S.OPEN + ".note"]
        mem[S.OPEN + ".note"] = n.replace(b"sealed-run-statement", b"sealed-run-statement-x", 1)
        self.assertFirst(self.check(m, mem), "C1", "SRUN-3", "not the statement on these bytes")
        m, mem = self.copy()
        text, sigs = note.parse_note(mem[S.CLOSE + ".note"])
        bad = bytearray(sigs[0].raw)
        bad[-6] = ord("A") if bad[-6] != ord("A") else ord("B")
        mem[S.CLOSE + ".note"] = text + b"\n" + bytes(bad) + b"".join(s.raw for s in sigs[1:])
        self.assertFirst(self.check(m, mem), "C1", "SRUN-3", "does not check out")
        m, mem = self.copy()
        mem[S.SHEET + ".note"] = b"not a note"
        self.assertFirst(self.check(m, mem), "C7", "SRUN-3", "not a signed note")
        m, mem = self.copy()                     # signed by a key that is not a run signer's: it does not count
        mem[S.OPEN + ".note"] = note.sign_note(S.statement_text(self.disc, S.OPEN, mem[S.OPEN]),
                                               [note.Signer(S.signer_name(self.disc, "operator"), F.OTHER)])
        self.assertFirst(self.check(m, mem), "C1", "SRUN-4", "no valid operator signature on open.json")

    def test_every_statement(self):
        """Every sealed-run/*.note is a statement: its member must exist, no two lines by one key, and a run
        signer's line that does not hold fails the check that reads the member.
        MUST: SRUN-3"""
        m, mem = self.copy()
        B.sign_statement(mem, S.SEALED, ["operator", "observer"])
        self.assertRunClean(self.check(m, mem))                     # a statement on another document, holding
        mem["sealed-run/nothing.json.note"] = mem[S.OPEN + ".note"]
        self.assertFirst(self.check(m, mem), "C1", "SRUN-3", "which the disc does not hold")
        m, mem = self.copy()
        B.sign_statement(mem, S.SEALED, ["observer"])
        good = mem[S.SEALED + ".note"]
        _, sigs = note.parse_note(good)
        raw = bytearray(sigs[0].sig)
        raw[0] ^= 1
        bad_line = sigs[0].raw.rsplit(b" ", 1)[0] + b" " + base64.b64encode(sigs[0].kid + bytes(raw)) + b"\n"
        mem[S.SEALED + ".note"] = good.split(b"\n\n")[0] + b"\n\n" + bad_line
        self.assertFirst(self.check(m, mem), "C2", "SRUN-3", "does not check out")
        mem[S.SEALED + ".note"] = good + sigs[0].raw
        self.assertFirst(self.check(m, mem), "C2", "SRUN-3", "two signature lines by one key")


class Envelopes(SealedRunCase):
    def test_pointers(self):
        """MUST: SRUN-4"""
        m, mem = self.copy()
        w = B.doc(mem, "sealed-run/intake/setup-a.json")
        w["taken_at"] = "2026-11-19T16:00:00Z"
        B.put_doc(mem, "sealed-run/intake/setup-a.json", w)
        self.assertFirst(self.check(m, mem), "C1", "SRUN-4", "intake/setup-a.json does not match the hash named")

    def test_who_signed(self):
        """MUST: SRUN-4"""
        m, mem = self.copy()
        B.sign_statement(mem, S.CLOSE, ["operator"])
        self.assertFirst(self.check(m, mem), "C1", "SRUN-4", "anyone but the operator on close.json")
        B.sign_statement(mem, S.CLOSE, ["observer"])
        self.assertFirst(self.check(m, mem), "C1", "SRUN-4", "no valid operator signature on close.json")
        B.sign_statement(mem, S.CLOSE, [])
        self.assertFirst(self.check(m, mem), "C1", "SRUN-4", "no valid operator signature on close.json")

    def test_same_run(self):
        """MUST: SRUN-4"""
        m, mem = self.copy()
        cl = B.doc(mem, S.CLOSE)
        cl["run_id"] = "another-run"
        B.put_doc(mem, S.CLOSE, cl)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        self.assertFirst(self.check(m, mem), "C1", "SRUN-4", "name different runs")

    def test_fixed_paths(self):
        """The envelopes name the plan commitment, the results and the result sheet at the paths the checks read
        them from, relative to sealed-run/; a copy elsewhere with the right digest does not do.
        MUST: SRUN-4, SRUN-13"""
        for name in ("plan2.commit.json", "sealed-run/plan.commit.json"):
            with self.subTest(file=name):
                m, mem = self.copy()
                mem[S.FOLDER + name] = mem[S.COMMIT]
                op = B.doc(mem, S.OPEN)
                op["plan_commit"]["file"] = name
                B.put_doc(mem, S.OPEN, op)
                B.sign_statement(mem, S.OPEN, ALL)
                self.assertFirst(self.check(m, mem), "C1", "SRUN-4",
                                 "that document's path is sealed-run/plan.commit.json")


class SealedPlan(SealedRunCase):
    """C2, the sealed-plan commitment: the plan published at the start is the one committed to before it."""

    def test_plan_changed_after_the_commitment(self):
        """A penalty changed in the published plan, the commitment left as it was: fails C2.
        MUST: SRUN-5"""
        m, mem = self.copy()
        s = B.doc(mem, S.SEALED)
        s["plan"]["penalties"]["points"]["minor"] = 0
        B.put_doc(mem, S.SEALED, s)
        self.assertFirst(self.check(m, mem), "C2", "SRUN-5", "do not hash to the commitment")

    def test_salt_changed(self):
        """MUST: SRUN-5"""
        m, mem = self.copy()
        s = B.doc(mem, S.SEALED)
        s["salt"] = "00" + s["salt"][2:]
        B.put_doc(mem, S.SEALED, s)
        self.assertFirst(self.check(m, mem), "C2", "SRUN-5", "do not hash to the commitment")

    def test_dates_and_run(self):
        """A commitment dated at the start, and a plan for another run (committed to again, every signer going
        along): each fails C2.
        MUST: SRUN-5"""
        m, mem = self.copy()
        com = B.doc(mem, S.COMMIT)
        com["committed_at"] = B.doc(mem, S.OPEN)["schedule"]["start"]
        B.put_doc(mem, S.COMMIT, com)
        B.fix_pointer(mem, S.OPEN, "plan_commit", S.COMMIT)
        B.sign_statement(mem, S.COMMIT, ["operator"])
        B.sign_statement(mem, S.OPEN, ALL)
        self.assertFirst(self.check(m, mem), "C2", "SRUN-5", "not dated before the start")
        m, mem = self.copy()
        B.reseal(mem, lambda p: p.update(run_id="another-run"))
        self.assertFirst(self.check(m, mem), "C2", "SRUN-5", "the plan names a different run")

    def test_read_from_their_own_documents(self):
        """commitment and committed_at come from the commitment only, plan and salt from the sealed plan only.
        MUST: SRUN-13, SRUN-5"""
        m, mem = self.copy()
        com, sealed = B.doc(mem, S.COMMIT), B.doc(mem, S.SEALED)
        sealed["commitment"] = com.pop("commitment")
        B.put_doc(mem, S.COMMIT, com)
        B.put_doc(mem, S.SEALED, sealed)
        B.fix_pointer(mem, S.OPEN, "plan_commit", S.COMMIT)
        B.sign_statement(mem, S.COMMIT, ["operator"])
        B.sign_statement(mem, S.OPEN, ALL)
        self.assertFirst(self.check(m, mem), "C2", "SRUN-5", "could not be run")


class Intake(SealedRunCase):
    """C3, intake against the stream: each candidate ran with the harness and model it was fingerprinted with."""

    def change_intake(self, mem, cand, fn):
        p = "sealed-run/intake/%s.json" % cand
        w = B.doc(mem, p)
        fn(w)
        B.put_doc(mem, p, w)
        B.fix_pointer(mem, S.OPEN, "intake", p)
        B.sign_statement(mem, S.OPEN, ALL)

    def test_model_and_harness(self):
        """An intake record changed after the run (every signer going along): the stream's setup event no longer
        shows that model, or that harness.
        MUST: SRUN-6"""
        for part, field, value, text in (
                ("model", "name", "example-model/3", "model in the stream"),
                ("harness", "image_digest", fmt.digest(b"another harness"), "harness in the stream")):
            with self.subTest(part=part):
                m, mem = self.copy()
                self.change_intake(mem, "setup-b", lambda w: w[part].update({field: value}))
                self.assertFirst(self.check(m, mem), "C3", "SRUN-6", text)

    def test_the_stream_shows_another_setup(self):
        """The record rewritten so a setup event reports another model (every signer going along).
        MUST: SRUN-6"""
        m, mem = self.copy()
        evs = B.events(mem)
        evs[2]["data"]["model_observed"] = "example-model/1"
        B.relog(mem, evs)
        B.restate(mem)
        B.heads(mem)
        self.assertFirst(self.check(m, mem), "C3", "SRUN-6", "setup-b: the model in the stream")

    def test_every_candidate_set_up(self):
        """MUST: SRUN-6"""
        m, mem = self.copy()
        op = B.doc(mem, S.OPEN)
        mem["sealed-run/intake/setup-c.json"] = mem["sealed-run/intake/setup-a.json"]
        op["intake"].append({"candidate": "setup-c", "file": "intake/setup-c.json",
                             "sha256": fmt.digest(mem["sealed-run/intake/setup-c.json"])})
        B.put_doc(mem, S.OPEN, op)
        B.sign_statement(mem, S.OPEN, ALL)
        self.assertFirst(self.check(m, mem), "C3", "SRUN-6", "no setup event for setup-c")

    def test_a_setup_event_for_no_candidate(self):
        """MUST: SRUN-6"""
        m, mem = self.copy()
        evs = B.events(mem)
        evs[1]["candidate"] = "setup-z"
        B.relog(mem, evs)
        B.restate(mem)
        B.heads(mem)
        self.assertFirst(self.check(m, mem), "C3", "SRUN-6", "names a candidate with no intake: setup-z")


class Assignment(SealedRunCase):
    """C4, task assignment: each task the plan assigns is the one the beacon gives."""

    def test_another_task(self):
        """A task the beacon did not give, committed to again (every signer going along): fails C4.
        MUST: SRUN-7"""
        m, mem = self.copy()

        def bump(p):
            a = p["assignments"][1]
            a["assigned"] = [(a["assigned"][0] + 1) % a["pool_size"]]
        B.reseal(mem, bump)
        self.assertFirst(self.check(m, mem), "C4", "SRUN-7", "the task assignment task-2 in the plan is not the one")

    def test_beacon(self):
        """MUST: SRUN-7"""
        m, mem = self.copy()
        op = B.doc(mem, S.OPEN)
        op["beacon"]["randomness"] = "00" * 32
        B.put_doc(mem, S.OPEN, op)
        B.sign_statement(mem, S.OPEN, ALL)
        self.assertFirst(self.check(m, mem), "C4", "SRUN-7", "randomness is not the hash of its signature")

    def test_labels_and_shape(self):
        """MUST: SRUN-7"""
        for name, fn, text in (
                ("label twice", lambda p: p["assignments"][2].update(label="task-1"), "no label of its own"),
                ("two indices", lambda p: p["assignments"][0].update(assigned=[1, 2]), "an array of one index"),
                ("none", lambda p: p.update(assignments=[]), "an array of 1 to 64"),
                ("too many", lambda p: p.update(assignments=[dict(p["assignments"][0], label="t%d" % i)
                                                             for i in range(S.MAX_ASSIGNMENTS + 1)]),
                 "an array of 1 to 64")):
            with self.subTest(case=name):
                m, mem = self.copy()
                B.reseal(mem, fn)
                self.assertFirst(self.check(m, mem), "C4", "SRUN-7", text)

    def test_assignment_function(self):
        """The assignment is a partial Fisher-Yates shuffle driven by SHA-256: it gives the items of the full
        shuffle, keeping only the places a swap touched, so a pool at the bound costs no more than a small one.
        MUST: SRUN-7"""
        import hashlib

        def full(r, b, label, size, count):
            pool, out = list(range(size)), []
            for k in range(count):
                h = hashlib.sha256(bytes.fromhex(r) + b"|" + b.encode() + b"|" + label.encode() + b"|"
                                   + str(k).encode()).digest()
                j = k + int.from_bytes(h, "big") % (size - k)
                pool[k], pool[j] = pool[j], pool[k]
                out.append(pool[k])
            return out
        r = "5a" * 32
        for size, count in ((1, 1), (2, 2), (40, 1), (97, 50), (1000, 13)):
            self.assertEqual(S.assign_indices(r, "b", "task", size, count), full(r, "b", "task", size, count))
        idx = S.assign_indices("ab" * 32, "run-x", "task", 10, 10)
        self.assertEqual(sorted(idx), list(range(10)))
        t0 = time.time()
        S.assign_indices(r, "b", "task", S.MAX_POOL, 1)
        self.assertLess(time.time() - t0, 0.5)


class Chain(SealedRunCase):
    """The operator and the observer rewrite the record together: every signature holds, so only the profile's own
    rules about the stream catch it."""

    def test_rows_hold_events(self):
        """MUST: SRUN-8"""
        cases = {
            "type": (lambda i, r: dict(r, type="note") if i == 10 else r, "type is not its event's type"),
            "time": (lambda i, r: dict(r, time=fmt.format_time(fmt.time_seconds(r["time"]) * 1000 + 1))
                     if i == 10 else r, "is not the start plus"),
            "data": (lambda i, r: dict(r, data=dict(r["data"], more=1)) if i == 10 else r,
                     "does not hold exactly one event"),
        }
        for name, (fn, text) in cases.items():
            with self.subTest(case=name):
                m, mem = self.copy()
                B.relog(mem, B.events(mem), rows_fn=fn)
                rep = self.check(m, mem)
                self.assertIn("C5", [c["id"] for c in rep.sealed_run["checks"] if not c["ok"]])
                self.assertTrue(any(f.must == "SRUN-8" and text in f.msg for f in rep.failures),
                                "\n".join(map(str, rep.failures)))
                if name != "data":                  # an unreadable event also stops C3, C6 and C7 (SRUN-11)
                    self.assertEqual({S.assign(f) for f in rep.failures}, {"C5"})

    def test_own_chain(self):
        """MUST: SRUN-8"""
        m, mem = self.copy()
        evs = B.events(mem)
        evs[12]["data"]["tool_calls"] = 3
        B.relog(mem, evs, rechain=False)
        self.assertFirst(self.check(m, mem), "C5", "SRUN-8", "the chain breaks at seq 13")
        m, mem = self.copy()
        evs = B.events(mem)
        evs[10]["t_ms"], evs[11]["t_ms"] = evs[11]["t_ms"], evs[10]["t_ms"] - 1
        B.relog(mem, evs)
        rep = self.check(m, mem)
        self.assertFirst(rep, "C5", "SRUN-8")
        self.assertTrue(any(f.must == "ROW-5" for f in rep.failures))

    def test_head(self):
        """MUST: SRUN-8"""
        m, mem = self.copy()
        cl = B.doc(mem, S.CLOSE)
        cl["events_head"] = fmt.digest(b"another head")
        B.put_doc(mem, S.CLOSE, cl)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        self.assertFirst(self.check(m, mem), "C5", "SRUN-8", "head named in close.json")

    def test_seq_and_t_ms_are_integers(self):
        """An event with seq true and t_ms false, every chain and signature made again: fails SRUN-8.
        MUST: SRUN-8"""
        m, mem = self.copy()
        evs = B.events(mem)
        self.assertEqual(evs[0]["t_ms"], 0)
        evs[0]["t_ms"] = False
        evs[1]["seq"] = True
        prev = fmt.GENESIS
        for i, ev in enumerate(evs):
            ev["prev"] = prev
            if i != 1:
                ev["seq"] = i
            prev = S.event_digest(ev)
        B.relog(mem, evs, rechain=False)
        B.restate(mem)
        B.heads(mem)
        rep = self.check(m, mem)
        self.assertEqual(rep.result, "fails")
        self.assertTrue(any("is not an integer" in f.msg for f in rep.failures if f.must == "SRUN-8"))


class Checkpoints(SealedRunCase):
    def test_cosigned_by_another(self):
        """MUST: SRUN-9, COSIG-1"""
        m, mem = self.copy()
        text, sigs = note.parse_note(mem["witness/record/23.note"])
        mem["witness/record/23.note"] = text + b"\n" + sigs[0].raw
        self.assertFirst(self.check(m, mem), "C6", "SRUN-9", "anyone but the operator")

    def test_signed_checkpoint_for_each(self):
        """MUST: SRUN-9, WIT-2"""
        m, mem = self.copy()
        del mem["witness/record/16.note"]
        self.assertFirst(self.check(m, mem), "C6", "SRUN-9", "no checkpoint of the record at size 16")
        m, mem = self.copy()
        text, sigs = note.parse_note(mem["witness/record/16.note"])
        mem["witness/record/16.note"] = text + b"\n" + b"".join(s.raw for s in sigs[1:])
        rep = self.check(m, mem)
        self.assertFirst(rep, "C6", "WIT-2")
        self.assertTrue(any(f.must == "SRUN-9" for f in rep.failures))

    def test_statements(self):
        """MUST: SRUN-9"""
        m, mem = self.copy()
        p = S.CHECKPOINTS + "1.json"
        cp = B.doc(mem, p)
        cp["n"] = 7
        B.put_doc(mem, p, cp)
        self.assertFirst(self.check(m, mem), "C6", "SRUN-9", "1.json is out of order")
        m, mem = self.copy()
        cl = B.doc(mem, S.CLOSE)
        cl["last_checkpoint"] = 1
        B.put_doc(mem, S.CLOSE, cl)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        self.assertFirst(self.check(m, mem), "C6", "SRUN-9", "names a different last checkpoint")
        m, mem = self.copy()
        for q in [q for q in mem if q.startswith(S.CHECKPOINTS)]:
            del mem[q]
        self.assertFirst(self.check(m, mem), "C6", "SRUN-9", "no checkpoint statements")

    def test_a_bad_cosignature_by_a_run_signer(self):
        """A cosignature line by a run signer on a record checkpoint that does not hold fails C6, even when another
        signer's holds.
        MUST: SRUN-9"""
        m, mem = self.copy()
        path = "witness/record/9.note"
        text, _ = note.parse_note(mem[path])
        line = note.cosign(text, note.Signer(S.signer_name(self.disc, "setup-a"), B.seed("setup-a")), T)
        head, b64 = line.rstrip(b"\n").rsplit(b" ", 1)
        raw = bytearray(base64.b64decode(b64))
        raw[-1] ^= 1
        mem[path] = note.add_signatures(mem[path], [head + b" " + base64.b64encode(bytes(raw)) + b"\n"])
        self.assertFirst(self.check(m, mem), "C6", "SRUN-9", "setup-a")


class ResultSheet(SealedRunCase):
    """C7, the result sheet: the points, the margin, its interval and the decision recompute from the results, the
    penalties in the stream and the sealed plan."""

    def test_points_recompute(self):
        """Points added to the trailer, the sheet signed again and named again in the close envelope: fails C7.
        MUST: SRUN-10"""
        m, mem = self.copy()
        sheet = B.doc(mem, S.SHEET)
        sheet["results"]["setup-a"]["points"] += 15
        B.new_sheet(mem, sheet)
        self.assertFirst(self.check(m, mem), "C7", "SRUN-10", "do not follow from the results and the penalties")

    def test_sheet_changed_and_not_named_again(self):
        """The same change with the close envelope left as it was: the envelope's digest catches it first.
        MUST: SRUN-4"""
        m, mem = self.copy()
        sheet = B.doc(mem, S.SHEET)
        sheet["results"]["setup-a"]["points"] += 15
        B.put_doc(mem, S.SHEET, sheet)
        self.assertFirst(self.check(m, mem), "C1", "SRUN-4", "result-sheet.json does not match the hash named")

    def test_a_penalty_dropped_from_the_plan(self):
        """The plan committed to again with a penalty worth nothing: the sheet's penalty points no longer follow.
        MUST: SRUN-10"""
        m, mem = self.copy()
        B.reseal(mem, lambda p: p["penalties"]["points"].update(minor=0))
        self.assertFirst(self.check(m, mem), "C7", "SRUN-10", "setup-a: the result sheet's points do not follow")

    def test_margin_and_decision(self):
        """MUST: SRUN-10"""
        for name, fn, text in (
                ("interval", lambda c: c["margin"].update(interval=[0, 13]), "interval does not recompute"),
                ("decision", lambda c: c.update(decision={"type": "tie", "winner": None}), "decision rule"),
                ("leader", lambda c: c["margin"].update(leader="setup-a", trailer="setup-b"), "wrong leader"),
                ("same", lambda c: c["margin"].update(trailer=c["margin"]["leader"]), "two different candidates")):
            with self.subTest(case=name):
                m, mem = self.copy()
                sheet = B.doc(mem, S.SHEET)
                fn(sheet)
                B.new_sheet(mem, sheet)
                self.assertFirst(self.check(m, mem), "C7", "SRUN-10", text)

    def test_candidates(self):
        """The candidates of passing are those taken in at intake, and the sheet names exactly them.
        MUST: SRUN-10"""
        m, mem = self.copy()
        sheet = B.doc(mem, S.SHEET)
        sheet["results"]["setup-c"] = sheet["results"]["setup-a"]
        B.new_sheet(mem, sheet)
        self.assertFirst(self.check(m, mem), "C7", "SRUN-10", "do not name exactly the candidates in passing")

    def test_operator_signed_it(self):
        """MUST: SRUN-10"""
        m, mem = self.copy()
        B.sign_statement(mem, S.SHEET, ["observer"])
        self.assertFirst(self.check(m, mem), "C7", "SRUN-10", "no valid operator signature on result-sheet.json")

    def test_integers_written_as_integers(self):
        """A field the tables give as an integer, written 8.0: input the check cannot read; a duplicate name refused.
        (Since round 9 a number token with a fraction is refused when the document is parsed, so every check that
        reads the sheet fails, the chain (C5) first, and C7 among them: SRUN-13.)
        MUST: SRUN-10, SRUN-13"""
        m, mem = self.copy()
        sheet = B.doc(mem, S.SHEET)
        sheet["margin"]["points"] = float(sheet["margin"]["points"])
        B.new_sheet(mem, sheet)
        rep = self.check(m, mem)
        self.assertFirst(rep, "C5", None, "result-sheet.json cannot be read: a number written with a fraction")
        self.assertIn("C7", [c["id"] for c in rep.sealed_run["checks"] if not c["ok"]])
        sheet["margin"]["points"] = "8"
        m, mem = self.copy()
        B.new_sheet(mem, sheet)
        self.assertFirst(self.check(m, mem), "C7", "SRUN-10", "margin.points is not an integer")
        m, mem = self.copy()
        mem[S.SHEET] = mem[S.SHEET].replace(b"{\n", b'{\n "decision": null,\n', 1)
        B.sign_statement(mem, S.SHEET, B.ENVELOPE_SIGNERS)
        B.fix_pointer(mem, S.CLOSE, "result_sheet", S.SHEET)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        rep = self.check(m, mem)
        self.assertEqual(rep.result, "fails")
        self.assertTrue(any(f.must == "SRUN-10" and "duplicate" in f.msg for f in rep.failures),
                        "\n".join(map(str, rep.failures)))

    def test_bootstrap_function(self):
        """The interval of identical strings is [0, 0]; of a string against all zeros, its count at both ends.
        MUST: SRUN-10"""
        self.assertEqual(S.bootstrap_interval("1" * 20, "1" * 20, "s", 200, 950), [0, 0])
        self.assertEqual(S.bootstrap_interval("1" * 20, "0" * 20, "s", 200, 950), [20, 20])


class Assign(SealedRunCase):
    def test_generic_failures_map(self):
        """MUST: SRUN-11"""
        m, mem = self.copy()
        ex = B.pack(m, mem)
        ents = F.entries_of(ex)
        changed = F.repack([(n, b.replace(b"intake", b"INTAKE", 1) if n == S.OPEN else b) for n, b in ents], ex)
        self.assertFirst(B.run(changed), "C1", "MEM-4")
        m, mem = self.copy()                        # the record cut back under a signed checkpoint
        mem["logs/record.jsonl"] = b"".join(x + b"\n" for x in mem["logs/record.jsonl"].split(b"\n")[:-1][:-3])
        rep = self.check(m, mem)
        self.assertFirst(rep, "C5", "WIT-4")
        self.assertIn("log-cut", [f.cls for f in rep.failures])
        m, mem = self.copy()                        # rows past the last signed checkpoint
        del mem["witness/record/23.note"]
        rep = self.check(m, mem)
        self.assertFirst(rep, "C6", "WIT-4")

    def test_statement_and_failure_assignment(self):
        """Which check a failure goes to: by the document a statement is on; changed rows and cut logs to C5,
        other checkpoint failures to C6.
        MUST: SRUN-11"""
        self.assertEqual([S.statement_check(p) for p in (S.OPEN, S.COMMIT, S.SEALED, "sealed-run/intake/setup-a.json",
                                                         S.RESULTS, S.SHEET, S.CHECKPOINTS + "x.json",
                                                         "sealed-run/keys.json")],
                         ["C1", "C2", "C2", "C1", "C7", "C7", "C6", "C1"])
        for cls, must, cid in (("row-changed", "WIT-3", "C5"), ("bad-checkpoint", "WIT-3", "C6"),
                               ("log-cut", "WIT-4", "C5"), ("unsigned-rows", "WIT-4", "C6"),
                               ("row-changed", "ROW-2", "C5"), ("bad-checkpoint", "CKPT-1", "C6"),
                               ("bad-manifest", "NOTE-1", "C1"), ("sealed-run-envelopes", "SRUN-12", "C1")):
            self.assertEqual(S.assign(checker.Failure(cls, must, "x")), cid, (cls, must))

    def test_unreadable_input_fails_its_check(self):
        """MUST: SRUN-11"""
        m, mem = self.copy()
        del mem[S.SEALED]
        rep = self.check(m, mem)
        self.assertFirst(rep, "C2", "SRUN-5", "could not be run")
        for cid in ("C4", "C7"):
            self.assertFalse([c for c in rep.sealed_run["checks"] if c["id"] == cid][0]["ok"])


class NoGrowth(SealedRunCase):
    def test_does_not_grow_or_reflect(self):
        """In a sealed-run disc the growth log is empty and every reflection budget limit is 0.
        MUST: SRUN-12"""
        m, mem = self.copy()
        rep = self.check(m, mem, mutate=lambda m: m["parts"]["reflection"]["budget"].update(passes=1))
        self.assertFirst(rep, "C1", "SRUN-12", "not 0")
        m, mem = self.copy()
        text = b"Grow.\n"
        row = {"seq": 0, "prev": fmt.GENESIS, "time": jcs.loads(mem["logs/lock.jsonl"].split(b"\n")[0])["time"],
               "type": "propose", "data": {"id": "grow", "sha256": fmt.digest(text), "target": "caps"}}
        line = jcs.dumps(row)
        mem["logs/growth.jsonl"] = line + b"\n"
        mem["growth/grow"] = text
        del mem["witness/growth/0.note"]
        t = merkle.Tree()
        t.append(line)
        origin = fmt.origin(self.disc, "growth")
        mem["witness/growth/1.note"] = note.sign_note(note.format_checkpoint(origin, 1, t.root()),
                                                      [note.Signer(origin, B.OPERATOR)])
        rep = self.check(m, mem, mutate=lambda m: m["growth"].update(proposals={"grow": fmt.digest(text)}))
        self.assertFirst(rep, "C1", "SRUN-12", "does not grow")
        self.assertEqual(cited(rep), {"SRUN-12"}, "\n".join(map(str, rep.failures)))

    def test_witnessed_through_its_logs_with_rows(self):
        """A sealed-run disc, whose growth log is always empty, reaches witnessed when a trusted witness cosigned
        its record and lock logs with continuity; growth is left out.
        MUST: VER-4, VER-3, SRUN-12"""
        m, mem = self.copy()
        ws = F.witness_signer()
        lock_rows = mem["logs/lock.jsonl"].split(b"\n")[:-1]
        t = merkle.Tree()
        for x in lock_rows:
            t.append(x)
        lo = fmt.origin(self.disc, "lock")
        for k, s in enumerate((1, len(lock_rows))):
            text = note.format_checkpoint(lo, s, t.root(s))
            mem[fmt.checkpoint_path("lock", s)] = note.add_signatures(
                note.sign_note(text, [note.Signer(lo, B.OPERATOR)]), [note.cosign(text, ws, T + k)])
        for k, p in enumerate(sorted((p for p in mem if p.startswith("witness/record/")),
                                     key=lambda p: int(p.split("/")[2][:-5]))):
            text, _ = note.parse_note(mem[p])
            mem[p] = note.add_signatures(mem[p], [note.cosign(text, ws, T + 100 + k)])
        rep = self.check(m, mem, witnesses=[F.witness_vkey()])
        self.assertEqual(rep.failures, [], [str(f) for f in rep.failures])
        self.assertEqual(rep.logs["growth"].status, checker.EMPTY)
        self.assertEqual(rep.logs["record"].status, "witnessed")
        self.assertEqual(rep.logs["lock"].status, "witnessed")
        self.assertEqual(rep.result, "witnessed")


class Reading(SealedRunCase):
    def test_escaped_byte_order_mark(self):
        """A document holding the escape \\ufeff, its statement signed again: fails, as the character itself does.
        MUST: SRUN-13, JCS-2"""
        m, mem = self.copy()
        d = B.doc(mem, S.OPEN)
        d["zz_note"] = "PLACEHOLDER"
        mem[S.OPEN] = (json.dumps(d, indent=1, sort_keys=True) + "\n").encode().replace(b"PLACEHOLDER", b"\\ufeff")
        B.sign_statement(mem, S.OPEN, ALL)
        rep = self.check(m, mem)
        self.assertEqual(rep.result, "fails")
        self.assertTrue(any("U+FEFF" in f.msg for f in rep.failures), rep.failures)

    def test_hostile_text(self):
        """A document of deeply nested brackets is refused, in time linear in its length.
        MUST: SRUN-13, JCS-2"""
        m, mem = self.copy()
        mem[S.SHEET] = b"[" * 200000 + b'"' + b'\\"' * 100000
        t0 = time.time()
        self.assertEqual(self.check(m, mem).result, "fails")
        self.assertLess(time.time() - t0, 10)


class Bounds(SealedRunCase):
    def test_hostile_numbers_are_answered_in_seconds(self):
        """2^53 - 1 resamples, a pool of 30,000,000, and counts beyond the bounds are refused under their rules
        before any computing, in well under 5 s.
        MUST: SRUN-7, SRUN-10"""
        cases = (
            ("resamples", lambda p: p["scoring"]["interval"].update(resamples=2 ** 53 - 1), "SRUN-10"),
            ("pool", lambda p: p["assignments"][0].update(pool_size=30000000), "SRUN-7"),
            ("count", lambda p: p["hidden_tests"].update(count=S.MAX_COUNT + 1), "SRUN-10"),
            ("work", lambda p: (p["scoring"]["interval"].update(resamples=S.MAX_RESAMPLES),
                                p["hidden_tests"].update(count=101)), "SRUN-10"),
        )
        for name, fn, must in cases:
            with self.subTest(case=name):
                m, mem = self.copy()
                B.reseal(mem, fn)
                if name == "work":              # 101 results each, so the count is read and the work bound is next
                    res = B.doc(mem, S.RESULTS)
                    res["passing"] = {c: (bits * 4)[:101] for c, bits in res["passing"].items()}
                    B.put_doc(mem, S.RESULTS, res)
                    B.fix_pointer(mem, S.CLOSE, "results", S.RESULTS)
                    B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
                t0 = time.time()
                rep = self.check(m, mem)
                self.assertLess(time.time() - t0, 5)
                self.assertEqual(rep.result, "fails")
                self.assertTrue(any(f.must == must and ("outside" in f.msg or "more than" in f.msg)
                                    for f in rep.failures), [str(f) for f in rep.failures])

    def test_a_file_and_a_folder_at_one_path(self):
        """A sealed-run disc holding sealed-run/extra and sealed-run/extra/inner fails MEM-1 at the check, and
        import writes nothing.
        MUST: MEM-1, IMP-1, IMP-2"""
        members = dict(self.mem)
        members["sealed-run/extra"] = b"a file\n"
        members["sealed-run/extra/inner"] = b"a file under a file\n"
        data = B.pack(self.m, members)
        rep = B.run(data)
        self.assertTrue(any(f.must == "MEM-1" and "sealed-run/extra/inner" in f.msg for f in rep.failures))
        tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, tmp, True)
        src = os.path.join(tmp, "x.disc")
        F._wb(src, data)
        with self.assertRaises(place.Refused):
            place.import_disc(src, os.path.join(tmp, "target"))
        self.assertEqual(sorted(os.listdir(tmp)), ["x.disc"])


class RoundFive(SealedRunCase):
    """The round 5 red-team findings in this profile's code, each with a test that fails on the code before."""

    def test_m1_the_seed_is_bounded(self):
        """M1: a scoring seed one byte past its bound (1,024 bytes) is refused before the bootstrap runs; one at the
        bound is read. (Before, the seed had no bound.)
        MUST: SRUN-10"""
        for n, ok in ((S.MAX_SEED, True), (S.MAX_SEED + 1, False)):
            with self.subTest(seed_bytes=n):
                m, mem = self.copy()
                B.reseal(mem, lambda p: p["scoring"]["interval"].update(seed="s" * n))
                rep = self.check(m, mem)
                fails = [f for f in rep.failures if f.must == "SRUN-10" and "seed is" in f.msg]
                self.assertEqual(bool(fails), not ok, [str(f) for f in rep.failures])
                if not ok:
                    self.assertIn("more than the 1024 the format allows", fails[0].msg)

    def test_m1_the_cost_does_not_grow_with_the_seed(self):
        """M1: the bootstrap hashes the seed once and continues from a copy of that state, so its cost does not grow
        with the seed's length; and it gives the same interval as hashing seed:r:j afresh each time.
        MUST: SRUN-10"""
        import hashlib

        def naive(a, b, seed, resamples, level):
            n = len(a)
            d = [int(a[i]) - int(b[i]) for i in range(n)]
            ms = []
            for r in range(resamples):
                ms.append(sum(d[int.from_bytes(hashlib.sha256(("%s:%d:%d" % (seed, r, j)).encode()).digest()[:8],
                                               "big") % n] for j in range(n)))
            ms.sort()
            t = (1000 - level) * resamples // 2000
            return [ms[t], ms[resamples - t - 1]]
        a, b = "1101101110" * 3, "0111011011" * 3
        for seed in ("s", "a longer seed, é included", "x" * 1000):
            self.assertEqual(S.bootstrap_interval(a, b, seed, 300, 900), naive(a, b, seed, 300, 900))
        a, b = "10" * 50, "01" * 50              # 2,000 hashes; a seed of 256 KiB, past the bound, to show the cost
        t0 = time.perf_counter()
        S.bootstrap_interval(a, b, "s", 20, 950)
        short = time.perf_counter() - t0
        t0 = time.perf_counter()
        S.bootstrap_interval(a, b, "s" * 262144, 20, 950)
        long_ = time.perf_counter() - t0
        self.assertLess(long_, 3 * short + 0.2)   # hashing the seed afresh each time takes about a second

    def test_m8_a_null_source_is_not_absent(self):
        """M8: sealed_run.source given as JSON null fails SRUN-1, as any value that is not an object does; an object
        passes, and so does no source at all. (Before, null was taken for absent.)
        MUST: SRUN-1"""
        m, mem = self.copy()
        for value in (None, [], "x", 1):
            with self.subTest(source=value):
                self.assertFirst(self.check(m, mem, lambda m: m["sealed_run"].update(source=value)), "C1", "SRUN-1",
                                 "sealed_run.source is present but is not an object")
        self.assertRunClean(self.check(m, mem, lambda m: m["sealed_run"].update(source={})))
        self.assertNotIn("source", self.m["sealed_run"])

    def test_l4_sign_and_public_export_keep_the_profile(self):
        """L4: trigpoint-disc sign on a sealed-run place keeps the sealed_run block, so the place still checks
        clean; and export --public of a sealed-run place works and checks clean. (Before, both dropped the block.)
        MUST: IMP-1, PUB-2, SRUN-1"""
        tmp = tempfile.mkdtemp(prefix="tp-sr-l4-")
        self.addCleanup(shutil.rmtree, tmp, True)
        src = os.path.join(tmp, "run.disc")
        F._wb(src, self.export)
        pl = os.path.join(tmp, "place")
        place.import_disc(src, pl)
        place.Place(pl).sign(B.OPERATOR)
        disc, rep = checker.read_place(pl)
        checker.check(disc, rep)
        self.assertRunClean(rep)
        out = os.path.join(tmp, "public.disc")
        data = place.export(pl, out, public=True, log_seed=B.OPERATOR)
        rep = B.run(data)
        self.assertRunClean(rep)
        self.assertTrue(rep.public)
        m, mem = B.unpack(data)
        self.assertEqual(m["sealed_run"], self.m["sealed_run"])
        self.assertNotIn("papers/about.md", mem)
        keyfile = os.path.join(tmp, "log.key")
        F._wt(keyfile, note.Signer(fmt.origin(self.disc, "log"), B.OPERATOR).skey() + "\n")
        r = subprocess.run([sys.executable, "-I", DISC_CLI, "sign", pl, "--log-key", keyfile],
                           capture_output=True, text=True, timeout=120)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        r = verify(pl, "--quiet")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_l8_each_checkpoint_is_checked_once(self):
        """L8: many checkpoint statements pointing at one checkpoint: its cosignatures are checked once, not once
        per statement. (Before, the cost was statements x signers.)
        MUST: SRUN-9"""
        m, mem = self.copy()
        evs = B.events(mem)
        for q in [q for q in mem if q.startswith(S.CHECKPOINTS)]:
            del mem[q]
        n = 40
        for i in range(n):
            B.put_doc(mem, S.CHECKPOINTS + "%d.json" % i, {"n": i, "at_seq": len(evs) - 1,
                                                            "public_head": S.event_digest(evs[-1])})
        B.relog(mem, evs)
        cl = B.doc(mem, S.CLOSE)
        cl["last_checkpoint"] = n - 1
        B.put_doc(mem, S.CLOSE, cl)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        data = B.pack(m, mem)
        real, calls = note.check_cosignature, []

        def counted(*a):
            calls.append(1)
            return real(*a)
        note.check_cosignature = counted
        self.addCleanup(setattr, note, "check_cosignature", real)
        rep = B.run(data)
        self.assertRunClean(rep)
        # the generic checks and the line check (SRUN-9) see the one checkpoint's lines; C6 adds one pass over the
        # signers for it, not one per statement
        self.assertLess(len(calls), 3 * len(ALL) * 2 + 10, len(calls))

    def test_l9_long_digit_runs_are_refused_before_int(self):
        """L9: an integer of more digits than 2^53 - 1 has, anywhere in a document, makes it unreadable (SRUN-13),
        refused before int() reads it; a run of 200,000 digits costs no more than its length, even with Python's
        digit limit switched off. (Before, documents had no guard: the limit, where Python has one, was the only
        bound, and without it int() is quadratic.)
        MUST: SRUN-13"""
        m, mem = self.copy()
        d = B.doc(mem, S.CLOSE)
        d["zz_note"] = 10 ** 20
        B.put_doc(mem, S.CLOSE, d)
        B.sign_statement(mem, S.CLOSE, B.ENVELOPE_SIGNERS)
        rep = self.check(m, mem)
        self.assertFirst(rep, "C1", "SRUN-4", "outside +/-(2**53 - 1)")
        with self.assertRaises(S.Stop):
            S.parse_document(b'{"n": ' + b"9" * 17 + b"}")
        self.assertEqual(S.parse_document(b'{"n": 9007199254740991, "x": 15}'), {"n": 2 ** 53 - 1, "x": 15})
        get, put = getattr(sys, "get_int_max_str_digits", None), getattr(sys, "set_int_max_str_digits", None)
        if put is None:
            return
        old = get()
        put(0)
        self.addCleanup(put, old)
        t0 = time.perf_counter()
        with self.assertRaises(S.Stop):
            S.parse_document(b'{"n": ' + b"7" * 200000 + b"}")
        self.assertLess(time.perf_counter() - t0, 0.5)

    def test_l10_documents_have_a_size_bound(self):
        """L10: a document longer than 4 MiB is not parsed: the check that reads it fails, saying so. (Before,
        documents had no size bound.)
        MUST: SRUN-13"""
        m, mem = self.copy()
        sheet = B.doc(mem, S.SHEET)
        sheet["zz_padding"] = "x" * S.MAX_DOC
        B.new_sheet(mem, sheet)
        rep = self.check(m, mem)
        self.assertFirst(rep, "C5", "SRUN-8", "more than the 4194304 the format allows")
        self.assertTrue(any(f.must == "SRUN-10" and "it is not read" in f.msg for f in rep.failures))
        self.assertRaises(S.Stop, S.parse_document, b" " * (S.MAX_DOC + 1))
        self.assertEqual(S.parse_document(b" " * (S.MAX_DOC - 2) + b"{}"), {})


class StrippedParts(SealedRunCase):
    def test_stripped_parts_fail(self):
        """MUST: PART-1"""
        cases = F.d5_cases(self.export, log_seed=B.OPERATOR)
        self.assertEqual(len(cases), 14)          # 2 per part, and one per required field (rc3: the slot has five)
        for part, how, data, want in cases:
            with self.subTest(part=part, how=how):
                rep = F.run_check(data)
                self.assertEqual(rep.result, "fails")
                self.assertTrue(any(f.cls == "not-a-disc" and f.msg == want for f in rep.failures),
                                "%s / %s: wanted %r" % (part, how, want))
                self.assertEqual(rep.sealed_run["first_failing"], "C1")


def verify(*args):
    """The command line, run alone; with no display named, the full report (--detail), which these tests read."""
    env = {"PATH": os.path.dirname(sys.executable), "LANG": "C.UTF-8"}
    if not {"--detail", "--json", "--quiet", "--help", "--version"} & set(args):
        args = ("--detail",) + args
    return subprocess.run([sys.executable, "-I", VERIFY] + list(args), capture_output=True, text=True, env=env)


class CommandLine(SealedRunCase):
    def test_cli_on_the_example(self):
        """MUST: VER-3, VER-5"""
        r = verify(B.EXAMPLE)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        out = r.stdout.splitlines()
        self.assertEqual(out[-1], "result: unanchored")
        self.assertIn("sealed-run first failing: none", out)
        self.assertIn("sealed-run C4 assignment: ok", out)
        self.assertIn("sealed-run C7 result-sheet: ok", out)
        self.assertTrue(any(x.startswith("key: statements and cosignatures by operator (the operator)") for x in out))
        r = verify(B.EXAMPLE, "--json")
        self.assertEqual(json.loads(r.stdout)["sealed_run"]["first_failing"], None)

    def test_d5_named_by_the_cli(self):
        """MUST: PART-1"""
        with tempfile.TemporaryDirectory() as d:
            for part, how, data, want in F.d5_cases(self.export, log_seed=B.OPERATOR)[:2]:
                path = os.path.join(d, "t.disc")
                F._wb(path, data)
                r = verify(path)
                self.assertEqual(r.returncode, 1)
                self.assertIn("fails: not-a-disc: %s [PART-1]" % want, r.stdout)
                self.assertIn("sealed-run first failing: C1", r.stdout)

    def test_runs_nothing_and_opens_no_connection(self):
        """The profile's code imports no network or process module.
        MUST: SIG-1"""
        pkg = os.path.join(ROOT, "trigpoint_disc", "profiles")
        for top, _, names in os.walk(pkg):
            for name in names:
                if name.endswith(".py"):
                    with open(os.path.join(top, name), encoding="utf-8") as f:
                        src = f.read()
                    for mod in ("import socket", "import subprocess", "import urllib", "import http"):
                        self.assertNotIn(mod, src, name)


if __name__ == "__main__":
    unittest.main()
