# SPDX-License-Identifier: Apache-2.0
"""SPEC.md v0.1-rc1: the 35 ambiguities a blind second implementation found, each settled (SPEC_CHANGES_v0.1-rc1.md).
Each test names the ambiguity it settles (A1 to A35) and the requirements it exercises."""
import contextlib
import io
import os

from trigpoint_disc import check as checker
from trigpoint_disc import cli, ed25519, fmt, jcs, merkle, note, place, verify, witness

from . import fixture as F
from .helpers import DiscCase, unguarded

DISC = "example-disc"
T = 1800000000


def root_of(data):
    return note.parse_checkpoint(note.parse_note(data)[0]).root


def signed_checkpoint(origin, size, root, seed=F.LOG, extensions=()):
    return note.sign_note(note.format_checkpoint(origin, size, root, extensions), [note.Signer(origin, seed)])


def run_place(path, **kw):
    disc, rep = checker.read_place(path)
    return checker.check(disc, rep, **kw)


def quiet(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        return fn(*a)


class RC1(DiscCase):
    # ------------------------------------------------------------ helpers

    def recosign(self, d, log, stamps):
        """Keep only the log key's line on each checkpoint of `log`, then add the test witness's cosignature at the
        given {size: timestamp}."""
        p = place.Place(d)
        origin = fmt.origin(DISC, log)
        for size in p.checkpoint_sizes(log):
            rel = fmt.checkpoint_path(log, size)
            text, sigs = note.parse_note(self.read(d, rel))
            out = text + b"\n" + b"".join(s.raw for s in sigs if s.name == origin)
            if size in stamps:
                out += note.cosign(text, F.witness_signer(), stamps[size])
            self.write(d, rel, out)

    def add_member(self, path, data, mutate=None):
        """An export with one more member, listed in a manifest the owner signs again."""
        ents = F.entries_of(self.export)
        m = jcs.loads(ents[0][1])
        m["members"].append({"path": path, "sha256": fmt.digest(data), "size": len(data)})
        m["members"].sort(key=lambda e: e["path"].encode("utf-8"))
        if mutate:
            mutate(m)
        mb = jcs.dumps(m)
        sig = note.sign_note(fmt.manifest_sig_text(DISC, mb), [note.Signer(fmt.owner_key_name(DISC), F.OWNER)])
        members = dict(ents[2:])
        members[path] = data
        return F.repack([("manifest.json", mb), ("manifest.sig", sig)]
                        + [(e["path"], members[e["path"]]) for e in m["members"]], self.export)

    def part1(self, rep):
        return [f.msg for f in rep.failures if f.must == "PART-1"]

    def new_place(self, caps=None, custody=None):
        d = self.fresh()
        p = place.Place.create(d, DISC, F.OWNER, F.LOG, F.PAPERS, caps or F.CAPS, F.REFLECTION, F.HARNESS,
                               F.BRAIN, F.t(0), custody=custody)
        return d, p

    def finish(self, p):
        p.checkpoint(F.LOG)
        p.sign(F.LOG)

    # ------------------------------------------------------------ high

    def test_a01_witnessed_needs_strictly_earlier_and_smaller(self):
        """A1. Continuity needs the smaller cosignature's timestamp strictly earlier than the larger's; equal
        timestamps never count. The witness client gives strictly later timestamps.
        MUST: VER-4, WTN-5, WTN-10"""
        w = F.witness_vkey()
        for stamps, want in (({1: T, 10: T, 20: T, 30: T}, "consistent-unwitnessed"),
                             ({20: T, 30: T}, "consistent-unwitnessed"),
                             ({10: T + 9, 30: T}, "consistent-unwitnessed"),
                             ({30: T, 1: T + 1}, "consistent-unwitnessed"),
                             ({20: T, 30: T + 1}, "witnessed")):
            with self.subTest(stamps=stamps):
                d = self.copy()
                self.recosign(d, "record", stamps)
                rep = self.resign_check(d, witnesses=[w])
                self.assertClean(rep)
                self.assertEqual(rep.logs["record"].status, want)
        # the witness client never gives two cosignatures on one origin the same time, even with a stopped clock
        d = self.copy()
        wit = witness.Witness(os.path.join(self.fresh(), "state"), F.witness_signer(), clock=lambda: T)
        wit.trust(fmt.origin(DISC, "record"), note.Verifier(fmt.origin(DISC, "record"),
                                                            ed25519.public_key(F.LOG)).vkey())
        stamps = []
        for old, size in ((0, 10), (10, 20), (20, 30)):
            line = wit.add_checkpoint(witness.request_for(d, "record", old, size))
            stamps.append(int.from_bytes(note.parse_note(b"x\n\n" + line)[1][0].sig[:8], "big"))
        self.assertEqual(stamps, [T, T + 1, T + 2])

    def test_a02_known_checkpoint_that_does_not_check_out(self):
        """A2. A malformed --known: the checker cannot run (usage, exit 2). One from another disc, for a log the
        disc lacks, with extension lines, or not signed by keys.log: diverged, with the reason.
        MUST: VER-3, VER-7"""
        with self.assertRaises(checker.UsageError):
            F.run_check(self.export, known=[b"not a note"])
        with self.assertRaises(checker.UsageError):                     # a note, but not a checkpoint
            F.run_check(self.export, known=[note.sign_note(b"hello\n", [note.Signer("k", F.LOG)])])
        root = root_of(self.read(self.base, "witness/record/10.note"))
        cases = (
            (signed_checkpoint(fmt.origin("other-disc", "record"), 10, root), "another disc"),
            (signed_checkpoint("example.com/log", 10, root), "another disc"),
            (signed_checkpoint(fmt.origin(DISC, "nolog"), 10, root), "does not have"),
            (signed_checkpoint(fmt.origin(DISC, "record"), 10, root, F.OTHER), "not signed by this disc's log key"),
            (signed_checkpoint(fmt.origin(DISC, "record"), 10, root, extensions=["x"]), "extension lines"),
        )
        for k, want in cases:
            with self.subTest(want=want):
                rep = F.run_check(self.export, known=[k])
                self.assertEqual(rep.failures, [])
                self.assertEqual(rep.result, "diverged")
                self.assertTrue(any(want in x for x in rep.diverged), rep.diverged)
        path = os.path.join(self.tmp, "a02.disc")
        bad = os.path.join(self.tmp, "a02.note")
        F._wb(path, self.export)
        F._wb(bad, b"garbage\n")
        self.assertEqual(quiet(verify.main, [path, "--known", bad]), 2)

    def test_a03_known_at_size_zero_binds_nothing(self):
        """A3. A --known checkpoint at size 0 never lifts a log above unanchored (it can still diverge); nor does a
        cosignature at size 0 on a log that has rows.
        MUST: VER-4"""
        zero = signed_checkpoint(fmt.origin(DISC, "record"), 0, merkle.EMPTY_ROOT)
        rep = F.run_check(self.export, known=[zero])
        self.assertClean(rep)
        self.assertEqual((rep.logs["record"].status, rep.result), ("unanchored", "unanchored"))
        self.assertTrue(any("binds nothing" in n for n in rep.notes), rep.notes)
        rekeyed = signed_checkpoint(fmt.origin(DISC, "record"), 0, merkle.EMPTY_ROOT, F.OTHER)
        self.assertEqual(F.run_check(self.export, known=[rekeyed]).result, "diverged")
        w = F.witness_vkey()
        for stamps, want in (({0: T}, "unanchored"), ({0: T, 4: T + 1}, "consistent-unwitnessed"),
                             ({2: T, 4: T + 1}, "witnessed")):
            with self.subTest(stamps=stamps):
                d = self.copy()
                self.recosign(d, "growth", stamps)
                rep = self.resign_check(d, witnesses=[w])
                self.assertEqual(rep.logs["growth"].status, want)

    def test_a04_unknown_fields_refused_where_tables_are(self):
        """A4. Unknown fields are refused at every level SPEC gives a field table, and accepted where names are
        free.
        MUST: FIELD-1, MAN-1, KEY-1, PWIT-1, LOCK-1, REFL-1, MAN-5, ROW-1, CHG-1, GROW-1, SEAL-1, ROLE-1, ROLE-2, APR-10,
        APR-15"""
        cases = (
            (lambda m: m.update(extra=1), "MAN-1"),
            (lambda m: m["keys"].update(extra="x"), "KEY-1"),
            (lambda m: m["growth"].update(extra=1), "MAN-1"),
            (lambda m: m["parts"].update(extra={}), "MAN-1"),
            (lambda m: m["parts"]["witness"].update(extra=1), "PWIT-1"),
            (lambda m: m["parts"]["lock"].update(extra=1), "LOCK-1"),
            (lambda m: m["parts"]["reflection"].update(extra=1), "REFL-1"),
            (lambda m: m["parts"]["witness"]["logs"]["record"].update(extra=1), "PWIT-1"),
            (lambda m: m["members"][0].update(extra=1), "MAN-5"),
        )
        for mutate, must in cases:
            with self.subTest(must=must):
                rep = self.manifest_check(mutate)
                self.assertFails(rep, must)
                self.assertNotIn("PART-1", [f.must for f in rep.failures])
        # names that are free: a new limit in the reflection budget (approved, as the slot is the owner's: LOCK-3)
        self.assertClean(self.approved_check(lambda m: m["parts"]["reflection"]["budget"].update(naps=2)))
        # rows and row data
        for log, i, fn, must in (
                ("record", 5, lambda r: r.update(extra=1), "ROW-1"),
                ("record", 0, lambda r: r["data"]["harness"].update(extra=1), "SEAL-1"),
                ("record", 0, lambda r: r["data"].update(extra=1), "SEAL-1"),
                ("lock", 1, lambda r: r["data"].update(extra=1), "CHG-1"),
                ("lock", 0, lambda r: r["data"].update(extra=1), "ROLE-1"),
                ("lock", 1, lambda r: r["data"]["decision"].update(extra=1), "APR-10"),
                ("lock", 1, lambda r: r["data"]["approval"].update(extra=1), "APR-15"),
                ("lock", 0, lambda r: r["data"]["owners"][0].update(extra=1), "ROLE-2"),
                ("growth", 0, lambda r: r["data"].update(extra=1), "GROW-1")):
            with self.subTest(log=log, must=must):
                d = self.copy()

                def edit(rows, i=i, fn=fn):
                    fn(rows[i])
                    return rows
                self.edit_log(d, log, edit, repair_chain=True)
                self.relog_checkpoints(d, log)
                self.assertFails(self.resign_check(d), must)
        # the data of other row types is free
        d = self.copy()
        self.edit_log(d, "record", lambda rows: [r if i != 5 else dict(r, data=dict(r["data"], extra=1))
                                                 for i, r in enumerate(rows)], repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertClean(self.resign_check(d))

    def test_a05_part1_exact_sentences(self):
        """A5. PART-1's sentences: missing, is not an object, lacks <field> (absent, empty or of the wrong JSON
        type), and witness lacks the <log> log only when logs is a non-empty object.
        MUST: PART-1"""
        miss = ["not a Trigpoint disc: %s missing" % p for p in ("witness", "lock", "reflection")]
        self.assertEqual(self.part1(self.manifest_check(lambda m: m.pop("parts"))), miss)
        rep = self.manifest_check(lambda m: m.update(parts=[]))
        self.assertEqual(self.part1(rep), miss)
        self.assertFails(rep, "MAN-1")
        for value in (None, [], "x", 3):
            rep = self.manifest_check(lambda m, v=value: m["parts"].update(lock=v))
            self.assertEqual(self.part1(rep), ["not a Trigpoint disc: lock is not an object"])
        for part, field, value in (("reflection", "trigger", None), ("reflection", "trigger", {}),
                                   ("reflection", "trigger", 5), ("reflection", "min_gap_s", None),
                                   ("reflection", "min_gap_s", "60"), ("reflection", "max_gap_s", True),
                                   ("reflection", "max_gap_s", [3600]), ("reflection", "budget", "x"),
                                   ("reflection", "budget", []), ("reflection", "lands_in", {}),
                                   ("lock", "caps", 7), ("lock", "ledger", None), ("witness", "logs", [1]),
                                   ("witness", "logs", {})):
            with self.subTest(part=part, field=field, value=value):
                rep = self.manifest_check(lambda m, p=part, f=field, v=value: m["parts"][p].update({f: v}))
                self.assertEqual(self.part1(rep), ["not a Trigpoint disc: %s lacks %s" % (part, field)])
        # the right JSON type with a wrong value is an ordinary failure, not PART-1
        for part, field, value, must in (("lock", "caps", "not a digest", "LOCK-1"),
                                         ("lock", "ledger", "record", "LOCK-1"),
                                         ("reflection", "trigger", {"rows": -1}, "REFL-1"),
                                         ("reflection", "min_gap_s", -1, "REFL-1"),
                                         ("reflection", "lands_in", "papers", "REFL-1")):
            rep = self.manifest_check(lambda m, p=part, f=field, v=value: m["parts"][p].update({f: v}))
            self.assertEqual(self.part1(rep), [])
            self.assertFails(rep, must)
        rep = self.manifest_check(lambda m: [m["parts"]["witness"]["logs"].pop(x) for x in ("lock", "growth")])
        self.assertEqual(self.part1(rep), ["not a Trigpoint disc: witness lacks the lock log",
                                           "not a Trigpoint disc: witness lacks the growth log"])

    # ------------------------------------------------------------ medium

    def test_a06_signature_lines_are_canonical_base64(self):
        """A6. Every signature line's base64 is canonical, an unknown key's too (c2sp.org/signed-note); a canonical
        line by an unknown key is ignored.
        MUST: NOTE-1, WIT-5"""
        blob = note.b64encode(b"\x01\x02\x03\x04" + bytes(64))
        alpha = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        loose = blob[:-2] + alpha[alpha.index(blob[-2]) | 1] + blob[-1]
        self.assertEqual(note.b64decode(loose), note.b64decode(blob))
        for b64, ok in ((blob, True), (loose, False)):
            d = self.copy()
            rel = "witness/record/30.note"
            self.write(d, rel, self.read(d, rel) + ("— other.example.invalid %s\n" % b64).encode())
            rep = self.resign_check(d)
            if ok:
                self.assertClean(rep)
            else:
                self.assertFails(rep, "CKPT-1", text="canonical")

    def test_a07_control_characters(self):
        """A7. ASCII controls below U+0020 other than newline are refused; DEL and C1 controls are not (C2SP, Go).
        MUST: NOTE-1"""
        s = note.Signer("k.example.invalid", F.LOG)
        for text in ("a\x7fb\n", "a\x85b\n", "a\u0080b\n"):
            note.parse_note(note.sign_note(text.encode(), [s]))
        for text in ("a\x1fb\n", "a\tb\n", "a\rb\n"):
            with self.assertRaises(note.NoteError):
                note.sign_note(text.encode(), [s])

    def test_a08_manifest_sig_lines(self):
        """A8. manifest.sig: no two lines by one key, and every owner line holds.
        MUST: MSIG-2"""
        ents = F.entries_of(self.export)
        text, sigs = note.parse_note(ents[1][1])
        bad = sigs[0].raw[:-6] + (b"AAAA=\n" if sigs[0].raw[-6:-5] != b"A" else b"BBBB=\n")
        for extra in (sigs[0].raw, bad):
            data = F.repack([ents[0], ("manifest.sig", ents[1][1] + extra)] + ents[2:], self.export)
            self.assertFails(F.run_check(data), "MSIG-2")

    def test_a09_consistency_from_zero_and_equal_sizes(self):
        """A9. From size 0 only the empty proof, and only from the empty tree's root; between equal sizes only the
        empty proof between equal roots.
        MUST: TREE-4"""
        r = bytes(range(32))
        self.assertTrue(merkle.verify_consistency(0, 5, merkle.EMPTY_ROOT, r, []))
        self.assertFalse(merkle.verify_consistency(0, 5, r, r, []))
        self.assertFalse(merkle.verify_consistency(0, 5, merkle.EMPTY_ROOT, r, [r]))
        self.assertTrue(merkle.verify_consistency(5, 5, r, r, []))
        self.assertFalse(merkle.verify_consistency(5, 5, r, r, [r]))
        self.assertFalse(merkle.verify_consistency(5, 5, r, merkle.EMPTY_ROOT, []))

    def test_a10_small_and_mixed_order_keys(self):
        """A10. Keys not of prime order (small-order, mixed-order) are refused wherever a key is read.
        MUST: SIG-2, KEY-1, VER-7"""
        pub = ed25519.public_key(F.OWNER)
        identity = b"\x01" + bytes(31)
        order2 = (ed25519.p - 1).to_bytes(32, "little")                  # the point (0, -1)
        mixed = ed25519._encode(ed25519._add(ed25519._decode(pub), ed25519._decode(order2)))
        self.assertTrue(ed25519.valid_public(pub))
        for k in (identity, order2, mixed):
            self.assertFalse(ed25519.valid_public(k))
            with self.assertRaises(note.NoteError):
                note.Verifier("k.example.invalid", k)
        self.assertFails(self.manifest_check(lambda m: m["keys"].update(owner=note.b64encode(mixed))), "KEY-1")
        with self.assertRaises(checker.UsageError):
            F.run_check(self.export, owner=note.b64encode(identity))

    def test_a11_pin_key_types(self):
        """A11. --witness takes a type 0x04 key, --owner a type 0x01 key (or 44 characters of base64) whose name
        must be this disc's owner key name; a named witness is type 0x04.
        MUST: VER-2, VER-7, PWIT-2"""
        wpub = ed25519.public_key(F.WITNESS)
        with self.assertRaises(checker.UsageError):
            F.run_check(self.export, witnesses=[note.Verifier(F.WITNESS_NAME, wpub).vkey()])
        opub = ed25519.public_key(F.OWNER)
        with self.assertRaises(checker.UsageError):
            F.run_check(self.export, owner=note.Verifier(fmt.owner_key_name(DISC), opub,
                                                         note.ALG_COSIGNATURE_V1).vkey())
        rep = F.run_check(self.export, owner=note.Verifier(fmt.owner_key_name("other-disc"), opub).vkey())
        self.assertEqual(rep.result, "diverged")
        self.assertTrue(any("another disc" in x for x in rep.diverged))
        self.assertEqual(F.run_check(self.export, owner=note.b64encode(opub)).result, "consistent-unwitnessed")
        self.assertFails(self.manifest_check(lambda m: m["parts"]["witness"].update(
            witnesses=[note.Verifier(F.WITNESS_NAME, wpub).vkey()])), "PWIT-2")
        self.assertFails(self.manifest_check(lambda m: m["parts"]["witness"].update(witnesses=[])), "PWIT-2")

    def test_a12_left_out(self):
        """A12. left_out: sorted by bytes, no repeats, only the five kinds.
        MUST: PUB-1"""
        for lo in (["do-not-name-lists", "private-keys", "secrets", "secrets"],
                   ["do-not-name-lists", "keys", "private-keys", "secrets"],
                   ["private-keys", "do-not-name-lists", "secrets"]):
            self.assertFails(self.manifest_check(lambda m, lo=lo: m.update(left_out=lo)), "PUB-1")

    def test_a13_stray_papers_and_growth_members(self):
        """A13. Every papers/ member is a paper of the manifest, and every growth/ member a proposal of the log.
        MUST: MAN-4, GROW-4"""
        self.assertFails(F.run_check(self.add_member("papers/stray.md", b"x\n")), "MAN-4",
                         text="not one of the manifest's papers")
        self.assertFails(F.run_check(self.add_member("growth/stray", b"x\n")), "GROW-4",
                         text="not a proposal in the growth log")

    def test_a14_change_carries_out_an_accepted_proposal(self):
        """A14. GROW-5: accepted no later than the change, for the same target; the digests are not compared.
        MUST: GROW-5"""
        for target, when, want in (("charter.md", 3000, "but proposal"), ("map.md", 1500, "before it was accepted"),
                                   ("map.md", 2000, None), ("map.md", 2500, None)):
            with self.subTest(target=target, when=when):
                d, p = self.new_place()
                p.propose("fix-map", b"Tidy the map.\n", "paper:map.md", F.t(1000))
                p.decide("fix-map", True, F.OWNER, F.t(2000))
                if want:                    # the writer refuses it, naming the rule (review n2, stranger M1)
                    with self.assertRaises(place.DiscError) as cm:
                        p.change_paper(target, b"# new\n", F.OWNER, F.t(when), growth="fix-map")
                    self.assertIn("GROW-5", str(cm.exception))
                with unguarded():
                    p.change_paper(target, b"# new\n", F.OWNER, F.t(when), growth="fix-map")
                self.finish(p)
                rep = run_place(d)
                if want:
                    self.assertFails(rep, "GROW-5", text=want)
                else:
                    self.assertClean(rep)

    def test_a15_seal_names_a_state_reached_by_then(self):
        """A15. SEAL-2: the state after a change, reached no later than the seal; the empty state does not count.
        MUST: SEAL-2"""
        for when, want in ((500, "only later"), (1000, None)):
            with self.subTest(when=when):
                d, p = self.new_place()
                p.change_paper("map.md", b"# Map\n\nnew\n", F.OWNER, F.t(1000))
                if want:                    # the writer refuses it, naming the rule (review n2, stranger M1)
                    with self.assertRaises(place.DiscError) as cm:
                        p.seal(F.HARNESS, F.BRAIN, F.t(when))
                    self.assertIn("SEAL-2", str(cm.exception))
                with unguarded():
                    p.seal(F.HARNESS, F.BRAIN, F.t(when))
                self.finish(p)
                rep = run_place(d)
                if want:
                    self.assertFails(rep, "SEAL-2", text=want)
                else:
                    self.assertClean(rep)
        d, p = self.new_place()
        with unguarded():
            p._append("record", [("seal", {"harness": F.HARNESS, "brain": F.BRAIN,
                                           "papers": fmt.papers_fingerprint({})}, F.t(10))])
        self.finish(p)
        self.assertFails(run_place(d), "SEAL-2", text="never signed")

    def test_a16_one_row_and_empty_logs(self):
        """A16. A one-row log is never witnessed; an empty log has no result of its own, cosigned at size 0 or not
        (round 4, reader M1: the earlier exception that made it witnessed is gone), and is left out of the disc's.
        MUST: VER-4, VER-3"""
        d = self.copy()
        p = place.Place(d)
        for log in ("notes", "quiet"):
            open(os.path.join(d, fmt.log_path(log)), "wb").close()
        p.checkpoint(F.LOG, logs=["notes", "quiet"])
        F._cosign(p, "notes", 0, T)
        F._cosign(p, "quiet", 0, T)
        p.append("notes", "note", {"n": 1}, F.t(10 ** 6))
        p.checkpoint(F.LOG, logs=["notes"])
        F._cosign(p, "notes", 1, T + 1)
        p.sign(F.LOG)
        rep = run_place(d, witnesses=[F.witness_vkey()])
        self.assertClean(rep)
        self.assertEqual(rep.logs["quiet"].status, checker.EMPTY)
        self.assertEqual(rep.logs["notes"].status, "consistent-unwitnessed")
        self.assertEqual(rep.result, "consistent-unwitnessed")      # the weakest of the logs with rows

    def test_a17_a_place_holds_nothing_else(self):
        """A17. Empty directories, links and other files in a place are refused.
        MUST: MEM-6, MEM-2"""
        d = self.copy()
        os.makedirs(os.path.join(d, "papers", "empty"))
        self.assertFails(run_place(d), "MEM-6", text="empty directory")
        d = self.copy()
        os.symlink(os.path.join(d, "papers", "map.md"), os.path.join(d, "papers", "link.md"))
        self.assertFails(run_place(d), "MEM-6", text="link")
        d = self.copy()
        self.write(d, ".DS_Store", b"\0\0\0\1")
        self.assertFails(run_place(d), "MEM-2")

    def test_a18_import_with_pins(self):
        """A18. Import checks with its user's pins and writes nothing unless the result is witnessed,
        consistent-unwitnessed or unanchored; a malformed pin stops it.
        MUST: IMP-1, VER-7"""
        path = os.path.join(self.tmp, "a18.disc")
        F._wb(path, self.export)
        rekeyed = signed_checkpoint(fmt.origin(DISC, "record"), 10, root_of(self.read(self.base,
                                                                                      "witness/record/10.note")),
                                    F.OTHER)
        dest = self.fresh()
        with self.assertRaises(place.Refused):
            place.import_disc(path, dest, known=[rekeyed])
        self.assertFalse(os.path.exists(dest))
        with self.assertRaises(checker.UsageError):
            place.import_disc(path, dest, known=[b"garbage"])
        self.assertFalse(os.path.exists(dest))
        bad = os.path.join(self.tmp, "a18.note")
        F._wb(bad, b"garbage\n")
        self.assertEqual(quiet(cli.main, ["import", path, dest, "--known", bad]), 2)
        self.assertFalse(os.path.exists(dest))
        rep = place.import_disc(path, dest, witnesses=[F.witness_vkey()])
        self.assertEqual(rep.result, "witnessed")

    def test_a19_manifest_sig_second_line(self):
        """A19. manifest.sig's second line is the manifest's disc.
        MUST: MSIG-1"""
        ents = F.entries_of(self.export)
        text = ("%s manifest\nother-disc\n%s\n" % (fmt.FORMAT, fmt.digest(ents[0][1]))).encode()
        sig = note.sign_note(text, [note.Signer(fmt.owner_key_name(DISC), F.OWNER)])
        self.assertFails(F.run_check(F.repack([ents[0], ("manifest.sig", sig)] + ents[2:], self.export)), "MSIG-1")

    # ------------------------------------------------------------ low

    def test_a21_time_range(self):
        """A21. Times run from 1970 to 9999; as_of must fit an export's mtime.
        MUST: MAN-3, ROW-1"""
        self.assertFalse(fmt.is_time("1969-12-31T23:59:59.999Z"))
        self.assertTrue(fmt.is_time("1970-01-01T00:00:00.000Z"))
        self.assertTrue(fmt.is_time("2000-02-29T00:00:00.000Z"))
        self.assertFalse(fmt.is_time("1900-02-29T00:00:00.000Z"))
        d = self.copy()
        p = place.Place(d)
        with self.assertRaises(place.DiscError) as cm:     # the writer refuses it (review n2, stranger M1)
            p.append("record", "note", {"n": 1}, "2300-01-01T00:00:00.000Z")
        self.assertIn("MAN-3", str(cm.exception))
        with unguarded():
            p.append("record", "note", {"n": 1}, "2300-01-01T00:00:00.000Z")
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertFails(run_place(d), "MAN-3", text="mtime")
        d = self.copy()
        self.edit_log(d, "record", lambda rows: [dict(r, time="1969-07-20T20:17:40.000Z") if i == 0 else r
                                                 for i, r in enumerate(rows)], repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-1", text="not a time")

    def test_a22_byte_order_mark_anywhere(self):
        """A22. U+FEFF is refused anywhere in JSON the format reads, not only at the start.
        MUST: JCS-2, ROW-2"""
        for b in (b"\xef\xbb\xbf{}", '{"a":"x﻿"}'.encode()):
            with self.assertRaises(jcs.JCSError):
                jcs.loads(b)
        d = self.copy()
        self.edit_log(d, "record", lambda rows: [dict(r, data=dict(r["data"], s="﻿")) if i == 5 else r
                                                 for i, r in enumerate(rows)], repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-2")

    def test_a23_minus_zero_and_opaque_members(self):
        """A23. -0 in a row is refused; a paper's bytes are opaque (a number in it is not judged).
        MUST: JCS-3, ROW-2"""
        d = self.copy()
        path = os.path.join(d, "logs", "record.jsonl")
        data = F._rb(path)
        self.assertIn(b'"i":5,', data)
        F._wb(path, data.replace(b'"i":5,', b'"i":-0,', 1))
        self.assertFails(self.resign_check(d), "ROW-2", text="not in JCS")
        d, p = self.new_place()
        p.change_paper("numbers.json", b'{"x": 1.5e3, "y": -0}\n', F.OWNER, F.t(10))
        p.seal(F.HARNESS, F.BRAIN, F.t(10))
        self.finish(p)
        self.assertClean(run_place(d))

    def test_a24_shortest_signature_line(self):
        """A24. A signature line decodes to at least 5 bytes.
        MUST: NOTE-1"""
        for n, ok in ((4, False), (5, True)):
            line = ("— k.example.invalid %s\n" % note.b64encode(bytes(range(n)))).encode()
            if ok:
                note.parse_note(b"text\n\n" + line)
            else:
                with self.assertRaises(note.NoteError):
                    note.parse_note(b"text\n\n" + line)

    def test_a25_verifier_key_with_plus(self):
        """A25. A verifier key splits at its first two + signs only.
        MUST: NOTE-2"""
        for i in range(200):
            v = note.Verifier("k.example.invalid", ed25519.public_key(F.test_seed("plus %d" % i)))
            if "+" in v.vkey().split("+", 2)[2]:
                break
        else:
            self.fail("no key with + in its base64")
        self.assertEqual(note.Verifier.from_vkey(v.vkey()).public, v.public)

    def test_a27_checkpoint_of_a_log_the_disc_lacks(self):
        """A27. A checkpoint member for a log the disc does not have is refused.
        MUST: WIT-3"""
        cp = signed_checkpoint(fmt.origin(DISC, "nolog"), 0, merkle.EMPTY_ROOT)
        self.assertFails(F.run_check(self.add_member("witness/nolog/0.note", cp)), "WIT-3",
                         text="which the disc does not have")
        self.assertFails(self.manifest_check(lambda m: m["parts"]["witness"]["logs"].update(
            nolog={"rows": 0, "checkpoints": [0]})), "PWIT-1", text="does not have")

    def test_a28_key_markers_and_do_not_name_everywhere(self):
        """A28. The key-marker scan covers manifest.json too; do-not-name covers names in the manifest.
        MUST: MEM-5"""
        rep = self.manifest_check(lambda m: m["parts"]["reflection"]["trigger"].update({"PRIVATE KEY-----": 1}))
        self.assertFails(rep, "MEM-5", text="manifest.json")
        rep = self.manifest_check(lambda m: m["growth"]["proposals"].update({"do-not-name": fmt.digest(b"x")}))
        self.assertFails(rep, "MEM-5", text="do-not-name")

    def test_a29_cap_values(self):
        """A29. Cap values are any JSON value but null.
        MUST: LOCK-1"""
        d, p = self.new_place(caps={"tools": ["read", "write"], "brain": "example-model", "spend": 5})
        self.finish(p)
        self.assertClean(run_place(d))
        with self.assertRaises(place.DiscError) as cm:     # the writer refuses it (review n2, red team M3)
            self.new_place(caps={"spend": None})
        self.assertIn("LOCK-1", str(cm.exception))
        with unguarded():
            d, p = self.new_place(caps={"spend": None})
        self.finish(p)
        self.assertFails(run_place(d), "LOCK-1", text="null")

    def test_a30_the_slots_bounds(self):
        """A30 (rc3: the cron ranges went with the cron form). The trigger's thresholds and the gaps are
        non-negative integers, and max_gap_s is 0 or not less than min_gap_s.
        MUST: REFL-1"""
        for change in ({"trigger": {"rows": -1}}, {"trigger": {"Rows": 1}}, {"trigger": {"rows": "1"}},
                       {"trigger": {"rows": True}}, {"min_gap_s": -1}, {"max_gap_s": -1},
                       {"min_gap_s": 3600, "max_gap_s": 3599}, {"schedule": "0 3 * * *"}):
            self.assertFails(self.manifest_check(lambda m, c=change: m["parts"]["reflection"].update(c)), "REFL-1")
        for change in ({"trigger": {"rows": 0}}, {"min_gap_s": 0, "max_gap_s": 0}, {"min_gap_s": 3600, "max_gap_s": 0},
                       {"min_gap_s": 3600, "max_gap_s": 3600}, {"trigger": {"tool_errors": 4, "rows": 9}}):
            self.assertClean(self.approved_check(lambda m, c=change: m["parts"]["reflection"].update(c)))

    def test_a32_replay_goes_on_after_a_bad_change(self):
        """A32. After a change that fails CHG-1, the replay still applies its to.
        MUST: CHG-1, LOCK-3"""
        d = self.copy()

        def edit(rows):
            self.assertEqual(rows[4]["data"]["target"], "caps")       # row 0 is the roles statement
            data = dict(rows[4]["data"])
            data["from"] = fmt.digest(b"something else")
            rows[4]["data"] = self.approve("change", data, rows[4]["time"])
            return rows
        self.edit_and_reapprove(d, "lock", edit)      # the owner approves the bad change, and each after it again
        rep = self.resign_check(d)
        self.assertFails(rep, "CHG-1")
        self.assertEqual([f.must for f in rep.failures], ["CHG-1"])

    def test_a33_profile_not_implemented(self):
        """A33. A profile version 0 does not define: fails, under MAN-2, saying so (version 0 defines only agent).
        MUST: MAN-2"""
        rep = self.manifest_check(lambda m: m.update(profile="league"))
        self.assertFails(rep, "MAN-2", text="version 0 defines only 'agent'")

    def test_a34_unreadable_manifest_still_scans(self):
        """A34. With a manifest that cannot be parsed, the checks that need none still run.
        MUST: VER-1, MEM-5"""
        ents = F.entries_of(self.export)
        ents = [("manifest.json", b"{")] + [(n, b + b"PRIVATE KEY-----\n" if n == "papers/map.md" else b)
                                            for n, b in ents[1:]]
        rep = F.run_check(F.repack(ents, self.export))
        self.assertFails(rep, "MAN-1")
        self.assertFails(rep, "MEM-5", text="papers/map.md")

    # ------------------------------------------------------------ custody (MAPPING_NOTES, 1f916 dossier)

    def test_custody_declared_and_printed(self):
        """Custody is declared per key in the roles statement (a key entry's optional custody), takes the six
        words, and is printed beside each key line, as declared; the manifest's keys holds no custody.
        MUST: KEY-1, KEY-2, VER-5, FIELD-1"""
        d, p = self.new_place(custody={"owner": "self_held", "log": "platform_held"})
        self.finish(p)
        rep = run_place(d)
        self.assertClean(rep)
        roles = p.roles_in_force()
        owner_fp = next(iter(roles["owners"].values())).label      # <kind>:sha256:<hex> (reader n12 L8)
        log_fp = roles["log"].label
        self.assertEqual(rep.custody, {owner_fp: "self_held", log_fp: "platform_held"})
        self.assertTrue(any(k.startswith("the first roles statement") and k.endswith(
            "custody, as the roles statement declares it (not checked): self_held") for k in rep.keys), rep.keys)
        self.assertTrue(any(k.startswith("manifest.sig and checkpoint signatures") and k.endswith("platform_held")
                            for k in rep.keys), rep.keys)
        self.assertEqual(rep.to_json()["custody"], {owner_fp: "self_held", log_fp: "platform_held"})
        text = verify.render(rep, d)
        self.assertIn("(not checked): self_held", text)
        rep = F.run_check(self.export)
        self.assertTrue(all(k.endswith("custody: not declared") for k in rep.keys), rep.keys)
        self.assertIsNone(rep.custody)
        for c in ({"owner": "vault"}, {"log": "hsm"}):
            self.assertFails(self.manifest_check(lambda m, c=c: m["keys"].update(custody=c)), "KEY-1")
        # a word that is not a custody word, in a roles statement's key entry
        d = self.copy()

        def vault(rows):
            rows[0]["data"]["owners"][0]["custody"] = "vault"
            return rows
        self.edit_log(d, "lock", vault, repair_chain=True)
        self.relog_checkpoints(d, "lock")
        self.assertFails(self.resign_check(d), "KEY-2", text="vault")
        with self.assertRaises(place.DiscError):
            self.new_place(custody={"owner": "vault"})
