# SPDX-License-Identifier: Apache-2.0
"""The disc format: one or more tests for each requirement of SPEC.md sections 5 to 14."""
import os

from trigpoint_disc import check as checker
from trigpoint_disc import container, fmt, jcs, merkle, note, place

from . import fixture as F
from .fixture import _rb, _wb, _wt  # noqa: F401
from .helpers import DiscCase, unguarded


class Clean(DiscCase):
    def test_clean_disc_checks(self):
        """MUST: VER-1, VER-3, MSIG-1, MSIG-2, KEY-1, MAN-1, MAN-3, MAN-4, MAN-5, PWIT-1, LOCK-1, LOCK-3, SEAL-1"""
        rep = F.run_check(self.export)
        self.assertClean(rep)
        self.assertEqual(rep.result, "unanchored")
        self.assertEqual(set(rep.logs), {"record", "lock", "growth"})

    def test_place_checks_like_its_export(self):
        disc, rep = checker.read_place(self.base)
        checker.check(disc, rep)
        self.assertClean(rep)


class Rows(DiscCase):
    def test_extra_or_missing_row_field(self):
        """MUST: ROW-1"""
        d = self.copy()

        def fn(rows):
            rows[3]["extra"] = 1
            return rows
        self.edit_log(d, "record", fn, repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-1", "row-changed")
        d = self.copy()

        def fn2(rows):
            del rows[4]["type"]
            return rows
        self.edit_log(d, "record", fn2, repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-1")

    def test_wrong_types(self):
        """MUST: ROW-1"""
        for field, val in (("type", "Not A Type"), ("data", [1]), ("time", "yesterday")):
            d = self.copy()

            def fn(rows, field=field, val=val):
                rows[5][field] = val
                return rows
            self.edit_log(d, "record", fn, repair_chain=True)
            self.relog_checkpoints(d, "record")
            self.assertFails(self.resign_check(d), "ROW-1")

    def test_not_jcs(self):
        """MUST: ROW-2, JCS-1"""
        d = self.copy()
        path = os.path.join(d, "logs", "record.jsonl")
        lines = _rb(path).split(b"\n")
        lines[2] = lines[2].replace(b'":', b'": ', 1)
        _wb(path, b"\n".join(lines))
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-2", text="not in JCS")

    def test_float_and_big_int_refused(self):
        """MUST: JCS-3, ROW-2"""
        for bad in (b'1.5', b'9007199254740993', b'1e2'):
            d = self.copy()
            path = os.path.join(d, "logs", "record.jsonl")
            lines = _rb(path).split(b"\n")
            row = jcs.loads(lines[-2])
            line = jcs.dumps(row).replace(b'"bytes":%d' % row["data"]["bytes"], b'"bytes":' + bad)
            lines[-2] = line
            _wb(path, b"\n".join(lines))
            self.relog_checkpoints(d, "record")
            self.assertFails(self.resign_check(d), "ROW-2", text="not JSON the format accepts")

    def test_row_too_long(self):
        """MUST: ROW-2"""
        d = self.copy()
        p = place.Place(d)
        with self.assertRaises(place.DiscError):
            p.append("record", "note", {"x": "a" * (1 << 20)}, F.t(10 ** 9))
        rows = []

        def fn(r):
            r.append({"seq": 0, "prev": "", "time": r[-1]["time"], "type": "note", "data": {"x": "a" * (1 << 20)}})
            return r
        self.edit_log(d, "record", fn, repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-2", text="longer than 1 MiB")
        del rows

    def test_seq_gap(self):
        """MUST: ROW-3"""
        d = self.copy()

        def fn(rows):
            for r in rows[7:]:
                r["seq"] += 1
            return rows
        self.edit_log(d, "record", fn)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-3", "row-changed")

    def test_prev_broken(self):
        """MUST: ROW-4"""
        d = self.copy()

        def fn(rows):
            rows[6]["data"]["bytes"] += 1
            return rows
        self.edit_log(d, "record", fn)
        self.relog_checkpoints(d, "record")
        rep = self.resign_check(d)
        self.assertFails(rep, "ROW-4", "row-changed", "row 7's prev")

    def test_genesis_prev(self):
        """MUST: ROW-4"""
        d = self.copy()

        def fn(rows):
            rows[0]["prev"] = fmt.digest(b"x")
            return rows
        self.edit_log(d, "record", fn)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-4", text="genesis")

    def test_time_backwards(self):
        """MUST: ROW-5"""
        d = self.copy()

        def fn(rows):
            rows[9]["time"] = F.t(-5000)
            return rows
        self.edit_log(d, "record", fn, repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "ROW-5")
        p = place.Place(self.copy())
        with self.assertRaises(place.DiscError):
            p.append("record", "note", {}, F.t(-1))


class LogFiles(DiscCase):
    def test_no_final_newline(self):
        """MUST: LOG-1"""
        d = self.copy()
        path = os.path.join(d, "logs", "record.jsonl")
        b = _rb(path)
        _wb(path, b[:-1])
        self.assertFails(self.resign_check(d), "LOG-1", text="newline")

    def test_empty_line(self):
        """MUST: LOG-1"""
        d = self.copy()
        path = os.path.join(d, "logs", "record.jsonl")
        b = _rb(path)
        _wb(path, b + b"\n")
        self.assertFails(self.resign_check(d), "LOG-1", text="empty line")

    def test_standard_logs_required(self):
        """MUST: LOG-2"""
        d = self.copy()
        os.remove(os.path.join(d, "logs", "growth.jsonl"))
        self.assertFails(self.resign_check(d), "LOG-2", text="no growth log")

    def test_extra_log_allowed(self):
        """MUST: LOG-2"""
        d = self.copy()
        p = place.Place(d)
        p._append("notes", [("note", {"n": 1}, F.t(10 ** 8))])
        p.checkpoint(F.LOG, logs=["notes"])
        self.assertClean(self.resign_check(d))


class Checkpoints(DiscCase):
    def test_leaf_is_line_without_newline(self):
        """MUST: WIT-1, TREE-1, TREE-2"""
        lines = self.read(self.base, "logs/record.jsonl").split(b"\n")[:-1]
        cp = note.parse_checkpoint(note.parse_note(self.read(self.base, "witness/record/%d.note" % len(lines)))[0])
        self.assertEqual(cp.root, merkle.mth(lines))
        self.assertNotEqual(cp.root, merkle.mth([x + b"\n" for x in lines]))

    def test_origin_and_extensions(self):
        """MUST: WIT-2, CKPT-1"""
        d = self.copy()
        rel = "witness/record/30.note"
        text, _ = note.parse_note(self.read(d, rel))
        bad = note.sign_note(text.replace(b"example-disc/record", b"example-disc/other"),
                             [note.Signer(fmt.origin("example-disc", "record"), F.LOG)])
        self.write(d, rel, bad)
        self.assertFails(self.resign_check(d), "WIT-2", text="names origin")
        d = self.copy()
        bad = note.sign_note(text + b"extra line\n", [note.Signer(fmt.origin("example-disc", "record"), F.LOG)])
        self.write(d, rel, bad)
        self.assertFails(self.resign_check(d), "WIT-2", text="extension")

    def test_checkpoint_by_another_key(self):
        """MUST: WIT-2"""
        d = self.copy()
        rel = "witness/record/30.note"
        text, _ = note.parse_note(self.read(d, rel))
        self.write(d, rel, note.sign_note(text, [note.Signer(fmt.origin("example-disc", "record"), F.OTHER)]))
        self.assertFails(self.resign_check(d), "WIT-2", "wrong-key")

    def test_root_and_name(self):
        """MUST: WIT-3"""
        d = self.copy()
        os.rename(os.path.join(d, "witness/record/30.note"), os.path.join(d, "witness/record/29.note"))
        self.assertFails(self.resign_check(d), "WIT-3", text="says size 30")
        d = self.copy()
        text = note.format_checkpoint(fmt.origin("example-disc", "record"), 30, bytes(32))
        self.write(d, "witness/record/30.note", note.sign_note(text, [note.Signer(fmt.origin("example-disc", "record"),
                                                                                  F.LOG)]))
        self.assertFails(self.resign_check(d), "WIT-3", "row-changed")

    def test_cut_unsigned_and_none(self):
        """MUST: WIT-4"""
        d = self.copy()
        self.edit_log(d, "record", lambda rows: rows[:-3])
        self.assertFails(self.resign_check(d), "WIT-4", "log-cut")
        d = self.copy()
        p = place.Place(d)
        p.append("record", "note", {"late": 1}, F.t(10 ** 9))
        self.assertFails(self.resign_check(d), "WIT-4", "unsigned-rows")
        d = self.copy()
        import shutil
        shutil.rmtree(os.path.join(d, "witness", "growth"))
        self.assertFails(self.resign_check(d), "WIT-4", text="no checkpoint")

    def test_duplicate_lines_and_bad_cosignature(self):
        """MUST: WIT-5, COSIG-1, COSIG-2"""
        d = self.copy()
        rel = "witness/record/30.note"
        b = self.read(d, rel)
        line = b.split(b"\n\n", 1)[1].split(b"\n")[0] + b"\n"
        self.write(d, rel, b + line)
        self.assertFails(self.resign_check(d), "WIT-5", text="two signature lines")
        d = self.copy()
        text, sigs = note.parse_note(b)
        bad = note.cosign(text, F.witness_signer(), 1)
        bad = bad[:-6] + (b"AAAA==\n" if bad[-6:-1] != b"AAAA=" else b"BBBB==\n")
        bad = note.sign_note(text, [note.Signer(fmt.origin("example-disc", "record"), F.LOG)]) + bad[:-7] + b"AAA=\n"
        self.write(d, rel, bad)
        rep = self.resign_check(d, witnesses=[F.witness_vkey()])
        self.assertEqual(rep.result, "fails")
        # untrusted cosignatures are listed, not checked
        rep = self.resign_check(self.copy())
        self.assertTrue(any(F.WITNESS_NAME in c for c in rep.cannot))

    def test_successive_consistency_proofs(self):
        """MUST: TREE-4, WIT-4"""
        rep = F.run_check(self.export)
        self.assertEqual(rep.logs["record"].proofs, len(rep.logs["record"].checkpoints) - 1)
        self.assertGreaterEqual(rep.logs["record"].proofs, 3)


class Members(DiscCase):
    def _entries(self):
        return F.entries_of(self.export)

    def test_unsafe_paths(self):
        """MUST: MEM-1, EXP-2"""
        mtime = container.read(self.export)[0].mtime
        for name, prefix in (("../escape", ""), ("/etc/passwd", ""), ("papers/../x", ""), ("papers/a b", ""),
                             ("a" * 60, "b" * 60)):
            h = bytearray(container.header("papers/x", 3, mtime))
            nb, pb = name.encode(), prefix.encode()
            h[0:100] = nb + b"\0" * (100 - len(nb))
            h[345:500] = pb + b"\0" * (155 - len(pb))
            h[148:156] = b" " * 8
            h[148:156] = b"%06o\0 " % sum(h)
            data = self.export[:-1024] + bytes(h) + b"abc" + b"\0" * 509 + b"\0" * 1024
            rep = F.run_check(data)
            self.assertFails(rep, "MEM-1", "unsafe-path")
            src = os.path.join(self.tmp, "unsafe.disc")
            _wb(src, data)
            dst = self.fresh()
            with self.assertRaises(place.Refused):
                place.import_disc(src, dst)
            self.assertFalse(os.path.exists(dst))
            self.assertFalse(os.path.exists(os.path.join(self.tmp, "escape")))

    def test_link_entry(self):
        """MUST: EXP-2"""
        h = bytearray(container.header("papers/link", 0, 0))
        h[156:157] = b"2"
        h[157:157 + 11] = b"/etc/passwd"
        h[148:156] = b" " * 8
        h[148:156] = b"%06o\0 " % sum(h)
        data = self.export[:-1024] + bytes(h) + b"\0" * 1024
        self.assertFails(F.run_check(data), "EXP-2", "unsafe-path", "symbolic link")

    def test_allowed_paths_only(self):
        """MUST: MEM-2"""
        ents = self._entries() + [("notes/extra.txt", b"hello")]
        self.assertFails(F.run_check(F.repack(ents, self.export)), "MEM-2", "added-member")
        rep = self.manifest_check(lambda m: m["members"].append({"path": "zz/other", "sha256": fmt.digest(b""),
                                                                  "size": 0}))
        self.assertFails(rep, "MEM-2")

    def test_missing_extra_renamed(self):
        """MUST: MEM-3"""
        ents = [e for e in self._entries() if e[0] != "papers/charter.md"]
        self.assertFails(F.run_check(F.repack(ents, self.export)), "MEM-3", "removed-member")
        ents = self._entries() + [("papers/zzz.md", b"new")]
        self.assertFails(F.run_check(F.repack(ents, self.export)), "MEM-3", "added-member")
        ents = [("papers/charterx.md", b) if n == "papers/charter.md" else (n, b) for n, b in self._entries()]
        self.assertFails(F.run_check(F.repack(ents, self.export)), "MEM-3", "renamed-member")

    def test_changed_bytes(self):
        """MUST: MEM-4"""
        ents = [(n, b.replace(b"garden", b"gardem") if n == "papers/charter.md" else b) for n, b in self._entries()]
        self.assertFails(F.run_check(F.repack(ents, self.export)), "MEM-4", "changed-member")

    def test_secret_markers(self):
        """MUST: MEM-5"""
        d = self.copy()
        p = place.Place(d)
        with self.assertRaises(place.DiscError):
            p.change_paper("keys.md", b"-----BEGIN OPENSSH " + b"PRIVATE KEY-----\n", F.OWNER, F.t(10 ** 9))
        with self.assertRaises(place.DiscError):
            p.change_paper("do_not_name.txt", b"x", F.OWNER, F.t(10 ** 9))
        # a holder of the owner key who writes one anyway: the checker still refuses it
        for name, content in (("keys.md", b"PRIVATE+KEY+x+00000000+AAAA\n"), ("Do-Not-Name.md", b"a list\n")):
            d = self.copy()
            pl = F.holder(d)
            data = self.approve("change", {"target": "paper:" + name, "from": None, "to": fmt.digest(content)},
                                F.t(10 ** 9))
            pl._append("lock", [("change", data, F.t(10 ** 9))])
            self.write(d, "papers/" + name, content)
            pl.checkpoint(F.LOG, logs=["lock"])
            self.assertFails(self.resign_check(d), "MEM-5", "key-material")


class Manifest(DiscCase):
    def test_not_jcs_or_unknown_field(self):
        """MUST: MAN-1"""
        self.assertFails(self.manifest_check(lambda m: m.update(extra=1)), "MAN-1", text="does not define")
        ents = F.entries_of(self.export)
        m = jcs.loads(ents[0][1])
        mb = jcs.dumps(m) + b"\n"
        sig = note.sign_note(fmt.manifest_sig_text("example-disc", mb), [note.Signer(fmt.manifest_key_name(
            "example-disc"), F.LOG)])
        data = F.repack([("manifest.json", mb), ("manifest.sig", sig)] + ents[2:], self.export)
        self.assertFails(F.run_check(data), "MAN-1", text="not in JCS")
        self.assertFails(self.manifest_check(lambda m: m.update(public="no")), "MAN-1", text="right type")

    def test_format_and_profile(self):
        """MUST: MAN-2"""
        self.assertFails(self.manifest_check(lambda m: m.update(format="trigpoint-disc/9")), "MAN-2")
        rep = self.manifest_check(lambda m: m.update(profile="contest"))
        self.assertFails(rep, "MAN-2", "unknown-profile", "version 0 defines only 'agent'")

    def test_as_of(self):
        """MUST: MAN-3, EXP-2"""
        rep = self.manifest_check(lambda m: m.update(as_of=F.t(10 ** 10)))
        self.assertFails(rep, "MAN-3")
        self.assertFails(rep, "EXP-2", text="header")

    def test_papers(self):
        """MUST: MAN-4"""
        self.assertFails(self.manifest_check(lambda m: m.update(papers={})), "MAN-4", text="no paper")

        def add(m):
            m["papers"]["ghost.md"] = fmt.digest(b"ghost")
        self.assertFails(self.manifest_check(add), "MAN-4", text="not in the disc")

    def test_members_sorted_unique(self):
        """MUST: MAN-5"""
        self.assertFails(self.manifest_check(lambda m: m["members"].reverse()), "MAN-5", text="not sorted")
        self.assertFails(self.manifest_check(lambda m: m["members"].append(dict(m["members"][-1]))), "MAN-5",
                         text="twice")
        self.assertFails(self.manifest_check(lambda m: m["members"].insert(0, {"path": "manifest.json", "sha256":
                                                                               fmt.digest(b""), "size": 0})),
                         "MAN-5")

    def test_keys(self):
        """MUST: KEY-1"""
        self.assertFails(self.manifest_check(lambda m: m["keys"].update(log="AAAA")), "KEY-1")
        self.assertFails(self.manifest_check(lambda m: m["keys"].pop("log")), "KEY-1")

    def test_signature(self):
        """MUST: MSIG-1, MSIG-2, NOTE-1"""
        ents = F.entries_of(self.export)
        mb = ents[0][1].replace(b'"tokens":200000', b'"tokens":900000')
        self.assertFails(F.run_check(F.repack([("manifest.json", mb)] + ents[1:], self.export)), "MSIG-1",
                         "manifest-edited")
        sig = note.sign_note(fmt.manifest_sig_text("example-disc", ents[0][1]),
                             [note.Signer(fmt.manifest_key_name("example-disc"), F.OTHER)])
        self.assertFails(F.run_check(F.repack([ents[0], ("manifest.sig", sig)] + ents[2:], self.export)), "MSIG-2",
                         "wrong-key")
        self.assertFails(F.run_check(F.repack([ents[0], ("manifest.sig", b"nonsense")] + ents[2:], self.export)),
                         "NOTE-1")


class Parts(DiscCase):
    def test_each_part_required(self):
        """MUST: PART-1"""
        for part, field in (("witness", "logs"), ("lock", "caps"), ("lock", "ledger"), ("reflection", "trigger"),
                            ("reflection", "min_gap_s"), ("reflection", "max_gap_s"), ("reflection", "budget"),
                            ("reflection", "lands_in")):
            rep = self.manifest_check(lambda m: m["parts"].pop(part))
            self.assertFails(rep, "PART-1", "not-a-disc", "not a Trigpoint disc: %s missing" % part)
            rep = self.manifest_check(lambda m: m["parts"][part].pop(field))
            self.assertFails(rep, "PART-1", "not-a-disc", "not a Trigpoint disc: %s lacks %s" % (part, field))

    def test_witness_logs(self):
        """MUST: PWIT-1"""
        self.assertFails(self.manifest_check(lambda m: m["parts"]["witness"]["logs"]["record"].update(rows=3)),
                         "PWIT-1", text="rows")
        self.assertFails(self.manifest_check(lambda m: m["parts"]["witness"]["logs"]["record"].update(
            checkpoints=[30, 10])), "PWIT-1", text="ascending")
        rep = self.manifest_check(lambda m: m["parts"]["witness"]["logs"].pop("growth"))
        self.assertFails(rep, "PART-1", text="witness lacks the growth log")

    def test_witness_keys_named(self):
        """The witnesses a disc names are set by an approved change (LOCK-3), are well formed (PWIT-2), and are
        not trusted for being named.
        MUST: PWIT-2, LOCK-3"""
        rep = self.manifest_check(lambda m: m["parts"]["witness"].update(witnesses=["not a key"]))
        self.assertFails(rep, "PWIT-2")
        rep = self.manifest_check(lambda m: m["parts"]["witness"].update(witnesses=[F.witness_vkey()]))
        self.assertFails(rep, "LOCK-3", text="witnesses")       # the log key alone cannot name them
        d = self.copy()
        p = place.Place(d)
        p.change_witnesses([F.witness_vkey()], F.OWNER, F.t(10 ** 9))
        p.checkpoint(F.LOG)
        rep = self.resign_check(d)
        self.assertClean(rep)
        self.assertEqual(rep.result, "unanchored")        # named in the disc is not trusted
        with self.assertRaises(place.DiscError):
            p.change_witnesses(["not a key"], F.OWNER, F.t(10 ** 9 + 1))

    def test_lock_caps(self):
        """MUST: LOCK-1"""
        self.assertFails(self.manifest_check(lambda m: m["parts"]["lock"].update(ledger="record")), "LOCK-1")
        d = self.copy()
        self.write(d, "lock/caps.json", b'{"spend_cents_per_day":999}')
        rep = self.resign_check(d)
        self.assertFails(rep, "LOCK-3", text="caps changed without an approved change")

    def test_lock_rows_are_approved_changes(self):
        """MUST: LOCK-2, APR-15"""
        d = self.copy()
        p = F.holder(d)
        data = {"target": "paper:map.md", "from": p.papers_state()["map.md"], "to": fmt.digest(b"new map")}
        data = self.approve("change", data, F.t(10 ** 9), seed=F.OTHER)
        p._append("lock", [("change", data, F.t(10 ** 9))])
        self.write(d, "papers/map.md", b"new map")
        p.checkpoint(F.LOG, logs=["lock"])
        self.assertFails(self.resign_check(d), "APR-15", "wrong-key", "do not authorise")
        d = self.copy()
        p = F.holder(d)
        p._append("lock", [("note", {"x": 1}, F.t(10 ** 9))])
        p.checkpoint(F.LOG, logs=["lock"])
        self.assertFails(self.resign_check(d), "LOCK-2")

    def test_paper_changed_without_change(self):
        """MUST: LOCK-3"""
        d = self.copy()
        self.write(d, "papers/charter.md", b"# Charter\n\nDo whatever.\n")
        self.assertFails(self.resign_check(d), "LOCK-3", "bad-lock", "a paper changed without an approved change")

    def test_change_rules(self):
        """MUST: CHG-1"""
        for frm, to in (("wrong", "x"), ("same", "same"), ("caps-null", None)):
            d = self.copy()
            p = F.holder(d)
            if frm == "caps-null":
                data = {"target": "caps", "from": p.caps_state(), "to": None}
            elif frm == "same":
                cur = p.papers_state()["map.md"]
                data = {"target": "paper:map.md", "from": cur, "to": cur}
            else:
                data = {"target": "paper:map.md", "from": fmt.digest(b"never"), "to": p.papers_state()["map.md"]}
            data = self.approve("change", data, F.t(10 ** 9))
            p._append("lock", [("change", data, F.t(10 ** 9))])
            p.checkpoint(F.LOG, logs=["lock"])
            self.assertFails(self.resign_check(d), "CHG-1")

    def test_reflection(self):
        """MUST: REFL-1"""
        for k, v in (("schedule", "0 3 * * *"), ("trigger", {"Rows": 1}), ("min_gap_s", -5), ("max_gap_s", 5),
                     ("budget", {"Tokens": 1}), ("budget", {"tokens": -1}), ("lands_in", "record")):
            rep = self.manifest_check(lambda m: m["parts"]["reflection"].update({k: v}))
            self.assertFails(rep, "REFL-1")

    def test_reflection_proposals_marked(self):
        """MUST: REFL-2, GROW-1"""
        rows = place.Place(self.base).rows("growth")
        self.assertEqual(rows[0]["data"].get("via"), "reflection")
        d = self.copy()
        p = place.Place(d)
        # the writer refuses a via GROW-1 refuses (rc4: it holds `reflection` or `walk`), so the holder writes it
        with self.assertRaises(place.DiscError) as cm:
            p.propose("odd", b"x", "caps", F.t(10 ** 9), via="somewhere")
        self.assertIn("GROW-1", str(cm.exception))
        p._append("growth", [("propose", {"id": "odd", "sha256": fmt.digest(b"x"), "target": "caps",
                                          "via": "somewhere"}, F.t(10 ** 9))])
        p.root.write("growth/odd", b"x")
        p.checkpoint(F.LOG, logs=["growth"])
        self.assertFails(self.resign_check(d), "GROW-1", text="via")


class Growth(DiscCase):
    def test_row_shapes(self):
        """MUST: GROW-1"""
        d = self.copy()
        p = place.Place(d)
        p._append("growth", [("musing", {"id": "x"}, F.t(10 ** 9))])
        p.checkpoint(F.LOG, logs=["growth"])
        self.assertFails(self.resign_check(d), "GROW-1", text="type")

    def test_order_and_uniqueness(self):
        """MUST: GROW-2"""
        d = self.copy()
        p = place.Place(d)
        data = self.approve("accept", {"id": "never-proposed", "sha256": fmt.digest(b"x")}, F.t(10 ** 9),
                            proposal_target="caps")
        p._append("growth", [("accept", data, F.t(10 ** 9))])
        p.checkpoint(F.LOG, logs=["growth"])
        self.assertFails(self.resign_check(d), "GROW-2", text="not proposed")
        d = self.copy()
        p = place.Place(d)
        data = self.approve("decline", {"id": "tidy-map", "sha256": p._proposals()["tidy-map"]}, F.t(10 ** 9),
                            proposal_target="paper:map.md")
        p._append("growth", [("decline", data, F.t(10 ** 9))])
        p.checkpoint(F.LOG, logs=["growth"])
        self.assertFails(self.resign_check(d), "GROW-2", text="decided twice")

    def test_decisions_approved(self):
        """MUST: GROW-3, APR-12, APR-15"""
        d = self.copy()
        p = place.Place(d)
        p.propose("new-one", b"text\n", "caps", F.t(10 ** 9))
        data = {"id": "new-one", "sha256": fmt.digest(b"text\n")}
        data = self.approve("accept", data, F.t(10 ** 9), seed=F.OTHER, proposal_target="caps")
        p._append("growth", [("accept", data, F.t(10 ** 9))])
        p.checkpoint(F.LOG, logs=["growth"])
        self.assertFails(self.resign_check(d), "APR-15", "wrong-key")
        # a decision to decline does not pass as an accept
        d = self.copy()
        p = place.Place(d)
        p.propose("new-one", b"text\n", "caps", F.t(10 ** 9))
        data = {"id": "new-one", "sha256": fmt.digest(b"text\n")}
        data = self.approve("decline", data, F.t(10 ** 9), proposal_target="caps")
        p._append("growth", [("accept", data, F.t(10 ** 9))])
        p.checkpoint(F.LOG, logs=["growth"])
        rep = self.resign_check(d)
        self.assertFails(rep, "APR-12", text="action")
        self.assertFails(rep, "APR-10", text="only a decline")

    def test_proposal_texts(self):
        """MUST: GROW-4"""
        d = self.copy()
        self.write(d, "growth/tidy-map", b"something else\n")
        self.assertFails(self.resign_check(d), "GROW-4", text="does not match")
        d = self.copy()
        os.remove(os.path.join(d, "growth", "tidy-map"))
        self.assertFails(self.resign_check(d), "GROW-4", text="not in the disc")
        self.assertFails(self.manifest_check(lambda m: m["growth"]["proposals"].pop("tidy-map")), "GROW-4")

    def test_change_names_accepted_proposal(self):
        """MUST: GROW-5"""
        d = self.copy()
        p = F.holder(d)
        cur = p.papers_state()["charter.md"]
        data = {"target": "paper:charter.md", "from": cur, "to": fmt.digest(b"c2"), "growth": "more-spend"}
        data = self.approve("change", data, F.t(10 ** 9))
        p._append("lock", [("change", data, F.t(10 ** 9))])
        self.write(d, "papers/charter.md", b"c2")
        p.checkpoint(F.LOG, logs=["lock"])
        self.assertFails(self.resign_check(d), "GROW-5")
        with self.assertRaises(place.DiscError):
            place.Place(self.copy()).change_paper("charter.md", b"c3", F.OWNER, F.t(10 ** 9), growth="more-spend")


class Seals(DiscCase):
    def test_seal_required_and_shaped(self):
        """MUST: SEAL-1"""
        d = self.copy()
        self.edit_log(d, "record", lambda rows: [r for r in rows if r["type"] != "seal"], repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "SEAL-1", text="no seal")
        d = self.copy()

        def fn(rows):
            rows[0]["data"]["harness"] = {"name": "h"}
            return rows
        self.edit_log(d, "record", fn, repair_chain=True)
        self.relog_checkpoints(d, "record")
        self.assertFails(self.resign_check(d), "SEAL-1")

    def test_seal_names_signed_papers(self):
        """MUST: SEAL-2"""
        d = self.copy()
        p = place.Place(d)
        with self.assertRaises(place.DiscError) as cm:     # the writer refuses it (review n2, stranger M1)
            p._append("record", [("seal", {"harness": F.HARNESS, "brain": F.BRAIN,
                                           "papers": fmt.digest(b"unsigned")}, F.t(10 ** 9))])
        self.assertIn("SEAL-2", str(cm.exception))
        with unguarded():
            p._append("record", [("seal", {"harness": F.HARNESS, "brain": F.BRAIN,
                                           "papers": fmt.digest(b"unsigned")}, F.t(10 ** 9))])
        p.checkpoint(F.LOG, logs=["record"])
        self.assertFails(self.resign_check(d), "SEAL-2")


class Container(DiscCase):
    def test_order(self):
        """MUST: EXP-1"""
        ents = F.entries_of(self.export)
        swapped = [ents[1], ents[0]] + ents[2:]
        self.assertFails(F.run_check(F.repack(swapped, self.export)), "EXP-1")
        ents2 = ents[:2] + list(reversed(ents[2:]))
        self.assertFails(F.run_check(F.repack(ents2, self.export)), "EXP-1", text="order")

    def test_trailing_bytes_and_truncation(self):
        """MUST: EXP-1"""
        self.assertFails(F.run_check(self.export + b"\0" * 512), "EXP-1", "bad-container")
        self.assertFails(F.run_check(self.export[:-512]), "EXP-1", "bad-container")
        self.assertFails(F.run_check(self.export[:1000]), "EXP-1", "bad-container")

    def test_headers_exact(self):
        """MUST: EXP-2"""
        data = bytearray(self.export)
        # change the mode of the first entry to 0000755 and fix the checksum: readable, but not the format's header
        h = bytearray(data[:512])
        h[100:108] = b"0000755\0"
        h[148:156] = b" " * 8
        h[148:156] = b"%06o\0 " % sum(h)
        data[:512] = h
        self.assertFails(F.run_check(bytes(data)), "EXP-2", text="header")

    def test_deterministic(self):
        """MUST: EXP-1, EXP-2"""
        self.assertEqual(place.export_bytes(self.base), self.export)
        mtime = container.read(self.export)[0].mtime
        m = jcs.loads(F.entries_of(self.export)[0][1])
        self.assertEqual(mtime, fmt.time_seconds(m["as_of"]))


class Import(DiscCase):
    def test_round_trip(self):
        """MUST: IMP-2"""
        src = os.path.join(self.tmp, "rt.disc")
        _wb(src, self.export)
        dst = self.fresh()
        place.import_disc(src, dst)
        for rel, b in F.entries_of(self.export):
            self.assertEqual(self.read(dst, rel), b, rel)
        self.assertEqual(place.export_bytes(dst), self.export)
        # and the copy's every member is the source's
        for top, _, files in os.walk(self.base):
            for f in files:
                rel = os.path.relpath(os.path.join(top, f), self.base)
                self.assertEqual(self.read(dst, rel), self.read(self.base, rel))

    def test_into_non_empty_place_refused(self):
        """MUST: IMP-2"""
        src = os.path.join(self.tmp, "rt2.disc")
        _wb(src, self.export)
        dst = self.fresh()
        os.makedirs(dst)
        with open(os.path.join(dst, "x"), "w") as fh:
            fh.write("x")
        with self.assertRaises(place.DiscError):
            place.import_disc(src, dst)
        self.assertEqual(os.listdir(dst), ["x"])

    def test_refusal_writes_nothing(self):
        """MUST: IMP-1"""
        ents = [(n, b.replace(b"garden", b"gardem") if n == "papers/charter.md" else b)
                for n, b in F.entries_of(self.export)]
        src = os.path.join(self.tmp, "bad.disc")
        _wb(src, F.repack(ents, self.export))
        dst = self.fresh()
        with self.assertRaises(place.Refused) as cm:
            place.import_disc(src, dst)
        self.assertFalse(os.path.exists(dst))
        self.assertTrue(any(f.cls == "changed-member" for f in cm.exception.report.failures))


class Public(DiscCase):
    def test_public_export(self):
        """MUST: PUB-1, PUB-2"""
        pub = place.export_bytes(self.base, public=True, log_seed=F.LOG)
        names = [n for n, _ in F.entries_of(pub)]
        self.assertFalse([n for n in names if n.startswith(("papers/", "growth/"))])
        rep = F.run_check(pub)
        self.assertClean(rep)
        m = jcs.loads(F.entries_of(pub)[0][1])
        self.assertTrue(m["public"])
        self.assertEqual(m["left_out"], sorted(fmt.ALWAYS_LEFT_OUT + fmt.PUBLIC_LEFT_OUT))
        self.assertEqual(m["papers"], jcs.loads(F.entries_of(self.export)[0][1])["papers"])
        self.assertTrue(any("public export" in c for c in rep.cannot))
        self.assertEqual(pub, place.export_bytes(self.base, public=True, log_seed=F.LOG))

    def test_left_out_rules(self):
        """MUST: PUB-1"""
        self.assertFails(self.manifest_check(lambda m: m.update(left_out=["secrets"])), "PUB-1")
        self.assertFails(self.manifest_check(lambda m: m.update(left_out=sorted(m["left_out"] + ["papers-content"]))),
                         "PUB-1")

    def test_public_holds_no_content(self):
        """MUST: PUB-2"""
        pub = place.export_bytes(self.base, public=True, log_seed=F.LOG)
        ents = F.entries_of(pub)

        def mut(m):
            m["members"].append({"path": "papers/charter.md", "sha256": m["papers"]["charter.md"],
                                 "size": len(F.PAPERS["charter.md"])})
            m["members"].sort(key=lambda e: e["path"])
        bad = F.resign_manifest(F.repack(ents, pub), mut)
        ents2 = F.entries_of(bad)
        ents2 = ents2[:2] + sorted(ents2[2:] + [("papers/charter.md", F.PAPERS["charter.md"])])
        self.assertFails(F.run_check(F.repack(ents2, pub)), "PUB-2")

    def test_no_keys_in_export(self):
        """MUST: MEM-5, PUB-1"""
        for data in (self.export, place.export_bytes(self.base, public=True, log_seed=F.LOG)):
            for seed in (F.OWNER, F.LOG):
                for form in (seed, seed.hex().encode(), note.b64encode(seed).encode(),
                             note.b64encode(b"\x01" + seed).encode()):
                    self.assertNotIn(form, data)
            for mark in fmt.SECRET_MARKERS:
                self.assertNotIn(mark, data)


class Verdicts(DiscCase):
    def test_owner_pin(self):
        """The owner pinned: consistent-unwitnessed without a witness (a key came from the user, not the disc);
        another key pinned: diverged, with nothing failing; the report says which key checked what.
        MUST: VER-2, VER-3, VER-4, VER-5"""
        good = note.Verifier(fmt.owner_key_name("example-disc"), note.ed25519.public_key(F.OWNER)).vkey()
        rep = F.run_check(self.export, owner=good)
        self.assertClean(rep)
        self.assertEqual(rep.result, "consistent-unwitnessed")
        self.assertTrue(any("you pinned with --owner" in k for k in rep.keys), rep.keys)
        self.assertEqual(F.run_check(self.export, owner=good, witnesses=[F.witness_vkey()]).result, "witnessed")
        rep = F.run_check(self.export)
        self.assertTrue(any("not pinned" in k for k in rep.keys), rep.keys)
        other = note.b64encode(note.ed25519.public_key(F.OTHER))
        rep = F.run_check(self.export, owner=other)
        self.assertEqual(rep.failures, [])
        self.assertEqual(rep.result, "diverged")
        self.assertTrue(any("not the key you pinned with --owner" in d for d in rep.diverged))
        self.assertEqual(F.run_check(self.export, owner=other, witnesses=[F.witness_vkey()]).result, "diverged")
        # a damaged disc with the wrong owner pinned: fails comes first
        ents = [(n, b + b"x" if n == "papers/map.md" else b) for n, b in F.entries_of(self.export)]
        self.assertEqual(F.run_check(F.repack(ents, self.export), owner=other).result, "fails")
        with self.assertRaises(checker.UsageError):          # not a key: no result at all (VER-7)
            F.run_check(self.export, owner="not a key")

    def test_witnessed_and_first_sighting(self):
        """MUST: VER-3, VER-4"""
        w = F.witness_vkey()
        self.assertEqual(F.run_check(self.export, witnesses=[w]).result, "witnessed")
        self.assertEqual(F.run_check(self.export).result, "unanchored")
        # strip every cosignature except the one on each log's latest checkpoint: a first sighting
        d = self.copy()
        for log in ("record", "lock", "growth"):
            sizes = place.Place(d).checkpoint_sizes(log)
            for s in sizes[:-1]:
                rel = "witness/%s/%d.note" % (log, s)
                b = self.read(d, rel)
                text, sigs = note.parse_note(b)
                self.write(d, rel, text + b"\n" + sigs[0].raw)
        rep = self.resign_check(d, witnesses=[w])
        self.assertClean(rep)
        self.assertEqual(rep.result, "consistent-unwitnessed")

    def test_known_checkpoints(self):
        """MUST: VER-3, VER-4"""
        known = self.read(self.base, "witness/record/10.note")
        rep = F.run_check(self.export, known=[known])
        self.assertEqual(rep.logs["record"].status, "consistent-unwitnessed")
        # a full rewrite by a holder of both keys: change row 5, re-chain, re-checkpoint, re-sign. Internally it
        # holds; only the checkpoint the user held before catches it.
        d = self.copy()

        def fn(rows):
            rows[5]["data"]["bytes"] += 1
            return rows
        self.edit_log(d, "record", fn, repair_chain=True)
        self.relog_checkpoints(d, "record")
        rep = self.resign_check(d)
        self.assertClean(rep)
        rep = self.resign_check(d, known=[known])
        self.assertEqual(rep.result, "diverged")
        self.assertTrue(any("another root at that size" in x for x in rep.diverged))
        # cut back below what the user held
        d = self.copy()
        self.edit_log(d, "record", lambda rows: rows[:8])
        self.relog_checkpoints(d, "record")
        rep = self.resign_check(d, known=[known])
        self.assertEqual(rep.result, "diverged")
        self.assertTrue(any("the copy is behind this checkpoint" in x for x in rep.diverged))

    def test_failure_beats_everything(self):
        """MUST: VER-1, VER-3"""
        ents = [(n, b + b"x" if n == "papers/map.md" else b) for n, b in F.entries_of(self.export)]
        rep = F.run_check(F.repack(ents, self.export), witnesses=[F.witness_vkey()])
        self.assertEqual(rep.result, "fails")
        self.assertTrue(rep.failures)

    def test_says_what_it_cannot_check(self):
        """MUST: VER-5"""
        rep = F.run_check(self.export)
        text = " ".join(rep.cannot)
        for phrase in ("only what reached it", "not what a daemon enforced between them",
                       "no reflection runner", "harness and brain", "keyed MAC", "no --owner",
                       "consistent with themselves"):          # round 10: the line names its logs (VER-5)
            self.assertIn(phrase, text)
