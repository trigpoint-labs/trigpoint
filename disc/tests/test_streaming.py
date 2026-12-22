# SPDX-License-Identifier: Apache-2.0
"""The disc library at a full disc (PREREG_ROLLOVER_STREAMING.md, rollover stage 2's L-1 to L-5): the checker reads
a place's members when it wants them and each log as a stream, and says the same (L-2); the writer holds each log's
frontier, and reads old roots by streaming (L-1); the offload in two halves and the library's drop, with undrop its
inverse (L-3); write_archive streaming (L-4); the writer's record of the files it wrote, read again when their stat
changes, never used by the checker (L-5, S4)."""
import hashlib
import io
import json
import os
import random
import shutil
import tempfile
import unittest
from unittest import mock

from trigpoint_disc import check as checker
from trigpoint_disc import fmt, jcs, merkle, note, place, rollover, safeio, verify

from . import fixture as F
from . import rollover_fixture as R
from .test_rollover import OWNER, Case, built


def held_disc(path):
    """The place at path read as the checker read it before L-2: every member's bytes held."""
    disc, rep = checker.read_place(path)
    members = {rel: disc.members[rel] for rel in disc.members}
    return checker.Disc(disc.manifest, disc.sig, members, list(disc.order), None, source="place",
                        refused=disc.refused), rep


def report(disc, rep, archives=(), **kw):
    return json.dumps(checker.check(disc, rep, archives=archives, **kw).to_json(), sort_keys=True)


class Lines(unittest.TestCase):
    def test_chunked_lines_are_the_lines(self):
        """A file's lines read in parts of any size are its lines, a long one by its length, leaf and digest."""
        rnd = random.Random(7)
        samples = [b"", b"\n", b"\n\n\n", b"a", b"a\n", b"ab\ncd", b"ab\ncd\n", b"\nx\n\ny"]
        for _ in range(60):
            samples.append(b"".join(rnd.choice([b"\n", b"a", b"bc", b"0123456789abcdef", b"\n\n"])
                                    for _ in range(rnd.randrange(0, 40))))
        with mock.patch.object(fmt, "MAX_ROW", 8):
            for data in samples:
                want = list(checker._lines(data))
                for size in (1, 2, 3, 5, 7, 16, 1 << 20):
                    parts = [data[i:i + size] for i in range(0, len(data), size)]
                    got = list(checker._chunk_lines(parts))
                    self.assertEqual(len(got), len(want), (data, size))
                    for g, w in zip(got, want):
                        if isinstance(g, checker._Long):
                            self.assertGreater(len(w), 8)
                            self.assertEqual((g.length, g.digest, g.leaf), (len(w), hashlib.sha256(w).digest(),
                                                                           merkle.leaf_hash(w)))
                        else:
                            self.assertEqual(g, w)

    def test_starts_with_and_first_difference(self):
        for a, b in ((b"abcdef", b"abc"), (b"abc", b"abcd"), (b"", b""), (b"x", b""), (b"abc", b"abd")):
            for size in (1, 2, 4):
                parts = lambda d: [d[i:i + size] for i in range(0, len(d), size)]   # noqa: E731
                self.assertEqual(checker._starts_with(parts(a), parts(b)), a.startswith(b), (a, b, size))


class CheckerStreams(Case):
    """L-2: the checker's report on a place, read member by member and each log as a stream, is the report it gave
    holding every member's bytes, at any part size; a place that changes while it is read gets no result."""

    def setUp(self):
        super().setUp()
        self.fx = self.copy()
        self.live, self.a1, self.a2 = (os.path.join(self.fx, x) for x in ("live", "a1", "a2"))

    def reports(self, path, archives=()):
        out = []
        for chunk in (checker.CHUNK, 5, 64):
            with mock.patch.object(checker, "CHUNK", chunk):
                disc, rep = checker.read_place(path)
                given = [(a, *checker.read_place(a)) for a in archives]
                out.append(report(disc, rep, given, owner=OWNER, witnesses=[F.witness_vkey()]))
        disc, rep = held_disc(path)
        given = [(a, *held_disc(a)) for a in archives]
        out.append(report(disc, rep, given, owner=OWNER, witnesses=[F.witness_vkey()]))
        return out

    def test_same_report_streamed_or_held(self):
        """MUST: VER-1"""
        for path, archives in ((self.live, ()), (self.live, (self.a1, self.a2)), (self.a1, ()), (self.a2, ())):
            got = self.reports(path, archives)
            self.assertEqual(len(set(got)), 1, path)
        # a damaged place too: a row changed under a checkpoint, an empty line, a last row with no newline, and a
        # long row, in the live place and in an archive
        rel = os.path.join(self.live, "logs", "calls.jsonl")
        with open(rel, "rb") as f:
            data = f.read()
        lines = data.split(b"\n")
        lines[3] = lines[3].replace(b'"call"', b'"cell"')
        lines.insert(5, b"")
        with open(rel, "wb") as f:
            f.write(b"\n".join(lines).rstrip(b"\n") + b"\n" + b"x" * (fmt.MAX_ROW + 10))
        arel = os.path.join(self.a2, "logs", "daemon.jsonl")
        with open(arel, "ab") as f:
            f.write(b"\n\n\n")
        got = self.reports(self.live, (self.a1, self.a2))
        self.assertEqual(len(set(got)), 1)
        self.assertEqual(json.loads(got[0])["result"], "fails")

    def test_a_member_changed_while_read(self):
        """A file of the place that changes between the checker's readings: no result (exit 2), never a verdict.
        MUST: VER-1"""
        disc, rep = checker.read_place(self.live)
        with open(os.path.join(self.live, "logs", "calls.jsonl"), "ab") as f:
            f.write(b"{}\n")
        with self.assertRaises(checker.Changed):
            checker.check(disc, rep)
        disc, rep = checker.read_place(self.live)
        rel = os.path.join(self.live, "witness", "record", "%d.note" % place.Place(self.live).checkpoint_sizes(
            "record")[0])
        with open(rel, "r+b") as f:
            f.seek(0)
            b = f.read(1)
            f.seek(0)
            f.write(b"X" if b != b"X" else b"Y")
        with self.assertRaises(checker.Changed):
            checker.check(disc, rep)
        self.assertTrue(issubclass(checker.Changed, OSError))      # trigpoint-verify: exit 2, no result


class WriterTree(Case):
    """L-1: the writer's tree holds the frontier; a root or frontier at any earlier size is computed by reading the
    log as a stream, and is the whole tree's."""

    def test_roots_and_frontiers(self):
        fx = self.copy()
        live = os.path.join(fx, "live")
        p = place.Place(live)
        for log in ("calls", "daemon", "record"):
            lines = p._lines(log)
            base = p._base(log)
            k = base[0] if base else 0
            whole = merkle.Tree.from_frontier(k, base[1]) if base else merkle.Tree()
            for ln in lines:
                whole.append(ln)
            t = p._tree(log)
            self.assertEqual((len(t), t.base), (len(whole), whole.base))
            for n in range(max(k, 1), len(whole) + 1):
                self.assertEqual(t.root(n), whole.root(n), (log, n))
                self.assertEqual(t.frontier(n), whole.frontier(n), (log, n))
        # carried over the writer's own appends, and the same as a fresh read of the log
        p = place.Place(live)
        p.append_many("calls", [("call", {"j": j}, F.t(10 ** 9 + j)) for j in range(5)])
        t = p._tree("calls")
        place._LOGS.clear()
        fresh = place.Place(live)._tree("calls")
        self.assertEqual((len(t), t.root(), t.frontier()), (len(fresh), fresh.root(), fresh.frontier()))


class WriterCache(unittest.TestCase):
    """L-5 and S4: the writer's record of a file holds only while the file's stat key (device, inode, size, ctime,
    mtime) is the one recorded; a member changed behind its back, at the same size, is read again and its new digest
    signed; the checker never uses the record."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-streaming-")
        self.path = os.path.join(self.tmp, "d")
        F.build(self.path, record_rows=12, every=3)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_changed_behind_the_writers_back(self):
        """S4. MUST: ROLE-7, MEM-4"""
        p = place.Place(self.path)
        p.append("record", "step", {"n": 1}, F.t(10 ** 8))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)                                   # every member now known to this process's writer
        size = place.Place(self.path).checkpoint_sizes("record")[0]
        rel = fmt.checkpoint_path("record", size)
        full = os.path.join(self.path, *rel.split("/"))
        with open(full, "rb") as f:
            old = f.read()
        st = os.stat(full)
        text, sigs = note.parse_note(old)
        wline = next(sg.raw for sg in sigs if sg.name == F.WITNESS_NAME)
        new_line = note.cosign(text, F.witness_signer(), 1764500000 + size + 1)
        new = old.replace(wline, new_line)
        self.assertEqual(len(new), len(old))
        self.assertNotEqual(new, old)
        with open(full, "r+b") as f:                    # the same file, the same size, another content
            f.write(new)
        os.utime(full, ns=(st.st_atime_ns, st.st_mtime_ns))    # even its mtime put back: its ctime moved
        p = place.Place(self.path)
        p.append("record", "step", {"n": 2}, F.t(10 ** 8 + 1))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        listed = {e["path"]: e["sha256"] for e in json.loads(p.read("manifest.json"))["members"]}
        self.assertEqual(listed[rel], fmt.digest(new))
        disc, rep = checker.read_place(self.path)
        streamed = report(disc, rep, owner=OWNER, witnesses=[F.witness_vkey()])
        disc, rep = held_disc(self.path)
        self.assertEqual(streamed, report(disc, rep, owner=OWNER, witnesses=[F.witness_vkey()]))
        self.assertNotEqual(json.loads(streamed)["result"], "fails")

    def test_a_listed_member_changed_is_refused(self):
        """A paper changed behind the writer's back at the same size, its mtime put back: the writer that knew its
        digest reads it again and refuses the place. MUST: ROLE-7, MEM-4"""
        p = place.Place(self.path)
        p.sign(F.LOG)
        name = sorted(F.PAPERS)[0]
        full = os.path.join(self.path, "papers", name)
        st = os.stat(full)
        with open(full, "r+b") as f:
            b = f.read(1)
            f.seek(0)
            f.write(b"#" if b != b"#" else b"=")
        os.utime(full, ns=(st.st_atime_ns, st.st_mtime_ns))
        with self.assertRaises(place.DiscError) as cm:
            place.Place(self.path).append("record", "step", {"n": 3}, F.t(10 ** 8 + 2))
        self.assertIn("MEM-4", str(cm.exception))

    def test_the_checker_reads_no_record(self):
        """The checker never reads the writer's record: with it filled with wrong digests, the report is the same."""
        p = place.Place(self.path)
        p.sign(F.LOG)
        disc, rep = checker.read_place(self.path)
        before = report(disc, rep, owner=OWNER, witnesses=[F.witness_vkey()])
        for m in place._LOGS.values():
            for ls in m.values():
                ls.digest, ls.roots = b"\0" * 32, {n: b"\0" * 32 for n in ls.roots}
        for k in list(place._TEXT_OK):
            place._TEXT_OK[k] = False
        disc, rep = checker.read_place(self.path)
        self.assertEqual(report(disc, rep, owner=OWNER, witnesses=[F.witness_vkey()]), before)


class TwoHalves(Case):
    """L-3: prepare_offloaded (no lock, nothing written), commit_offloaded (short), the library's drop, and undrop its
    inverse."""

    def setUp(self):
        super().setUp()
        self.fx = self.copy()
        self.live, self.a1, self.a2 = (os.path.join(self.fx, x) for x in ("live", "a1", "a2"))
        self.out = os.path.join(self.tmp, "a3")
        place.Place(self.live).append_many("calls", [("call", {"late": j}, F.t(10 ** 8 + j)) for j in range(3)])
        rollover.write_archive(self.live, self.out, {"calls": 44}, "2025-11-3", F.LOG)

    def state(self, path):
        out = {}
        for dp, _, fs in os.walk(path):
            for f in fs:
                with open(os.path.join(dp, f), "rb") as g:
                    out[os.path.relpath(os.path.join(dp, f), path)] = g.read()
        return out

    def check(self, path, archives=(), owner=OWNER, witnesses=None):
        return verify.run(path, owner, [] if witnesses is None else witnesses, archives=archives)

    def test_prepare_commit_drop(self):
        """MUST: OFF-2, OFF-4, ARC-3"""
        before = self.state(self.live)
        plan = json.loads(json.dumps(rollover.prepare_offloaded(self.live, self.out, "sha256:" + "4" * 64, F.LOG)))
        self.assertEqual(self.state(self.live), before)          # nothing written
        # rows the agent writes while the plan is made (no lock): the plan still holds
        place.Place(self.live).append_many("calls", [("call", {"meanwhile": j}, F.t(10 ** 8 + 10 + j))
                                                     for j in range(2)])
        seq = rollover.commit_offloaded(self.live, plan, F.LOG, F.t(10 ** 8 + 20))
        self.assertEqual(place.Place(self.live).rows("record")[seq]["type"], fmt.OFFLOADED)
        # the same plan run again (as after a stop): the row it wrote is found, not written twice
        self.assertEqual(rollover.commit_offloaded(self.live, plan, F.LOG), seq)
        self.assertEqual(offloaded(self.live), 3)
        with open(os.path.join(self.live, "logs", "calls.jsonl"), "rb") as f:
            calls = f.read()
        self.assertEqual(rollover.drop(self.live, self.out, F.LOG), ["calls"])
        lines = calls.split(b"\n")[:-1]
        k = place.Place(self.live)._base("calls")[0]
        with open(os.path.join(self.live, "logs", "calls.jsonl"), "rb") as f:
            self.assertEqual(f.read(), b"".join(x + b"\n" for x in lines[44 - 32:]))
        self.assertEqual(k, 44)
        self.assertFalse([s for s in place.Place(self.live).checkpoint_sizes("calls") if s <= 44])
        rep = self.check(self.live, [self.a1, self.a2, self.out])
        self.assertNotEqual(rep.result, "fails", [str(f) for f in rep.failures])
        self.assertEqual(rollover.drop(self.live, self.out, F.LOG), [])        # run again: nothing more to drop
        p = place.Place(self.live)
        p.append("calls", "call", {"after": 1}, F.t(10 ** 8 + 30))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertNotEqual(self.check(self.live, [self.a1, self.a2, self.out]).result, "fails")

    def test_plans_bound(self):
        """A plan binds the beginnings of the logs it read: one that is not the place's any more is refused; a plan
        that is not one is unusable. MUST: ARC-3"""
        plan = rollover.prepare_offloaded(self.live, self.out, "sha256:" + "4" * 64, F.LOG)
        bad = json.loads(json.dumps(plan))
        bad["bind"]["logs/calls.jsonl"][1] = "sha256:" + "0" * 64
        self.refused("ARC-3", rollover.commit_offloaded, self.live, bad, F.LOG)
        with self.assertRaises(place.NotUsable):
            rollover.commit_offloaded(self.live, {"kind": "new"}, F.LOG)
        self.assertEqual(offloaded(self.live), 2)
        rollover.commit_offloaded(self.live, plan, F.LOG, F.t(10 ** 8 + 20))
        self.assertEqual(offloaded(self.live), 3)

    def test_drop_checks_first(self):
        """The drop checks the archive (byte for byte the one the row names) and the place (signed with the row)
        before it writes anything; stopped part way, it is run again to finish. MUST: ARC-1, ARC-3, ROLE-7"""
        self.refused("ARC-3", rollover.drop, self.live, self.out, F.LOG)          # no row names it yet
        rollover.write_offloaded_and_sign(self.live, self.out, "sha256:" + "4" * 64, F.LOG, F.t(10 ** 8 + 20))
        before = self.state(self.live)
        arel = os.path.join(self.out, "logs", "calls.jsonl")
        with open(arel, "rb") as f:
            good = f.read()
        with open(arel, "wb") as f:
            f.write(good.replace(b'"call"', b'"cell"', 1))
        self.refused("ARC-1", rollover.drop, self.live, self.out, F.LOG)
        self.assertEqual(self.state(self.live), before)
        with open(arel, "wb") as f:
            f.write(good)
        # stopped after the first log's rewrite: run again, it finishes
        with mock.patch.object(safeio.Root, "remove_many", side_effect=OSError("stopped")):
            with self.assertRaises(OSError):
                rollover.drop(self.live, self.out, F.LOG)
        self.assertEqual(place.Place(self.live)._base("calls")[0], 44)
        self.assertEqual(rollover.drop(self.live, self.out, F.LOG), [])
        self.assertNotEqual(self.check(self.live, [self.a1, self.a2, self.out]).result, "fails")

    def test_undrop_is_the_drops_inverse(self):
        """The one place no writer takes (signed with rows of a cut log above its last checkpoint, by hand): the
        library's drop refuses to make it; dropped by hand, undrop puts every byte back. MUST: OFF-4, ROLE-7"""
        h = F.holder(self.live)
        h.checkpoint(F.LOG, logs=["calls"])
        rollover.write_offloaded(self.live, self.out, "sha256:" + "4" * 64, F.LOG, F.t(10 ** 8 + 20))
        place.Place(self.live).append_many("calls", [("call", {"later": j}, F.t(10 ** 8 + 30 + j)) for j in range(2)])
        place.Place(self.live).checkpoint(F.LOG, logs=["record"])
        with mock.patch.object(place.Place, "_tail_above_cut", lambda self: None):
            place.Place(self.live).sign(F.LOG)
        self.refused("OFF-4", rollover.drop, self.live, self.out, F.LOG)
        before = self.state(self.live)
        with self.assertRaises(place.DiscError):
            R.drop(self.live, {"calls": 44})
        self.assertNotEqual(self.state(self.live), before)
        self.assertEqual(rollover.undrop(self.live, self.out), ["calls"])
        self.assertEqual(self.state(self.live), before)


def offloaded(path):
    with open(os.path.join(path, "logs", "record.jsonl"), "rb") as f:
        return f.read().count(b'"type":"offloaded"')


class ArchiveStreams(Case):
    """L-4: write_archive writes each log as a stream; the archive is the one the whole-bytes writer made."""

    def test_same_archive(self):
        fx = self.copy()
        live = os.path.join(fx, "live")
        place.Place(live).append_many("calls", [("call", {"late": j}, F.t(10 ** 8 + j)) for j in range(3)])
        a = os.path.join(self.tmp, "a3")
        with mock.patch.object(rollover, "_Copy", SmallCopy):
            d1 = rollover.write_archive(live, a, {"calls": 44}, "2025-11-3", F.LOG)
        b = os.path.join(self.tmp, "a3b")
        d2 = rollover.write_archive(live, b, {"calls": 44}, "2025-11-3", F.LOG)
        self.assertEqual(d1, d2)
        self.assertEqual(sorted(os.listdir(os.path.join(a, "logs"))), ["calls.jsonl", "growth.jsonl", "lock.jsonl",
                                                                         "record.jsonl"])
        self.assertFalse([n for n in os.listdir(self.tmp) if n.startswith(".archive-")])

    def test_a_refused_archive_leaves_nothing(self):
        fx = self.copy()
        live = os.path.join(fx, "live")
        place.Place(live).append_many("calls", [("call", {"late": j}, F.t(10 ** 8 + j)) for j in range(3)])
        a = os.path.join(self.tmp, "a3")
        with mock.patch.object(checker, "check", lambda d, r=None, **kw: bad_report()):
            with self.assertRaises(place.Refused):
                rollover.write_archive(live, a, {"calls": 44}, "2025-11-3", F.LOG)
        self.assertFalse(os.path.exists(a))
        self.assertFalse([n for n in os.listdir(self.tmp) if n.startswith(".archive-")])


class SmallCopy(rollover._Copy):
    """write_archive's copy in parts of a few bytes."""

    def __iter__(self):
        for b in super().__iter__():
            for i in range(0, len(b), 7):
                yield b[i:i + 7]


def bad_report():
    rep = checker.Report()
    rep.fail(checker.ARCHIVE, "ARC-1", "refused for the test")
    rep.result = "fails"
    return rep


if __name__ == "__main__":
    unittest.main()


class SignReadsOnce(unittest.TestCase):
    """FIX_LIST_ROLLOVER_STREAMING (the review of 882fb9c): the writer judges and lists the same bytes, read once,
    and never takes a file's stat for what its bytes are. Each test fails on 882fb9c."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-streaming-h-")
        self.path = os.path.join(self.tmp, "d")
        F.build(self.path, record_rows=12, every=3)
        p = place.Place(self.path)
        p.append("record", "step", {"n": 1}, F.t(10 ** 8))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def forged(self):
        """A copy of the latest record checkpoint whose log key line is not the log key's signature."""
        import base64
        size = place.Place(self.path).checkpoint_sizes("record")[-1]
        good = F._rb(os.path.join(self.path, *fmt.checkpoint_path("record", size).split("/")))
        text, sigs = note.parse_note(good)
        mine = next(sg for sg in sigs if sg.name == fmt.origin(place.Place(self.path).disc, "record"))
        tok = mine.raw.rstrip(b"\n").split(b" ")[-1]
        return good, good.replace(tok, base64.b64encode(mine.kid + bytes(64))), size

    def listed(self):
        return {e["path"]: e["sha256"] for e in json.loads(F._rb(os.path.join(self.path, "manifest.json")))["members"]}

    def test_h1_one_reading_judged_and_listed(self):
        """H1: a member swapped after sign read it cannot have other bytes listed than the ones judged: planted at
        the reading, it is refused, whatever is there when sign checks the rest. MUST: ROLE-7, WIT-2"""
        good, bad, _ = self.forged()
        rel = fmt.checkpoint_path("record", 5)               # no checkpoint there yet: a member no manifest lists
        full = os.path.join(self.path, *rel.split("/"))
        F._wb(full, bad)
        real = place.Place.member_problems

        def swap(p, files):
            F._wb(full, good)                                # good bytes by the time the lines would be read again
            return real(p, files)
        with mock.patch.object(place.Place, "member_problems", swap):
            with self.assertRaises(place.DiscError) as cm:
                place.Place(self.path).sign(F.LOG)
        self.assertIn("WIT-2", str(cm.exception))
        self.assertNotIn(rel, self.listed())

    def test_h2_a_listed_member_is_checked_again(self):
        """H2: a member with a forged log key line that a signed manifest lists (signed by hand here) is refused by
        checkpoint and sign: its line is checked on its bytes, never passed over because it is listed.
        MUST: ROLE-7, WIT-2"""
        good, bad, size = self.forged()
        full = os.path.join(self.path, *fmt.checkpoint_path("record", size).split("/"))
        F._wb(full, bad)
        p = place.Place(self.path)
        mb = jcs.dumps(p.build_manifest(False, p.member_files()))
        F._wb(os.path.join(self.path, "manifest.json"), mb)
        F._wb(os.path.join(self.path, "manifest.sig"), note.sign_note(
            fmt.manifest_sig_text(p.disc, mb), [note.Signer(fmt.manifest_key_name(p.disc), F.LOG)]))
        self.assertEqual(self.listed()[fmt.checkpoint_path("record", size)], fmt.digest(bad))
        p = place.Place(self.path)
        p.append("record", "step", {"n": 2}, F.t(10 ** 8 + 1))
        for fn in (lambda: place.Place(self.path).checkpoint(F.LOG), lambda: place.Place(self.path).sign(F.LOG)):
            with self.assertRaises(place.DiscError) as cm:
                fn()
            self.assertIn("WIT-2", str(cm.exception))

    def test_h3_a_change_through_a_shared_mapping(self):
        """H3, S4: a member changed through a shared mapping keeps its size, ctime and mtime: it is read again all
        the same, and its new bytes' digest signed. MUST: ROLE-7, MEM-4"""
        import mmap
        size = place.Place(self.path).checkpoint_sizes("record")[0]
        rel = fmt.checkpoint_path("record", size)
        full = os.path.join(self.path, *rel.split("/"))
        old = F._rb(full)
        text, sigs = note.parse_note(old)
        wline = next(sg.raw for sg in sigs if sg.name == F.WITNESS_NAME)
        new = old.replace(wline, note.cosign(text, F.witness_signer(), 1764500000 + size + 1))
        self.assertEqual(len(new), len(old))
        with open(full, "r+b") as f:
            mm = mmap.mmap(f.fileno(), 0)
            mm[0:1] = old[0:1]                               # dirty the page once: its times move now
            p = place.Place(self.path)
            p.append("record", "step", {"n": 2}, F.t(10 ** 8 + 1))
            p.checkpoint(F.LOG)
            p.sign(F.LOG)                                    # the writer reads the member as it is now
            st = os.stat(full)
            mm[:] = new                                      # no fault on a page already written: no time moves
            mm.flush()
            now = os.stat(full)
            if (st.st_ctime_ns, st.st_mtime_ns) != (now.st_ctime_ns, now.st_mtime_ns):
                mm.close()
                # the premise is Linux's: macOS moves a file's times on a write through a shared mapping, so there
                # the writer sees the change by its times, which other tests show
                self.skipTest("this system moves a file's times on a write through a shared mapping (macOS does)")
            self.assertEqual((st.st_size, st.st_ctime_ns, st.st_mtime_ns),
                             (now.st_size, now.st_ctime_ns, now.st_mtime_ns))
            p = place.Place(self.path)
            p.append("record", "step", {"n": 3}, F.t(10 ** 8 + 2))
            p.checkpoint(F.LOG)
            p.sign(F.LOG)
            mm.close()
        self.assertEqual(self.listed()[rel], fmt.digest(new))

    def test_m1_signed_state_on_a_place_that_wrote(self):
        """M1: signed_state() on the Place object that just signed reads the place again: a paper changed since is
        refused. MUST: ROLE-7, MEM-4"""
        p = place.Place(self.path)
        p.append("record", "step", {"n": 2}, F.t(10 ** 8 + 1))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        name = sorted(F.PAPERS)[0]
        full = os.path.join(self.path, "papers", name)
        b = F._rb(full)
        F._wb(full, (b"#" if b[:1] != b"#" else b"=") + b[1:])
        with self.assertRaises(place.DiscError) as cm:
            p.signed_state()
        self.assertIn("MEM-4", str(cm.exception))

    def test_m5_a_stop_between_the_manifest_and_its_signature(self):
        """M5: a sign stopped after manifest.json and before manifest.sig leaves the new signature beside it; the
        next writer puts it in its place (only a signature by the log key over that very manifest.json), and the
        place checks clean. MUST: MSIG-1, MSIG-2"""
        real = safeio.Root.rename

        def stop(root, src, dst):
            if dst == "manifest.sig":
                raise KeyboardInterrupt("stopped")
            return real(root, src, dst)
        p = place.Place(self.path)
        p.append("record", "step", {"n": 2}, F.t(10 ** 8 + 1))
        p.checkpoint(F.LOG)
        with mock.patch.object(safeio.Root, "rename", stop):
            with self.assertRaises(KeyboardInterrupt):
                place.Place(self.path).sign(F.LOG)
        safeio.IN_PROGRESS.clear()
        self.assertTrue([n for n in os.listdir(self.path) if n.startswith("~tmp-")])
        p = place.Place(self.path)
        p.append("record", "step", {"n": 3}, F.t(10 ** 8 + 2))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertFalse([n for n in os.listdir(self.path) if n.startswith("~tmp-")])
        rep = verify.run(self.path, OWNER, [F.witness_vkey()])
        self.assertNotEqual(rep.result, "fails", [str(f) for f in rep.failures])


class OffloadWindow(Case):
    """M4 and M5 of the same review: the drop under the writer lock keeps a row written in its window; commit and
    drop refuse a stray temporary file before they write anything."""

    def setUp(self):
        super().setUp()
        self.fx = self.copy()
        self.live, self.a1, self.a2 = (os.path.join(self.fx, x) for x in ("live", "a1", "a2"))
        self.out = os.path.join(self.tmp, "a3")
        place.Place(self.live).append_many("calls", [("call", {"late": j}, F.t(10 ** 8 + j)) for j in range(3)])
        rollover.write_archive(self.live, self.out, {"calls": 44}, "2025-11-3", F.LOG)

    def test_m4_a_row_written_in_the_drops_window(self):
        """MUST: OFF-2"""
        rollover.write_offloaded_and_sign(self.live, self.out, "sha256:" + "4" * 64, F.LOG, F.t(10 ** 8 + 20))
        real, done = os.replace, {}

        def hooked(src, dst, **kw):
            if dst == "calls.jsonl" and not done:
                done["seq"] = place.Place(self.live).append("calls", "call", {"in": "the window"}, F.t(10 ** 8 + 30))
            return real(src, dst, **kw)
        with mock.patch.object(os, "replace", hooked):
            rollover.drop(self.live, self.out, F.LOG)
        self.assertIn(b'"the window"', F._rb(os.path.join(self.live, "logs", "calls.jsonl")))
        rep = self.check(self.live, [self.a1, self.a2, self.out], witnesses=[])
        self.assertNotEqual(rep.result, "fails", [str(f) for f in rep.failures])

    def test_m5_strays_refused_before_anything_is_written(self):
        """MUST: MEM-1"""
        plan = rollover.prepare_offloaded(self.live, self.out, "sha256:" + "4" * 64, F.LOG)
        F._wb(os.path.join(self.live, "logs", "~tmp-0123456789abcdef"), b"left by a stopped write")
        before = F._rb(os.path.join(self.live, "logs", "record.jsonl"))
        with self.assertRaises(place.NotUsable) as cm:
            rollover.commit_offloaded(self.live, plan, F.LOG, F.t(10 ** 8 + 20))
        self.assertIn("~tmp-0123456789abcdef", str(cm.exception))
        self.assertEqual(F._rb(os.path.join(self.live, "logs", "record.jsonl")), before)
        os.remove(os.path.join(self.live, "logs", "~tmp-0123456789abcdef"))
        rollover.commit_offloaded(self.live, plan, F.LOG, F.t(10 ** 8 + 20))
        F._wb(os.path.join(self.live, "witness", "~tmp-0123456789abcdef"), b"left by a stopped write")
        calls = F._rb(os.path.join(self.live, "logs", "calls.jsonl"))
        with self.assertRaises(place.NotUsable):
            rollover.drop(self.live, self.out, F.LOG)
        self.assertEqual(F._rb(os.path.join(self.live, "logs", "calls.jsonl")), calls)


class SecondPass(unittest.TestCase):
    """FIX_LIST_ROLLOVER_STREAMING_2 (the recheck of 4af76ab). Each test fails on 4af76ab."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-streaming-n-")
        self.path = os.path.join(self.tmp, "d")
        F.build(self.path, record_rows=12, every=3)
        self.lock = os.path.join(self.path, place.WRITER_LOCK)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def change_a_signed_row(self):
        rel = os.path.join(self.path, "logs", "record.jsonl")
        b = F._rb(rel)
        F._wb(rel, b.replace(b'"tool-call"', b'"tool-cell"', 1))

    def test_n1_signed_state_reads_the_logs_each_time(self):
        """N1: signed_state() twice on one Place, or after another reading through it: the second reads the logs
        again and refuses a signed row changed between. MUST: ROLE-7, WIT-3"""
        for first in ("signed_state", "tree"):
            shutil.rmtree(self.path)
            F.build(self.path, record_rows=12, every=3)
            p = place.Place(self.path)
            p.signed_state() if first == "signed_state" else p._tree("record")
            self.change_a_signed_row()
            with self.assertRaises(place.DiscError) as cm:
                p.signed_state()
            self.assertIn("WIT-3", str(cm.exception))

    def test_n2_the_lock_is_the_writers_own(self):
        """N2, as redesigned (FIX_LIST_ROLLOVER_STREAMING_3 H-1): a process that can read the place (a flock on its
        logs folder, or on the place folder, as a daemon holds) does not stop a writer; the writer's lock is the
        place's own 0600 file .writer-lock; one held by another stops a writer after LOCK_WAIT, naming it; a place
        folder others can write, or a lock file others can open, is refused."""
        import fcntl
        for d in (os.path.join(self.path, "logs"), self.path):
            fd = os.open(d, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                place.Place(self.path).append("record", "step", {"n": 1}, F.t(10 ** 8))
            finally:
                os.close(fd)
        self.assertEqual(stat_mode(self.lock), 0o600)
        other = os.open(self.lock, os.O_RDWR)
        try:
            fcntl.flock(other, fcntl.LOCK_EX)
            with mock.patch.object(place, "LOCK_WAIT", 0.3):
                with self.assertRaises(place.NotUsable) as cm:
                    place.Place(self.path).append("record", "step", {"n": 2}, F.t(10 ** 8 + 1))
            self.assertIn(self.lock, str(cm.exception))
        finally:
            os.close(other)
        os.chmod(self.lock, 0o644)
        with self.assertRaises(place.NotUsable):
            place.Place(self.path).append("record", "step", {"n": 3}, F.t(10 ** 8 + 2))
        os.chmod(self.lock, 0o600)
        os.chmod(self.path, 0o775)
        with self.assertRaises(place.NotUsable) as cm:
            place.Place(self.path).append("record", "step", {"n": 3}, F.t(10 ** 8 + 2))
        self.assertIn("chmod go-w", str(cm.exception))
        os.chmod(self.path, 0o755)
        place.Place(self.path).append("record", "step", {"n": 3}, F.t(10 ** 8 + 2))

    def test_n3_n4_a_fork_and_the_lock(self):
        """N3: a child forked while another thread holds the lock takes it once the parent lets go (on 4af76ab it waits
        for ever on the copy of the thread's lock); N4: a child forked inside the lock does not keep it once the
        parent lets go."""
        import fcntl
        import threading
        held, go = threading.Event(), threading.Event()

        def holder():
            with place.writer_lock(self.path):
                held.set()
                go.wait(10)
        t = threading.Thread(target=holder)
        t.start()
        held.wait(10)
        pid = os.fork()
        if pid == 0:
            code = 1
            try:
                with mock.patch.object(place, "LOCK_WAIT", 5):
                    with place.writer_lock(self.path):
                        code = 0
            finally:
                os._exit(code)
        go.set()                                             # the parent's writer lets go: the child takes it
        t.join()
        _, status = os.waitpid(pid, 0)
        self.assertEqual(os.waitstatus_to_exitcode(status), 0)
        with place.writer_lock(self.path):
            pid = os.fork()
            if pid == 0:
                import time
                time.sleep(6)
                os._exit(0)
        import time
        fd = os.open(self.lock, os.O_RDWR)
        try:
            end = time.monotonic() + 3                         # the child lets go as soon as it runs at all
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() > end:
                        raise
                    time.sleep(0.05)
            self.assertIsNone(os.waitpid(pid, os.WNOHANG)[0] or None)    # while the child is still there
        finally:
            os.close(fd)
            os.waitpid(pid, 0)

    def test_n6_nothing_renamed_in_an_archive(self):
        """N6: a writer named on an archive refuses (ARC-2) before it renames anything in it. MUST: ARC-2"""
        fx = tempfile.mkdtemp(prefix="fx-", dir=self.tmp)
        root, _ = built()
        shutil.copytree(root, fx, dirs_exist_ok=True)
        a1 = os.path.join(fx, "a1")
        good = F._rb(os.path.join(a1, "manifest.sig"))
        F._wb(os.path.join(a1, "~tmp-0123456789abcdef"), good)
        F._wb(os.path.join(a1, "manifest.sig"), good[:-2] + b"A\n")
        with self.assertRaises(place.DiscError) as cm:
            place.Place(a1).append("record", "step", {"n": 1}, F.t(10 ** 8))
        self.assertIn("ARC-2", str(cm.exception))
        self.assertTrue(os.path.exists(os.path.join(a1, "~tmp-0123456789abcdef")))

    def test_n8_held_checks_from_the_holders_own_file(self):
        """N8: read_checked takes digests only from a file of this user's that only it can read and write."""
        p = place.Place(self.path)
        p.sign(F.LOG)
        f = os.path.join(self.tmp, "checked.bin")
        place.write_checked(f)
        self.assertEqual(stat_mode(f), 0o600)
        self.assertGreater(place.read_checked(f), 0)
        os.chmod(f, 0o644)
        with self.assertRaises(place.NotUsable):
            place.read_checked(f)
        self.assertEqual(place.read_checked(os.path.join(self.tmp, "none.bin")), 0)


def stat_mode(path):
    import stat as st
    return st.S_IMODE(os.stat(path).st_mode)


class ForeignRows(Case):
    """N5: the drop carries over only whole rows this library wrote; anything else is refused, nothing cut."""

    def test_n5_a_row_the_library_did_not_write(self):
        """MUST: OFF-2"""
        fx = self.copy()
        live, a1, a2 = (os.path.join(fx, x) for x in ("live", "a1", "a2"))
        out = os.path.join(self.tmp, "a3")
        place.Place(live).append_many("calls", [("call", {"late": j}, F.t(10 ** 8 + j)) for j in range(3)])
        rollover.write_archive(live, out, {"calls": 44}, "2025-11-3", F.LOG)
        rollover.write_offloaded_and_sign(live, out, "sha256:" + "4" * 64, F.LOG, F.t(10 ** 8 + 20))
        rel = os.path.join(live, "logs", "calls.jsonl")
        sizes = place.Place(live).checkpoint_sizes("calls")
        for junk in (b'{"half": "a row"', b'{"a": "row", "by": "another program"}\n'):
            real = safeio.Root.write_stream

            def appended(root, r, chunks, *a, **kw):
                def more():
                    for b in chunks:
                        yield b
                    with open(rel, "ab") as f:                   # a program with no key and no lock
                        f.write(junk)
                return real(root, r, more(), *a, **kw)
            before = F._rb(rel)
            with mock.patch.object(safeio.Root, "write_stream", appended):
                with self.assertRaises(place.NotUsable):
                    rollover.drop(live, out, F.LOG)
            self.assertEqual(F._rb(rel), before + junk)              # nothing cut
            self.assertEqual(place.Place(live).checkpoint_sizes("calls"), sizes)
            F._wb(rel, before)


HOLD = r"""
import os, sys, time
sys.dont_write_bytecode = True
sys.path.insert(0, sys.argv[1])
from trigpoint_disc import place
with place.writer_lock(sys.argv[2]):
    print("held", flush=True)
    time.sleep(float(sys.argv[3]))
"""


class ThirdPass(unittest.TestCase):
    """FIX_LIST_ROLLOVER_STREAMING_3 (the review of a56a692): the writer lock is the place's own file (H-1); only a
    command turns on its one reading (M-1); a forked child forgets the lock's descriptor (L-1); a drop refused on its
    second log says the place is half dropped, and the drop run again leaves a place the checker passes (L-4)."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-streaming-3-")
        self.path = os.path.join(self.tmp, "d")
        F.build(self.path, record_rows=12, every=3)
        self.lock = os.path.join(self.path, place.WRITER_LOCK)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def holder(self, path, secs, env):
        import subprocess
        import sys
        tree = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        p = subprocess.Popen([sys.executable, "-c", HOLD, tree, path, str(secs)], stdout=subprocess.PIPE, text=True,
                             env=env)
        self.addCleanup(p.stdout.close)
        self.assertEqual(p.stdout.readline().strip(), "held")
        return p

    def test_h1_one_lock_whatever_the_env_or_path(self):
        """H-1: a writer whose environment differs from the holder's (XDG_RUNTIME_DIR set in one only), or that
        names the place by another path (a link to it), waits for the holder. Fails on a56a692 (the lock was chosen
        by the env)."""
        env = {k: v for k, v in os.environ.items() if k not in ("XDG_RUNTIME_DIR", "TRIGPOINT_LOCK_DIR")}
        xdg = os.path.join(self.tmp, "xdg")
        os.mkdir(xdg, 0o700)
        link = os.path.join(self.tmp, "link")
        os.symlink(self.path, link)
        a = self.holder(self.path, 3, dict(env, XDG_RUNTIME_DIR=xdg))
        try:
            for path in (self.path, link):
                with mock.patch.dict(os.environ, env, clear=True):
                    with self.assertRaises(place.NotUsable) as cm:
                        with place.writer_lock(path, wait=0.3):
                            pass
                self.assertIn(place.WRITER_LOCK, str(cm.exception))
        finally:
            a.wait()
        with place.writer_lock(link, wait=1):
            with place.writer_lock(self.path, wait=1):          # the same place, by another path: taken again
                pass

    def test_h1_a_replaced_lock_file_is_taken_again(self):
        """H-1: a writer that waited on the lock file, which was replaced meanwhile, lets go of the old file and
        takes the one that has the name: it holds the lock every other writer opens."""
        import fcntl
        import threading
        a = self.holder(self.path, 1.5, dict(os.environ))
        got = threading.Event()
        release = threading.Event()

        def waiter():
            with place.writer_lock(self.path, wait=10):
                got.set()
                release.wait(10)
        t = threading.Thread(target=waiter)
        t.start()
        try:
            new = os.path.join(self.path, "new-lock")
            fd = os.open(new, os.O_RDWR | os.O_CREAT, 0o600)
            os.close(fd)
            os.replace(new, self.lock)                           # replaced while the holder has it
            a.wait()
            self.assertTrue(got.wait(10))
            fd = os.open(self.lock, os.O_RDWR)
            try:
                with self.assertRaises(BlockingIOError):         # the waiter holds the file the name gives
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(fd)
        finally:
            release.set()
            t.join()

    def test_h1_a_lock_file_replaced_before_its_look_is_taken_again(self):
        """H-1: a writer that opened the lock file just before it was replaced (the file it holds open has no name
        left) takes the one that has the name, and is not refused for it. MUST: MEM-6"""
        import fcntl
        from unittest import mock
        place.Place(self.path).checkpoint(F.LOG)                 # the lock file is there
        real = place._open_lock_file
        calls = []

        def opener(path, dfd):
            fd = real(path, dfd)
            if not calls:                                        # the first open: replace the file under it
                new = os.path.join(self.path, "new-lock")
                os.close(os.open(new, os.O_RDWR | os.O_CREAT, 0o600))
                os.replace(new, self.lock)
            calls.append(fd)
            return fd
        with mock.patch.object(place, "_open_lock_file", opener):
            with place.writer_lock(self.path, wait=5):
                self.assertEqual(len(calls), 2)
                fd = os.open(self.lock, os.O_RDWR)
                try:
                    with self.assertRaises(BlockingIOError):     # it holds the file the name gives
                        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                finally:
                    os.close(fd)

    def test_h1_the_lock_file_is_no_member(self):
        """H-1: the reserved name is no member: the checker, export, the members sign lists and the strays rule pass
        over the lock file; a link of that name is refused (MEM-6). MUST: MEM-6"""
        place.Place(self.path).checkpoint(F.LOG)
        place.Place(self.path).sign(F.LOG)
        self.assertTrue(os.path.isfile(self.lock))
        rep = verify.run(self.path, OWNER, [F.witness_vkey()])
        self.assertEqual(rep.failures, [])
        self.assertNotIn(place.WRITER_LOCK, place.Place(self.path).member_files(read=False))
        rollover._no_strays(place.Place(self.path))
        data = place.export_bytes(self.path)
        self.assertNotIn(place.WRITER_LOCK.encode(), data)
        os.unlink(self.lock)
        os.symlink(os.path.join(self.tmp, "elsewhere"), self.lock)
        self.assertIn("MEM-6", [f.must for f in verify.run(self.path, OWNER, [F.witness_vkey()]).failures])
        with self.assertRaises(place.DiscError):
            place.Place(self.path).append("record", "step", {"n": 1}, F.t(10 ** 8))
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "elsewhere")))

    def test_m1_writable_alone_keeps_no_reading(self):
        """M-1: writable() called alone, or a command refused inside it, leaves no reading behind: signed_state() on
        the same object reads the logs again and refuses a signed row changed since. Fails on a56a692. MUST: ROLE-7"""
        def change():
            rel = os.path.join(self.path, "logs", "record.jsonl")
            b = F._rb(rel)
            F._wb(rel, b.replace(b'"tool-call"', b'"tool-cell"', 1))
        p = place.Place(self.path)
        p.writable()
        change()
        with self.assertRaises(place.DiscError):
            p.signed_state()
        shutil.rmtree(self.path)
        F.build(self.path, record_rows=12, every=3)
        paper = os.path.join(self.path, "papers", sorted(os.listdir(os.path.join(self.path, "papers")))[0])
        keep = F._rb(paper)
        F._wb(paper, keep + b"x")
        p = place.Place(self.path)
        with self.assertRaises(place.DiscError):
            p.append("record", "step", {"n": 1}, F.t(10 ** 8))
        F._wb(paper, keep)
        change()
        with self.assertRaises(place.DiscError):
            p.signed_state()

    def test_l1_a_forked_child_forgets_the_descriptor(self):
        """L-1: a child forked inside the lock that leaves the with-block closes no file of its own. Fails on
        a56a692."""
        r, w = os.pipe()
        with place.writer_lock(self.path):
            pid = os.fork()
            if pid == 0:
                f = open(os.path.join(self.tmp, "child.txt"), "w")
        if pid == 0:
            try:
                f.write("x")
                f.close()
                os.write(w, b"ok")
            except OSError:
                os.write(w, b"closed")
            finally:
                os._exit(0)
        os.close(w)
        os.waitpid(pid, 0)
        self.assertEqual(os.read(r, 10), b"ok")
        os.close(r)

    def test_l4_a_drop_refused_on_its_second_log(self):
        """L-4: a whole row written by a program into the second log the drop rewrites, during its copy: the drop
        refuses, saying the first log is already cut and the place half dropped; run again, it leaves a place the
        checker passes (the row checkpointed before the sign). Fails on a56a692. MUST: OFF-2, WIT-4"""
        with mock.patch.object(fmt, "MAX_MEMBERS", R.BOUND):
            base = os.path.join(self.tmp, "l4")
            live, a1 = os.path.join(base, "live"), os.path.join(base, "a1")
            built_, clock, seen = R.Built(live, [a1]), R.Ticker(), set()
            p = place.Place.create(live, R.DISC, F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS, F.BRAIN,
                                   F.t(0), witnesses=[F.witness_vkey()], genesis_nonce=F.genesis_nonce(R.DISC))
            R.cosign_new(p, clock, seen)
            p.sign(F.LOG)
            for i in range(1, 7):
                R.tick(place.Place(live), clock, seen, built_, walk=i == 6, caps=i == 1)
            rollover.write_archive(live, a1, R.CUTS[0], R.PERIODS[0], F.LOG)
            rollover.commit_offloaded(live, rollover.prepare_offloaded(live, a1, "sha256:" + "ab" * 32, F.LOG),
                                      F.LOG, clock.time())
            c = os.path.join(base, "copy")
            shutil.copytree(live, c)
            last = place.Place(c).rows("daemon")[-1]
            place.Place(c).append("daemon", last["type"], last["data"], clock.time())
            row = F._rb(os.path.join(c, "logs", "daemon.jsonl")).split(b"\n")[-2] + b"\n"
            real = safeio.Root.write_stream
            rel = os.path.join(live, "logs", "daemon.jsonl")

            def appended(root, r, chunks, *a, **kw):
                if r != "logs/daemon.jsonl":
                    return real(root, r, chunks, *a, **kw)

                def more():
                    for b in chunks:
                        yield b
                    with open(rel, "ab") as f:                   # a program with no key and no lock
                        f.write(row)
                return real(root, r, more(), *a, **kw)
            with mock.patch.object(safeio.Root, "write_stream", appended):
                with self.assertRaises(place.NotUsable) as cm:
                    rollover.drop(live, a1, F.LOG)
            self.assertIn("already cut log calls", str(cm.exception))
            self.assertIn("half dropped", str(cm.exception))
            self.assertEqual(rollover.drop(live, a1, F.LOG), ["daemon"])
            rep = verify.run(live, OWNER, [F.witness_vkey()], archives=[a1])
            self.assertEqual([f.must for f in rep.failures], [])

    def test_la_a_lock_file_with_bytes_is_no_lock(self):
        """L-A (review of b8c749e): only an empty .writer-lock is the writers' lock. One with bytes in it (a key's
        mark, say) is judged as any other file: the checker refuses it, and a writer refuses to take it as the lock.
        Fails on b8c749e (passed over, and taken). MUST: MEM-6"""
        place.Place(self.path).checkpoint(F.LOG)
        place.Place(self.path).sign(F.LOG)
        F._wb(self.lock, b"something in the lock file\n")
        os.chmod(self.lock, 0o600)
        rep = verify.run(self.path, OWNER, [F.witness_vkey()])
        self.assertTrue(rep.failures)
        with self.assertRaises(place.NotUsable) as cm:
            place.Place(self.path).append("record", "step", {"n": 1}, F.t(10 ** 8))
        self.assertIn("empty", str(cm.exception))
        with self.assertRaises(place.DiscError):
            place.export_bytes(self.path)

    def test_lb_a_folder_with_no_disc_is_left_empty(self):
        """L-B (review of b8c749e): a write refused on a folder that holds no disc makes no lock file there, so the
        folder stays empty and import still takes it. Fails on b8c749e."""
        empty = os.path.join(self.tmp, "empty")
        os.mkdir(empty)
        with self.assertRaises((place.DiscError, OSError)):
            place.Place(empty).append("record", "step", {"n": 1}, F.t(1))
        self.assertEqual(os.listdir(empty), [])
        src = os.path.join(self.tmp, "d.disc")
        place.Place(self.path).checkpoint(F.LOG)
        place.Place(self.path).sign(F.LOG)
        F._wb(src, place.export_bytes(self.path))
        place.import_disc(src, empty)
        self.assertTrue(os.path.isfile(os.path.join(empty, place.WRITER_LOCK)))
