# SPDX-License-Identifier: Apache-2.0
"""Rollover and archive discs (SPEC.md section 9.5, rc4; PREREG_ROLLOVER_DISC.md): the round trip (P1, design tests 1
and 2), tampering refused (P2, design test 3), the lessons file's rules at the format level (design test 7), and the
library calls a daemon makes (write_archive, write_offloaded). The tests play the daemon: the drop is the fixture's."""
import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from trigpoint_disc import check as checker
from trigpoint_disc import cli, ed25519, fmt, jcs, merkle, note, place, rollover, verify

from . import fixture as F
from . import rollover_fixture as R

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OWNER = note.b64encode(ed25519.public_key(F.OWNER))
_BUILT = {}


def built(stop=None):
    """The fixture, built once per kind and copied for each test that changes it."""
    if stop not in _BUILT:
        root = tempfile.mkdtemp(prefix="tp-rollover-")
        saved = fmt.MAX_MEMBERS
        fmt.MAX_MEMBERS = R.BOUND
        try:
            _BUILT[stop] = (root, R.build(root, stop=stop))
        finally:
            fmt.MAX_MEMBERS = saved
    return _BUILT[stop]


def tearDownModule():
    for root, _ in _BUILT.values():
        shutil.rmtree(root, ignore_errors=True)
    _BUILT.clear()


def lines(path, log):
    with open(os.path.join(path, fmt.log_path(log)), "rb") as f:
        data = f.read()
    return data.split(b"\n")[:-1] if data else []


def manifest(path):
    with open(os.path.join(path, "manifest.json"), "rb") as f:
        return jcs.loads(f.read())


def mdigest(path):
    with open(os.path.join(path, "manifest.json"), "rb") as f:
        return fmt.digest(f.read())


def offloaded_rows(path):
    return [jcs.loads(x) for x in lines(path, "record") if b'"type":"offloaded"' in x]


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="tp-rollover-case-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def copy(self, stop=None):
        root, b = built(stop)
        out = tempfile.mkdtemp(prefix="fx-", dir=self.tmp)
        shutil.copytree(root, out, dirs_exist_ok=True)
        return out

    def check(self, path, archives=(), owner=OWNER, witnesses=None):
        return verify.run(path, owner, [F.witness_vkey()] if witnesses is None else witnesses, archives=archives)

    def assertRule(self, rep, rule, text=None):
        hits = [f for f in rep.failures if f.must == rule and (text is None or text in f.msg)]
        self.assertTrue(hits, "no failure under %s%s; got: %s" % (rule, " with %r" % text if text else "",
                                                                    [str(f) for f in rep.failures]))
        self.assertEqual(rep.result, "fails")
        self.assertTrue(rep.conformance)

    def refused(self, rule, fn, *args, **kw):
        with self.assertRaises(place.DiscError) as cm:
            fn(*args, **kw)
        self.assertIn("SPEC.md %s" % rule, str(cm.exception))
        return str(cm.exception)


class RoundTrip(Case):
    def test_round_trip(self):
        """P1, design tests 1 and 2: two cuts, a witness, every row accounted for by digest.
        MUST: OFF-1, OFF-2, OFF-3, OFF-4, ARC-1, ARC-3, MEM-7, WIT-3, WIT-4, VER-4"""
        root, b = built()
        live, a1, a2 = b.live, b.archives[0], b.archives[1]
        self.assertGreater(b.members["before cut 1"], 0.8 * R.BOUND)
        self.assertGreater(b.members["before cut 2"], 0.8 * R.BOUND)
        self.assertTrue(all(n <= R.BOUND for n in b.members.values()), b.members)
        self.assertEqual(b.members["before cut 1"], 31)
        self.assertEqual(b.members["before cut 2"], 33)
        # the live disc alone: witnessed, its archives named and not given
        rep = self.check(live)
        self.assertEqual(rep.result, "witnessed", [str(f) for f in rep.failures])
        self.assertEqual([a["given"] for a in rep.archives], [False, False])
        self.assertTrue(any(c.startswith("the offloaded rows, unless their archive is given") for c in rep.cannot))
        self.assertEqual((rep.logs["calls"].start, rep.logs["calls"].count), (32, 44))
        self.assertEqual((rep.logs["daemon"].start, rep.logs["daemon"].count), (16, 22))
        self.assertEqual(rep.to_json()["logs"]["calls"]["from"], 32)
        self.assertNotIn("from", rep.to_json()["logs"]["record"])
        # each archive alone, with --owner and --witness: witnessed, no failure
        for a in (a1, a2):
            r = self.check(a)
            self.assertEqual(r.result, "witnessed", [str(f) for f in r.failures])
            self.assertEqual(r.profile, "archive")
        # the live disc with both archives: ARC-3 holds, both given
        rep = self.check(live, [a1, a2])
        self.assertEqual(rep.result, "witnessed", [str(f) for f in rep.failures])
        self.assertEqual([a["given"] for a in rep.archives], [True, True])
        self.assertFalse(any(c.startswith("the offloaded rows") for c in rep.cannot))
        # the previous chain
        r1, r2 = offloaded_rows(live)
        self.assertIsNone(r1["data"]["previous"])
        self.assertEqual(r2["data"]["previous"], mdigest(a1))
        self.assertEqual([r1["data"]["archive"], r2["data"]["archive"]], [mdigest(a1), mdigest(a2)])
        self.assertEqual(b.digests, [mdigest(a1), mdigest(a2)])
        self.assertIsNone(manifest(a1)["archive"]["previous"])
        self.assertEqual(manifest(a2)["archive"]["previous"], mdigest(a1))
        self.assertEqual([r1["data"]["walk"], r2["data"]["walk"]], b.walks)
        # every row ever written to calls and daemon is in exactly one place, in order
        for log in ("calls", "daemon"):
            got = [fmt.digest(x) for x in lines(a1, log) + lines(a2, log) + lines(live, log)]
            self.assertEqual(got, b.written[log])
            self.assertEqual(len(set(got)), len(got))
        self.assertEqual(manifest(a1)["archive"]["logs"], {"calls": {"from": 0, "to": 16}, "daemon": {"from": 0,
                                                                                                   "to": 8}})
        self.assertEqual(manifest(a2)["archive"]["logs"], {"calls": {"from": 16, "to": 32}, "daemon": {"from": 8,
                                                                                                    "to": 16}})
        # the standard logs' copies are prefixes of the live ones
        for a in (a1, a2):
            for log in fmt.STANDARD_LOGS:
                self.assertEqual(lines(live, log)[:len(lines(a, log))], lines(a, log))
        # the counts of checkpoints the prereg states (P6's 23 live and 18 + 22 archive members)
        def cps(path):
            return sum(len(fs) for d, _, fs in os.walk(os.path.join(path, "witness")))
        self.assertEqual((cps(live), cps(a1), cps(a2)), (23, 18, 22))

    def test_verify_command(self):
        """trigpoint-verify ARCHIVE --owner KEY gives a result word and no failure; trigpoint-verify LIVE --archive A
        --archive B checks them together (design test 2, section 3.5). MUST: ARC-3, VER-8, VER-9"""
        root, b = built()
        okey = os.path.join(self.tmp, "owner.vkey")
        with open(okey, "w") as f:
            f.write(note.Verifier(fmt.owner_key_name(R.DISC), ed25519.public_key(F.OWNER)).vkey())
        for a in b.archives:
            r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-verify"), a, "--owner", okey],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
            self.assertIn("\nresult: consistent-unwitnessed", r.stdout)
            self.assertNotIn("fails:", r.stdout)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-verify"), "--detail", b.live, "--owner",
                            okey, "--witness", F.witness_vkey(), "--archive", b.archives[0], "--archive", b.archives[1]],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("\nresult: witnessed", r.stdout)
        self.assertEqual(r.stdout.count("\narchive: "), 2)
        self.assertIn("against this disc: ok", r.stdout)
        self.assertIn("log calls: rows 32 to 43 (rows before 32 offloaded: archive 2025-11-2, ", r.stdout)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-verify"), b.live, "--json"],
                           capture_output=True, text=True)
        j = json.loads(r.stdout)
        self.assertEqual([a["period"] for a in j["archives"]], list(R.PERIODS))
        self.assertEqual(j["result"], "unanchored")

    def test_export_and_import(self):
        """An export of a live disc with cut logs, and of an archive, check as the places do; an archive imported
        is a read-only place (design 3.6). MUST: EXP-3, IMP-1, ARC-2"""
        root, b = built()
        ex_live, ex_a1, ex_a2 = (os.path.join(self.tmp, x) for x in ("live.disc", "a1.disc", "a2.disc"))
        place.export(b.live, ex_live)
        place.export(b.archives[0], ex_a1)
        place.export(b.archives[1], ex_a2)
        rep = self.check(ex_live, [ex_a1, ex_a2])
        self.assertEqual(rep.result, "witnessed", [str(f) for f in rep.failures])
        imp = os.path.join(self.tmp, "imported")
        place.import_disc(ex_a1, imp)
        with open(os.path.join(imp, fmt.log_path("record")), "rb") as f:
            before = f.read()
        self.refused("ARC-2", place.Place(imp).append, "record", "step", {"n": 1}, F.t(10 ** 9))
        with open(os.path.join(imp, fmt.log_path("record")), "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(self.check(imp).result, "witnessed")

    def test_uncut_moment(self):
        """Between the offloaded row and the drop the log still holds its rows: it is checked as uncut, and the row's
        frontier and final checkpoint against its own rows (OFF-4); with the archive given every byte is compared.
        MUST: OFF-4, ARC-3"""
        root, b = built("row1")
        rep = self.check(b.live)
        self.assertEqual(rep.result, "witnessed", [str(f) for f in rep.failures])
        self.assertEqual(rep.logs["calls"].start, 0)
        rep = self.check(b.live, [b.archives[0]])
        self.assertEqual(rep.result, "witnessed", [str(f) for f in rep.failures])
        # an archive row changed, with the live rows still there: named row by row (the archive alone fails too)
        fx = self.copy("row1")
        a1 = os.path.join(fx, "a1")
        ls = lines(a1, "calls")
        ls[5] = ls[5].replace(b'"bytes":', b'"bytes":1')
        with open(os.path.join(a1, fmt.log_path("calls")), "wb") as f:
            f.write(b"".join(x + b"\n" for x in ls))
        rep = self.check(os.path.join(fx, "live"), [a1])
        self.assertRule(rep, "ARC-3", "its row 5 of log calls is not the live disc's")
        # the row's frontier changed while the log still holds its rows: OFF-3 (it no longer hashes to the root) and
        # OFF-4 (it is not the log's own frontier)
        fx2 = os.path.join(self.tmp, "fx2")
        shutil.copytree(built("row1")[0], fx2)
        live = os.path.join(fx2, "live")
        i = next(j for j, x in enumerate(lines(live, "record")) if b'"offloaded"' in x)

        def bump(row):
            fr = row["data"]["logs"]["calls"]["frontier"]
            fr[0] = note.b64encode(bytes(32))
        R.rewrite_row(live, "record", i, bump)
        rep = self.check(live, witnesses=[])
        self.assertRule(rep, "OFF-3", "frontier does not hash")
        self.assertRule(rep, "OFF-4", "is not the log's own frontier")


class Tamper(Case):
    """P2, design test 3: each edit fails naming its rule, and no case passes."""

    def setUp(self):
        super().setUp()
        self.fx = self.copy()
        self.live, self.a1, self.a2 = (os.path.join(self.fx, x) for x in ("live", "a1", "a2"))

    def row_index(self, n):
        return [j for j, x in enumerate(lines(self.live, "record")) if b'"type":"offloaded"' in x][n]

    def test_frontier_hash_changed(self):
        """MUST: OFF-3"""
        def edit(row):
            row["data"]["logs"]["calls"]["frontier"][0] = note.b64encode(bytes(32))
        R.rewrite_row(self.live, "record", self.row_index(1), edit)
        self.assertRule(self.check(self.live, witnesses=[]), "OFF-3", "frontier does not hash to its final")

    def test_final_checkpoint_signature_changed(self):
        """MUST: OFF-3"""
        def edit(row):
            cp = row["data"]["logs"]["daemon"]["checkpoint"]
            text, sigs = note.parse_note(cp.encode())
            raw = bytearray(note.b64decode(sigs[0].raw.split(b" ")[-1].strip()))
            raw[10] ^= 1
            line = sigs[0].raw.rsplit(b" ", 1)[0] + b" " + note.b64encode(bytes(raw)).encode() + b"\n"
            row["data"]["logs"]["daemon"]["checkpoint"] = (text + b"\n" + line + b"".join(
                s.raw for s in sigs[1:])).decode()
        R.rewrite_row(self.live, "record", self.row_index(1), edit)
        self.assertRule(self.check(self.live, witnesses=[]), "OFF-3", "carries no valid signature by a log key")

    def test_range_changed(self):
        """MUST: OFF-4"""
        def edit(row):
            row["data"]["logs"]["calls"]["from"] = 12
        R.rewrite_row(self.live, "record", self.row_index(1), edit)
        self.assertRule(self.check(self.live, witnesses=[]), "OFF-4", "but the log's previous cut is 16")

    def test_archive_row_changed(self):
        """MUST: ARC-3"""
        ls = lines(self.a2, "calls")
        ls[3] = ls[3].replace(b'"bytes":', b'"bytes":9')
        with open(os.path.join(self.a2, fmt.log_path("calls")), "wb") as f:
            f.write(b"".join(x + b"\n" for x in ls))
        rep = self.check(self.live, [self.a1, self.a2])
        self.assertRule(rep, "ARC-3", "do not give the row's frontier")
        self.assertRule(rep, "MEM-4")                  # and the archive alone fails

    def test_archive_row_dropped(self):
        """MUST: ARC-3"""
        ls = lines(self.a1, "daemon")[:-1]
        with open(os.path.join(self.a1, fmt.log_path("daemon")), "wb") as f:
            f.write(b"".join(x + b"\n" for x in ls))
        self.assertRule(self.check(self.live, [self.a1, self.a2]), "ARC-3")

    def test_archive_digest_not_the_rows(self):
        """An archive re-signed by the holder after a change (a cosignature line taken off a checkpoint) passes alone,
        and its digest is no row's. MUST: ARC-3"""
        rel = fmt.checkpoint_path("calls", 4)
        with open(os.path.join(self.a1, rel), "rb") as f:
            text, sigs = note.parse_note(f.read())
        with open(os.path.join(self.a1, rel), "wb") as f:
            f.write(text + b"\n" + sigs[0].raw)
        m = manifest(self.a1)
        for e in m["members"]:
            if e["path"] == rel:
                with open(os.path.join(self.a1, rel), "rb") as f:
                    b = f.read()
                e["sha256"], e["size"] = fmt.digest(b), len(b)
        mb = jcs.dumps(m)
        with open(os.path.join(self.a1, "manifest.json"), "wb") as f:
            f.write(mb)
        with open(os.path.join(self.a1, "manifest.sig"), "wb") as f:
            f.write(note.sign_note(fmt.manifest_sig_text(R.DISC, mb), [note.Signer(fmt.manifest_key_name(R.DISC),
                                                                                    F.LOG)]))
        self.assertNotEqual(self.check(self.a1, witnesses=[]).result, "fails")
        self.assertRule(self.check(self.live, [self.a1, self.a2]), "ARC-3", "is the archive of no offloaded row")

    def test_first_live_prev_changed(self):
        """The live calls log's first row's prev changed and the log signed again: the live disc alone passes (only
        the archive holds row 31), and with the archive it fails. MUST: OFF-2"""
        def edit(row):
            row["prev"] = "sha256:" + "ab" * 32
        R.rewrite_row(self.live, "calls", 32, edit)
        rep = self.check(self.live, witnesses=[])
        self.assertEqual(rep.result, "consistent-unwitnessed", [str(f) for f in rep.failures])
        self.assertRule(self.check(self.live, [self.a1, self.a2], witnesses=[]), "OFF-2",
                        "row 32's prev (in this disc) is not the digest of row 31")

    def test_write_into_an_archive(self):
        """The tool refuses every write in an archive place, and writes nothing. MUST: ARC-2"""
        before = {rel: b for rel, b in place.Place(self.a1).member_files().items()}
        p = place.Place(self.a1)
        self.refused("ARC-2", p.append, "calls", "call", {"n": 1}, F.t(10 ** 9))
        self.refused("ARC-2", p.seal, F.HARNESS, F.BRAIN, F.t(10 ** 9))
        self.refused("ARC-2", p.change_caps, {"x": 1}, F.OWNER, F.t(10 ** 9))
        self.refused("ARC-2", p.checkpoint, F.LOG)
        self.refused("ARC-2", p.sign, F.LOG)
        key = os.path.join(self.tmp, "log.key")
        with open(key, "w") as f:
            f.write(note.Signer("log", F.LOG).skey())
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            code = cli.main(["append", self.a1, "--type", "step", "--data", "{}"])
            code2 = cli.main(["sign", self.a1, "--log-key", key])
        self.assertEqual((code, code2), (1, 1))
        self.assertIn("ARC-2", err.getvalue())
        self.assertEqual(place.Place(self.a1).member_files(), before)

    def test_offloaded_row_in_calls(self):
        """MUST: OFF-4"""
        p = F.holder(self.live)
        p._append("calls", [(fmt.OFFLOADED, {"period": "2025-12"}, F.t(10 ** 9))])
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertRule(self.check(self.live, witnesses=[]), "OFF-4", "only the record log holds")
        self.refused("OFF-4", place.Place(self.live).append, "calls", fmt.OFFLOADED, {}, F.t(10 ** 9 + 1))

    def test_cut_not_at_a_checkpoint(self):
        """The writer refuses a cut at a size that is not a checkpoint; a row naming one, while the log still holds
        its rows, fails. MUST: OFF-4"""
        self.refused("OFF-4", rollover.write_archive, self.live, os.path.join(self.tmp, "a3"), {"calls": 38},
                     "2025-11-3", F.LOG)
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "a3")))
        fx = self.copy("row1")
        live = os.path.join(fx, "live")
        i = next(j for j, x in enumerate(lines(live, "record")) if b'"offloaded"' in x)
        # the row names to 14, a size the calls log has no checkpoint at, with its own frontier and a checkpoint the
        # log key signed for 14: all of OFF-3 holds, and OFF-4 finds no member at 14
        t = R.root_of(lines(live, "calls")[:14])
        origin = fmt.origin(R.DISC, "calls")
        cp = note.sign_note(note.format_checkpoint(origin, 14, t.root()), [note.Signer(origin, F.LOG)]).decode()

        def edit(row):
            e = row["data"]["logs"]["calls"]
            e["to"], e["checkpoint"], e["frontier"] = 14, cp, fmt.frontier_field(t.frontier())
        R.rewrite_row(live, "record", i, edit)
        self.assertRule(self.check(live, witnesses=[]), "OFF-4", "is not the size of a checkpoint the log has")

    def test_no_case_passes(self):
        """The untouched copy passes; it is the edits that fail (a control for the cases above)."""
        self.assertEqual(self.check(self.live, [self.a1, self.a2]).result, "witnessed")


class Writer(Case):
    """The two library calls refuse what the rules forbid, before anything is written."""

    def setUp(self):
        super().setUp()
        self.fx = self.copy()
        self.live = os.path.join(self.fx, "live")
        self.out = os.path.join(self.tmp, "a3")

    def grow(self, ticks=1):
        clock = R.Ticker()
        clock.ms, clock.ts = 10 ** 8, 1764600000
        b = R.Built(self.live, [])
        b.written = {"calls": [None] * 44, "daemon": [None] * 22}
        for _ in range(ticks):
            R.tick(place.Place(self.live), clock, set((log, s) for log in place.Place(self.live).logs()
                                                      for s in place.Place(self.live).checkpoint_sizes(log)), b)

    def test_write_archive_refusals(self):
        """MUST: OFF-1, OFF-2, OFF-4, ARC-1"""
        self.refused("OFF-1", rollover.write_archive, self.live, self.out, {"record": 5}, "2025-11-3", F.LOG)
        self.refused("OFF-4", rollover.write_archive, self.live, self.out, {"calls": 32}, "2025-11-3", F.LOG)
        self.refused("OFF-4", rollover.write_archive, self.live, self.out, {"calls": 40}, "2025-11-2", F.LOG)
        self.refused("OFF-4", rollover.write_archive, self.live, self.out, {"calls": 40}, "2025-13", F.LOG)
        self.refused("ARC-1", rollover.write_archive, self.live, self.out, {"calls": 40}, "2026-01", F.LOG)
        self.refused("OFF-2", rollover.write_archive, self.live, self.out, {"calls": 44}, "2025-11-3", F.LOG)
        self.assertFalse(os.path.exists(self.out))
        # a cut a named witness has not cosigned: the checkpoint at 40 loses its cosignature (the place's manifest is
        # signed again over it, as a writer accepts: ROLE-7 (3) takes a member with its text and the log key's line)
        rel = fmt.checkpoint_path("calls", 40)
        with open(os.path.join(self.live, rel), "rb") as f:
            text, sigs = note.parse_note(f.read())
        with open(os.path.join(self.live, rel), "wb") as f:
            f.write(text + b"\n" + sigs[0].raw)
        place.Place(self.live).sign(F.LOG)
        self.refused("OFF-4", rollover.write_archive, self.live, self.out, {"calls": 40}, "2025-11-3", F.LOG)
        self.assertFalse(os.path.exists(self.out))

    def test_write_offloaded_refusals(self):
        """MUST: OFF-4, ARC-3"""
        digest = rollover.write_archive(self.live, self.out, {"calls": 40}, "2025-11-3", F.LOG)
        self.assertEqual(digest, mdigest(self.out))
        with open(os.path.join(self.live, fmt.log_path("record")), "rb") as f:
            before = f.read()
        self.refused("OFF-4", rollover.write_offloaded, self.live, self.out, "not a digest", F.LOG)
        # an archive that is not the place's: a copy of A2, offered again
        self.assertRaises(place.DiscError, rollover.write_offloaded, self.live, os.path.join(self.fx, "a2"),
                          "sha256:" + "0" * 64, F.LOG)
        with open(os.path.join(self.live, fmt.log_path("record")), "rb") as f:
            self.assertEqual(f.read(), before)
        # and the honest one, signed, passes with every archive
        rollover.write_offloaded(self.live, self.out, "sha256:" + "1" * 64, F.LOG, F.t(10 ** 8))
        p = place.Place(self.live)
        p.checkpoint(F.LOG, logs=["record"])
        p.sign(F.LOG)
        rep = self.check(self.live, [os.path.join(self.fx, "a1"), os.path.join(self.fx, "a2"), self.out],
                         witnesses=[])
        self.assertNotEqual(rep.result, "fails", [str(f) for f in rep.failures])
        self.assertEqual(manifest(self.out)["archive"]["previous"], mdigest(os.path.join(self.fx, "a2")))
        # the same archive again, before the drop (a daemon's crash recovery re-running step 5): recognised, the
        # row's seq returned, nothing written (review M1)
        with open(os.path.join(self.live, fmt.log_path("record")), "rb") as f:
            before = f.read()
        seq = rollover.write_offloaded(self.live, self.out, "sha256:" + "1" * 64, F.LOG)
        self.assertEqual(seq, len(before.split(b"\n")) - 2)
        with open(os.path.join(self.live, fmt.log_path("record")), "rb") as f:
            self.assertEqual(f.read(), before)

    def test_the_offload_command(self):
        """trigpoint-disc offload: steps 3 to 5 (the archive, the row, its checkpoint and the manifest), the rows
        left for the daemon's drop. MUST: OFF-4, ARC-1"""
        key = os.path.join(self.tmp, "log.key")
        with open(key, "w") as f:
            f.write(note.Signer("log", F.LOG).skey())
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-disc"), "offload", self.live,
                            "--log", "calls=40", "--log", "daemon=20", "--period", "2025-11-3", "--walk",
                            "sha256:" + "2" * 64, "--out", self.out, "--log-key", key], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("the drop", r.stderr)
        rep = self.check(self.live, [os.path.join(self.fx, "a1"), os.path.join(self.fx, "a2"), self.out],
                         witnesses=[])
        self.assertNotEqual(rep.result, "fails", [str(f) for f in rep.failures])
        self.assertEqual(rep.logs["calls"].start, 32)              # not dropped: the daemon's step
        R.drop(self.live, {"calls": 40, "daemon": 20})
        rep = self.check(self.live, [os.path.join(self.fx, "a1"), os.path.join(self.fx, "a2"), self.out],
                         witnesses=[])
        self.assertNotEqual(rep.result, "fails", [str(f) for f in rep.failures])
        self.assertEqual(rep.logs["calls"].start, 40)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-disc"), "offload", self.live,
                            "--log", "record=5", "--period", "2025-11-4", "--walk", "sha256:" + "2" * 64, "--out",
                            os.path.join(self.tmp, "a4"), "--log-key", key], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("OFF-1", r.stderr)

    def test_grow_after_cut(self):
        """A cut log takes rows, checkpoints and signatures as any log does; a witness client cosigns it across the
        cut from the frontier. MUST: OFF-2, WIT-3, TREE-4"""
        self.grow(2)
        rep = self.check(self.live)
        self.assertEqual(rep.result, "witnessed", [str(f) for f in rep.failures])
        self.assertEqual(rep.logs["calls"].count, 52)
        from trigpoint_disc import witness
        req = witness.request_for(self.live, "calls", 36, 52)
        self.assertTrue(req)
        with self.assertRaises(ValueError):
            witness.request_for(self.live, "calls", 20, 52)


class ReviewFixes(Case):
    """The review of rc4's first build (FIX_LIST_ROLLOVER_STAGE1.md): each test failed on 2402af0."""

    def setUp(self):
        super().setUp()
        self.fx = self.copy()
        self.live, self.a1, self.a2 = (os.path.join(self.fx, x) for x in ("live", "a1", "a2"))

    def test_h1_prev_null_after_a_cut(self):
        """H1, L1: a first row after a cut whose prev is null, or not a digest, fails on the disc alone (its form) and
        with the archives (its value), at both cuts and in an archive. MUST: OFF-2"""
        for log, i in (("calls", 32), ("daemon", 16)):
            for val in (None, "x"):
                fx = self.copy()
                live, a1, a2 = (os.path.join(fx, x) for x in ("live", "a1", "a2"))

                def edit(row, val=val):
                    row["prev"] = val
                R.rewrite_row(live, log, i, edit)
                self.assertRule(self.check(live, witnesses=[]), "OFF-2", "has a prev that is not a digest")
                self.assertRule(self.check(live, [a1, a2], witnesses=[]), "OFF-2", "row %d's prev (in this disc)" % i)
        # the archive-to-archive link: archive 2's first calls row with prev null, the archive signed again by the
        # holder of the log key (no writer of the library writes in an archive: ARC-2)
        R.resign_archive_row(self.a2, "calls", 16, lambda row: row.__setitem__("prev", None))
        rep = self.check(self.live, [self.a1, self.a2], witnesses=[])
        self.assertRule(rep, "OFF-2", "has a prev that is not a digest (null)")
        # and with another digest, the live disc's row naming the archive rewritten to its new digest: the link fails
        fx = self.copy()
        live, a1, a2 = (os.path.join(fx, x) for x in ("live", "a1", "a2"))
        R.resign_archive_row(a2, "calls", 16, lambda row: row.__setitem__("prev", "sha256:" + "cd" * 32))
        i = [j for j, x in enumerate(lines(live, "record")) if b'"type":"offloaded"' in x][1]
        R.rewrite_row(live, "record", i, lambda row: row["data"].__setitem__("archive", mdigest(a2)))
        rep = self.check(live, [a1, a2], witnesses=[])
        self.assertRule(rep, "OFF-2", "row 16's prev (in archive %s) is not the digest of row 15 (in archive %s)"
                        % (a2, a1))

    def test_h2_known_below_a_cut(self):
        """H2: a --known checkpoint below a cut: judged with the archive that holds its rows (another root there is
        diverged, exit 3), and never silent without it. MUST: VER-3, VER-10"""
        origin = fmt.origin(R.DISC, "calls")
        other = merkle.Tree()
        for i in range(12):
            other.append(b"other row %d" % i)
        forked = os.path.join(self.tmp, "forked.note")
        with open(forked, "wb") as f:
            f.write(note.sign_note(note.format_checkpoint(origin, 12, other.root(12)), [note.Signer(origin, F.LOG)]))
        honest = os.path.join(self.tmp, "honest.note")
        with open(honest, "wb") as f:
            f.write(place.Place(self.a1).read(fmt.checkpoint_path("calls", 12)))
        rep = verify.run(self.live, OWNER, [], known=[forked], archives=[self.a1, self.a2])
        self.assertEqual(rep.result, "diverged", rep.diverged)
        self.assertTrue(any("[VER-3]" in d and "archive" in d for d in rep.diverged), rep.diverged)
        rep = verify.run(self.live, OWNER, [], known=[honest], archives=[self.a1, self.a2])
        self.assertEqual(rep.result, "consistent-unwitnessed", [str(f) for f in rep.failures] + rep.diverged)
        for k in (forked, honest):
            rep = verify.run(self.live, OWNER, [], known=[k])
            self.assertEqual(rep.result, "consistent-unwitnessed")
            j = rep.to_json()
            self.assertEqual(j["known_unjudged"], [{"log": "calls", "size": 12, "cut": 32, "period": "2025-11",
                                                    "archive": mdigest(self.a1)}])
            self.assertTrue(any("was not judged" in n and "2025-11" in n for n in rep.notes))
            self.assertTrue(any("--known checkpoint of log calls at size 12" in c for c in rep.cannot))
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-verify"), self.live, "--owner", OWNER,
                            "--known", forked, "--archive", self.a1, "--archive", self.a2, "--quiet"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 3, r.stdout + r.stderr)
        self.assertIn("diverged: ", r.stdout)

    def test_m1_no_second_offload_before_the_drop(self):
        """M1: a second offload of a log whose last offloaded row is not dropped is refused; the same row re-run is
        recognised and written once. MUST: OFF-4"""
        fx = self.copy("row1")
        live = os.path.join(fx, "live")
        for cuts, period in (({"calls": 16, "daemon": 8}, "2025-11-2"), ({"calls": 20, "daemon": 10}, "2025-11-3")):
            self.refused("OFF-4", rollover.write_archive, live, os.path.join(self.tmp, "x" + period), cuts, period,
                         F.LOG)
        with open(os.path.join(live, fmt.log_path("record")), "rb") as f:
            before = f.read()
        seq = rollover.write_offloaded_and_sign(live, os.path.join(fx, "a1"), R.built_walk(live), F.LOG)
        with open(os.path.join(live, fmt.log_path("record")), "rb") as f:
            self.assertEqual(f.read(), before)
        self.assertEqual(seq, offloaded_rows(live)[0]["seq"])
        self.assertNotEqual(self.check(live, [os.path.join(fx, "a1")]).result, "fails")
        # the CLI, twice with no drop between: the second is refused, and the disc still passes
        key = os.path.join(self.tmp, "log.key")
        with open(key, "w") as f:
            f.write(note.Signer("log", F.LOG).skey())
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-disc"), "offload", self.live, "--log",
                            "calls=40", "--period", "2025-11-3", "--walk", "sha256:" + "2" * 64, "--out",
                            os.path.join(self.tmp, "c1"), "--log-key", key], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-disc"), "offload", self.live, "--log",
                            "calls=44", "--period", "2025-11-4", "--walk", "sha256:" + "2" * 64, "--out",
                            os.path.join(self.tmp, "c2"), "--log-key", key], capture_output=True, text=True)
        self.assertEqual(r.returncode, 1, r.stderr)
        self.assertIn("OFF-4", r.stderr)
        self.assertNotEqual(self.check(self.live, witnesses=[]).result, "fails")

    def test_m2_rows_above_the_last_checkpoint(self):
        """M2: write_offloaded refuses while a cut log has a row above its last checkpoint; write_offloaded_and_sign
        then the drop leaves a place every writer takes; a place dropped from the bad state is taken back with
        undrop. MUST: OFF-4, ROLE-7"""
        p = place.Place(self.live)
        clock = R.Ticker()
        clock.ms, clock.ts = 10 ** 8, 1764700000
        seen = {(log, s) for log in p.logs() for s in p.checkpoint_sizes(log)}
        b = R.Built(self.live, [])
        b.written = {"calls": [None] * 44, "daemon": [None] * 22}
        R.tick(place.Place(self.live), clock, seen, b)
        place.Place(self.live).append_many("calls", [("call", {"late": j}, clock.time()) for j in range(3)])
        out = os.path.join(self.tmp, "a3")
        rollover.write_archive(self.live, out, {"calls": 44}, "2025-11-3", F.LOG)
        self.refused("OFF-4", rollover.write_offloaded, self.live, out, "sha256:" + "4" * 64, F.LOG)
        # the bad state: the row written, then rows, then the sign, which a writer now refuses (OFF-4, review N6);
        # reached here as an older writer would sign it (its refusal turned off)
        h = F.holder(self.live)
        h.checkpoint(F.LOG, logs=["calls"])
        rollover.write_offloaded(self.live, out, "sha256:" + "4" * 64, F.LOG, clock.time())
        place.Place(self.live).append_many("calls", [("call", {"later": j}, clock.time()) for j in range(2)])
        place.Place(self.live).checkpoint(F.LOG, logs=["record"])
        self.refused("OFF-4", place.Place(self.live).sign, F.LOG)
        saved = place.Place._tail_above_cut
        place.Place._tail_above_cut = lambda self: None
        try:
            place.Place(self.live).sign(F.LOG)
        finally:
            place.Place._tail_above_cut = saved
        with self.assertRaises(place.DiscError) as cm:
            R.drop(self.live, {"calls": 44})
        self.assertIn("rollover.undrop", str(cm.exception))
        self.assertEqual(rollover.undrop(self.live, out), ["calls"])
        p = place.Place(self.live)
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        R.drop(self.live, {"calls": 44})
        p = place.Place(self.live)
        p.append("calls", "call", {"after": 1}, clock.time())
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        rep = self.check(self.live, [self.a1, self.a2, out], witnesses=[])
        self.assertIn(rep.result, ("consistent-unwitnessed", "unanchored"), [str(f) for f in rep.failures])

    def test_m2_the_one_call(self):
        """M2: write_offloaded_and_sign checkpoints the cut logs and record and signs; the drop then signs.
        MUST: OFF-4"""
        place.Place(self.live).append_many("calls", [("call", {"late": j}, F.t(10 ** 8 + j)) for j in range(3)])
        out = os.path.join(self.tmp, "a3")
        rollover.write_archive(self.live, out, {"calls": 44}, "2025-11-3", F.LOG)
        rollover.write_offloaded_and_sign(self.live, out, "sha256:" + "4" * 64, F.LOG, F.t(10 ** 8 + 10))
        R.drop(self.live, {"calls": 44})
        for fn in (lambda: place.Place(self.live).append("calls", "call", {"z": 1}, F.t(10 ** 8 + 20)),
                   lambda: place.Place(self.live).checkpoint(F.LOG), lambda: place.Place(self.live).sign(F.LOG)):
            fn()
        self.assertNotEqual(self.check(self.live, [self.a1, self.a2, out], witnesses=[]).result, "fails")

    def test_lows(self):
        """L2 one form per period; L3 a cut log with no row fails; L4 Damaged names the row by its seq; L5 main's
        MAN-2 sentence. MUST: OFF-4, OFF-2, MAN-2"""
        for bad in ("2025-11-0", "2025-11-1", "2025-11-002", "2025-11-02"):
            self.assertIsNone(fmt.PERIOD.fullmatch(bad), bad)
        for good in ("2025-11", "2025-11-2", "2025-11-10", "2025-11-999"):
            self.assertIsNotNone(fmt.PERIOD.fullmatch(good), good)
        h = F.holder(self.live)
        h.root.write(fmt.log_path("daemon"), b"")
        for s_ in h.checkpoint_sizes("daemon"):
            h.root.remove(fmt.checkpoint_path("daemon", s_))
        os.rmdir(os.path.join(self.live, "witness", "daemon"))
        h.sign(F.LOG)
        rep = self.check(self.live, witnesses=[])
        self.assertRule(rep, "OFF-2", "holds no row")
        self.assertIn("no row past its cut", verify.render(rep, self.live))
        fx = self.copy()
        live = os.path.join(fx, "live")
        with open(os.path.join(live, fmt.log_path("calls")), "ab") as f:
            f.write(b"not json\n")
        with self.assertRaises(place.Damaged) as cm:
            place.Place(live).append("calls", "call", {}, F.t(10 ** 9))
        self.assertIn("at row 44", str(cm.exception))
        m, mem = jcs.loads(F.entries_of(place.export_bytes(self.a1))[0][1]), None
        rep = checker.Report()
        d = checker.Disc(jcs.dumps(dict(m, profile="other")), None, {}, [], None, source="place")
        checker.check(d, rep)
        self.assertTrue(any(f.msg.startswith("profile 'other' is undefined: version 0 defines only 'agent' and "
                                             "'sealed-run'; the checker checked nothing") for f in rep.failures))


class ReviewFixes2(Case):
    """The re-check of d19b391 (N1 to N7): each test failed on d19b391."""

    def setUp(self):
        super().setUp()
        self.fx = self.copy()
        self.live, self.a1, self.a2 = (os.path.join(self.fx, x) for x in ("live", "a1", "a2"))

    def state(self, path):
        out = {}
        for dp, _, fs in os.walk(path):
            for f in fs:
                with open(os.path.join(dp, f), "rb") as g:
                    out[os.path.relpath(os.path.join(dp, f), path)] = g.read()
        return out

    def grown(self):
        clock = R.Ticker()
        clock.ms, clock.ts = 10 ** 8, 1764700000
        p = place.Place(self.live)
        seen = {(log, s) for log in p.logs() for s in p.checkpoint_sizes(log)}
        b = R.Built(self.live, [])
        b.written = {"calls": [None] * 44, "daemon": [None] * 22}
        for _ in range(2):
            R.tick(place.Place(self.live), clock, seen, b)
        return clock

    def test_n1_undrop_only_for_the_stuck_state(self):
        """N1: undrop refuses a healthy dropped place, a place never dropped, an archive no row names, and a second
        run; the place is left as it was. MUST: ROLE-7, ARC-3"""
        before = self.state(self.live)
        self.refused("ROLE-7", rollover.undrop, self.live, self.a2)
        self.refused("ROLE-7", rollover.undrop, self.live, self.a1)
        self.assertEqual(self.state(self.live), before)
        self.grown()
        out = os.path.join(self.tmp, "a3")
        rollover.write_archive(self.live, out, {"calls": 44}, "2025-11-3", F.LOG)
        before = self.state(self.live)
        self.refused("ARC-3", rollover.undrop, self.live, out)          # an archive no offloaded row names
        self.assertEqual(self.state(self.live), before)
        fx = self.copy("row1")
        live = os.path.join(fx, "live")
        b1 = self.state(live)
        self.assertRaises(place.DiscError, rollover.undrop, live, os.path.join(fx, "a1"))
        self.assertEqual(self.state(live), b1)
        p = place.Place(self.live)
        p.append("calls", "call", {"u": 1}, F.t(10 ** 9))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)

    def test_n2_rerun_with_another_walk(self):
        """N2: the same archive run again with another walk is refused, nothing written. MUST: OFF-4"""
        self.grown()
        out = os.path.join(self.tmp, "a3")
        rollover.write_archive(self.live, out, {"calls": 44, "daemon": 22}, "2025-11-3", F.LOG)
        seq = rollover.write_offloaded_and_sign(self.live, out, "sha256:" + "4" * 64, F.LOG)
        before = self.state(self.live)
        self.assertEqual(rollover.write_offloaded(self.live, out, "sha256:" + "4" * 64, F.LOG), seq)
        self.refused("OFF-4", rollover.write_offloaded, self.live, out, "sha256:" + "5" * 64, F.LOG)
        self.assertEqual(self.state(self.live), before)
        # N5: one log of the two dropped (a crash mid-drop): the re-run is recognised, then the drop finishes
        R.drop(self.live, {"calls": 44})
        self.assertEqual(rollover.write_offloaded_and_sign(self.live, out, "sha256:" + "4" * 64, F.LOG), seq)
        R.drop(self.live, {"daemon": 22})
        self.assertEqual(rollover.write_offloaded(self.live, out, "sha256:" + "4" * 64, F.LOG), seq)
        rep = self.check(self.live, [self.a1, self.a2, out], witnesses=[])
        self.assertNotEqual(rep.result, "fails", [str(f) for f in rep.failures])
        self.assertEqual((rep.logs["calls"].start, rep.logs["daemon"].start), (44, 22))

    def test_n3_a_match_in_an_unlinked_archive_lifts_nothing(self):
        """N3: an honest --known below the cut, matched in A1 with A2 not given, does not lift the log; with both
        given it does. MUST: VER-3, VER-4"""
        k = os.path.join(self.tmp, "k.note")
        with open(k, "wb") as f:
            f.write(place.Place(self.a1).read(fmt.checkpoint_path("calls", 12)))
        rep = verify.run(self.live, None, [], known=[k], archives=[self.a1])
        self.assertEqual(rep.logs["calls"].status, "unanchored")
        self.assertTrue(any("was not given, so nothing here links" in n for n in rep.notes), rep.notes)
        rep = verify.run(self.live, None, [], known=[k], archives=[self.a1, self.a2])
        self.assertEqual(rep.logs["calls"].status, "consistent-unwitnessed")

    def test_n4_bad_inputs_write_nothing(self):
        """N4: write_offloaded_and_sign given an empty folder, an old archive, the live place, a missing path or
        a log key that is not one: refused plainly (DiscError or NotUsable), nothing written. MUST: ARC-1, ARC-3"""
        self.grown()
        place.Place(self.live).append_many("calls", [("call", {"late": j}, F.t(10 ** 9 + j)) for j in range(3)])
        junk = os.path.join(self.tmp, "junk")
        os.mkdir(junk)
        before = self.state(self.live)
        for arch, seed in ((junk, F.LOG), (self.a1, F.LOG), (self.live, F.LOG), (os.path.join(self.tmp, "nope"), F.LOG),
                           (self.a2, b"short")):
            with self.assertRaises(place.DiscError):
                rollover.write_offloaded_and_sign(self.live, arch, "sha256:" + "4" * 64, seed)
            self.assertEqual(self.state(self.live), before, arch)

    def test_n7_quiet_says_a_pin_was_not_judged(self):
        """N7: --quiet prints one line for a --known below a cut that no archive given judged. MUST: VER-3, VER-11"""
        k = os.path.join(self.tmp, "k.note")
        with open(k, "wb") as f:
            f.write(place.Place(self.a1).read(fmt.checkpoint_path("calls", 12)))
        r = subprocess.run([sys.executable, os.path.join(ROOT, "bin", "trigpoint-verify"), self.live, "--known", k,
                            "--quiet"], capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.splitlines()[0][:70],
                         "note: your --known checkpoint of log calls at size 12 was not judged: ")
        self.assertEqual(r.stdout.splitlines()[-1], "result: unanchored")


class Lessons(Case):
    """Design test 7 at the format level: the lessons file's rules (LESS-1) and the walk's via (LESS-2)."""

    def setUp(self):
        super().setUp()
        self.d = os.path.join(self.tmp, "d")
        F.build(self.d, record_rows=4, cosign=False)

    def test_lessons_size_and_text(self):
        """MUST: LESS-1"""
        p = place.Place(self.d)
        self.refused("LESS-1", p.change_paper, "lessons.md", b"x" * (fmt.LESSONS_MAX + 1), F.OWNER, F.t(10 ** 7))
        self.refused("LESS-1", p.change_paper, "lessons.md", b"# Lessons\n\xff\xfe\n", F.OWNER, F.t(10 ** 7))
        p.change_paper("lessons.md", ("# Lessons\n" + "é" * 4000).encode()[:fmt.LESSONS_MAX], F.OWNER,
                       F.t(10 ** 7))
        p.change_paper("lessons.md", b"x" * fmt.LESSONS_MAX, F.OWNER, F.t(10 ** 7 + 1))
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertEqual(self.check(self.d, witnesses=[]).result, "consistent-unwitnessed")
        # another paper of that size is no lessons file: no bound
        p.change_paper("notes.md", b"y" * (fmt.LESSONS_MAX + 1), F.OWNER, F.t(10 ** 7 + 2))
        # a holder that writes a longer lessons file anyway (the writer's own check turned off): the checker refuses
        saved = fmt.lessons_problem
        try:
            fmt.lessons_problem = lambda data: None
            h = F.holder(self.d)
            h.change_paper("lessons.md", b"x" * (fmt.LESSONS_MAX + 1), F.OWNER, F.t(10 ** 7 + 3))
        finally:
            fmt.lessons_problem = saved
        h.checkpoint(F.LOG)
        h.sign(F.LOG)
        self.assertRule(self.check(self.d, witnesses=[]), "LESS-1", "more than the 16384")

    def test_via_walk(self):
        """MUST: LESS-2, GROW-1"""
        p = place.Place(self.d)
        p.propose("walk-lessons", b"# Lessons\n- keep notes short\n", "paper:lessons.md", F.t(10 ** 7), via="walk")
        self.refused("GROW-1", p.propose, "x-1", b"text\n", "caps", F.t(10 ** 7 + 1), via="dream")
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        self.assertEqual(self.check(self.d, witnesses=[]).result, "consistent-unwitnessed")
        h = F.holder(self.d)
        h._append("growth", [("propose", {"id": "x-2", "sha256": fmt.digest(b"t"), "target": "caps",
                                          "via": "dream"}, F.t(10 ** 7 + 2))])
        h.root.write("growth/x-2", b"t")
        h.checkpoint(F.LOG)
        h.sign(F.LOG)
        self.assertRule(self.check(self.d, witnesses=[]), "GROW-1", "has via 'dream'")


class ArchiveProfile(Case):
    """ARC-1 on an archive alone: what its archive block says is what it holds."""

    def resign(self, path, mutate):
        m = manifest(path)
        mutate(m)
        mb = jcs.dumps(m)
        with open(os.path.join(path, "manifest.json"), "wb") as f:
            f.write(mb)
        with open(os.path.join(path, "manifest.sig"), "wb") as f:
            f.write(note.sign_note(fmt.manifest_sig_text(m["disc"], mb), [note.Signer(fmt.manifest_key_name(
                m["disc"]), F.LOG)]))

    def test_block(self):
        """MUST: ARC-1, MAN-1, MAN-2, FIELD-1"""
        fx = self.copy()
        a2 = os.path.join(fx, "a2")
        cases = [
            (lambda m: m["archive"].__setitem__("period", "2025-12-2"), "the newest row it archives is of 2025-11"),
            (lambda m: m["archive"].__setitem__("previous", None), "previous is None"),
            (lambda m: m["archive"].__setitem__("of", "another"), "not the disc's id"),
            (lambda m: m["archive"]["logs"]["calls"].__setitem__("to", 30), "holds rows 16 to 31, not [16, 30)"),
            (lambda m: m["archive"]["logs"].pop("daemon"), "which its archive block does not name"),
            (lambda m: m["archive"].__setitem__("more", 1), "a field the format does not define"),
            (lambda m: m.__setitem__("public", False), "an archive is public"),
        ]
        for mutate, text in cases:
            shutil.rmtree(a2)
            shutil.copytree(os.path.join(built()[0], "a2"), a2)
            self.resign(a2, mutate)
            self.assertRule(self.check(a2, witnesses=[]), "ARC-1", text)
        # the archive profile is a profile version 0 defines; an agent disc holding an archive block is not
        shutil.rmtree(a2)
        shutil.copytree(os.path.join(built()[0], "a2"), a2)
        self.resign(a2, lambda m: m.__setitem__("profile", "agent"))
        self.assertRule(self.check(a2, witnesses=[]), "MAN-1", "archive")

    def test_roles_name_agent(self):
        """An archive's roles statements are the agent disc's, and name its profile. MUST: ROLE-3"""
        rep = self.check(built()[1].archives[0])
        self.assertFalse([f for f in rep.failures if f.must == "ROLE-3"])


class Frontier(unittest.TestCase):
    def test_tree_from_frontier(self):
        """The roots and consistency proofs of a tree begun from a frontier are those of the whole tree.
        MUST: TREE-2, TREE-4, OFF-3"""
        import random
        rnd = random.Random(7)
        for _ in range(60):
            n = rnd.randint(1, 50)
            k = rnd.randint(0, n)
            leaves = [bytes([rnd.randint(0, 255)]) * rnd.randint(0, 5) for _ in range(n)]
            whole = merkle.Tree()
            for x in leaves:
                whole.append(x)
            fr = whole.frontier(k)
            self.assertEqual(merkle.root_from_frontier(k, fr), whole.root(k))
            t = merkle.Tree.from_frontier(k, fr)
            for x in leaves[k:]:
                t.append(x)
            for a in range(max(k, 1), n + 1):
                self.assertEqual(t.root(a), whole.root(a))
                self.assertEqual(t.consistency_proof(a, n), whole.consistency_proof(a, n))
        with self.assertRaises(merkle.ProofError):
            merkle.root_from_frontier(6, [bytes(32)])


if __name__ == "__main__":
    unittest.main()
