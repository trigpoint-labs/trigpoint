#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Write the test fixtures as files, for a checker other than this repository's to run on.

    python3 tools/make_fixture.py OUT [--rows 100000]       # --rows: at least 22000 (MIN_ROWS)

OUT is a new or empty folder (mktemp -d makes one); any other is refused, exit 2.

OUT/example.disc                a small disc (TEST KEYS), cosigned by a test witness
OUT/example-witness.vkey        that witness's verifier key, for --witness
OUT/example-owner.vkey          the example's owner key, for --owner
OUT/d3/cut.disc                 the example with its record log cut back to 20 rows and signed again whole
OUT/d3/latest-record.note       the test witness's latest checkpoint of the record log (size 30), for --known: the
                                cut copy is behind it (the witness refused the cut's checkpoint at 20 with no
                                record, SPEC.md WTN-7: a smaller checkpoint may lie on the history it holds)
OUT/d4/<case>.disc              the eight generic tamper cases (PREREG D4)
OUT/d5/<part>-<how>.disc        each standard part stripped (PREREG D5)
OUT/sealed-run/example-sealed-run.disc   the example sealed run (examples/sealed-run/), OUT/sealed-run/observer.vkey
                                and owner.vkey; OUT/sealed-run-d5/ its stripped forks (D5); OUT/sealed-run-tamper/
                                one tamper case for each of the four checks that recompute the run, signed again by
                                every signer, with expected.json (result and first failing check)
OUT/fixture-100k.disc           the large disc (PREREG D2)
OUT/d2/known-<m>.note           the checkpoint at size m that a witness holds
OUT/d2/kept-<edit>.disc         each D2 edit, re-signed by a holder of both keys, older checkpoints kept
OUT/d2/rewritten-<edit>.disc    each D2 edit, history rewritten whole (check with --known OUT/d2/known-<m>.note)

Every key here is a TEST KEY made from a published string (tests/fixture.py). Nothing here is secret.
"""
import argparse
import os
import re
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests import fixture as F  # noqa: E402
from trigpoint_disc import fmt, note, place, witness  # noqa: E402


def slug(s):
    return re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")[:60]


def write_sealed_run(out):
    """OUT/sealed-run/ (the shipped example sealed run and its keys), OUT/sealed-run-d5/ (its standard parts
    stripped, D5) and OUT/sealed-run-tamper/ (one case for each recomputing check, with expected.json)."""
    import json
    from tests import sealed_run_fixture as B
    from trigpoint_disc.profiles import sealed_run as S
    d = os.path.join(out, "sealed-run")
    os.makedirs(d, exist_ok=True)
    for name in ("example-sealed-run.disc", "owner.vkey", "observer.vkey"):
        shutil.copy(os.path.join(ROOT, "examples", "sealed-run", name), os.path.join(d, name))
    os.makedirs(os.path.join(out, "sealed-run-d5"), exist_ok=True)
    for part, how, data, want in F.d5_cases(B.example(), log_seed=B.OPERATOR):
        F._wb(os.path.join(out, "sealed-run-d5", "%s-%s.disc" % (part, slug(how))), data)
    m, mem0 = B.unpack(B.example())

    def plan_changed(mem):           # the plan published differs from the one committed to
        s = B.doc(mem, S.SEALED)
        s["plan"]["penalties"]["points"]["minor"] = 0
        B.put_doc(mem, S.SEALED, s)

    def intake_changed(mem):         # an intake record changed after the run, every signer going along
        p = S.FOLDER + "intake/setup-b.json"
        w = B.doc(mem, p)
        w["model"]["name"] = "example-model/3"
        B.put_doc(mem, p, w)
        B.fix_pointer(mem, S.OPEN, "intake", p)
        B.sign_statement(mem, S.OPEN, B.ALL)

    def task_changed(mem):           # a task the beacon did not give, committed to again
        def bump(p):
            a = p["assignments"][0]
            a["assigned"] = [(a["assigned"][0] + 1) % a["pool_size"]]
        B.reseal(mem, bump)

    def sheet_changed(mem):          # points added to the trailer, the sheet signed and named again
        sheet = B.doc(mem, S.SHEET)
        sheet["results"]["setup-a"]["points"] += 15
        B.new_sheet(mem, sheet)
    t = os.path.join(out, "sealed-run-tamper")
    os.makedirs(t, exist_ok=True)
    expected = {}
    for name, fn, first in (("plan-changed", plan_changed, "C2"), ("intake-changed", intake_changed, "C3"),
                            ("task-changed", task_changed, "C4"), ("sheet-changed", sheet_changed, "C7")):
        mem = dict(mem0)
        fn(mem)
        F._wb(os.path.join(t, name + ".disc"), B.pack(m, mem))
        expected[name + ".disc"] = {"result": "fails", "first_failing": first}
    with open(os.path.join(t, "expected.json"), "w", encoding="utf-8") as f:
        json.dump(expected, f, indent=1, sort_keys=True)


# The D2 edits are made below size m, half the rows rounded down to a thousand (the checkpoint a witness holds), and
# one of them cuts the log back to m - 10000 rows (tests/fixture.py d2_edits): m - 10000 must be a size of at least
# 1000, so m is at least 11000 and the fixture at least 22000 rows. Fewer would write a cut case that is not the
# cut its name says.
MIN_ROWS = 22000


def _rows(s):
    """--rows: ASCII digits only (int() alone takes other scripts' digits), and at least MIN_ROWS."""
    import re
    if not re.fullmatch(r"[0-9]{1,9}", s):
        raise argparse.ArgumentTypeError("%r is not a number (digits 0 to 9)" % s)
    if int(s) < MIN_ROWS:
        raise argparse.ArgumentTypeError("%s is too few: the D2 cases cut the log back 10000 rows below a checkpoint "
                                         "at half the rows, so --rows is at least %d" % (s, MIN_ROWS))
    return int(s)


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("out")
    ap.add_argument("--rows", type=_rows, default=100000,
                    help="record rows in the big fixture (default 100000; at least %d, since the D2 cut case cuts "
                         "10000 rows below a checkpoint at half the rows)" % MIN_ROWS)
    ap.add_argument("--small-only", action="store_true")
    a = ap.parse_args()
    # OUT is a new or empty folder (a real one, not a link): every file is then this run's own, and none is written
    # over or through a link (the rule every output of these tools keeps)
    if os.path.islink(a.out) or (os.path.lexists(a.out) and (not os.path.isdir(a.out) or os.listdir(a.out))):
        print("make_fixture: %s is not a new or empty folder; give one (mktemp -d makes one)" % a.out,
              file=sys.stderr)
        return 2
    os.makedirs(a.out, exist_ok=True)
    work = tempfile.mkdtemp(prefix="tp-fixture-")
    try:
        base = os.path.join(work, "example")
        F.build(base, record_rows=30, every=10)
        ex = place.export(base, os.path.join(a.out, "example.disc"))
        F._wt(os.path.join(a.out, "example-witness.vkey"), F.witness_vkey() + "\n")
        F._wt(os.path.join(a.out, "example-owner.vkey"), note.Verifier(
            fmt.owner_key_name("example-disc"), note.ed25519.public_key(F.OWNER)).vkey() + "\n")
        d3 = os.path.join(a.out, "d3")
        os.makedirs(d3, exist_ok=True)
        ticks = iter(range(1764600000, 1864600000))
        w = witness.Witness(os.path.join(work, "wstate"), F.witness_signer(), lambda: next(ticks))
        for origin, vkey in witness.disc_origins(base):
            w.trust(origin, vkey)
        held = 0
        for size in place.Place(base).checkpoint_sizes("record"):
            w.add_checkpoint(witness.request_for(base, "record", held, size))
            held = size
        cut = os.path.join(work, "cut")
        shutil.copytree(base, cut)
        F.write_log_lines(cut, "record", F._rb(os.path.join(base, "logs", "record.jsonl")).split(b"\n")[:20])
        shutil.rmtree(os.path.join(cut, "witness", "record"))
        F.holder(cut).checkpoint(F.LOG, logs=["record"])      # the log key's holder, cutting on purpose
        F._wb(os.path.join(d3, "cut.disc"), F.resign_place(cut))
        try:
            w.add_checkpoint(witness.request_for(cut, "record", 0, 20).replace(b"old 0\n", b"old %d\n" % held, 1))
            raise SystemExit("the witness cosigned a cut log")
        except witness.Refused as e:
            if e.record is not None:
                raise SystemExit("the witness kept a record for a smaller checkpoint (SPEC.md WTN-7)")
        F._wb(os.path.join(d3, "latest-record.note"), w.held_note(w.load(fmt.origin("example-disc", "record"))))
        os.makedirs(os.path.join(a.out, "d4"), exist_ok=True)
        for i, (case, how, data, cls) in enumerate(F.d4_cases(ex, base, work)):
            F._wb(os.path.join(a.out, "d4", "%s-%02d-%s.disc" % (case, i, cls)), data)
        os.makedirs(os.path.join(a.out, "d5"), exist_ok=True)
        for part, how, data, want in F.d5_cases(ex):
            F._wb(os.path.join(a.out, "d5", "%s-%s.disc" % (part, slug(how))), data)
        write_sealed_run(a.out)
        print("wrote the example disc, %s" % ", ".join(sorted(os.listdir(a.out))))
        if a.small_only:
            return
        big = os.path.join(work, "big")
        F.build(big, disc="fixture-100k", record_rows=a.rows, every=1000)
        place.export(big, os.path.join(a.out, "fixture-100k.disc"))
        m = (a.rows // 2 // 1000) * 1000
        d2 = os.path.join(a.out, "d2")
        os.makedirs(d2, exist_ok=True)
        shutil.copy(os.path.join(big, "witness", "record", "%d.note" % m), os.path.join(d2, "known-%d.note" % m))
        lines = F._rb(os.path.join(big, "logs", "record.jsonl")).split(b"\n")[:-1]
        for name, edited in F.d2_edits(lines, m).items():
            d = os.path.join(work, "edit")
            shutil.rmtree(d, ignore_errors=True)
            shutil.copytree(big, d)
            F.write_log_lines(d, "record", edited)
            F.holder(d).checkpoint(F.LOG, logs=["record"])       # the log key's holder, editing on purpose
            F._wb(os.path.join(d2, "kept-%s.disc" % slug(name)), F.resign_place(d))
            F.write_log_lines(d, "record", F.rechain(edited))
            shutil.rmtree(os.path.join(d, "witness", "record"))
            F.holder(d).checkpoint(F.LOG, logs=["record"])
            F._wb(os.path.join(d2, "rewritten-%s.disc" % slug(name)), F.resign_place(d))
        print("wrote fixture-100k.disc (%d record rows) and the D2 edits" % a.rows)
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
