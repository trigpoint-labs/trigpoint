#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PREREG D3, build-time: have C2SP code that this repository did not write read what the disc writes.

    python3 tools/interop_go.py FIXTURES [--bin PATH]

Builds interop/c2sp-go (needs Go and the module proxy once), then for FIXTURES/example.disc:
  - every checkpoint of every log: github.com/transparency-dev/formats log.ParseCheckpoint with the log key and
    the test witness key (cosignature/v1), and golang.org/x/mod/sumdb/note for the note itself;
  - manifest.sig: golang.org/x/mod/sumdb/note with the log key, under the manifest's key name (MSIG-2);
  - SIG-1's torsion vector: Go refuses the signature whose R has a part of order 8, as this repository does, and
    accepts the honest signature by the same key;
  - a cosignature made by the Go cosigner on one checkpoint, read back by this repository's checker;
  - the witness client (trigpoint_disc.witness, a test key) cosigning every checkpoint of every log in turn, as
    add-checkpoint requests with consistency proofs, and Go's log.ParseCheckpoint checking each line it made.
Then, over the rollover fixture of PREREG_ROLLOVER_DISC.md (tests/rollover_fixture.py: a live disc cut twice, and
its two archives), P6's 99 lines (SPEC.md section 9.5):
  - every checkpoint member of the live disc (23) and of the two archives (18 and 22): log.ParseCheckpoint with the
    log key and the test witness;
  - every checkpoint of a cut log: its root by github.com/transparency-dev/merkle's compact range, from the base's
    frontier and the leaves the file holds (6 on the live disc, 8 in the second archive, whose base is the first
    offloaded row's);
  - the final checkpoint in each offloaded row (4): log.ParseCheckpoint, and its frontier's root by the compact range;
  - a consistency proof from each cut log's base to each of its live checkpoints, made here from the frontier and the
    live leaves, checked by proof.VerifyConsistency (6);
  - the witness client cosigning each cut log across the cut, its base first, then each live checkpoint with a proof
    from the frontier, each line read by Go (8).
Prints one line per check and exits non-zero if any fails. Nothing in trigpoint_disc depends on this.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests import fixture as F  # noqa: E402
from trigpoint_disc import container, ed25519, fmt, jcs, note, witness  # noqa: E402


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    ap.add_argument("fixtures")
    ap.add_argument("--bin")
    a = ap.parse_args()
    work = tempfile.mkdtemp(prefix="tp-go-")
    try:                                   # the work folder (the Go binary, the notes) goes when the check ends
        return run(a, work)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def run(a, work):
    exe = a.bin or os.path.join(work, "c2sp-interop")
    if not a.bin:
        env = dict(os.environ, GOTOOLCHAIN="local", GOFLAGS="-mod=mod")
        subprocess.run(["go", "build", "-o", exe, "."], cwd=os.path.join(ROOT, "interop", "c2sp-go"), env=env,
                       check=True)
    with open(os.path.join(a.fixtures, "example.disc"), "rb") as f:
        data = f.read()
    ents = {e.name: e.data for e in container.read(data)}
    m = jcs.loads(ents["manifest.json"])
    disc = m["disc"]
    log_pub = note.b64decode(m["keys"]["log"])
    manifest_vkey = fmt.manifest_verifier(disc, log_pub).vkey()
    wv = F.witness_vkey()
    bad = 0

    def go(*args):
        r = subprocess.run([exe] + list(args), capture_output=True, text=True)
        return r.returncode == 0, (r.stdout + r.stderr).strip().splitlines()

    for name in sorted(n for n in ents if n.startswith("witness/")):
        log = name.split("/")[1]
        path = os.path.join(work, "cp.note")
        with open(path, "wb") as f:
            f.write(ents[name])
        lv = note.Verifier(fmt.origin(disc, log), log_pub).vkey()
        ok, out = go("checkpoint", fmt.origin(disc, log), lv, path, wv)
        bad += not ok
        print("%s %-28s %s" % ("ok  " if ok else "BAD ", name, " | ".join(out)))
    path = os.path.join(work, "manifest.sig")
    with open(path, "wb") as f:
        f.write(ents["manifest.sig"])
    ok, out = go("note-open", manifest_vkey, path)
    bad += not ok
    print("%s %-28s %s" % ("ok  " if ok else "BAD ", "manifest.sig", " | ".join(out)))
    # the Go cosigner signs one of our checkpoints; our checker reads its line
    wkey = os.path.join(work, "w.skey")
    with open(wkey, "w") as f:
        f.write(note.Signer(F.WITNESS_NAME, F.WITNESS).skey())
    name = sorted(n for n in ents if n.startswith("witness/record/"))[-1]
    text, sigs = note.parse_note(ents[name])
    bare = os.path.join(work, "bare.note")
    with open(bare, "wb") as f:
        f.write(text + b"\n" + sigs[0].raw)
    r = subprocess.run([exe, "cosign", wkey, note.Verifier(fmt.origin(disc, "record"), log_pub).vkey(), bare],
                       capture_output=True)
    _, gsigs = note.parse_note(r.stdout)
    ts = note.check_cosignature(text, gsigs[-1], note.Verifier.from_vkey(wv)) if r.returncode == 0 else None
    bad += ts is None
    print("%s %-28s Go's cosignature/v1 line read by trigpoint_disc.note: timestamp %s" % (
        "ok  " if ts else "BAD ", name, ts))
    # SIG-1's torsion vector (tests/vectors/ed25519-torsion-r.json): Go's crypto/ed25519, which golang.org/x/mod's
    # note package uses, is cofactorless as SIG-1 is, so it refuses the signature whose R has a part of order 8 and
    # accepts the honest one by the same key; this repository's check gives the same two answers
    with open(os.path.join(ROOT, "tests", "vectors", "ed25519-torsion-r.json"), encoding="utf-8") as f:
        tv = json.load(f)
    tpub, tmsg = bytes.fromhex(tv["public_key"]), bytes.fromhex(tv["message"])
    tver = note.Verifier(tv["key_name"], tpub)
    for label, sig, want in (("torsion R", tv["signature"], False), ("honest R", tv["honest_signature"], True)):
        sig = bytes.fromhex(sig)
        path = os.path.join(work, "torsion.note")
        with open(path, "wb") as f:
            f.write(tmsg + b"\n" + note.SIG_PREFIX + tv["key_name"].encode() + b" " +
                    note.b64encode(tver.note_key_id + sig).encode() + b"\n")
        gok, out = go("note-open", tver.vkey(), path)
        ours = ed25519.verify(tpub, tmsg, sig)
        ok = gok == want and ours == want
        bad += not ok
        print("%s %-28s Go note.Open %s, trigpoint_disc %s (SIG-1 wants %s) | %s" % (
            "ok  " if ok else "BAD ", "SIG-1 " + label, "accepts" if gok else "refuses",
            "accepts" if ours else "refuses", "accept" if want else "refuse", " | ".join(out)))
    # the witness client cosigns each checkpoint in turn; Go reads each line
    disc_path = os.path.join(a.fixtures, "example.disc")
    signer = note.Signer("witness-client.example.invalid", F.test_seed("witness client interop"))
    ticks = iter(range(1800000000, 1900000000))
    w = witness.Witness(os.path.join(work, "wstate"), signer, lambda: next(ticks))
    for origin, vkey in witness.disc_origins(disc_path):
        w.trust(origin, vkey)
    for log in sorted(m["parts"]["witness"]["logs"]):
        held = 0
        for size in m["parts"]["witness"]["logs"][log]["checkpoints"]:
            line = w.add_checkpoint(witness.request_for(disc_path, log, held, size))
            held = size
            text, sigs = note.parse_note(ents[fmt.checkpoint_path(log, size)])
            path = os.path.join(work, "wcp.note")
            with open(path, "wb") as f:
                f.write(text + b"\n" + sigs[0].raw + line)
            lv = note.Verifier(fmt.origin(disc, log), log_pub).vkey()
            ok, out = go("checkpoint", fmt.origin(disc, log), lv, path, w.vkey())
            bad += not ok
            print("%s %-28s witness client: %s" % ("ok  " if ok else "BAD ", fmt.checkpoint_path(log, size),
                                                    " | ".join(out)))
    bad += rollover(work, go)
    print("%d bad" % bad)
    return 1 if bad else 0


def rollover(work, go):
    """P6 (PREREG_ROLLOVER_DISC.md): Go reads every checkpoint and frontier root of the rollover fixture."""
    from tests import rollover_fixture as R
    from trigpoint_disc import check as checker, merkle
    root = os.path.join(work, "rollover")
    os.makedirs(root)
    saved = fmt.MAX_MEMBERS
    fmt.MAX_MEMBERS = R.BOUND
    try:
        fx = R.build(root)
    finally:
        fmt.MAX_MEMBERS = saved
    live, a1, a2 = fx.live, fx.archives[0], fx.archives[1]
    wv = F.witness_vkey()
    count = [0, 0]                         # lines, bad

    def rd(path, rel):
        with open(os.path.join(path, *rel.split("/")), "rb") as f:
            return f.read()

    def show(ok, what, out):
        count[0] += 1
        count[1] += not ok
        print("%s %-34s %s" % ("ok  " if ok else "BAD ", what, " | ".join(out)))

    def keyed(disc_path):
        m = jcs.loads(rd(disc_path, "manifest.json"))
        return m["disc"], note.b64decode(m["keys"]["log"])

    def parse(path, label, note_bytes, log):
        disc, pub = keyed(path)
        f = os.path.join(work, "rcp.note")
        with open(f, "wb") as g:
            g.write(note_bytes)
        ok, out = go("checkpoint", fmt.origin(disc, log), note.Verifier(fmt.origin(disc, log), pub).vkey(), f, wv)
        show(ok, label, out)

    def froot(label, k, frontier, want, log_file=None, n=None):
        f = os.path.join(work, "frontier.hex")
        with open(f, "w") as g:
            g.write("".join(h.hex() + "\n" for h in frontier))
        args = ["frontier-root", str(k), f] + ([log_file, str(n)] if log_file else [])
        ok, out = go(*args)
        ok = ok and out and out[-1].endswith("root " + want.hex())
        show(ok, label, out)

    def members(path):
        out = []
        for dirpath, _, files in os.walk(os.path.join(path, "witness")):
            for name in files:
                rel = os.path.relpath(os.path.join(dirpath, name), path).replace(os.sep, "/")
                out.append((rel.split("/")[1], int(name[:-5]), rel))
        return sorted(out)

    # (a), (f): every checkpoint member of the live disc and of both archives
    for label, path in (("live", live), ("A1", a1), ("A2", a2)):
        for log, n, rel in members(path):
            parse(path, "%s %s" % (label, rel), rd(path, rel), log)
    # (b), (g): every checkpoint of a cut log, its root from the base's frontier and the file's leaves
    for label, path in (("live", live), ("A2", a2)):
        for log in ("calls", "daemon"):
            data = rd(path, fmt.log_path(log))
            k, frontier, _ = checker.log_base(rd(path, fmt.log_path("record")), log, data)
            for lg, n, rel in members(path):
                if lg == log:
                    cp = note.parse_checkpoint(note.parse_note(rd(path, rel))[0])
                    froot("%s %s from frontier %d" % (label, rel, k), k, frontier, cp.root,
                          os.path.join(path, fmt.log_path(log)), n)
    # (c): the final checkpoint in each offloaded row, and its frontier's root
    for i, row in enumerate(jcs.loads(x) for x in rd(live, fmt.log_path("record")).split(b"\n")[:-1]
                            if b'"type":"offloaded"' in x):
        for log, e in sorted(row["data"]["logs"].items()):
            cpb = e["checkpoint"].encode()
            parse(live, "row %d %s final checkpoint %d" % (i + 1, log, e["to"]), cpb, log)
            cp = note.parse_checkpoint(note.parse_note(cpb)[0])
            froot("row %d %s frontier at %d" % (i + 1, log, e["to"]), e["to"],
                  [note.b64decode(h) for h in e["frontier"]], cp.root)
    # (d): consistency proofs from each cut log's base to its live checkpoints, made here, checked by Go
    disc, pub = keyed(live)
    for log in ("calls", "daemon"):
        data = rd(live, fmt.log_path(log))
        k, frontier, cpb = checker.log_base(rd(live, fmt.log_path("record")), log, data)
        tree = merkle.Tree.from_frontier(k, frontier)
        for ln in data.split(b"\n")[:-1]:
            tree.append(ln)
        rk = note.parse_checkpoint(note.parse_note(cpb)[0]).root
        for lg, n, rel in members(live):
            if lg != log:
                continue
            f = os.path.join(work, "proof.hex")
            with open(f, "w") as g:
                g.write("".join(h.hex() + "\n" for h in tree.consistency_proof(k, n)))
            rn = note.parse_checkpoint(note.parse_note(rd(live, rel))[0]).root
            ok, out = go("consistency-from-frontier", str(k), str(n), rk.hex(), rn.hex(), f)
            show(ok and rn == tree.root(n), "live %s %d -> %d" % (log, k, n), out)
    # (e): the witness client across the cut: the base as a first sighting, then each live checkpoint in turn
    signer = note.Signer("witness-client.example.invalid", F.test_seed("witness client rollover"))
    ticks = iter(range(1900000000, 2000000000))
    w = witness.Witness(os.path.join(work, "rwstate"), signer, lambda: next(ticks))
    for origin, vkey in witness.disc_origins(live):
        w.trust(origin, vkey)
    for log in ("calls", "daemon"):
        data = rd(live, fmt.log_path(log))
        k, _, cpb = checker.log_base(rd(live, fmt.log_path("record")), log, data)
        origin = fmt.origin(disc, log)
        lv = note.Verifier(origin, pub)
        text, sigs = note.parse_note(cpb)
        mine = [sg.raw for sg in sigs if sg.name == origin]
        steps = [(0, k, text, mine[0])]
        held = k
        for lg, n, rel in members(live):
            if lg == log:
                t2, s2 = note.parse_note(rd(live, rel))
                steps.append((held, n, t2, [sg.raw for sg in s2 if sg.name == origin][0]))
                held = n
        for old, n, t2, logline in steps:
            if old == 0:
                line = w.add_checkpoint(witness.make_request(0, [], t2 + b"\n" + logline))
            else:
                line = w.add_checkpoint(witness.request_for(live, log, old, n))
            f = os.path.join(work, "wrcp.note")
            with open(f, "wb") as g:
                g.write(t2 + b"\n" + logline + line)
            ok, out = go("checkpoint", origin, lv.vkey(), f, w.vkey())
            show(ok, "witness client %s %d -> %d" % (log, old, n), out)
    print("rollover: %d check lines, %d bad" % tuple(count))
    return count[1]


if __name__ == "__main__":
    sys.exit(main())
