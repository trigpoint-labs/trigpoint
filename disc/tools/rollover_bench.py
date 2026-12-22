#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""PREREG_ROLLOVER_STREAMING.md's bench: the disc library's peak memory and time at a full disc.

    python3 tools/rollover_bench.py fill DIR --members N       # a disc in the daemon bench's shape, at DIR/base
    python3 tools/rollover_bench.py measure DIR [--ops ...]    # each operation in a process of its own, on a copy

The disc: each signing appends 20 `calls` rows and one `daemon` row and signs a checkpoint of each (two members), as
the daemon's tools/rollover_bench.py does; the test keys of tests/fixture.py, no witness. The offload cuts `calls` and
`daemon` at their checkpoint nearest 60% of their rows. Each operation runs in a child process; its peak resident
memory is the child's (os.wait4's ru_maxrss), the interpreter included, and its time the child's wall time around the
operation alone. The keys are TEST KEYS: never use this disc for anything else.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from tests import fixture as F  # noqa: E402
from trigpoint_disc import fmt, merkle, note, place  # noqa: E402

DISC = "bench-disc"
WALK = "sha256:" + "7" * 64


def fill(out, members):
    os.makedirs(out, exist_ok=True)
    base = os.path.join(out, "base")
    p = place.Place.create(base, DISC, F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS, F.BRAIN, F.t(0),
                           genesis_nonce=F.genesis_nonce(DISC))
    p = place.Place(base)
    p._trust_place = True                     # the bench's own fill, signed once at the end, as the daemon's bench
    n = len(p.member_files(read=False))
    trees, offs = {}, {}
    for log in ("calls", "daemon"):
        trees[log], offs[log] = merkle.Tree(), 0
    clock, i = 1764500000, 0
    while n < members:
        rows = []
        for _ in range(20):
            clock += 1
            rows.append(("tool", {"server": "github", "tool": "get_issue", "verdict": "ran", "n": i},
                         fmt.format_time(clock * 1000)))
            i += 1
        clock += 1
        p._append("calls", rows)
        p._append("daemon", [("run", {"job": "agent", "n": i, "outcome": "ok"}, fmt.format_time(clock * 1000))])
        for log in ("calls", "daemon"):
            with open(os.path.join(base, "logs", log + ".jsonl"), "rb") as fh:
                fh.seek(offs[log])
                b = fh.read()
            offs[log] += len(b)
            for x in b.split(b"\n")[:-1]:
                trees[log].append(x)
            size = len(trees[log])
            origin = fmt.origin(DISC, log)
            p.root.write(fmt.checkpoint_path(log, size), note.sign_note(
                note.format_checkpoint(origin, size, trees[log].root(size)), [note.Signer(origin, F.LOG)]))
        n += 2
    p = place.Place(base)
    p._trust_place = True
    p.checkpoint(F.LOG)
    p.sign(F.LOG)
    cuts, period = {}, None
    for log in ("calls", "daemon"):
        sizes = p.checkpoint_sizes(log)
        k = min(sizes, key=lambda s: abs(s - 0.6 * sizes[-1]))
        cuts[log] = k
        with open(os.path.join(base, "logs", log + ".jsonl"), "rb") as fh:
            for j, line in enumerate(fh):
                if j == k - 1:
                    t = json.loads(line)["time"]
                    period = t[:7] if period is None or t[:7] > period else period
                    break
    with open(os.path.join(out, "plan.json"), "w") as f:
        json.dump({"members": n, "cuts": cuts, "period": period}, f)
    return n


def op(name, work):
    """One operation, in this process: prints {"op", "s"} as JSON."""
    from trigpoint_disc import check as checker, rollover
    with open(os.path.join(work, "plan.json")) as f:
        plan = json.load(f)
    live, arch = os.path.join(work, "live"), os.path.join(work, "archive")
    t0 = time.time()
    if name == "check":
        disc, rep = checker.read_place(live)
        rep = checker.check(disc, rep)
        res = rep.result
    elif name in ("check_archive", "check_archive_cut"):
        disc, rep = checker.read_place(live)
        adisc, arep = checker.read_place(arch)
        rep = checker.check(disc, rep, archives=[("archive", adisc, arep)])
        res = rep.result
    elif name == "write_archive":
        res = rollover.write_archive(live, arch, plan["cuts"], plan["period"], F.LOG)
    elif name == "prepare":
        if hasattr(rollover, "prepare_offloaded"):
            pl = rollover.prepare_offloaded(live, arch, WALK, F.LOG)
            with open(os.path.join(work, "prepared.json"), "w") as f:
                json.dump(pl, f)
            res = "prepared"
        else:
            res = "(no prepare_offloaded: the commit does all of it)"
    elif name == "commit":
        if hasattr(rollover, "commit_offloaded"):
            with open(os.path.join(work, "prepared.json")) as f:
                pl = json.load(f)
            res = rollover.commit_offloaded(live, pl, F.LOG)
        else:
            res = rollover.write_offloaded_and_sign(live, arch, WALK, F.LOG)
    elif name == "drop":
        if hasattr(rollover, "drop"):
            res = rollover.drop(live, arch, F.LOG)
        else:
            from tests import rollover_fixture as R
            res = R.drop(live, plan["cuts"])
    elif name in ("sign", "sign_twice"):
        p = place.Place(live)
        p.append("calls", "tool", {"bench": 1}, fmt.now())
        p.checkpoint(F.LOG)
        p.sign(F.LOG)
        if name == "sign_twice":                  # the second sign, in a process that signed before
            t0 = time.time()
            p = place.Place(live)
            p.append("calls", "tool", {"bench": 2}, fmt.now())
            p.checkpoint(F.LOG)
            p.sign(F.LOG)
        res = "signed"
    else:
        raise SystemExit("no operation %r" % name)
    print(json.dumps({"op": name, "s": round(time.time() - t0, 2), "res": str(res)[:80]}))


OPS = ("check", "write_archive", "prepare", "commit", "check_archive", "drop", "check_archive_cut", "sign",
       "sign_twice")


def measure(work, ops):
    """Each operation in a child of its own, in order, on a copy of DIR/base; returns [{op, s, mb}]."""
    live = os.path.join(work, "live")
    shutil.rmtree(live, ignore_errors=True)
    shutil.rmtree(os.path.join(work, "archive"), ignore_errors=True)
    shutil.copytree(os.path.join(work, "base"), live)
    out = []
    for name in ops:
        proc = subprocess.Popen([sys.executable, "-B", os.path.abspath(__file__), "op", name, work],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        stdout = proc.stdout.read()
        stderr = proc.stderr.read()
        _, status, ru = os.wait4(proc.pid, 0)
        line = stdout.decode().strip().splitlines()[-1] if stdout.strip() else "{}"
        r = json.loads(line) if line.startswith("{") else {"op": name, "error": stderr.decode()[-400:]}
        if status:
            r["error"] = stderr.decode()[-400:]
        r["mb"] = round(ru.ru_maxrss / 1024, 1)
        out.append(r)
        print(json.dumps(r), flush=True)
    return out


def main():
    ap = argparse.ArgumentParser(allow_abbrev=False)
    sub = ap.add_subparsers(dest="cmd", required=True)
    f = sub.add_parser("fill")
    f.add_argument("dir")
    f.add_argument("--members", type=int, required=True)
    m = sub.add_parser("measure")
    m.add_argument("dir")
    m.add_argument("--ops", nargs="*", default=list(OPS))
    o = sub.add_parser("op")
    o.add_argument("name")
    o.add_argument("dir")
    a = ap.parse_args()
    if a.cmd == "fill":
        t0 = time.time()
        n = fill(a.dir, a.members)
        print("filled %d members in %.1f min" % (n, (time.time() - t0) / 60))
    elif a.cmd == "measure":
        measure(a.dir, a.ops)
    else:
        op(a.name, a.dir)


if __name__ == "__main__":
    main()
