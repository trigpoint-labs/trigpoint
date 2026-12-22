# SPDX-License-Identifier: Apache-2.0
"""The rollover fixture of PREREG_ROLLOVER_DISC.md: a disc grown past 80% of a lowered MEM-7, walked (a fake walk:
the walk's row is written directly), offloaded, grown again, offloaded again, with a test witness cosigning every
checkpoint. The tests play the daemon: the drop (design 4.2 step 6) is drop() below, the daemon's step, not the
library's.

The keys are the TEST KEYS of tests/fixture.py: anyone can make them. Never use them for a real disc.
"""
import os

from trigpoint_disc import fmt, jcs, merkle, note, place, rollover

from tests import fixture as F

DISC = "rollover-disc"
BOUND = 38                       # MEM-7 lowered for the round trip (80% of it is 30.4)
CUTS = ({"calls": 16, "daemon": 8}, {"calls": 32, "daemon": 16})
PERIODS = ("2025-11", "2025-11-2")


class Built:
    """What the fixture made: the live place, the two archives, the digests of every calls and daemon row line ever
    written (in order), the archives' digests, the walk rows' digests, and the member counts it passed through."""

    def __init__(self, live, archives):
        self.live, self.archives = live, archives
        self.written = {"calls": [], "daemon": []}
        self.digests = []
        self.walks = []
        self.members = {}


class Ticker:
    def __init__(self):
        self.ms = 1000
        self.ts = 1764500000

    def time(self):
        self.ms += 1000
        return F.t(self.ms)

    def stamp(self):
        self.ts += 10
        return self.ts


def members(path):
    return len(place.Place(path).member_files(read=False))


def cosign_new(p, clock, seen):
    """The test witness cosigns every checkpoint member it has not cosigned yet, timestamps rising."""
    for log in p.logs():
        for s in p.checkpoint_sizes(log):
            if (log, s) not in seen:
                F._cosign(p, log, s, clock.stamp())
                seen.add((log, s))


def tick(p, clock, seen, built, walk=False, caps=False):
    if caps:
        p.change_caps(dict(F.CAPS, hosts=5), F.OWNER, clock.time())
    calls = [("call", {"tool": "t%d" % (len(built.written["calls"]) + j), "bytes": 100 + j}, clock.time())
             for j in range(4)]
    p.append_many("calls", calls)
    runs = [("run", {"job": "agent", "n": len(built.written["daemon"])}, clock.time()),
            ("walked" if walk else "run", {"job": "walk" if walk else "agent", "n": len(built.written["daemon"]) + 1},
             clock.time())]
    p.append_many("daemon", runs)
    p.append("record", "step", {"n": len(built.written["calls"])}, clock.time())
    for log in ("calls", "daemon"):
        lines = p._lines(log)
        built.written[log] += [fmt.digest(x) for x in lines[len(built.written[log]) - p._tree(log).base:]]
    if walk:
        built.walks.append(fmt.digest(p._lines("daemon")[-1]))
    p.checkpoint(F.LOG)
    cosign_new(p, clock, seen)
    p.sign(F.LOG)


def drop(path, cuts, log_seed=F.LOG):
    """The daemon's drop (design 4.2 step 6), played by the test: each log's file rewritten from its cut, its
    checkpoint members at or below the cut removed, the manifest signed. Not part of the library."""
    p = place.Place(path)
    for log, k in cuts.items():
        base = p._base(log)
        start = base[0] if base else 0
        lines = p._lines(log)
        p.root.write(fmt.log_path(log), b"".join(x + b"\n" for x in lines[k - start:]))
        for s in p.checkpoint_sizes(log):
            if s <= k:
                p.root.remove(fmt.checkpoint_path(log, s))
    place.Place(path).sign(log_seed)


def offload(path, out, cuts, period, walk, clock, seen):
    """Steps 3 to 5 of design 4.2 through the library, then the drop (step 6)."""
    digest = rollover.write_archive(path, out, cuts, period, F.LOG)
    rollover.write_offloaded(path, out, walk, F.LOG, clock.time())
    p = place.Place(path)
    p.checkpoint(F.LOG, logs=["record"])
    cosign_new(p, clock, seen)
    p.sign(F.LOG)
    return digest


def build(root, stop=None):
    """Build the fixture under root: root/live, root/a1, root/a2. stop: "row1" to stop after the first offloaded
    row is written and signed, before its drop (the moment OFF-4 checks a log that still holds its rows)."""
    live, a1, a2 = (os.path.join(root, x) for x in ("live", "a1", "a2"))
    built = Built(live, [a1, a2])
    clock, seen = Ticker(), set()
    p = place.Place.create(live, DISC, F.OWNER, F.LOG, F.PAPERS, F.CAPS, F.REFLECTION, F.HARNESS, F.BRAIN, F.t(0),
                           witnesses=[F.witness_vkey()], genesis_nonce=F.genesis_nonce(DISC))
    cosign_new(p, clock, seen)
    p.sign(F.LOG)
    for i in range(1, 7):
        tick(place.Place(live), clock, seen, built, walk=i == 6, caps=i == 1)
    built.members["before cut 1"] = members(live)
    built.digests.append(offload(live, a1, CUTS[0], PERIODS[0], built.walks[0], clock, seen))
    built.members["row 1"] = members(live)
    if stop == "row1":
        return built
    drop(live, CUTS[0])
    built.members["after cut 1"] = members(live)
    for i in range(7, 10):
        tick(place.Place(live), clock, seen, built, walk=i == 9)
    built.members["before cut 2"] = members(live)
    built.digests.append(offload(live, a2, CUTS[1], PERIODS[1], built.walks[1], clock, seen))
    built.members["row 2"] = members(live)
    drop(live, CUTS[1])
    built.members["after cut 2"] = members(live)
    for i in range(10, 12):
        tick(place.Place(live), clock, seen, built)
    built.members["end"] = members(live)
    return built


def built_walk(path):
    """The walk digest the place's first offloaded row names."""
    for x in place.Place(path)._lines("record"):
        if b'"type":"offloaded"' in x:
            return jcs.loads(x)["data"]["walk"]
    return None


def resign_log(path, log, lines, log_seed=F.LOG):
    """What the holder of the log key can do: write a log's file anew, sign every checkpoint member of it again over
    the rows now there (its cosignatures dropped), and sign the manifest, without asking the checker."""
    p = F.holder(path)
    p.root.write(fmt.log_path(log), b"".join(x + b"\n" for x in lines))
    p._trees.pop(log, None)
    p._tails.pop(log, None)
    t = p._tree(log)
    origin = fmt.origin(p.disc, log)
    for s in p.checkpoint_sizes(log):
        if s <= t.base or s > len(t):
            continue
        text = note.format_checkpoint(origin, s, t.root(s))
        p.root.write(fmt.checkpoint_path(log, s), note.sign_note(text, [note.Signer(origin, log_seed)]))
    p.sign(log_seed)


def rewrite_row(path, log, i, mutate, log_seed=F.LOG):
    """Rewrite row i of a log (its data passed to mutate), chain every later row to it again, and sign again as the
    holder of the log key can."""
    p = F.holder(path)
    base = p._base(log)
    start = base[0] if base else 0
    lines = p._lines(log)
    rows = [jcs.loads(x) for x in lines]
    mutate(rows[i - start])
    out = []
    for j, r in enumerate(rows):
        if j and j + start > i:
            r["prev"] = fmt.digest(out[-1])
        out.append(jcs.dumps(r))
    resign_log(path, log, out, log_seed)


def resign_archive_row(path, log, i, mutate, log_seed=F.LOG):
    """What the holder of the log key can do to an archive, which no writer of the library writes in (ARC-2): rewrite
    row i of a log, chain the later rows to it, sign its checkpoints again (cosignatures dropped) and the manifest."""
    from trigpoint_disc import check as checker
    rel = fmt.log_path(log)
    with open(os.path.join(path, rel), "rb") as f:
        data = f.read()
    with open(os.path.join(path, fmt.log_path("record")), "rb") as f:
        record = f.read()
    base = checker.log_base(record, log, data)
    start = base[0] if base else 0
    rows = [jcs.loads(x) for x in data.split(b"\n")[:-1]]
    mutate(rows[i - start])
    out = []
    for j, r in enumerate(rows):
        if j and j + start > i:
            r["prev"] = fmt.digest(out[-1])
        out.append(jcs.dumps(r))
    files = {rel: b"".join(x + b"\n" for x in out)}
    t = root_of(out, base)
    with open(os.path.join(path, "manifest.json"), "rb") as f:
        m = jcs.loads(f.read())
    origin = fmt.origin(m["disc"], log)
    for s in m["parts"]["witness"]["logs"][log]["checkpoints"]:
        files[fmt.checkpoint_path(log, s)] = note.sign_note(note.format_checkpoint(origin, s, t.root(s)),
                                                            [note.Signer(origin, log_seed)])
    for rel2, b in files.items():
        with open(os.path.join(path, rel2), "wb") as f:
            f.write(b)
    for e in m["members"]:
        if e["path"] in files:
            e["sha256"], e["size"] = fmt.digest(files[e["path"]]), len(files[e["path"]])
    mb = jcs.dumps(m)
    with open(os.path.join(path, "manifest.json"), "wb") as f:
        f.write(mb)
    with open(os.path.join(path, "manifest.sig"), "wb") as f:
        f.write(note.sign_note(fmt.manifest_sig_text(m["disc"], mb), [note.Signer(fmt.manifest_key_name(m["disc"]),
                                                                                  log_seed)]))


def root_of(lines, base=None):
    t = merkle.Tree.from_frontier(base[0], base[1]) if base else merkle.Tree()
    for x in lines:
        t.append(x)
    return t
